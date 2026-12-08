"""Accuracy-first CICIDS2017 training: full-data CatBoost + grouped time holdout + Optuna.

This is intentionally slower than the quick baseline. It preserves natural class prevalence,
keeps minute-level time groups intact across splits, tunes against validation PR-AUC, and
chooses a threshold on validation data under an explicit false-positive-rate constraint.
"""
from __future__ import annotations
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import optuna
import pandas as pd
from catboost import CatBoostClassifier
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    classification_report, confusion_matrix, f1_score, precision_score,
    precision_recall_curve, recall_score, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

DROP_COLUMNS = {
    "flow id", "source ip", "destination ip", "src ip", "dst ip",
    "source port", "src port", "timestamp", "label",
}

def _norm(value: object) -> str:
    return " ".join(str(value).replace("\ufeff", "").strip().lower().split())

def _read_full_dataset(root: str, chunksize: int = 100_000):
    path = Path(root)
    files = [path] if path.is_file() else sorted(path.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found under {path}")
    frames = []
    for file_index, file_path in enumerate(files):
        for chunk in pd.read_csv(file_path, chunksize=chunksize, low_memory=False, encoding_errors="replace"):
            original = list(chunk.columns)
            normalized = [_norm(c) for c in original]
            chunk.columns = normalized
            chunk = chunk.loc[:, ~chunk.columns.duplicated()].copy()
            if "label" not in chunk.columns:
                raise ValueError(f"{file_path.name}: Label column missing")
            labels = chunk["label"].astype("string").str.strip()
            valid = labels.notna() & labels.ne("") & labels.str.lower().ne("nan")
            chunk = chunk.loc[valid].copy()
            labels = labels.loc[valid]
            y = (~labels.str.lower().isin(["benign", "normal", "0"])).astype("int8")
            if "timestamp" in chunk.columns:
                ts = pd.to_datetime(chunk["timestamp"], errors="coerce", format="mixed")
                minute = (ts.astype("int64") // 60_000_000_000).where(ts.notna(), -1)
                groups = (minute.astype("int64") + 10_000_000_000) + file_index * 20_000_000_000
            else:
                groups = np.arange(len(chunk), dtype="int64") + file_index * 10_000_000_000
            features = chunk[[c for c in chunk.columns if c not in DROP_COLUMNS]].copy()
            for col in features.columns:
                features[col] = pd.to_numeric(features[col], errors="coerce").astype("float32")
            features = features.replace([np.inf, -np.inf], np.nan)
            features["__target"] = y.to_numpy()
            features["__group"] = np.asarray(groups, dtype="int64")
            features["__source_file"] = np.int16(file_index)
            frames.append(features)
        print(f"Loaded {file_index + 1}/{len(files)}: {file_path.name}", flush=True)
    data = pd.concat(frames, ignore_index=True, sort=False)
    data = data.dropna(subset=["__target"])
    feature_cols = [c for c in data.columns if not c.startswith("__")]
    feature_cols = [c for c in feature_cols if data[c].notna().any() and data[c].nunique(dropna=True) > 1]
    data = data[feature_cols + ["__target", "__group", "__source_file"]]
    data["__target"] = data["__target"].astype("int8")
    print(f"Prepared {len(data):,} labelled flows, {len(feature_cols)} features", flush=True)
    return data, files, feature_cols

def _group_split(indices: np.ndarray, y: np.ndarray, groups: np.ndarray,
                 test_size: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    splitter = GroupShuffleSplit(n_splits=80, test_size=test_size, random_state=seed)
    best = None
    best_score = float("inf")
    target_rate = float(y[indices].mean())
    for train_local, test_local in splitter.split(np.zeros(len(indices)), y[indices], groups[indices]):
        train_idx, test_idx = indices[train_local], indices[test_local]
        if len(np.unique(y[train_idx])) != 2 or len(np.unique(y[test_idx])) != 2:
            continue
        # Keep natural prevalence similar while preserving whole minute groups.
        rate_gap = abs(float(y[test_idx].mean()) - target_rate)
        size_gap = abs(len(test_idx) / len(indices) - test_size)
        score = rate_gap + size_gap * 0.25
        if score < best_score:
            best, best_score = (train_idx, test_idx), score
    if best is None:
        raise RuntimeError("Could not construct a grouped split containing benign and attack flows")
    return best

def _metrics(y_true, probabilities, threshold: float) -> dict:
    pred = (probabilities >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, pred)),
        "attack_precision": float(precision_score(y_true, pred, zero_division=0)),
        "attack_recall": float(recall_score(y_true, pred, zero_division=0)),
        "attack_f1": float(f1_score(y_true, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
        "average_precision": float(average_precision_score(y_true, probabilities)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }

def _select_threshold(y_true, probabilities, max_fpr: float) -> tuple[float, dict]:
    # Search only thresholds around the benign-score tail. This keeps calibration
    # tractable on millions of flows while enforcing the selected FPR ceiling.
    benign_scores = probabilities[y_true == 0]
    quantiles = np.linspace(max(0.0, 1.0 - max_fpr * 1.5), 1.0, 121)
    candidates = np.unique(np.concatenate((
        np.asarray([0.5]),
        np.nextafter(np.quantile(benign_scores, quantiles), np.inf),
    )))
    best_threshold = float(candidates[-1])
    best_f1 = -1.0
    for threshold in candidates:
        predicted = probabilities >= threshold
        tn = int(np.sum((y_true == 0) & ~predicted))
        fp = int(np.sum((y_true == 0) & predicted))
        fn = int(np.sum((y_true == 1) & ~predicted))
        tp = int(np.sum((y_true == 1) & predicted))
        fpr = fp / (fp + tn) if fp + tn else 0.0
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        if fpr <= max_fpr and f1 > best_f1:
            best_f1 = f1
            best_threshold = float(threshold)
    return best_threshold, _metrics(y_true, probabilities, best_threshold)

def run_accuracy_pipeline(data_path: str, output_path: str, trials: int = 12,
                          max_fpr: float = 0.01, seed: int = 42,
                          iterations: int = 1600) -> dict:
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    data, files, feature_cols = _read_full_dataset(data_path)
    y = data["__target"].to_numpy()
    groups = data["__group"].to_numpy()
    source = data["__source_file"].to_numpy()
    all_idx = np.arange(len(data))
    trainval_idx, test_idx = _group_split(all_idx, y, groups, 0.15, seed)
    train_idx, val_idx = _group_split(trainval_idx, y, groups, 0.1765, seed + 1)
    X = data[feature_cols]
    X_train, y_train = X.iloc[train_idx], y[train_idx]
    X_val, y_val = X.iloc[val_idx], y[val_idx]
    X_test, y_test = X.iloc[test_idx], y[test_idx]
    print(
        f"Split sizes train={len(train_idx):,} validation={len(val_idx):,} test={len(test_idx):,}; "
        f"attack rates train={y_train.mean():.4f} validation={y_val.mean():.4f} test={y_test.mean():.4f}",
        flush=True,
    )
    threads = max(1, (os.cpu_count() or 4) - 1)
    def objective(trial):
        params = {
            "iterations": iterations,
            "depth": trial.suggest_int("depth", 6, 10),
            "learning_rate": trial.suggest_float("learning_rate", 0.025, 0.12, log=True),
            "l2_leaf_reg": trial.suggest_float("l2_leaf_reg", 2.0, 20.0, log=True),
            "random_strength": trial.suggest_float("random_strength", 0.1, 2.0, log=True),
            "bagging_temperature": trial.suggest_float("bagging_temperature", 0.0, 1.5),
            "border_count": trial.suggest_categorical("border_count", [128, 254]),
            "loss_function": "Logloss",
            "eval_metric": "AUC",
            "auto_class_weights": "Balanced",
            "random_seed": seed,
            "thread_count": threads,
            "allow_writing_files": False,
            "verbose": False,
        }
        model = CatBoostClassifier(**params)
        model.fit(X_train, y_train, eval_set=(X_val, y_val), early_stopping_rounds=120, verbose=False)
        probs = model.predict_proba(X_val)[:, 1]
        ap = float(average_precision_score(y_val, probs))
        trial.set_user_attr("best_iteration", int(model.get_best_iteration()))
        trial.set_user_attr("validation_roc_auc", float(roc_auc_score(y_val, probs)))
        print(f"Trial {trial.number + 1}/{trials}: AP={ap:.5f}, AUC={trial.user_attrs['validation_roc_auc']:.5f}, best_iter={model.get_best_iteration()}", flush=True)
        return ap

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=seed))
    study.optimize(objective, n_trials=trials, show_progress_bar=False)
    best_params = dict(study.best_params)
    best_iterations = study.best_trial.user_attrs.get("best_iteration", iterations)
    # Fit final model on train + validation; test remains untouched.
    final_iterations = max(200, int(best_iterations))
    X_trainval = X.iloc[trainval_idx]
    y_trainval = y[trainval_idx]
    final_model = CatBoostClassifier(
        iterations=final_iterations,
        **best_params,
        loss_function="Logloss",
        eval_metric="AUC",
        auto_class_weights="Balanced",
        random_seed=seed,
        thread_count=threads,
        allow_writing_files=False,
        verbose=False,
    )
    final_model.fit(X_trainval, y_trainval, verbose=False)
    # Threshold is selected from validation predictions generated by a model trained only on train.
    threshold_model = CatBoostClassifier(
        iterations=final_iterations,
        **best_params,
        loss_function="Logloss",
        eval_metric="AUC",
        auto_class_weights="Balanced",
        random_seed=seed,
        thread_count=threads,
        allow_writing_files=False,
        verbose=False,
    )
    threshold_model.fit(X_train, y_train, verbose=False)
    val_probs = threshold_model.predict_proba(X_val)[:, 1]
    threshold, val_metrics = _select_threshold(y_val, val_probs, max_fpr)
    test_probs = final_model.predict_proba(X_test)[:, 1]
    test_metrics = _metrics(y_test, test_probs, threshold)
    per_file = {}
    for file_index, file_path in enumerate(files):
        mask = source[test_idx] == file_index
        if not mask.any():
            continue
        file_y, file_probs = y_test[mask], test_probs[mask]
        per_file[file_path.name] = {
            "rows": int(mask.sum()),
            "attack_rows": int(file_y.sum()),
            "benign_rows": int((file_y == 0).sum()),
            "metrics": _metrics(file_y, file_probs, threshold) if len(np.unique(file_y)) == 2 else {
                "note": "Only one class appears in this held-out source-file/time slice."
            },
        }
    metadata = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "approach": "Accuracy-first full-data CatBoost with Optuna tuning and minute-grouped train/validation/test splits.",
        "dataset": str(data_path),
        "source_files": [p.name for p in files],
        "rows": int(len(data)),
        "features": feature_cols,
        "class_counts": {"benign": int((y == 0).sum()), "attack": int(y.sum())},
        "split": {
            "method": "grouped by source CSV and timestamp minute; no minute bucket crosses splits",
            "train_rows": int(len(train_idx)),
            "validation_rows": int(len(val_idx)),
            "test_rows": int(len(test_idx)),
            "train_attack_rate": float(y_train.mean()),
            "validation_attack_rate": float(y_val.mean()),
            "test_attack_rate": float(y_test.mean()),
        },
        "tuning": {
            "framework": "Optuna TPE",
            "trials": trials,
            "best_validation_average_precision": float(study.best_value),
            "best_validation_roc_auc": float(study.best_trial.user_attrs["validation_roc_auc"]),
            "best_iterations": int(best_iterations),
            "final_iterations": int(final_iterations),
            "best_params": best_params,
        },
        "threshold_selection": {
            "method": f"maximize validation attack F1 subject to FPR <= {max_fpr:.4f}",
            "threshold": threshold,
            "validation_metrics": val_metrics,
        },
        "held_out_test_metrics": test_metrics,
        "per_source_file_test_metrics": per_file,
        "limitations": [
            "CICIDS2017 is a dated benchmark; results do not establish real-world or zero-day detection.",
            "Very rare labels such as Heartbleed and Infiltration have too few examples for reliable supervised claims.",
            "Minute-grouped splits reduce temporal leakage but are not a substitute for an independent network capture.",
            "Threshold is calibrated on validation only; the held-out test set is not used for tuning.",
            "Model consumes CICFlowMeter-style flow features and is not connected to the live host sensor.",
        ],
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": final_model, "metadata": metadata}, output)
    output.with_suffix(".metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata

def main():
    parser = argparse.ArgumentParser(description="Accuracy-first full-data Sentinel X CatBoost pipeline")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="artifacts/sentinel_x_accuracy_catboost.joblib")
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--max-fpr", type=float, default=0.01)
    parser.add_argument("--iterations", type=int, default=1600)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if args.trials < 1 or not 0.001 <= args.max_fpr <= 0.2:
        parser.error("trials must be >=1 and max-fpr must be between 0.001 and 0.2")
    result = run_accuracy_pipeline(
        args.data, args.output, trials=args.trials,
        max_fpr=args.max_fpr, seed=args.seed, iterations=args.iterations,
    )
    print(json.dumps({
        "model": args.output,
        "rows": result["rows"],
        "features": len(result["features"]),
        "tuning": result["tuning"],
        "threshold_selection": result["threshold_selection"],
        "held_out_test_metrics": result["held_out_test_metrics"],
        "per_source_file_test_metrics": result["per_source_file_test_metrics"],
    }, indent=2))

if __name__ == "__main__":
    main()
