"""Strict leave-one-source-file-out model comparison for offline flow data."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.utils.class_weight import compute_sample_weight
from ml.dataset import load_dataset

THRESHOLDS = (0.5, 0.2, 0.1, 0.05, 0.01)

def _models(seed: int):
    hgb = HistGradientBoostingClassifier(
        max_iter=120, max_leaf_nodes=31, learning_rate=0.1,
        l2_regularization=1.0, random_state=seed,
    )
    return {
        "random_forest": (RandomForestClassifier(
            n_estimators=160, min_samples_leaf=2, class_weight="balanced_subsample",
            max_features="sqrt", n_jobs=-1, random_state=seed,
        ), False),
        "extra_trees": (ExtraTreesClassifier(
            n_estimators=160, min_samples_leaf=2, class_weight="balanced",
            max_features="sqrt", n_jobs=-1, random_state=seed,
        ), False),
        "hist_gradient_boosting": (hgb, False),
        "hist_gradient_boosting_balanced": (HistGradientBoostingClassifier(
            max_iter=120, max_leaf_nodes=31, learning_rate=0.1,
            l2_regularization=1.0, random_state=seed,
        ), True),
    }

def _threshold_metrics(y_true, probabilities, threshold):
    predictions = (probabilities >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    return {
        "balanced_accuracy": float(balanced_accuracy_score(y_true, predictions)),
        "attack_precision": float(precision_score(y_true, predictions, zero_division=0)),
        "attack_recall": float(recall_score(y_true, predictions, zero_division=0)),
        "attack_f1": float(f1_score(y_true, predictions, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
    }

def evaluate(dataset_path: str, *, max_rows_per_class_per_file: int = 10_000, seed: int = 42) -> dict:
    data, source_files = load_dataset(
        dataset_path, max_rows_per_class_per_file=max_rows_per_class_per_file, random_state=seed
    )
    features = [c for c in data.columns if c not in {"target", "_source_file"}]
    X = data[features]
    y = data["target"].to_numpy()
    groups = data["_source_file"].to_numpy()
    model_results: dict[str, list[dict]] = {name: [] for name in _models(seed)}
    skipped = []
    for group in sorted(np.unique(groups)):
        test_idx = np.flatnonzero(groups == group)
        train_idx = np.flatnonzero(groups != group)
        y_test = y[test_idx]
        if len(np.unique(y_test)) < 2 or len(np.unique(y[train_idx])) < 2:
            skipped.append({"file": source_files[int(group)].name, "reason": "held-out fold does not contain both classes"})
            continue
        for name, (estimator, weighted) in _models(seed).items():
            pipeline = Pipeline([
                ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
                ("classifier", estimator),
            ])
            fit_args = {}
            if weighted:
                fit_args["classifier__sample_weight"] = compute_sample_weight("balanced", y[train_idx])
            pipeline.fit(X.iloc[train_idx], y[train_idx], **fit_args)
            probabilities = pipeline.predict_proba(X.iloc[test_idx])[:, 1]
            at_threshold = {
                str(threshold): _threshold_metrics(y_test, probabilities, threshold)
                for threshold in THRESHOLDS
            }
            result = {
                "file": source_files[int(group)].name,
                "rows": int(len(test_idx)),
                "benign_rows": int((y_test == 0).sum()),
                "attack_rows": int((y_test == 1).sum()),
                "average_precision": float(average_precision_score(y_test, probabilities)),
                "roc_auc": float(roc_auc_score(y_test, probabilities)),
                "threshold_metrics": at_threshold,
            }
            model_results[name].append(result)
    summary = {}
    for name, folds in model_results.items():
        summary[name] = {
            "evaluated_folds": len(folds),
            "threshold_macro_mean": {
                threshold: {
                    metric: float(np.mean([fold["threshold_metrics"][threshold][metric] for fold in folds]))
                    for metric in ["balanced_accuracy", "attack_precision", "attack_recall", "attack_f1", "false_positive_rate"]
                } for threshold in map(str, THRESHOLDS)
            } if folds else {},
            "ranking_macro_mean": {
                metric: float(np.mean([fold[metric] for fold in folds]))
                for metric in ["average_precision", "roc_auc"]
            } if folds else {},
            "folds": folds,
        }
    return {
        "evaluation": "leave-one-source-file-out; no rows from held-out CSV appear in training",
        "dataset_path": str(dataset_path),
        "sample_rows": int(len(data)),
        "feature_count": len(features),
        "class_counts": {"benign": int((y == 0).sum()), "attack": int((y == 1).sum())},
        "source_files": [p.name for p in source_files],
        "skipped_folds": skipped,
        "models": summary,
        "caveats": [
            "Per-file class-balanced sampling changes natural prevalence.",
            "The dataset contains capture-specific patterns; this benchmark is not a production guarantee.",
            "A held-out file may contain attack families or collection conditions absent from training.",
            "Threshold sweep is diagnostic only; do not select a production threshold on these held-out test folds.",
        ],
    }

def main():
    parser = argparse.ArgumentParser(description="Compare flow classifiers with strict file-held-out evaluation")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="artifacts/group_cv_comparison.json")
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = evaluate(args.data, max_rows_per_class_per_file=args.max_rows_per_class_per_file, seed=args.seed)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "sample_rows": report["sample_rows"],
        "feature_count": report["feature_count"],
        "skipped_folds": report["skipped_folds"],
        "summary": {
            name: {"ranking": result["ranking_macro_mean"], "thresholds": result["threshold_macro_mean"]}
            for name, result in report["models"].items()
        },
    }, indent=2))

if __name__ == "__main__":
    main()
