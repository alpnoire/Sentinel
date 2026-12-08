"""Explain held-out flow-model behaviour with per-capture permutation importance."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.pipeline import Pipeline
from sklearn.utils.class_weight import compute_sample_weight
from ml.dataset import load_dataset

def audit_features(dataset_path: str, *, max_rows_per_class_per_file: int = 5_000,
                   max_test_rows_per_class: int = 1_000, seed: int = 42) -> dict:
    data, files = load_dataset(
        dataset_path, max_rows_per_class_per_file=max_rows_per_class_per_file, random_state=seed
    )
    features = [c for c in data.columns if c not in {"target", "_source_file"}]
    y = data["target"].to_numpy()
    groups = data["_source_file"].to_numpy()
    results = []
    for group in sorted(np.unique(groups)):
        test_idx = np.flatnonzero(groups == group)
        train_idx = np.flatnonzero(groups != group)
        y_test_all = y[test_idx]
        if len(np.unique(y_test_all)) < 2:
            continue
        rng = np.random.default_rng(seed + int(group))
        selected = []
        for label in (0, 1):
            label_idx = test_idx[y_test_all == label]
            if len(label_idx) > max_test_rows_per_class:
                label_idx = rng.choice(label_idx, size=max_test_rows_per_class, replace=False)
            selected.extend(label_idx.tolist())
        selected = np.asarray(selected, dtype=int)
        X_train = data.iloc[train_idx][features]
        y_train = y[train_idx]
        X_test = data.iloc[selected][features]
        y_test = y[selected]
        model = Pipeline([
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("classifier", HistGradientBoostingClassifier(
                max_iter=120, max_leaf_nodes=31, learning_rate=0.1,
                l2_regularization=1.0, random_state=seed,
            )),
        ])
        model.fit(X_train, y_train, classifier__sample_weight=compute_sample_weight("balanced", y_train))
        baseline_ap = float(__import__("sklearn.metrics", fromlist=["average_precision_score"]).average_precision_score(
            y_test, model.predict_proba(X_test)[:, 1]
        ))
        importance = permutation_importance(
            model, X_test, y_test, scoring="average_precision",
            n_repeats=2, random_state=seed, n_jobs=1,
        )
        order = np.argsort(importance.importances_mean)[::-1][:12]
        train_medians = X_train.median(numeric_only=True)
        train_stds = X_train.std(numeric_only=True).replace(0, np.nan)
        test_medians = X_test.median(numeric_only=True)
        top = []
        for idx in order:
            feature = features[int(idx)]
            std = train_stds.get(feature, np.nan)
            shift = (test_medians.get(feature, np.nan) - train_medians.get(feature, np.nan)) / std if np.isfinite(std) and std else None
            top.append({
                "feature": feature,
                "permutation_ap_drop_mean": float(importance.importances_mean[idx]),
                "permutation_ap_drop_std": float(importance.importances_std[idx]),
                "median_shift_in_train_std": float(shift) if shift is not None and np.isfinite(shift) else None,
            })
        results.append({
            "held_out_file": files[int(group)].name,
            "test_rows": int(len(selected)),
            "attack_rows": int((y_test == 1).sum()),
            "benign_rows": int((y_test == 0).sum()),
            "average_precision": baseline_ap,
            "top_features": top,
        })
    return {
        "method": "leave-one-source-file-out; permutation importance on held-out samples",
        "sample_rows": int(len(data)),
        "feature_count": len(features),
        "folds": results,
        "caveats": [
            "Permutation importance describes model reliance, not causation.",
            "Median shifts are descriptive and can be affected by skewed flow-feature distributions.",
            "CICIDS2017 capture-specific patterns do not necessarily represent real network traffic.",
        ],
    }

def main():
    parser = argparse.ArgumentParser(description="Audit feature reliance and distribution shifts by held-out CSV")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="artifacts/feature_audit.json")
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=5000)
    parser.add_argument("--max-test-rows-per-class", type=int, default=1000)
    args = parser.parse_args()
    report = audit_features(
        args.data,
        max_rows_per_class_per_file=args.max_rows_per_class_per_file,
        max_test_rows_per_class=args.max_test_rows_per_class,
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "sample_rows": report["sample_rows"],
        "folds": [
            {"file": fold["held_out_file"], "average_precision": fold["average_precision"],
             "top_features": [item["feature"] for item in fold["top_features"][:5]]}
            for fold in report["folds"]
        ],
    }, indent=2))

if __name__ == "__main__":
    main()
