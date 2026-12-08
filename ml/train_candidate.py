"""Fit the selected experimental HistGradientBoosting flow model on all sampled files."""
from __future__ import annotations
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.utils.class_weight import compute_sample_weight
from ml.dataset import load_dataset

def train_candidate(dataset_path: str, output_path: str, *, max_rows_per_class_per_file: int = 30_000, seed: int = 42) -> dict:
    dataset, source_files = load_dataset(
        dataset_path,
        max_rows_per_class_per_file=max_rows_per_class_per_file,
        random_state=seed,
    )
    feature_columns = [c for c in dataset.columns if c not in {"target", "_source_file"}]
    X = dataset[feature_columns]
    y = dataset["target"].to_numpy()
    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("classifier", HistGradientBoostingClassifier(
            max_iter=120,
            max_leaf_nodes=31,
            learning_rate=0.1,
            l2_regularization=1.0,
            random_state=seed,
        )),
    ])
    pipeline.fit(X, y, classifier__sample_weight=compute_sample_weight("balanced", y))
    metadata = {
        "model_name": "hist_gradient_boosting_balanced",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_files": [str(path) for path in source_files],
        "sample_rows": int(len(dataset)),
        "class_counts": {
            "benign": int((y == 0).sum()),
            "attack": int((y == 1).sum()),
        },
        "feature_columns": feature_columns,
        "training_config": {
            "max_iter": 120,
            "max_leaf_nodes": 31,
            "learning_rate": 0.1,
            "l2_regularization": 1.0,
            "class_weighting": "balanced sample weights",
            "random_state": seed,
        },
        "decision_threshold": 0.5,
        "threshold_policy": "Conservative default only; calibrate on representative validation traffic before operational use.",
        "evaluation_reference": "artifacts/group_cv_threshold_diagnostics.json",
        "cross_validation": {
            "method": "leave-one-source-file-out",
            "evaluated_folds": 7,
            "ranking_macro_mean": {
                "average_precision": 0.7451359001092663,
                "roc_auc": 0.9137613165042262,
            },
            "threshold_0_5_macro_mean": {
                "balanced_accuracy": 0.6226041138779671,
                "attack_precision": 0.5836873955184299,
                "attack_recall": 0.2613225134702199,
                "attack_f1": 0.30776773257467616,
                "false_positive_rate": 0.016114285714285713,
            },
            "threshold_0_05_macro_mean_diagnostic_only": {
                "balanced_accuracy": 0.6623553953691568,
                "attack_precision": 0.6753723127483207,
                "attack_recall": 0.3529536478811708,
                "attack_f1": 0.41416414939086504,
                "false_positive_rate": 0.028242857142857142,
            },
        },
        "limitations": [
            "Experimental offline flow classifier; not connected to the live host sensor.",
            "Per-file class-balanced sampling changes natural prevalence.",
            "Leave-one-file-out results vary greatly by held-out capture and attack family.",
            "The CICIDS2017 benchmark does not establish detection of genuinely novel real-world attacks.",
            "The threshold 0.05 metrics are diagnostic and were not used as the saved decision threshold.",
            "Validate on independent, representative traffic and calibrate thresholds before operational alerting.",
        ],
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": pipeline, "metadata": metadata}, output)
    output.with_suffix(".metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata

def main():
    parser = argparse.ArgumentParser(description="Fit the experimental balanced HistGradientBoosting model")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="artifacts/sentinel_x_flow_model_hgb_balanced.joblib")
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=30_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    metadata = train_candidate(
        args.data, args.output,
        max_rows_per_class_per_file=args.max_rows_per_class_per_file,
        seed=args.seed,
    )
    print(json.dumps({
        "model": args.output,
        "sample_rows": metadata["sample_rows"],
        "class_counts": metadata["class_counts"],
        "features": len(metadata["feature_columns"]),
        "decision_threshold": metadata["decision_threshold"],
        "evaluation": metadata["cross_validation"],
    }, indent=2))

if __name__ == "__main__":
    main()
