"""Train and evaluate an offline CIC-IDS binary flow classifier."""
from __future__ import annotations
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from ml.dataset import load_dataset

def _split_data(dataset, test_size: float, random_state: int):
    y = dataset["target"].to_numpy()
    groups = dataset["_source_file"].to_numpy()
    if len(np.unique(groups)) > 1:
        splitter = GroupShuffleSplit(n_splits=60, test_size=test_size, random_state=random_state)
        best, best_distance = None, float("inf")
        for train_idx, test_idx in splitter.split(dataset, y, groups):
            if len(np.unique(y[train_idx])) < 2 or len(np.unique(y[test_idx])) < 2:
                continue
            distance = abs(float(y[test_idx].mean()) - float(y.mean()))
            if distance < best_distance:
                best, best_distance = (train_idx, test_idx), distance
        if best is not None:
            return best[0], best[1], "file-held-out"
    indices = np.arange(len(dataset))
    train_idx, test_idx = train_test_split(
        indices, test_size=test_size, random_state=random_state, stratify=y
    )
    return train_idx, test_idx, "stratified-row-fallback"

def train_model(dataset_path: str | Path, *, output_path: str | Path,
                test_size: float = 0.2, random_state: int = 42,
                max_rows_per_class_per_file: int = 30_000) -> dict:
    dataset, source_files = load_dataset(
        dataset_path,
        max_rows_per_class_per_file=max_rows_per_class_per_file,
        random_state=random_state,
    )
    feature_columns = [c for c in dataset.columns if c not in {"target", "_source_file"}]
    train_idx, test_idx, split_method = _split_data(dataset, test_size, random_state)
    X_train, X_test = dataset.iloc[train_idx][feature_columns], dataset.iloc[test_idx][feature_columns]
    y_train, y_test = dataset.iloc[train_idx]["target"], dataset.iloc[test_idx]["target"]

    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("classifier", RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2,
            class_weight="balanced_subsample", n_jobs=-1,
            random_state=random_state,
        )),
    ])
    pipeline.fit(X_train, y_train)
    predictions = pipeline.predict(X_test)
    matrix = confusion_matrix(y_test, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in matrix.ravel())
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "balanced_accuracy": float(balanced_accuracy_score(y_test, predictions)),
        "precision_attack": float(precision_score(y_test, predictions, zero_division=0)),
        "recall_attack": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_attack": float(f1_score(y_test, predictions, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion_matrix_labels": ["benign", "attack"],
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            y_test, predictions, labels=[0, 1], target_names=["benign", "attack"],
            output_dict=True, zero_division=0,
        ),
    }
    metadata = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_files": [str(p) for p in source_files],
        "sample_rows": int(len(dataset)),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "class_counts": {
            "benign": int((dataset["target"] == 0).sum()),
            "attack": int((dataset["target"] == 1).sum()),
        },
        "feature_columns": feature_columns,
        "split_method": split_method,
        "random_state": random_state,
        "metrics": metrics,
        "limitations": [
            "Binary BENIGN-versus-attack classification only.",
            "Sampling is capped independently per class and source CSV.",
            "Per-file class-balanced sampling changes natural class prevalence; precision and alert rates need calibration on representative traffic.",
            "File-held-out evaluation is preferred; row split is a fallback if no valid file split contains both classes.",
            "This offline flow model is not yet compatible with raw host-sensor connection events.",
        ],
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": pipeline, "metadata": metadata}, output)
    output.with_suffix(".metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata

def main():
    parser = argparse.ArgumentParser(description="Train Sentinel X CIC-IDS binary classifier")
    parser.add_argument("--data", required=True, help="CSV file or directory containing CIC-IDS CSV files")
    parser.add_argument("--output", default="artifacts/sentinel_x_flow_model.joblib")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--max-rows-per-class-per-file", type=int, default=30_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not 0.1 <= args.test_size <= 0.4:
        parser.error("--test-size must be between 0.1 and 0.4")
    result = train_model(
        args.data, output_path=args.output, test_size=args.test_size,
        random_state=args.seed,
        max_rows_per_class_per_file=args.max_rows_per_class_per_file,
    )
    print(json.dumps({
        "model": args.output, "sample_rows": result["sample_rows"],
        "split_method": result["split_method"], "metrics": result["metrics"],
    }, indent=2))

if __name__ == "__main__":
    main()

