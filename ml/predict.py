"""Run offline inference with a saved Sentinel X flow model."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import joblib
import pandas as pd
from ml.dataset import normalize_column


def predict_csv(model_path: str, input_csv: str, output_csv: str, *, threshold: float | None = None) -> int:
    bundle = joblib.load(model_path)
    model = bundle["model"]
    metadata = bundle["metadata"]
    # Support both the original baseline bundle and the accuracy-first bundle.
    feature_columns = metadata.get("feature_columns") or metadata.get("features")
    if not feature_columns:
        raise ValueError("Model metadata does not contain feature columns")
    calibrated_threshold = metadata.get("decision_threshold")
    if calibrated_threshold is None:
        calibrated_threshold = metadata.get("threshold_selection", {}).get("threshold", 0.5)
    decision_threshold = float(calibrated_threshold if threshold is None else threshold)
    if not 0.0 <= decision_threshold <= 1.0:
        raise ValueError("threshold must be between 0 and 1")
    frame = pd.read_csv(input_csv, low_memory=False, encoding_errors="replace")
    frame.columns = [normalize_column(c) for c in frame.columns]
    frame = frame.loc[:, ~frame.columns.duplicated()].copy()
    for column in feature_columns:
        if column not in frame:
            frame[column] = float("nan")
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    features = frame[feature_columns].replace([float("inf"), float("-inf")], float("nan"))
    probabilities = model.predict_proba(features)[:, 1]
    predictions = (probabilities >= decision_threshold).astype("int8")
    result = frame.copy()
    result["sentinel_prediction"] = ["attack" if int(value) == 1 else "benign" for value in predictions]
    result["attack_probability"] = probabilities
    result["decision_threshold"] = decision_threshold
    Path(output_csv).parent.mkdir(parents=True, exist_ok=True)
    result.to_csv(output_csv, index=False)
    return len(result)


def main():
    parser = argparse.ArgumentParser(description="Score flow records with a Sentinel X model")
    parser.add_argument("--model", required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", default="artifacts/predictions.csv")
    parser.add_argument("--threshold", type=float, default=None, help="Override model decision threshold (0..1)")
    args = parser.parse_args()
    count = predict_csv(args.model, args.input, args.output, threshold=args.threshold)
    print(json.dumps({"rows_scored": count, "output": args.output}))


if __name__ == "__main__":
    main()
