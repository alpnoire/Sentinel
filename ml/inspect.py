"""Audit CIC-IDS-style CSV files before training."""
from __future__ import annotations
import argparse
import csv
import json
from collections import Counter
from pathlib import Path
import pandas as pd
from ml.dataset import discover_csv_files, normalize_column

def inspect_dataset(path: str, chunksize: int = 100_000) -> dict:
    reports = []
    for file_path in discover_csv_files(path):
        labels = Counter()
        rows = 0
        null_label_rows = 0
        with file_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            raw_header = next(csv.reader(handle), [])
        normalized_header = [normalize_column(c) for c in raw_header]
        duplicates = sorted(c for c, count in Counter(normalized_header).items() if count > 1)
        for chunk in pd.read_csv(file_path, chunksize=chunksize, low_memory=False, encoding_errors="replace"):
            label_col = next((c for c in chunk.columns if normalize_column(c) == "label"), None)
            if label_col is None:
                raise ValueError(f"{file_path.name} has no Label column")
            series = chunk[label_col]
            null_label_rows += int(series.isna().sum())
            counts = series.dropna().astype(str).str.strip().value_counts()
            for label, count in counts.items():
                labels[str(label)] += int(count)
            rows += len(chunk)
        reports.append({
            "file": file_path.name,
            "rows": rows,
            "columns": len(normalized_header),
            "labels": dict(labels),
            "null_label_rows": null_label_rows,
            "duplicate_normalized_columns": duplicates,
            "missing_label": "label" not in normalized_header,
        })
    return {"files": reports, "total_files": len(reports), "total_rows": sum(x["rows"] for x in reports)}

def main():
    parser = argparse.ArgumentParser(description="Inspect CIC-IDS CSV dataset files")
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", default="artifacts/dataset_audit.json")
    args = parser.parse_args()
    report = inspect_dataset(args.data)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
