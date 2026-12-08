"""Memory-bounded loader for CIC-IDS-style labelled flow CSV datasets."""
from __future__ import annotations
from pathlib import Path
import re
import numpy as np
import pandas as pd

DROP_EXACT = {"flow id", "source ip", "destination ip", "src ip", "dst ip", "timestamp", "label", "source port", "src port"}

def normalize_column(name: object) -> str:
    value = str(name).replace("\ufeff", "").strip().lower()
    return re.sub(r"\s+", " ", value)

def discover_csv_files(path: str | Path) -> list[Path]:
    root = Path(path)
    if root.is_file() and root.suffix.lower() == ".csv":
        return [root]
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Dataset path does not exist: {root}")
    files = sorted(root.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found under: {root}")
    return files

def _binary_label(value: object) -> int | None:
    if pd.isna(value):
        return None
    label = str(value).strip().lower()
    if not label or label in {"nan", "none", "null", "na", "n/a"}:
        return None
    return 0 if label in {"benign", "normal", "0"} else 1

def _prepare_chunk(chunk: pd.DataFrame) -> pd.DataFrame:
    chunk.columns = [normalize_column(c) for c in chunk.columns]
    if chunk.columns.duplicated().any():
        chunk = chunk.loc[:, ~chunk.columns.duplicated()].copy()
    if "label" not in chunk.columns:
        raise ValueError("CSV is missing the required 'Label' column")
    labels = chunk["label"].map(_binary_label)
    excluded = {c for c in chunk.columns if c in DROP_EXACT}
    features = chunk[[c for c in chunk.columns if c not in excluded]].copy()
    for column in features:
        features[column] = pd.to_numeric(features[column], errors="coerce")
    features = features.replace([np.inf, -np.inf], np.nan)
    features.insert(0, "target", labels)
    return features.dropna(subset=["target"])

def load_dataset(path: str | Path, *, chunksize: int = 100_000,
                 max_rows_per_class_per_file: int = 30_000,
                 random_state: int = 42) -> tuple[pd.DataFrame, list[Path]]:
    """Return a deterministic per-file stratified sample with bounded memory."""
    if chunksize < 1 or max_rows_per_class_per_file < 1:
        raise ValueError("chunksize and max_rows_per_class_per_file must be positive")
    files = discover_csv_files(path)
    all_samples = []
    for file_index, file_path in enumerate(files):
        rng = np.random.default_rng(random_state + file_index)
        reservoirs: dict[int, pd.DataFrame] = {}
        try:
            reader = pd.read_csv(file_path, chunksize=chunksize, low_memory=False, encoding_errors="replace")
            for raw_chunk in reader:
                chunk = _prepare_chunk(raw_chunk)
                for target in (0, 1):
                    part = chunk.loc[chunk["target"] == target].copy()
                    if part.empty:
                        continue
                    part["_priority"] = rng.random(len(part))
                    previous = reservoirs.get(target)
                    if previous is not None:
                        part = pd.concat([previous, part], ignore_index=True)
                    reservoirs[target] = part.nsmallest(max_rows_per_class_per_file, "_priority").reset_index(drop=True)
        except Exception as exc:
            raise RuntimeError(f"Failed while reading {file_path.name}: {exc}") from exc
        for sample in reservoirs.values():
            saved = sample.drop(columns=["_priority"]).copy()
            saved["_source_file"] = file_index
            all_samples.append(saved)
    if not all_samples:
        raise ValueError("No labelled rows could be read from the dataset")
    dataset = pd.concat(all_samples, ignore_index=True, sort=False)
    dataset["target"] = dataset["target"].astype("int8")
    dataset = dataset.dropna(axis=1, how="all")
    features = [c for c in dataset.columns if c not in {"target", "_source_file"}]
    if not features:
        raise ValueError("No usable numeric feature columns found")
    varying = [c for c in features if dataset[c].nunique(dropna=True) > 1]
    dataset = dataset[varying + ["target", "_source_file"]]
    if dataset["target"].nunique() < 2:
        raise ValueError("Dataset sample contains only one class; both BENIGN and attack rows are required")
    return dataset, files
