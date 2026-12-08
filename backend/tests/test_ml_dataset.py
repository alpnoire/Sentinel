from pathlib import Path
import pandas as pd
import pytest
from ml.dataset import load_dataset
from ml.train import train_model

def _write_sample(path: Path, attack_count=20, benign_count=30):
    rows = []
    for index in range(benign_count):
        rows.append({
            " Flow ID": f"b-{index}", " Source IP": "192.0.2.10",
            " Destination IP": "198.51.100.10", " Source Port": 50000 + index,
            " Destination Port": 443, " Flow Duration": 100 + index,
            " Total Fwd Packets": 2 + index, " Label": "BENIGN",
        })
    for index in range(attack_count):
        rows.append({
            " Flow ID": f"a-{index}", " Source IP": "192.0.2.20",
            " Destination IP": "198.51.100.20", " Source Port": 40000 + index,
            " Destination Port": 4444, " Flow Duration": 10000 + index * 10,
            " Total Fwd Packets": 100 + index, " Label": "DDoS",
        })
    pd.DataFrame(rows).to_csv(path, index=False)

def test_loader_normalizes_labels_and_excludes_identifiers(tmp_path):
    csv_path = tmp_path / "Monday.csv"
    _write_sample(csv_path)
    dataset, files = load_dataset(csv_path, chunksize=13, max_rows_per_class_per_file=12)
    assert len(files) == 1
    assert dataset["target"].value_counts().to_dict() == {0: 12, 1: 12}
    assert "flow id" not in dataset.columns
    assert "source ip" not in dataset.columns
    assert "source port" not in dataset.columns
    assert "flow duration" in dataset.columns
    assert "_source_file" in dataset.columns

def test_loader_requires_both_classes(tmp_path):
    csv_path = tmp_path / "only-benign.csv"
    _write_sample(csv_path, attack_count=0)
    with pytest.raises(ValueError, match="only one class"):
        load_dataset(csv_path)

def test_training_saves_model_and_metrics(tmp_path):
    csv_path = tmp_path / "sample.csv"
    _write_sample(csv_path, attack_count=40, benign_count=40)
    model_path = tmp_path / "artifacts" / "model.joblib"
    metadata = train_model(csv_path, output_path=model_path, max_rows_per_class_per_file=80)
    assert model_path.exists()
    assert model_path.with_suffix(".metrics.json").exists()
    assert metadata["sample_rows"] == 80
    assert metadata["metrics"]["confusion_matrix"] is not None
    assert metadata["split_method"] == "stratified-row-fallback"


def test_file_held_out_split_uses_disjoint_source_files():
    import numpy as np
    import pandas as pd
    from ml.train import _split_data

    dataset = pd.DataFrame({
        "feature": [1, 2, 3, 4, 5, 6, 7, 8],
        "target": [0, 1, 0, 1, 0, 1, 0, 1],
        "_source_file": [0, 0, 0, 0, 1, 1, 1, 1],
    })
    train_idx, test_idx, method = _split_data(dataset, 0.2, 42)
    assert method == "file-held-out"
    assert set(dataset.iloc[train_idx]["_source_file"]).isdisjoint(
        set(dataset.iloc[test_idx]["_source_file"])
    )
    assert set(np.unique(dataset.iloc[train_idx]["target"])) == {0, 1}
    assert set(np.unique(dataset.iloc[test_idx]["target"])) == {0, 1}

def test_binary_label_ignores_stringified_nulls():
    from ml.dataset import _binary_label

    assert _binary_label("BENIGN") == 0
    assert _binary_label("DDoS") == 1
    assert _binary_label("nan") is None
    assert _binary_label("NULL") is None
    assert _binary_label(float("nan")) is None
