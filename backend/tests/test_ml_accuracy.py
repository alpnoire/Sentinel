import numpy as np

from ml.accuracy_pipeline import _group_split, _select_threshold


def test_accuracy_pipeline_group_split_never_splits_a_minute_group():
    rng = np.random.default_rng(7)
    y = np.asarray([0, 1] * 500, dtype="int8")
    groups = np.repeat(np.arange(500), 2)
    indices = np.arange(len(y))

    train_idx, test_idx = _group_split(indices, y, groups, 0.2, 42)

    assert set(groups[train_idx]).isdisjoint(set(groups[test_idx]))
    assert set(np.unique(y[train_idx])) == {0, 1}
    assert set(np.unique(y[test_idx])) == {0, 1}


def test_accuracy_pipeline_threshold_respects_false_positive_budget():
    rng = np.random.default_rng(12)
    y = np.asarray([0] * 2000 + [1] * 500, dtype="int8")
    probabilities = np.concatenate([
        rng.beta(1, 18, 2000),
        rng.beta(5, 2, 500),
    ])

    threshold, metrics = _select_threshold(y, probabilities, 0.01)

    assert 0.0 <= threshold <= 1.0
    assert metrics["false_positive_rate"] <= 0.01
    assert metrics["attack_recall"] > 0.5
