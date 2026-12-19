from __future__ import annotations

import pytest

from pqcbench.stats import percentile, summarize


def test_percentile_nearest_rank():
    values = list(range(1, 101))
    assert percentile(values, 50) == 50
    assert percentile(values, 95) == 95
    assert percentile(values, 100) == 100
    assert percentile(values, 1) == 1


def test_summarize_known_sample():
    summary = summarize([1, 2, 3, 4, 100])
    assert summary.n == 5
    assert summary.median_ns == 3
    assert summary.p95_ns == 100
    assert summary.max_ns == 100
    assert summary.ops_per_s == pytest.approx(1e9 / 3)


def test_summarize_single_value():
    summary = summarize([42])
    assert summary.n == 1
    assert summary.median_ns == 42
    assert summary.iqr_ns == 0
    assert summary.stdev_ns == 0


def test_summarize_rejects_bad_input():
    with pytest.raises(ValueError):
        summarize([])
    with pytest.raises(ValueError):
        summarize([1, -2])
    with pytest.raises(ValueError):
        percentile([], 50)
    with pytest.raises(ValueError):
        percentile([1, 2, 3], 0)


def test_even_sized_sample_uses_standard_median():
    assert summarize([1, 2, 3, 4]).median_ns == 2.5


def test_median_confidence_interval_uses_run_medians():
    from pqcbench.stats import median_interval_95

    assert median_interval_95([5, 1, 2, 4, 3]) is None
    assert median_interval_95([5, 1, 2, 4, 3, 6]) == (1, 6)
    assert median_interval_95(list(range(1, 22))) == (6, 16)
