"""Descriptive statistics used by the benchmark and by the tests."""

from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import median


@dataclass(frozen=True)
class Summary:
    n: int
    median_ns: float
    p95_ns: float
    iqr_ns: float
    mean_ns: float
    stdev_ns: float
    min_ns: float
    max_ns: float
    ops_per_s: float


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile; ``q`` is in (0, 100]."""
    if not sorted_values:
        raise ValueError("empty sample")
    if not 0 < q <= 100:
        raise ValueError("percentile must be in (0, 100]")
    rank = math.ceil(q / 100.0 * len(sorted_values))
    return sorted_values[min(max(rank - 1, 0), len(sorted_values) - 1)]


def summarize(samples_ns: list[int]) -> Summary:
    if not samples_ns:
        raise ValueError("empty sample")
    if any(s < 0 for s in samples_ns):
        raise ValueError("durations must be non-negative")
    values = sorted(float(s) for s in samples_ns)
    n = len(values)
    mean = sum(values) / n
    variance = sum((v - mean) ** 2 for v in values) / (n - 1) if n > 1 else 0.0
    median_ns = median(values)
    return Summary(
        n=n,
        median_ns=median_ns,
        p95_ns=percentile(values, 95),
        iqr_ns=percentile(values, 75) - percentile(values, 25),
        mean_ns=mean,
        stdev_ns=math.sqrt(variance),
        min_ns=values[0],
        max_ns=values[-1],
        ops_per_s=1e9 / median_ns if median_ns > 0 else float("inf"),
    )


def median_interval_95(run_medians: list[float]) -> tuple[float, float] | None:
    """Two-sided order-statistic interval for the median across runs.

    Return no interval when the sample cannot give 95% coverage with two
    finite endpoints. Coverage assumes independent runs.
    """
    values = sorted(run_medians)
    n = len(values)
    tail = 0
    best = None
    for rank in range(1, (n + 1) // 2 + 1):
        tail += math.comb(n, rank - 1)
        if 40 * tail > 2**n:  # 2 * P(Binomial(n, 1/2) < rank) > 0.05
            break
        best = values[rank - 1], values[-rank]
    return best
