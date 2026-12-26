"""Exact binomial bounds, without outside libraries."""
from math import exp, lgamma, log


def _cdf(x, n, p):
    if p <= 0:
        return 1.0
    if p >= 1:
        return float(x >= n)
    return min(1.0, sum(exp(lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1) + k * log(p) + (n - k) * log(1 - p)) for k in range(x + 1)))


def upper95(x, n):
    """One-sided 95% Clopper-Pearson upper bound for x events in n independent trials."""
    if n == 0 or x >= n:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(60):
        m = (lo + hi) / 2
        lo, hi = (m, hi) if _cdf(x, n, m) > .05 else (lo, m)
    return hi
