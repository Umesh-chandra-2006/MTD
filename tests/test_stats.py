from src.common.stats import upper95


def test_known_values():
    """0 of n: the bound is 1 - 0.05^(1/n)."""
    for n in (30, 149, 300, 500):
        assert abs(upper95(0, n) - (1 - .05 ** (1 / n))) < 1e-9
    assert round(upper95(1, 300), 4) == 0.0157 and round(upper95(2, 300), 4) == 0.0208
    assert upper95(5, 5) == 1.0
