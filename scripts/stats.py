"""Wilson score interval for k successes in n trials (Wilson 1927; NIST/SEMATECH handbook 7.2.4.1)."""

import math


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if not 0 <= k <= n:
        raise ValueError(f"k must be in [0, {n}], got {k}")
    proportion = k / n
    denominator = 1 + z * z / n
    center = proportion + z * z / (2 * n)
    margin = z * math.sqrt(proportion * (1 - proportion) / n + z * z / (4 * n * n))
    return max(0.0, (center - margin) / denominator), min(1.0, (center + margin) / denominator)


if __name__ == "__main__":
    z = 1.96
    for n in (1, 10, 30, 100):
        low, high = wilson(0, n, z)
        assert low == 0.0 and math.isclose(high, z * z / (n + z * z)), (n, low, high)
        for k in range(n + 1):
            low, high = wilson(k, n, z)
            mirror_low, mirror_high = wilson(n - k, n, z)
            assert low - 1e-12 <= k / n <= high + 1e-12
            assert math.isclose(low, 1 - mirror_high, abs_tol=1e-12) and math.isclose(high, 1 - mirror_low, abs_tol=1e-12)
    print("wilson(0, 30) =", wilson(0, 30), "wilson(3, 30) =", wilson(3, 30))
