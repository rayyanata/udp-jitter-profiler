"""Sliding-window UDP packet metrics for jitter, latency percentiles, and loss."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import math
import statistics


def _percentile(sorted_values: list[float], percentile: float) -> float:
    """Compute a linear-interpolated percentile (0-100) on pre-sorted values."""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_values[0]

    rank = (percentile / 100.0) * (n - 1)
    lower_idx = math.floor(rank)
    upper_idx = math.ceil(rank)
    if lower_idx == upper_idx:
        return sorted_values[lower_idx]

    weight = rank - lower_idx
    return sorted_values[lower_idx] + weight * (
        sorted_values[upper_idx] - sorted_values[lower_idx]
    )


@dataclass
class SlidingWindowMetrics:
    """Bounded sliding-window tracker for UDP packet jitter, latency, and loss.

    Maintains fixed-size buffers for inter-arrival times (``iat_ms``),
    round-trip times (``rtt_ms``), and packet sequence IDs (``seq``), updating
    RFC 3550 smoothed jitter incrementally as packets arrive.
    """

    window_size: int = 500
    iat_ms: deque[float] = field(init=False)
    rtt_ms: deque[float] = field(init=False)
    seq: deque[int] = field(init=False)
    _last_timestamp_ms: float | None = field(default=None, init=False, repr=False)
    _prev_iat_ms: float | None = field(default=None, init=False, repr=False)
    _jitter_ms: float = field(default=0.0, init=False, repr=False)

    def __post_init__(self) -> None:
        """Validate configuration and initialize bounded window buffers."""
        if self.window_size < 1:
            raise ValueError(f"window_size must be >= 1, got {self.window_size}")
        self.iat_ms = deque(maxlen=self.window_size)
        self.rtt_ms = deque(maxlen=self.window_size)
        self.seq = deque(maxlen=self.window_size)

    def record_packet(
        self,
        timestamp_ms: float,
        seq: int | None = None,
        rtt_ms: float | None = None,
    ) -> None:
        """Record an incoming packet observation and update RFC 3550 jitter.

        Args:
            timestamp_ms: Monotonic arrival timestamp in milliseconds.
            seq: Optional packet sequence identifier for window loss tracking.
            rtt_ms: Optional round-trip time measurement in milliseconds.
        """
        if self._last_timestamp_ms is not None:
            delta_ms = timestamp_ms - self._last_timestamp_ms
            self.iat_ms.append(delta_ms)
            if self._prev_iat_ms is not None:
                self._jitter_ms += (
                    abs(delta_ms - self._prev_iat_ms) - self._jitter_ms
                ) / 16.0
            self._prev_iat_ms = delta_ms

        self._last_timestamp_ms = timestamp_ms

        if seq is not None:
            self.seq.append(seq)

        if rtt_ms is not None:
            self.rtt_ms.append(rtt_ms)

    def _compute_loss_pct(self) -> float:
        """Compute missing sequence percentage across the active sequence window."""
        if len(self.seq) < 2:
            return 0.0

        min_seq = min(self.seq)
        max_seq = max(self.seq)
        expected = max_seq - min_seq + 1
        if expected <= 0:
            return 0.0

        unique_received = len(set(self.seq))
        missing = max(0, expected - unique_received)
        return (missing / expected) * 100.0

    def get_stats(self) -> dict[str, float]:
        """Return summary statistics over the active sliding window.

        Computes percentiles and MAD over ``rtt_ms`` when RTT samples are
        present, falling back to ``iat_ms`` for one-way arrival streams.
        Returns ``0.0`` for all metrics when fewer than 2 samples exist.
        """
        samples = list(self.rtt_ms) if self.rtt_ms else list(self.iat_ms)
        if len(samples) < 2:
            return {
                "jitter_ms": 0.0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "mad_ms": 0.0,
                "loss_pct": 0.0,
                "sample_count": 0.0,
            }

        sorted_samples = sorted(samples)
        p50_ms = float(statistics.median(sorted_samples))
        mad_ms = float(
            statistics.median(abs(value - p50_ms) for value in sorted_samples)
        )

        return {
            "jitter_ms": float(self._jitter_ms),
            "p50_ms": p50_ms,
            "p95_ms": _percentile(sorted_samples, 95.0),
            "p99_ms": _percentile(sorted_samples, 99.0),
            "mad_ms": mad_ms,
            "loss_pct": self._compute_loss_pct(),
            "sample_count": float(len(samples)),
        }