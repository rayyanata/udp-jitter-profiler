"""Pytest unit tests for SlidingWindowMetrics and diagnose_network."""

from __future__ import annotations

import statistics

import pytest

from src.classifier import diagnose_network
from src.metrics import SlidingWindowMetrics

EXPECTED_STAT_KEYS = {
    "jitter_ms",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "mad_ms",
    "loss_pct",
    "sample_count",
}


class TestSlidingWindowMetricsEdgeCases:
    """Edge-case and statistical accuracy tests for SlidingWindowMetrics."""

    def test_empty_and_single_packet_buffers_return_zeros(self) -> None:
        """Empty and single-packet buffers must return 0.0 for all metrics."""
        metrics = SlidingWindowMetrics(window_size=50)

        empty_stats = metrics.get_stats()
        assert set(empty_stats.keys()) == EXPECTED_STAT_KEYS
        assert all(value == 0.0 for value in empty_stats.values())

        metrics.record_packet(timestamp_ms=1000.0, seq=1, rtt_ms=12.5)
        single_stats = metrics.get_stats()
        assert set(single_stats.keys()) == EXPECTED_STAT_KEYS
        assert all(value == 0.0 for value in single_stats.values())

    def test_constant_20ms_intervals_for_100_packets(self) -> None:
        """Constant 20.0 ms arrivals yield 0.0 RFC 3550 jitter and 0.0 MAD."""
        metrics = SlidingWindowMetrics(window_size=500)

        for idx in range(100):
            metrics.record_packet(timestamp_ms=idx * 20.0, seq=idx + 1)

        stats = metrics.get_stats()
        assert stats["jitter_ms"] == pytest.approx(0.0)
        assert stats["mad_ms"] == pytest.approx(0.0)
        assert stats["p50_ms"] == pytest.approx(20.0)
        assert stats["p95_ms"] == pytest.approx(20.0)
        assert stats["p99_ms"] == pytest.approx(20.0)
        assert stats["loss_pct"] == pytest.approx(0.0)
        assert stats["sample_count"] == pytest.approx(99.0)

    def test_single_140ms_spike_captured_by_p99_while_mad_stays_resilient(
        self,
    ) -> None:
        """A single 140.0 ms spike raises p99_ms and stdev while MAD stays 0.0."""
        metrics = SlidingWindowMetrics(window_size=500)
        timestamp_ms = 0.0
        metrics.record_packet(timestamp_ms=timestamp_ms, seq=1)

        # 50 intervals total: 49 steady 20.0 ms intervals + 1 injected 140.0 ms spike.
        for idx in range(2, 52):
            delta_ms = 140.0 if idx == 26 else 20.0
            timestamp_ms += delta_ms
            metrics.record_packet(timestamp_ms=timestamp_ms, seq=idx)

        stats = metrics.get_stats()
        stdev_ms = statistics.stdev(metrics.iat_ms)

        assert stats["p50_ms"] == pytest.approx(20.0)
        assert stats["p99_ms"] > 80.0
        assert stats["mad_ms"] == pytest.approx(0.0)
        assert stdev_ms > 15.0
        assert stats["mad_ms"] < stdev_ms

    def test_sequence_gap_detection_computes_exact_loss_pct(self) -> None:
        """Missing sequence ID 3 in [1, 2, 4, 5] produces 20.0% packet loss."""
        metrics = SlidingWindowMetrics(window_size=50)

        for idx, seq_id in enumerate((1, 2, 4, 5)):
            metrics.record_packet(
                timestamp_ms=idx * 20.0,
                seq=seq_id,
                rtt_ms=10.0,
            )

        stats = metrics.get_stats()
        assert stats["loss_pct"] == pytest.approx(20.0)
        assert stats["sample_count"] == pytest.approx(4.0)


class TestDiagnoseNetworkBoundaries:
    """Boundary tests for every deterministic fault label in diagnose_network."""

    @staticmethod
    def _stats(
        p99_ms: float = 10.0,
        loss_pct: float = 0.0,
        mad_ms: float = 1.0,
        jitter_ms: float = 1.0,
    ) -> dict[str, float]:
        return {
            "jitter_ms": jitter_ms,
            "p50_ms": p99_ms * 0.5,
            "p95_ms": p99_ms * 0.9,
            "p99_ms": p99_ms,
            "mad_ms": mad_ms,
            "loss_pct": loss_pct,
            "sample_count": 100.0,
        }

    @pytest.mark.parametrize(
        ("idle_p99", "loaded_p99", "expected_label"),
        [
            (24.9, 75.0, "ROUTER_BUFFERBLOAT"),  # idle < 25.0 and delta 50.1 > 50.0
            (25.0, 80.0, "HEALTHY_LINK"),  # idle == 25.0 (not < 25.0)
            (20.0, 70.0, "HEALTHY_LINK"),  # delta == 50.0 (not > 50.0)
        ],
    )
    def test_router_bufferbloat_boundaries(
        self,
        idle_p99: float,
        loaded_p99: float,
        expected_label: str,
    ) -> None:
        """Verify strict < 25.0 idle p99 and > 50.0 loaded delta boundaries."""
        label, explanation = diagnose_network(
            idle_stats=self._stats(p99_ms=idle_p99),
            loaded_stats=self._stats(p99_ms=loaded_p99),
            gateway_p99_ms=5.0,
        )
        assert label == expected_label
        assert explanation

    @pytest.mark.parametrize(
        ("idle_loss", "idle_mad", "gateway_p99", "expected_label"),
        [
            (1.6, 1.0, 15.1, "LOCAL_WIFI_INTERFERENCE"),  # loss > 1.5 & gw > 15.0
            (0.0, 12.1, 15.1, "LOCAL_WIFI_INTERFERENCE"),  # mad > 12.0 & gw > 15.0
            (2.0, 15.0, 15.0, "HEALTHY_LINK"),  # gw == 15.0 (not > 15.0)
            (1.5, 12.0, 20.0, "HEALTHY_LINK"),  # loss == 1.5 & mad == 12.0
        ],
    )
    def test_local_wifi_interference_boundaries(
        self,
        idle_loss: float,
        idle_mad: float,
        gateway_p99: float,
        expected_label: str,
    ) -> None:
        """Verify strict > 15.0 gateway p99 with > 1.5% loss or > 12.0 ms MAD."""
        label, explanation = diagnose_network(
            idle_stats=self._stats(p99_ms=20.0, loss_pct=idle_loss, mad_ms=idle_mad),
            loaded_stats=self._stats(p99_ms=30.0),
            gateway_p99_ms=gateway_p99,
        )
        assert label == expected_label
        assert explanation

    @pytest.mark.parametrize(
        ("idle_p99", "idle_jitter", "gateway_p99", "expected_label"),
        [
            (45.1, 1.0, 2.9, "ISP_UPSTREAM_CONGESTION"),  # p99 > 45.0 & gw < 3.0
            (20.0, 15.1, 2.9, "ISP_UPSTREAM_CONGESTION"),  # jitter > 15.0 & gw < 3.0
            (50.0, 20.0, 3.0, "HEALTHY_LINK"),  # gw == 3.0 (not < 3.0)
            (45.0, 15.0, 2.0, "HEALTHY_LINK"),  # p99 == 45.0 & jitter == 15.0
        ],
    )
    def test_isp_upstream_congestion_boundaries(
        self,
        idle_p99: float,
        idle_jitter: float,
        gateway_p99: float,
        expected_label: str,
    ) -> None:
        """Verify strict < 3.0 gateway p99 with > 45.0 p99 or > 15.0 jitter."""
        label, explanation = diagnose_network(
            idle_stats=self._stats(p99_ms=idle_p99, jitter_ms=idle_jitter),
            loaded_stats=self._stats(p99_ms=idle_p99 + 5.0),
            gateway_p99_ms=gateway_p99,
        )
        assert label == expected_label
        assert explanation

    def test_healthy_link_default(self) -> None:
        """Nominal idle, loaded, and gateway metrics classify as HEALTHY_LINK."""
        label, explanation = diagnose_network(
            idle_stats=self._stats(p99_ms=14.0, loss_pct=0.0, mad_ms=0.8, jitter_ms=0.5),
            loaded_stats=self._stats(p99_ms=24.0, loss_pct=0.0, mad_ms=1.5, jitter_ms=1.2),
            gateway_p99_ms=1.5,
        )
        assert label == "HEALTHY_LINK"
        assert "No fault thresholds triggered" in explanation