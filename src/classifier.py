"""Deterministic network fault classifier for UDP jitter and bufferbloat."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DiagnosticThresholds:
    """Threshold constants used for deterministic network classification."""

    bufferbloat_max_idle_p99_ms: float = 25.0
    bufferbloat_min_delta_p99_ms: float = 50.0
    wifi_min_gateway_p99_ms: float = 15.0
    wifi_min_idle_loss_pct: float = 1.5
    wifi_min_idle_mad_ms: float = 12.0
    isp_max_gateway_p99_ms: float = 3.0
    isp_min_idle_p99_ms: float = 45.0
    isp_min_idle_jitter_ms: float = 15.0


_DEFAULT_THRESHOLDS = DiagnosticThresholds()


def diagnose_network(
    idle_stats: dict[str, float],
    loaded_stats: dict[str, float],
    gateway_p99_ms: float,
) -> tuple[str, str]:
    """Classify network health from idle, loaded, and local gateway metrics.

    Args:
        idle_stats: Baseline metric summary dictionary from ``get_stats()``.
        loaded_stats: Under-load metric summary dictionary from ``get_stats()``.
        gateway_p99_ms: 99th-percentile latency to the local gateway in ms.

    Returns:
        A ``(label, explanation)`` tuple identifying the primary network
        condition and the measurements that triggered it.
    """
    t = _DEFAULT_THRESHOLDS

    idle_p99 = idle_stats.get("p99_ms", 0.0)
    loaded_p99 = loaded_stats.get("p99_ms", 0.0)
    idle_loss = idle_stats.get("loss_pct", 0.0)
    idle_mad = idle_stats.get("mad_ms", 0.0)
    idle_jitter = idle_stats.get("jitter_ms", 0.0)
    p99_delta = loaded_p99 - idle_p99

    if (
        idle_p99 < t.bufferbloat_max_idle_p99_ms
        and p99_delta > t.bufferbloat_min_delta_p99_ms
    ):
        return (
            "ROUTER_BUFFERBLOAT",
            (
                f"Idle p99 latency is low ({idle_p99:.2f} ms), but p99 latency "
                f"spiked by {p99_delta:.2f} ms under load (loaded p99: "
                f"{loaded_p99:.2f} ms), indicating router queue buildup."
            ),
        )

    if gateway_p99_ms > t.wifi_min_gateway_p99_ms and (
        idle_loss > t.wifi_min_idle_loss_pct or idle_mad > t.wifi_min_idle_mad_ms
    ):
        return (
            "LOCAL_WIFI_INTERFERENCE",
            (
                f"Local gateway p99 latency is elevated ({gateway_p99_ms:.2f} ms) "
                f"alongside idle loss ({idle_loss:.2f}%) and MAD "
                f"({idle_mad:.2f} ms), indicating local wireless interference."
            ),
        )

    if gateway_p99_ms < t.isp_max_gateway_p99_ms and (
        idle_p99 > t.isp_min_idle_p99_ms or idle_jitter > t.isp_min_idle_jitter_ms
    ):
        return (
            "ISP_UPSTREAM_CONGESTION",
            (
                f"Local gateway p99 latency is healthy ({gateway_p99_ms:.2f} ms), "
                f"while idle p99 ({idle_p99:.2f} ms) or jitter "
                f"({idle_jitter:.2f} ms) is elevated, indicating upstream ISP "
                f"congestion."
            ),
        )

    return (
        "HEALTHY_LINK",
        (
            f"No fault thresholds triggered (idle p99: {idle_p99:.2f} ms, "
            f"loaded p99: {loaded_p99:.2f} ms, gateway p99: "
            f"{gateway_p99_ms:.2f} ms, idle loss: {idle_loss:.2f}%)."
        ),
    )