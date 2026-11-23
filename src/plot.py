"""Generate an Empirical CDF plot from benchmarks/results.csv."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute a linear-interpolated percentile (0-100) on pre-sorted values."""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_values[lo]
    return sorted_values[lo] + (rank - lo) * (sorted_values[hi] - sorted_values[lo])


def load_scenario_latencies(csv_path: Path) -> dict[str, list[float]]:
    """Read latency values grouped by scenario from ``benchmarks/results.csv``.

    Uses ``rtt_ms`` when positive RTT measurements are present for a scenario,
    otherwise falls back to ``iat_ms`` for passive-capture telemetry.
    """
    rtt_by_scenario: dict[str, list[float]] = defaultdict(list)
    iat_by_scenario: dict[str, list[float]] = defaultdict(list)

    with csv_path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            scenario = (row.get("scenario") or "unknown").strip()
            rtt_val = float(row.get("rtt_ms") or 0.0)
            iat_val = float(row.get("iat_ms") or 0.0)
            rtt_by_scenario[scenario].append(rtt_val)
            iat_by_scenario[scenario].append(iat_val)

    latencies: dict[str, list[float]] = {}
    for scenario, rtts in rtt_by_scenario.items():
        if any(value > 0.0 for value in rtts):
            latencies[scenario] = [value for value in rtts if value > 0.0]
        else:
            latencies[scenario] = [
                value for value in iat_by_scenario[scenario] if value > 0.0
            ]

    return {k: v for k, v in latencies.items() if v}


def plot_latency_cdf(
    csv_path: Path = Path("benchmarks/results.csv"),
    output_path: Path = Path("benchmarks/latency_cdf.png"),
) -> Path:
    """Plot Empirical CDF curves per scenario with p50/p99 lines at 300 DPI."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Telemetry file not found: {csv_path}")

    scenario_data = load_scenario_latencies(csv_path)
    if not scenario_data:
        raise ValueError(f"No valid latency samples found in {csv_path}")

    palette = [
        "#1f77b4",
        "#d62728",
        "#2ca02c",
        "#ff7f0e",
        "#9467bd",
        "#17becf",
    ]

    fig, ax = plt.subplots(figsize=(9, 5.5), dpi=300)

    for idx, (scenario, values) in enumerate(scenario_data.items()):
        sorted_vals = sorted(values)
        n = len(sorted_vals)
        cdf_y = [(i + 1) / n for i in range(n)]
        p50 = _percentile(sorted_vals, 50.0)
        p99 = _percentile(sorted_vals, 99.0)
        color = palette[idx % len(palette)]

        ax.step(
            sorted_vals,
            cdf_y,
            where="post",
            color=color,
            linewidth=2.0,
            label=f"{scenario} (p99 = {p99:.1f} ms)",
        )
        ax.axvline(p50, color=color, linestyle="--", linewidth=1.0, alpha=0.55)
        ax.axvline(p99, color=color, linestyle="--", linewidth=1.2, alpha=0.85)

    # Reference legend entries for dashed p50 / p99 guide lines
    ax.axhline(0.50, color="#666666", linestyle=":", linewidth=0.9, alpha=0.5)
    ax.axhline(0.99, color="#666666", linestyle=":", linewidth=0.9, alpha=0.5)
    ax.plot([], [], color="#444444", linestyle="--", linewidth=1.1, label="Dashed: p50 & p99")

    ax.set_title("UDP Latency Empirical CDF by Scenario", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("RTT / Latency (ms)", fontsize=11)
    ax.set_ylabel("Empirical CDF (Probability)", fontsize=11)
    ax.set_ylim(0.0, 1.02)
    ax.set_xlim(left=0.0)
    ax.grid(True, which="both", linestyle=":", linewidth=0.7, alpha=0.65)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, framealpha=0.92, fontsize=9.5)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=300)
    plt.close(fig)
    return output_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse optional input/output paths for standalone plotting."""
    parser = argparse.ArgumentParser(
        description="Plot Empirical CDF of UDP latency from benchmarks/results.csv",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("benchmarks/results.csv"),
        help="Input CSV path (default: benchmarks/results.csv).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("benchmarks/latency_cdf.png"),
        help="Output PNG path (default: benchmarks/latency_cdf.png).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Standalone entry point for ``python -m src.plot``."""
    args = parse_args(argv)
    out = plot_latency_cdf(csv_path=args.input, output_path=args.output)
    print(f"Saved Empirical CDF plot to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())