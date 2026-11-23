"""Rich terminal CLI for the UDP Packet Jitter & Bufferbloat Profiler."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path
import threading
import time

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from src.bloat_probe import (
    BufferbloatProbe,
    LoadTestResult,
    LocalUDPEchoServer,
    measure_gateway_p99_ms,
)
from src.capture import PassiveUDPSniffer
from src.classifier import diagnose_network
from src.metrics import SlidingWindowMetrics

CSV_FIELDNAMES = (
    "scenario",
    "timestamp_s",
    "rtt_ms",
    "iat_ms",
    "jitter_ms",
    "is_loaded",
)

BADGE_STYLES: dict[str, str] = {
    "HEALTHY_LINK": "bold white on green",
    "ROUTER_BUFFERBLOAT": "bold white on red",
    "LOCAL_WIFI_INTERFERENCE": "bold black on yellow",
    "ISP_UPSTREAM_CONGESTION": "bold white on magenta",
}


def append_results_csv(
    csv_path: Path,
    rows: list[dict[str, str | float | bool]],
) -> None:
    """Append telemetry rows to ``csv_path``, creating parent dirs and header."""
    if not rows:
        return

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not csv_path.exists() or csv_path.stat().st_size == 0

    with csv_path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
        if write_header:
            writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "scenario": row["scenario"],
                    "timestamp_s": f"{float(row['timestamp_s']):.4f}",
                    "rtt_ms": f"{float(row['rtt_ms']):.4f}",
                    "iat_ms": f"{float(row['iat_ms']):.4f}",
                    "jitter_ms": f"{float(row['jitter_ms']):.4f}",
                    "is_loaded": bool(row["is_loaded"]),
                }
            )


def _build_live_view(
    *,
    mode: str,
    scenario: str,
    elapsed_s: float,
    duration_s: int,
    stats: dict[str, float],
    phase_label: str,
    diagnosis: tuple[str, str] | None = None,
    status_note: str = "",
) -> Panel:
    """Render the live metrics table and optional final diagnosis badge."""
    table = Table(expand=True, show_header=True, header_style="bold cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")

    table.add_row("Mode / Scenario", f"{mode} / {scenario}")
    table.add_row("Phase / Elapsed", f"{phase_label} ({elapsed_s:.1f}s / {duration_s}s)")
    table.add_row("p50_ms", f"{stats['p50_ms']:.2f} ms")
    table.add_row("p95_ms", f"{stats['p95_ms']:.2f} ms")
    table.add_row("p99_ms", f"{stats['p99_ms']:.2f} ms")
    table.add_row("jitter_ms", f"{stats['jitter_ms']:.2f} ms")
    table.add_row("mad_ms", f"{stats['mad_ms']:.2f} ms")
    table.add_row("loss_pct", f"{stats['loss_pct']:.2f}%")
    table.add_row("samples", f"{int(stats['sample_count'])}")

    if diagnosis is not None:
        label, explanation = diagnosis
        style = BADGE_STYLES.get(label, "bold white on blue")
        table.add_row("Diagnosis", f"[{style}] {label} [/]")
        table.add_row("Detail", explanation)
    else:
        table.add_row("Diagnosis", "[dim]Collecting samples...[/dim]")

    if status_note:
        table.add_row("Status", f"[dim]{status_note}[/dim]")

    return Panel(
        table,
        title="[bold]UDP Packet Jitter & Bufferbloat Profiler[/bold]",
        border_style="cyan",
    )


def _run_passive(args: argparse.Namespace, console: Console) -> tuple[
    list[dict[str, str | float | bool]],
    tuple[str, str],
]:
    """Execute passive UDP sniffing with a 4 Hz Rich live table."""
    metrics = SlidingWindowMetrics(window_size=500)
    sniffer = PassiveUDPSniffer(metrics=metrics, mock_mode=args.mock)
    rows: list[dict[str, str | float | bool]] = []

    start_s = time.perf_counter()
    sniffer.start()
    try:
        with Live(
            _build_live_view(
                mode="passive",
                scenario=args.scenario,
                elapsed_s=0.0,
                duration_s=args.duration,
                stats=metrics.get_stats(),
                phase_label="PASSIVE",
            ),
            console=console,
            refresh_per_second=4,
        ) as live:
            while True:
                elapsed_s = time.perf_counter() - start_s
                stats = metrics.get_stats()
                iat_latest = metrics.iat_ms[-1] if metrics.iat_ms else 0.0
                if stats["sample_count"] >= 2.0:
                    rows.append(
                        {
                            "scenario": args.scenario,
                            "timestamp_s": elapsed_s,
                            "rtt_ms": 0.0,
                            "iat_ms": iat_latest,
                            "jitter_ms": stats["jitter_ms"],
                            "is_loaded": False,
                        }
                    )

                if elapsed_s >= args.duration:
                    break

                live.update(
                    _build_live_view(
                        mode="passive",
                        scenario=args.scenario,
                        elapsed_s=elapsed_s,
                        duration_s=args.duration,
                        stats=stats,
                        phase_label="PASSIVE (MOCK)" if sniffer.using_mock else "PASSIVE",
                        status_note=sniffer.status_message,
                    )
                )
                time.sleep(0.25)

            final_stats = metrics.get_stats()
            gateway_p99 = 0.0 if args.mock else measure_gateway_p99_ms()
            diagnosis = diagnose_network(final_stats, final_stats, gateway_p99)
            live.update(
                _build_live_view(
                    mode="passive",
                    scenario=args.scenario,
                    elapsed_s=min(time.perf_counter() - start_s, float(args.duration)),
                    duration_s=args.duration,
                    stats=final_stats,
                    phase_label="COMPLETE",
                    diagnosis=diagnosis,
                    status_note=sniffer.status_message,
                )
            )
    finally:
        sniffer.stop()

    return rows, diagnosis


def _run_bloat(args: argparse.Namespace, console: Console) -> tuple[
    list[dict[str, str | float | bool]],
    tuple[str, str],
]:
    """Execute active two-phase bufferbloat probing with a 4 Hz Rich live table."""
    echo_server: LocalUDPEchoServer | None = None
    target_host = args.target_host
    target_port = args.target_port
    gateway_host: str | None = None
    download_url = args.download_url

    if args.mock:
        echo_server = LocalUDPEchoServer()
        echo_server.start()
        target_host = echo_server.host
        target_port = echo_server.port
        gateway_host = "127.0.0.1"
        download_url = "http://127.0.0.1:1/mock-disabled"

    probe = BufferbloatProbe(
        target_host=target_host,
        target_port=target_port,
        gateway_host=gateway_host,
        scenario=args.scenario,
    )

    result_holder: dict[str, LoadTestResult] = {}
    error_holder: dict[str, BaseException] = {}

    def _worker() -> None:
        try:
            result_holder["result"] = probe.run_load_test(
                duration_sec=args.duration,
                workers=args.workers,
                download_url=download_url,
            )
        except BaseException as exc:  # pragma: no cover - surfaced to main thread
            error_holder["error"] = exc

    worker_thread = threading.Thread(
        target=_worker,
        name="BufferbloatProbeRunner",
        daemon=True,
    )

    live_metrics = SlidingWindowMetrics(window_size=500)
    processed_count = 0
    start_s = time.perf_counter()
    worker_thread.start()

    try:
        with Live(
            _build_live_view(
                mode="bloat",
                scenario=args.scenario,
                elapsed_s=0.0,
                duration_s=args.duration,
                stats=live_metrics.get_stats(),
                phase_label="IDLE BASELINE",
            ),
            console=console,
            refresh_per_second=4,
        ) as live:
            while worker_thread.is_alive():
                samples = probe.export_samples()
                if len(samples) > processed_count:
                    for sample in samples[processed_count:]:
                        live_metrics.record_packet(
                            timestamp_ms=float(sample["timestamp_s"]) * 1000.0,
                            rtt_ms=float(sample["rtt_ms"]),
                        )
                    processed_count = len(samples)

                elapsed_s = time.perf_counter() - start_s
                phase = "LOADED" if elapsed_s >= min(5.0, float(args.duration)) else "IDLE BASELINE"
                if args.mock:
                    phase = f"{phase} (MOCK)"

                live.update(
                    _build_live_view(
                        mode="bloat",
                        scenario=args.scenario,
                        elapsed_s=min(elapsed_s, float(args.duration)),
                        duration_s=args.duration,
                        stats=live_metrics.get_stats(),
                        phase_label=phase,
                    )
                )
                time.sleep(0.25)

            worker_thread.join(timeout=2.0)
            if "error" in error_holder:
                raise error_holder["error"]

            result = result_holder["result"]
            final_stats = (
                result.loaded_stats
                if result.loaded_stats["sample_count"] >= 2.0
                else result.idle_stats
            )
            diagnosis = (result.label, result.explanation)
            live.update(
                _build_live_view(
                    mode="bloat",
                    scenario=args.scenario,
                    elapsed_s=float(args.duration),
                    duration_s=args.duration,
                    stats=final_stats,
                    phase_label="COMPLETE",
                    diagnosis=diagnosis,
                    status_note=f"Gateway p99: {result.gateway_p99_ms:.2f} ms",
                )
            )
    except KeyboardInterrupt:
        probe.stop()
        worker_thread.join(timeout=2.0)
        raise
    finally:
        probe.stop()
        if echo_server is not None:
            echo_server.stop()

    return result.samples, diagnosis


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the UDP profiler."""
    parser = argparse.ArgumentParser(
        description="UDP Packet Jitter & Bufferbloat Profiler CLI",
    )
    parser.add_argument(
        "--mode",
        choices=("passive", "bloat"),
        default="bloat",
        help="Capture mode: passive UDP sniffing or active bufferbloat probe (default: bloat).",
    )
    parser.add_argument(
        "--scenario",
        type=str,
        default="default",
        help='Scenario label stored in benchmarks/results.csv (e.g., "ethernet_idle", "wifi_loaded").',
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Run duration in seconds (default: 30).",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Enable hardware-free mock/loopback verification mode.",
    )
    parser.add_argument(
        "--target-host",
        type=str,
        default="1.1.1.1",
        help="Target host for active UDP bloat probe (default: 1.1.1.1).",
    )
    parser.add_argument(
        "--target-port",
        type=int,
        default=33434,
        help="Target UDP port for active bloat probe (default: 33434).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent download workers during bloat load phase (default: 4).",
    )
    parser.add_argument(
        "--download-url",
        type=str,
        default="https://speed.cloudflare.com/__down?bytes=25000000",
        help="Streaming download URL used to saturate the link in bloat mode.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("benchmarks/results.csv"),
        help="CSV output path (default: benchmarks/results.csv).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    console = Console()

    if args.mode == "passive":
        rows, _ = _run_passive(args, console)
    else:
        rows, _ = _run_bloat(args, console)

    append_results_csv(args.output, rows)
    console.print(
        f"[green]Saved {len(rows)} telemetry rows for scenario "
        f"'{args.scenario}' to {args.output}[/green]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())