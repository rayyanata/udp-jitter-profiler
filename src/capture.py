"""Cross-platform passive UDP packet sniffer with mock fallback."""

from __future__ import annotations

import logging
import platform
import random
import threading
import time

from src.metrics import SlidingWindowMetrics

logger = logging.getLogger(__name__)


def _live_capture_guidance() -> str:
    """Return platform-specific instructions for enabling live packet capture."""
    system = platform.system()
    if system == "Windows":
        return (
            "Live UDP capture requires Npcap (installed with WinPcap "
            "API-compatible mode) and an elevated Administrator terminal."
        )
    if system == "Darwin":
        return (
            "Live UDP capture requires BPF read access on macOS; run with "
            "sudo or grant your user access to /dev/bpf*."
        )
    return (
        "Live UDP capture requires libpcap capture privileges; run with sudo "
        "or grant capabilities via: sudo setcap cap_net_raw,cap_net_admin=eip "
        "$(readlink -f $(which python3))."
    )


class PassiveUDPSniffer:
    """Background UDP sniffer that feeds arrival timestamps into SlidingWindowMetrics.

    Uses ``scapy.all.sniff`` with a ``"udp"`` BPF filter in a daemon thread.
    Automatically falls back to realistic synthetic 50 Hz UDP traffic when
    ``mock_mode=True`` or when libpcap/Npcap privileges are unavailable.
    """

    def __init__(
        self,
        metrics: SlidingWindowMetrics,
        iface: str | None = None,
        bpf_filter: str = "udp",
        mock_mode: bool = False,
        packet_rate_hz: float = 50.0,
    ) -> None:
        """Initialize the passive UDP sniffer.

        Args:
            metrics: Target ``SlidingWindowMetrics`` instance to update.
            iface: Optional network interface name for live capture.
            bpf_filter: Berkeley Packet Filter expression (default ``"udp"``).
            mock_mode: When True, emit synthetic 50 Hz UDP traffic instead of
                capturing live packets.
            packet_rate_hz: Synthetic packet rate used in mock mode.
        """
        if packet_rate_hz <= 0.0:
            raise ValueError(f"packet_rate_hz must be > 0, got {packet_rate_hz}")

        self.metrics = metrics
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.mock_mode = mock_mode
        self.packet_rate_hz = packet_rate_hz

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_mock: bool = mock_mode
        self._status_message: str = ""
        self._seq_counter: int = 0

    @property
    def is_running(self) -> bool:
        """Return True while the background capture thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    @property
    def using_mock(self) -> bool:
        """Return True if the sniffer is currently running in mock mode."""
        return self._active_mock

    @property
    def status_message(self) -> str:
        """Return the latest runtime status or privilege guidance message."""
        return self._status_message

    def start(self) -> None:
        """Start the passive sniffer in a background daemon thread."""
        if self.is_running:
            return

        self._stop_event.clear()
        self._active_mock = self.mock_mode
        self._thread = threading.Thread(
            target=self._run,
            name="PassiveUDPSniffer",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the background sniffer to stop and wait for clean shutdown."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def __enter__(self) -> PassiveUDPSniffer:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def _handle_packet(self, _packet: object) -> None:
        """Record packet arrival timestamp in milliseconds."""
        self._seq_counter += 1
        self.metrics.record_packet(
            timestamp_ms=time.perf_counter() * 1000.0,
            seq=self._seq_counter,
        )

    def _run(self) -> None:
        """Dispatch live Scapy capture or synthetic mock traffic."""
        if self.mock_mode:
            self._status_message = (
                "Running PassiveUDPSniffer in mock mode (50 Hz synthetic UDP). "
                + _live_capture_guidance()
            )
            logger.info(self._status_message)
            self._run_mock_loop()
            return

        try:
            from scapy.all import sniff  # type: ignore[import-untyped]
        except Exception as exc:
            self._activate_mock_fallback(f"Scapy unavailable ({exc})")
            return

        self._status_message = (
            f"Live UDP capture active (filter='{self.bpf_filter}'"
            + (f", iface='{self.iface}'" if self.iface else "")
            + ")."
        )
        logger.info(self._status_message)

        try:
            while not self._stop_event.is_set():
                sniff(
                    filter=self.bpf_filter,
                    iface=self.iface,
                    prn=self._handle_packet,
                    store=False,
                    timeout=0.5,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except Exception as exc:
            if not self._stop_event.is_set():
                self._activate_mock_fallback(f"Live capture failed ({exc})")

    def _activate_mock_fallback(self, reason: str) -> None:
        """Switch to synthetic traffic and emit clear privilege guidance."""
        self._active_mock = True
        self._status_message = (
            f"{reason}. Falling back to synthetic 50 Hz UDP mock mode. "
            + _live_capture_guidance()
        )
        logger.warning(self._status_message)
        self._run_mock_loop()

    def _run_mock_loop(self) -> None:
        """Generate realistic 50 Hz synthetic UDP arrivals with jitter bursts."""
        rng = random.Random()
        base_interval_s = 1.0 / self.packet_rate_hz
        seq = 0

        while not self._stop_event.is_set():
            seq += 1
            # Simulate occasional packet drop (~0.5%) so sequence gap tracking is exercised.
            if rng.random() >= 0.005:
                self.metrics.record_packet(
                    timestamp_ms=time.perf_counter() * 1000.0,
                    seq=seq,
                )

            # Mostly steady 20 ms cadence with occasional 30-110 ms jitter bursts.
            if rng.random() < 0.04:
                jitter_s = rng.uniform(0.030, 0.110)
            else:
                jitter_s = rng.gauss(0.0, 0.0015)

            sleep_s = max(0.001, base_interval_s + jitter_s)
            if self._stop_event.wait(timeout=sleep_s):
                break