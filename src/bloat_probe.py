"""Active 50 Hz UDP bufferbloat probe with concurrent load generation."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import platform
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request

from src.classifier import diagnose_network
from src.metrics import SlidingWindowMetrics

logger = logging.getLogger(__name__)

_PROBE_FORMAT = "!Qd"
_PROBE_SIZE = struct.calcsize(_PROBE_FORMAT)
_PING_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _build_dns_query(tx_id: int, qname: str = "one.one.one.one") -> bytes:
    """Build a minimal standard DNS A-record query packet for UDP RTT probing."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in qname.split(".")
    )
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    return header + question


@dataclass(frozen=True, slots=True)
class RawSample:
    """Single recorded probe observation for export."""

    scenario: str
    timestamp_s: float
    rtt_ms: float
    iat_ms: float
    jitter_ms: float
    is_loaded: bool

    def to_dict(self) -> dict[str, str | float | bool]:
        """Serialize the sample to the required export dictionary schema."""
        return {
            "scenario": self.scenario,
            "timestamp_s": self.timestamp_s,
            "rtt_ms": self.rtt_ms,
            "iat_ms": self.iat_ms,
            "jitter_ms": self.jitter_ms,
            "is_loaded": self.is_loaded,
        }


@dataclass(slots=True)
class LoadTestResult:
    """Structured output of a two-phase idle + loaded bufferbloat test."""

    idle_stats: dict[str, float]
    loaded_stats: dict[str, float]
    gateway_p99_ms: float
    label: str
    explanation: str
    samples: list[dict[str, str | float | bool]] = field(default_factory=list)


class LocalUDPEchoServer:
    """Lightweight loopback UDP echo server for offline probe testing."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((host, port))
        self._sock.settimeout(0.2)
        self.host, self.port = self._sock.getsockname()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start echoing incoming UDP datagrams in a daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._serve,
            name="LocalUDPEchoServer",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Stop the echo server and close its socket."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        self._sock.close()

    def __enter__(self) -> LocalUDPEchoServer:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def _serve(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                self._sock.sendto(data, addr)
            except OSError:
                break


def detect_default_gateway() -> str | None:
    """Detect the local default IPv4 gateway across Windows, Linux, and macOS."""
    system = platform.system()

    if system == "Linux":
        try:
            with open("/proc/net/route", encoding="utf-8") as route_file:
                for line in route_file.readlines()[1:]:
                    fields = line.strip().split()
                    if len(fields) >= 3 and fields[1] == "00000000":
                        gw_int = int(fields[2], 16)
                        if gw_int != 0:
                            return socket.inet_ntoa(struct.pack("<L", gw_int))
        except OSError:
            pass

    if system == "Darwin":
        try:
            proc = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if "gateway:" in line:
                    match = _IPV4_RE.search(line)
                    if match:
                        return match.group(0)
        except (OSError, subprocess.SubprocessError):
            pass

    if system == "Windows":
        try:
            proc = subprocess.run(
                ["route", "print", "0.0.0.0"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    if _IPV4_RE.fullmatch(parts[2]):
                        return parts[2]
        except (OSError, subprocess.SubprocessError):
            pass

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                    "Sort-Object RouteMetric | Select-Object -First 1).NextHop",
                ],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            candidate = proc.stdout.strip()
            if _IPV4_RE.fullmatch(candidate):
                return candidate
        except (OSError, subprocess.SubprocessError):
            pass

    return None


def measure_gateway_p99_ms(
    gateway_host: str | None = None,
    count: int = 10,
    timeout_sec: float = 1.0,
) -> float:
    """Measure local default gateway p99 RTT in milliseconds."""
    host = gateway_host or detect_default_gateway()
    if not host:
        logger.warning("Default gateway could not be detected; returning 0.0 ms.")
        return 0.0

    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout_sec * 1000)), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, int(timeout_sec))), host]

    gw_metrics = SlidingWindowMetrics(window_size=max(count, 20))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(5.0, count * timeout_sec + 3.0),
            check=False,
        )
        for seq_idx, match in enumerate(_PING_TIME_RE.finditer(proc.stdout), start=1):
            rtt = float(match.group(1))
            gw_metrics.record_packet(
                timestamp_ms=time.perf_counter() * 1000.0,
                seq=seq_idx,
                rtt_ms=rtt,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Gateway ping failed (%s).", exc)

    stats = gw_metrics.get_stats()
    return stats["p99_ms"]


class BufferbloatProbe:
    """50 Hz active UDP RTT probe with two-phase idle/loaded bufferbloat testing."""

    def __init__(
        self,
        target_host: str = "1.1.1.1",
        target_port: int = 53,
        metrics: SlidingWindowMetrics | None = None,
        probe_rate_hz: float = 50.0,
        socket_timeout_s: float = 1.0,
        gateway_host: str | None = None,
        scenario: str = "default",
    ) -> None:
        """Initialize the UDP bufferbloat probe.

        Args:
            target_host: Remote or local UDP probe target IP/hostname.
            target_port: Target UDP port (default ``53`` for DNS-over-UDP echo
                against ``1.1.1.1``, or a custom port for ``LocalUDPEchoServer``).
            metrics: Optional ``SlidingWindowMetrics`` instance for single-phase
                probing. Created automatically if omitted.
            probe_rate_hz: Probe frequency in Hz (default ``50.0`` -> every 20 ms).
            socket_timeout_s: Maximum RTT wait window in seconds (default ``1.0``).
            gateway_host: Optional explicit local gateway IP for p99 measurement.
            scenario: Scenario label attached to exported raw samples.
        """
        if probe_rate_hz <= 0.0:
            raise ValueError(f"probe_rate_hz must be > 0, got {probe_rate_hz}")

        self.target_host = target_host
        self.target_port = target_port
        self.metrics = metrics or SlidingWindowMetrics()
        self.probe_rate_hz = probe_rate_hz
        self.socket_timeout_s = socket_timeout_s
        self.gateway_host = gateway_host
        self.scenario = scenario

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._raw_samples: list[RawSample] = []

    def stop(self) -> None:
        """Signal any active probe or load-test threads to terminate cleanly."""
        self._stop_event.set()

    def export_samples(
        self,
        scenario: str | None = None,
    ) -> list[dict[str, str | float | bool]]:
        """Export recorded raw samples as a list of dictionaries.

        Each dictionary contains: ``scenario``, ``timestamp_s``, ``rtt_ms``,
        ``iat_ms``, ``jitter_ms``, and ``is_loaded``.
        """
        with self._lock:
            samples = list(self._raw_samples)

        if scenario is None:
            return [sample.to_dict() for sample in samples]

        return [
            {
                "scenario": scenario,
                "timestamp_s": sample.timestamp_s,
                "rtt_ms": sample.rtt_ms,
                "iat_ms": sample.iat_ms,
                "jitter_ms": sample.jitter_ms,
                "is_loaded": sample.is_loaded,
            }
            for sample in samples
        ]

    def _record_observation(
        self,
        target_metrics: SlidingWindowMetrics,
        recv_ms: float,
        seq: int,
        rtt_ms: float,
        start_wall_s: float,
        is_loaded: bool,
    ) -> None:
        """Record a matched probe reply into SlidingWindowMetrics and raw samples."""
        target_metrics.record_packet(
            timestamp_ms=recv_ms,
            seq=seq,
            rtt_ms=rtt_ms,
        )
        iat_ms = target_metrics.iat_ms[-1] if target_metrics.iat_ms else 0.0
        jitter_ms = target_metrics.get_stats()["jitter_ms"]

        sample = RawSample(
            scenario=self.scenario,
            timestamp_s=time.perf_counter() - start_wall_s,
            rtt_ms=rtt_ms,
            iat_ms=iat_ms,
            jitter_ms=jitter_ms,
            is_loaded=is_loaded,
        )
        with self._lock:
            self._raw_samples.append(sample)

    def _run_probe_phase(
        self,
        duration_sec: float,
        target_metrics: SlidingWindowMetrics,
        start_wall_s: float,
        is_loaded: bool,
        start_seq: int = 1,
    ) -> int:
        """Run an async 50 Hz UDP probe loop for ``duration_sec`` seconds."""
        interval_s = 1.0 / self.probe_rate_hz
        phase_end = time.perf_counter() + duration_sec
        use_dns = self.target_port == 53

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.1)
        pending: dict[int, tuple[int, float]] = {}
        pending_lock = threading.Lock()
        phase_done = threading.Event()

        def _receiver() -> None:
            while not phase_done.is_set() and not self._stop_event.is_set():
                try:
                    reply = sock.recv(2048)
                except TimeoutError:
                    continue
                except OSError:
                    break

                recv_ms = time.perf_counter() * 1000.0
                if use_dns and len(reply) >= 2:
                    tx_id = struct.unpack("!H", reply[:2])[0]
                    with pending_lock:
                        entry = pending.pop(tx_id, None)
                    if entry is not None:
                        seq_id, send_ms = entry
                        self._record_observation(
                            target_metrics=target_metrics,
                            recv_ms=recv_ms,
                            seq=seq_id,
                            rtt_ms=max(0.0, recv_ms - send_ms),
                            start_wall_s=start_wall_s,
                            is_loaded=is_loaded,
                        )
                elif not use_dns and len(reply) >= _PROBE_SIZE:
                    reply_seq, orig_send_ms = struct.unpack(
                        _PROBE_FORMAT, reply[:_PROBE_SIZE]
                    )
                    with pending_lock:
                        pending.pop(int(reply_seq), None)
                    self._record_observation(
                        target_metrics=target_metrics,
                        recv_ms=recv_ms,
                        seq=int(reply_seq),
                        rtt_ms=max(0.0, recv_ms - orig_send_ms),
                        start_wall_s=start_wall_s,
                        is_loaded=is_loaded,
                    )

        recv_thread = threading.Thread(
            target=_receiver,
            name="BufferbloatProbeReceiver",
            daemon=True,
        )

        seq = start_seq
        try:
            sock.connect((self.target_host, self.target_port))
            recv_thread.start()
            next_tick = time.perf_counter()
            while not self._stop_event.is_set() and time.perf_counter() < phase_end:
                send_ms = time.perf_counter() * 1000.0
                if use_dns:
                    tx_id = seq & 0xFFFF
                    payload = _build_dns_query(tx_id)
                    key = tx_id
                else:
                    payload = struct.pack(_PROBE_FORMAT, seq, send_ms)
                    key = seq

                with pending_lock:
                    # Prune stale inflight entries older than socket_timeout_s.
                    cutoff_ms = send_ms - (self.socket_timeout_s * 1000.0)
                    stale = [k for k, (_, ts) in pending.items() if ts < cutoff_ms]
                    for k in stale:
                        pending.pop(k, None)
                    pending[key] = (seq, send_ms)

                try:
                    sock.send(payload)
                except OSError:
                    pass

                seq += 1
                next_tick += interval_s
                remaining = next_tick - time.perf_counter()
                if remaining > 0.0:
                    if self._stop_event.wait(timeout=remaining):
                        break

            # Brief drain window for final in-flight replies.
            self._stop_event.wait(timeout=min(0.25, self.socket_timeout_s))
        finally:
            phase_done.set()
            sock.close()
            recv_thread.join(timeout=1.0)

        return seq

    @staticmethod
    def _download_worker(
        download_url: str,
        stop_event: threading.Event,
        chunk_size: int = 65536,
    ) -> None:
        """Continuously stream bytes from ``download_url`` until stopped."""
        while not stop_event.is_set():
            req = urllib.request.Request(
                download_url,
                headers={"User-Agent": "UDP-Bufferbloat-Profiler/1.0"},
            )
            try:
                with urllib.request.urlopen(req, timeout=5.0) as response:
                    while not stop_event.is_set():
                        chunk = response.read(chunk_size)
                        if not chunk:
                            break
            except (urllib.error.URLError, TimeoutError, OSError):
                if stop_event.wait(timeout=0.2):
                    break

    def run_load_test(
        self,
        duration_sec: int = 15,
        workers: int = 4,
        download_url: str = "https://speed.cloudflare.com/__down?bytes=25000000",
    ) -> LoadTestResult:
        """Execute a two-phase idle baseline + saturated load bufferbloat test.

        Phase 1 (first 5s): Measure idle baseline RTT and jitter.
        Phase 2 (remaining duration, 10s by default): Saturate the link with
        ``workers`` concurrent streaming download threads while continuing the
        50 Hz UDP RTT probe, then measure local gateway p99 RTT and classify
        the link via ``diagnose_network()``.
        """
        if duration_sec < 1:
            raise ValueError(f"duration_sec must be >= 1, got {duration_sec}")
        if workers < 1:
            raise ValueError(f"workers must be >= 1, got {workers}")

        self._stop_event.clear()
        with self._lock:
            self._raw_samples.clear()

        idle_duration = min(5.0, float(duration_sec))
        loaded_duration = max(0.0, float(duration_sec) - idle_duration)

        idle_metrics = SlidingWindowMetrics(
            window_size=max(500, int(idle_duration * self.probe_rate_hz) + 50)
        )
        loaded_metrics = SlidingWindowMetrics(
            window_size=max(500, int(loaded_duration * self.probe_rate_hz) + 50)
        )

        start_wall_s = time.perf_counter()

        # Phase 1: Idle baseline
        next_seq = self._run_probe_phase(
            duration_sec=idle_duration,
            target_metrics=idle_metrics,
            start_wall_s=start_wall_s,
            is_loaded=False,
            start_seq=1,
        )

        # Phase 2: Concurrent HTTP download saturation + active UDP probe
        load_stop_event = threading.Event()
        worker_threads: list[threading.Thread] = []
        if loaded_duration > 0.0 and not self._stop_event.is_set():
            for worker_idx in range(workers):
                thread = threading.Thread(
                    target=self._download_worker,
                    args=(download_url, load_stop_event),
                    name=f"BufferbloatLoadWorker-{worker_idx + 1}",
                    daemon=True,
                )
                thread.start()
                worker_threads.append(thread)

            try:
                self._run_probe_phase(
                    duration_sec=loaded_duration,
                    target_metrics=loaded_metrics,
                    start_wall_s=start_wall_s,
                    is_loaded=True,
                    start_seq=next_seq,
                )
            finally:
                load_stop_event.set()
                for thread in worker_threads:
                    thread.join(timeout=2.0)

        idle_stats = idle_metrics.get_stats()
        loaded_stats = loaded_metrics.get_stats()
        gateway_p99_ms = measure_gateway_p99_ms(gateway_host=self.gateway_host)
        label, explanation = diagnose_network(
            idle_stats=idle_stats,
            loaded_stats=loaded_stats,
            gateway_p99_ms=gateway_p99_ms,
        )

        return LoadTestResult(
            idle_stats=idle_stats,
            loaded_stats=loaded_stats,
            gateway_p99_ms=gateway_p99_ms,
            label=label,
            explanation=explanation,
            samples=self.export_samples(),
        )