# UDP Packet Jitter & Bufferbloat Profiler

A cross-platform Python 3.11+ network telemetry and diagnostics tool that measures **tail latency (`p95`/`p99`)**, **RFC 3550 smoothed jitter**, **Median Absolute Deviation (MAD)**, and **packet loss** to distinguish between router bufferbloat, local Wi-Fi interference, and ISP upstream congestion.



## What It Is

Standard speed tests and average ping tools hide the brief, high-latency spikes that cause rubber-banding in online games and audio dropouts on real-time calls. This profiler instruments UDP traffic at **50 Hz** (one probe every 20 ms) and analyzes latency distributions across sliding windows rather than relying on averages.

It supports two modes:
- **Active Bufferbloat Probe (`--mode bloat`)**: Sends 50 Hz DNS-over-UDP probes (`1.1.1.1:53`) across a two-phase test — a 5-second idle baseline followed by multi-threaded HTTP link saturation — while measuring local default gateway `p99` latency to isolate where delays originate.
- **Passive UDP Sniffer (`--mode passive`)**: Captures live UDP packet arrivals via `Scapy` in a background daemon thread, with an automatic 50 Hz synthetic mock fallback when Npcap/libpcap privileges are unavailable.

## How It Was Built

The codebase is modular, strictly typed, and keeps the core statistical and diagnostic engine **100% Python standard library** (`collections.deque`, `statistics`, `math`, `dataclasses`, `socket`, `struct`, `threading`).

| Module | Responsibility |
| :--- | :--- |
| `src/metrics.py` | `SlidingWindowMetrics` bounded `deque(maxlen=500)` engine computing RFC 3550 jitter (`J = J + (\|D - prev_D\| - J) / 16`), linear-interpolated `p50`/`p95`/`p99`, outlier-resilient `MAD`, and sequence-gap `loss_pct`. |
| `src/classifier.py` | Deterministic fault classifier (`diagnose_network`) evaluating idle, loaded, and local gateway `p99` thresholds to output `ROUTER_BUFFERBLOAT`, `LOCAL_WIFI_INTERFERENCE`, `ISP_UPSTREAM_CONGESTION`, or `HEALTHY_LINK`. |
| `src/bloat_probe.py` | Asynchronous 50 Hz UDP probe (`BufferbloatProbe`) with a separate receiver thread so high-RTT bufferbloat spikes (100–500+ ms) are never clipped by the 20 ms send cadence, concurrent `urllib` download workers, cross-platform gateway discovery, and a loopback `LocalUDPEchoServer` for offline testing. |
| `src/capture.py` | Cross-platform `PassiveUDPSniffer` using `scapy.all.sniff` with `threading.Event` shutdown and automatic mock fallback. |
| `src/cli.py` | `argparse` + `rich.live.Live` terminal dashboard refreshing at 4 Hz with a color-coded diagnosis badge and automatic CSV logging to `benchmarks/results.csv`. |
| `src/plot.py` | Standalone `matplotlib` visualizer (`python -m src.plot`) rendering 300 DPI Empirical Cumulative Distribution Function (CDF) plots with `p50`/`p99` markers. |
| `tests/test_metrics.py` | 16-case `pytest` suite verifying empty/single-packet safety, zero-jitter constant streams, 140 ms spike resilience (`p99` vs. `MAD` vs. standard deviation), sequence-gap loss detection, and all classifier decision boundaries. |

## Benchmarks & Experimental Results

All runs below were captured over 20 seconds (1,000 probes at 50 Hz per scenario; 250 idle + 750 loaded) on a Windows 11 workstation connected to a gigabit fiber link:

| Scenario | Link Condition | p50 (Median) | p95 | Loaded p99 | Idle p99 | MAD | Gateway p99 | Loss |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `main_ethernet` | Wired Ethernet + 4 HTTP workers | 4.63 ms | 6.71 ms | 8.37 ms | 8.44 ms | 0.38 ms | <1 ms | 0.00% |
| `main_ethernet_heavy_load` | Wired Ethernet + **850 Mbps Steam download** + 12 HTTP workers | 7.52 ms | 17.42 ms | 21.93 ms | 17.76 ms | 2.84 ms | <1 ms | 0.13% |
| `main_wifi` | Wi-Fi + 4 HTTP workers | 6.49 ms | 25.19 ms | **139.28 ms** | **277.20 ms** | 1.16 ms | **23.55 ms** | 0.00% |

### Key Findings

1. **Median ping hides real-time lag; `p99` tail latency exposes it:** Looking at `p50` alone, Wi-Fi (`6.49 ms`) appears nearly identical to Ethernet (`4.63 ms`). In reality, loaded `p99` latency jumped **16.6×** on Wi-Fi (`139.28 ms` vs. `8.37 ms`), and combined CDF `p99` reached `186.8 ms` with tail spikes exceeding `320 ms`.
2. **Saturated 850 Mbps Ethernet still beats lightly loaded Wi-Fi by >6×:** Pushing the wired link to 850 Mbps with a Steam download plus 12 concurrent HTTP workers raised Ethernet `p99` from `8.37 ms` to `21.93 ms` (with `0.13%` packet loss — 1 dropped packet in 750). Even under near-gigabit saturation, wired `p99` remained over **6× lower** than Wi-Fi (`139.28 ms`).
3. **Gateway probing pinpoints the local wireless hop:** On Wi-Fi, local gateway `p99` latency spiked to `23.55 ms` while UDP packet loss stayed at `0.00%`. This reflects 802.11 MAC-layer retransmissions and airtime contention — Wi-Fi avoids dropping packets by retrying them, trading packet loss for severe tail-latency spikes before traffic even leaves the home router.
4. **Empirical insight on `MAD` vs. tail-spike detection:** Because Wi-Fi interference occurred primarily in the top 1–5% tail with `0.00%` loss, `mad_ms` remained low (`1.16 ms`, below the `12.0 ms` classifier threshold), demonstrating both why `MAD` is robust to outliers and why production classifiers benefit from combining `gateway_p99` with tail-latency (`p99`) rules alongside `MAD`.

## Quick Start

```bash
# 1. Install dependencies (Python 3.11+)
pip install -r requirements.txt

# 2. Run unit & boundary tests (16 tests)
python -m pytest -v tests/test_metrics.py

# 3. Run an offline hardware-free smoke test
python -m src.cli --mode bloat --scenario mock_bloat --duration 6 --mock

# 4. Run live benchmarks and generate the 300 DPI Empirical CDF chart
python -m src.cli --mode bloat --scenario main_ethernet --duration 20
python -m src.cli --mode bloat --scenario main_wifi --duration 20
python -m src.plot
```

*Note: Live `--mode passive` packet sniffing requires Npcap (with WinPcap API-compatible mode) + Administrator privileges on Windows, or `sudo` / `cap_net_raw` on Linux and macOS. Active `--mode bloat` probing works without elevated privileges.*
