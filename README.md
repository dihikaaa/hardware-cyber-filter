# Hardware-Level Cybersecurity Filtering for Edge Networks

A dual-stack (IPv4 + IPv6) hardware packet filter in Verilog. For every packet
header it decides ALLOW or DROP in one clock cycle, using 7 fixed rules. The
design was taken from RTL to a GDSII layout on the SkyWater 130 nm process
with LibreLane (OpenLane). No chip was fabricated.

## Rules (first match wins)

| # | Rule | Action |
|---|---|---|
| 1-2 | Blocked source address (2 IPv4, 2 IPv6) | DROP |
| 3 | Blocked destination address (1 IPv4, 1 IPv6) | DROP |
| 4 | Destination port 23 (Telnet) | DROP |
| 5 | UDP (demo rule) | DROP |
| 6 | SYN flood: 4th TCP SYN within a window of 8 packets | DROP |
| 7 | ICMP / ICMPv6 flood: 4th ping within a window of 8 packets | DROP |
| - | Anything else | ALLOW |

## Project structure

| Folder | Contents |
|---|---|
| `rtl/` | `packet_filter.v` (the design), `packet_filter_tb.v` (39 tests: 22 IPv4, 17 IPv6), `crosscheck_tb.v` (chip vs Python), `live_tb.v` (used by the live demo) |
| `software/` | Python golden model and IDS, test vector export, live demo; see [software/README.md](software/README.md) and [software/LIVE_DEMO.md](software/LIVE_DEMO.md) |
| `asic/` | LibreLane config (`config_dualstack.yaml`) and final results (`results/metrics.csv`, `results/packet_filter.gds`) |
| `figures/` | KLayout views of the final layout and the IPv6 simulation waveform |
| `backup/` | Earlier IPv4-only version |
| `v3_adaptive/` | Extension: 4 rule slots software can write at run time + Python IDS that learns which IPs to block; see [v3_adaptive/README.md](v3_adaptive/README.md) |

## How to run

Needs Icarus Verilog and Python 3 with Scapy (`pip install -r software/requirements.txt`).

```bash
# RTL tests (39/39)
iverilog -o tb rtl/packet_filter_tb.v rtl/packet_filter.v && vvp tb

# Chip vs Python golden model (44/44), run from the repo root
iverilog -o cc rtl/crosscheck_tb.v rtl/packet_filter.v && vvp cc

# Python tests (45/45)
cd software && python make_tests.py

# Replay test packets through the Verilog chip and Python side by side
python live_hw.py --pcap data/test_packets.pcap
```

ASIC flow (LibreLane 3.0.14): `librelane asic/config_dualstack.yaml`

## Results (final dual-stack layout, run `v2_dualstack_120um`)

| Metric | Value |
|---|---|
| Die | 120 x 120 um (14,400 um2), fixed because of ~287 pins |
| Standard cells | 650 (12 flip-flops) |
| Total power (tool estimate, typical corner, 50 MHz) | 0.187 mW |
| Worst setup slack, all corners, 50 MHz | +3.04 ns |
| DRC (Magic, KLayout, routing) / LVS / antenna | 0 / clean / 0 |

## Testbench fix (Nov 2026)

An earlier testbench read the `drop` output after the clock edge, when the
counter had already counted the current packet, so it was one count late. The
RTL had been changed to `count >= THRESHOLD` to match it, which dropped the
5th SYN/ping instead of the 4th. The testbench now reads `drop` before the
edge and the RTL uses `count >= THRESHOLD - 1` again.
