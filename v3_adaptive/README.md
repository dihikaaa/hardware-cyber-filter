# v3 adaptive filter: software learns, hardware enforces

Built on the v2 dual-stack chip (`../v2_fix/`, unchanged). Simulated, and taken
through LibreLane to GDS (see ASIC results: timing closes at 22 ns; 7 slow-corner slew violations remain).

## What changed from v2

| | v2 | v3 |
|---|---|---|
| Fixed rules (blocked IPs, port 23, UDP, SYN/ICMP flood) | yes, `parameter`s | same, unchanged |
| Rules software can change while running | none | 4 learned source-block slots (IPv4 or IPv6) |
| New pins | none | `rule_we`, `rule_index[1:0]`, `rule_valid`, `rule_is_ipv6`, `rule_ip[127:0]` |
| Rule order | rules 1 to 7 | new rule 0 "learned block", then rules 1 to 7 |

A write happens on one clock edge. Packet checking never stops: a packet in
the same cycle as a write uses the old table, and the next packet uses the new rule.

## Files

| File | What it is |
|---|---|
| `packet_filter.v` | v3 RTL (v2 + rule slots + write port) |
| `rule_slots_tb.v` | 16 tests for the new slots |
| `packet_filter_tb_v2_regression.v` | the 39 v2 tests, rule port held idle |
| `live/live_tb.v` | reads packets and rule writes from Python |
| `software/control_plane.py` | Detector (port scan, flood) and RuleTable (slots, TTL, replace oldest) |
| `software/adaptive_hw.py` | connects capture, control plane and the Verilog chip |
| `software/make_attack_pcap.py` | builds a synthetic attack capture (nothing is sent on a network) |
| `asic/config.yaml`, `asic/results/` | LibreLane config (22 ns) and final GDS + metrics |
| `software/test_control_plane.py` | 4 tests for the Python logic |

## How to run

Needs Icarus Verilog and Python 3 with Scapy (`pip install -r ../software/requirements.txt`).
The demo imports the v2 golden model from `../software/golden_filter.py`.

```sh
cd v3_adaptive
iverilog -o rs rule_slots_tb.v packet_filter.v && vvp rs                          # 16/16
iverilog -o rg packet_filter_tb_v2_regression.v packet_filter.v && vvp rg         # 39/39

cd software
python test_control_plane.py                         # 4/4
python make_attack_pcap.py                           # writes data/attack_demo.pcap (synthetic)
python adaptive_hw.py --pcap data/attack_demo.pcap   # add -v to see every packet
```

ASIC flow (LibreLane 3.0.14): `librelane asic/config.yaml`. Final GDS and metrics
of run `v3_22ns` are in `asic/results/`.

## Results (1 Dec 2026)

- `rule_slots_tb.v`: 16/16 pass. `packet_filter_tb_v2_regression.v`: 39/39 pass.
- `test_control_plane.py`: 4/4 pass.
- Demo capture, 951 packets, chip and golden model agree on 951/951:

| Source | Attack | Allowed | Dropped by fixed rules | Dropped by learned rule |
|---|---|---|---|---|
| 10.0.0.7 | flood, 400 pkts over 2 s | 200 | 0 | 200 |
| 10.0.0.5 | SYN port scan, 300 ports over 3 s (+1 packet later) | 31 | 70 | 200 |
| 2001:db8::bad:99 | IPv6 port scan, 100 ports over 2 s | 50 | 0 | 50 |
| 10.0.0.9 | normal user | 150 | 0 | 0 |

The fixed v2 rules could not stop the ACK flood or the IPv6 scan at all.
Each learned rule starts one window (1 s) after the attack starts: that is
the detection latency.

## ASIC results (LibreLane, SKY130A, 50 MHz target)

Runs at 20 ns below; the final run at 22 ns is described after the table.

| | v2 dual-stack (`v2_dualstack_120um`) | v3 adaptive (`v3_rel40_nodly`) |
|---|---|---|
| Pins | ~287 | 422 |
| Std cells | 650 | 4,880 |
| Std cell area | 5,167 µm² | 41,375 µm² |
| Die | 120 × 120 µm | 282 × 293 µm |
| Power (typical) | 0.187 mW | 3.94 mW |
| DRC (Magic, KLayout), LVS, antenna | clean | clean |
| Setup slack, typical corner | +3.04 ns | +5.70 ns |
| Setup slack, slow corner (ss 100 C 1.6 V) | met | **-0.65 ns, 1 path** |
| Max slew violations | 0 | **7, slow corner only** |
| Max fanout violations | 0 | 11 (clock tree leaf buffers, 11-12 vs limit 10) |

The failing path is source_ip pin -> slot comparator -> allow/drop pin: the
1-cycle decision crosses a die about 2.4x wider than v2.

At 22 ns (~45 MHz, run `v3_22ns`, `asic/config.yaml`, results in `asic/results/`): setup met at
every corner (worst +0.55 ns, slow corner; +6.9 ns typical), hold met,
DRC/LVS/antenna clean, power 3.58 mW. The 7 max-slew violations at the slow
corner are unchanged, because slew does not depend on the clock period.

Run history (configs for the earlier runs are not in the repo):

| Run | Change | Result |
|---|---|---|
| v3_rel40 | first run | 149 slew violations (reset net drove ~530 flip-flops) |
| v3_rel40_rstfix | RTL: only `valid` bits reset | 45 slew, setup met |
| v3_rel35_slew60 | 35% util, 60% slew margin | 2 slew, setup -0.42 ns |
| v3_rel35_timing | + timing-driven placement | OpenROAD RepairDesignPostGPL crashed after 23 min |
| v3_rel40_final | 40% util, post-route timing repair | 12 slew, setup -0.51 ns |
| v3_rel40_nodly | ban clkdlybuf4s* (slow delay cell used as buffer) | 7 slew, setup -0.65 ns |
| v3_22ns | clock 20 ns -> 22 ns | 7 slew, setup met at all corners (+0.55 ns) |

## Limits

- Detection is simple thresholds. An attacker who stays under them is not found.
- The detector needs to see traffic. Here it sees every header; a real
  design would sample packets or read counters from the chip.
- A wrongly detected IP gets blocked until its TTL runs out. `--never-block`
  protects known addresses such as the gateway.
