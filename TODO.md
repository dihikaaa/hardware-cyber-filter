# TODO: two new rules

Add two security rules to the filter. Both are pure combinational logic, so
the decision stays at one clock cycle. Do them one at a time, and finish all
the checklist steps for the first before starting the second.

## Before you start

- Run the existing checks and make sure they pass: RTL tests 39/39,
  crosscheck 44/44, Python 45/45 (commands in README.md).
- Read `rtl/packet_filter.v`. Note that the counters count every valid packet,
  even dropped ones. Keep it that way unless the team decides otherwise, and
  keep Python matching the RTL.
- Work on a new branch, not on `main`.

## 1. Anti-spoofing (ingress filtering, RFC 2827)

**Idea:** a packet arriving from the internet side cannot genuinely have a
private, loopback or otherwise impossible source address. If it does, the
sender lied about its address (spoofing). Drop it.

**RTL:**
- [ ] New input `from_wan` (1 = packet came in on the internet-facing port).
- [ ] New wire `src_bogon`. Drop when `from_wan && src_bogon`. Put it as the
      first rule in the if-else chain.
- [ ] IPv4 source ranges to treat as bogon:
      `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
      `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4` (multicast),
      `240.0.0.0/4` (reserved, includes 255.255.255.255).
- [ ] IPv6 source ranges to treat as bogon:
      `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`.
      Do NOT add `2001:db8::/32`; the existing tests use it.
- [ ] A prefix check is a compare on the top bits only, for example
      `source_ip[31:24] == 8'd10` for `10.0.0.0/8`.

**Tests to add (testbench and Python):**

| from_wan | Source | Expected |
|---|---|---|
| 1 | 192.168.1.8 | DROP |
| 0 | 192.168.1.8 | ALLOW (inside traffic is fine) |
| 1 | 8.8.8.8 | ALLOW |
| 1 | 127.0.0.1 | DROP |
| 1 | 172.20.0.1 | DROP |
| 1 | 172.32.0.1 | ALLOW (just outside 172.16/12) |
| 1 | fe80::1 | DROP |
| 1 | ::1 | DROP |
| 1 | 2001:db8::5 | ALLOW |

## 2. TCP flag sanity check (scan detection)

**Idea:** port scanners (for example nmap) send TCP packets with flag
combinations that normal traffic never uses. Drop them.

**RTL:**
- [ ] Replace input `tcp_syn` with `tcp_flags[7:0]`
      (bit 0 FIN, 1 SYN, 2 RST, 3 PSH, 4 ACK, 5 URG, 6 ECE, 7 CWR).
- [ ] `is_syn` becomes `(protocol == TCP) && tcp_flags[1]`.
- [ ] New wire `bad_flags`, only when `protocol == TCP`:
  - NULL scan: `tcp_flags[5:0] == 0`
  - XMAS scan: FIN, PSH and URG all set
  - SYN and FIN both set
  - SYN and RST both set
- [ ] Drop when `bad_flags`. Put it after the anti-spoofing rule.

**Tests to add (testbench and Python):**

| Flags | Expected |
|---|---|
| none (0x00) | DROP |
| FIN+PSH+URG (0x29) | DROP |
| SYN+FIN (0x03) | DROP |
| SYN+RST (0x06) | DROP |
| SYN (0x02) | ALLOW (and still counted for the SYN flood rule) |
| SYN+ACK (0x12) | ALLOW |
| ACK (0x10) | ALLOW |
| FIN+ACK (0x11) | ALLOW |

## Checklist for each rule

- [ ] `rtl/packet_filter.v`: new input/wire and rule, comments updated.
- [ ] `rtl/packet_filter_tb.v`: new tests, all old tests still pass.
- [ ] `software/golden_filter.py`: same rule, same order.
- [ ] `software/make_tests.py`: same new tests.
- [ ] `software/export_vectors.py`, `rtl/crosscheck_tb.v`: add the new field
      to the vector format, re-export, crosscheck must still match on every vector.
- [ ] `rtl/live_tb.v` and `software/live_hw.py`: add the new field to the
      input line (`from_wan` is 0 on loopback).
- [ ] Re-run LibreLane (`asic/config_dualstack.yaml`). Check DRC/LVS clean and
      timing met, then update `asic/results/` and the numbers in README.md.
      The pin count goes up (1 for `from_wan`, 7 for the flags), so the 120 um
      die may need checking.
- [ ] Update README.md rule table.

## Not in scope

Per-source flood counters and writable (runtime) rules. These need memory and a
config interface; keep them as future work.
