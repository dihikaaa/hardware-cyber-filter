"""
Adaptive filter demo: software learns, hardware enforces.

Every packet header goes to two places:
  1. the Verilog chip (v3 packet_filter.v in Icarus Verilog), which decides
     ALLOW or DROP in one clock cycle using its current rules;
  2. the control plane (control_plane.py), which watches traffic in time
     windows and, when it finds an attacker, writes a rule into one of the
     chip's 4 learned slots through the rule write port.

The golden Python model checks every chip decision: fixed v2 rules from
golden_filter.py, plus "learned block" if the source is in the rule table.

Usage:
	python make_attack_pcap.py                       # build the demo capture once
	python adaptive_hw.py --pcap data/attack_demo.pcap
	python adaptive_hw.py --pcap data/attack_demo.pcap -v   # every packet
	sudo python adaptive_hw.py -i en0                # live traffic (watch only)

Packet times come from the packets themselves, so a pcap replay gives the
same result every run. Nothing is blocked on this computer.
"""
import argparse
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import conf, sniff

HERE = Path(__file__).resolve().parent
V3 = HERE.parent
# golden_filter.py lives in software/ of the repo (or Major_Project/software locally)
for _d in (V3.parent / "software", V3.parent / "Major_Project" / "software"):
	if (_d / "golden_filter.py").exists():
		sys.path.insert(0, str(_d))
		break
from golden_filter import PacketFilter, proto_name   # noqa: E402  (fixed v2 rules)

from control_plane import Detector, RuleTable        # noqa: E402

RTL, TB, SIM = V3 / "packet_filter.v", V3 / "live" / "live_tb.v", V3 / "live" / "live_sim.vvp"
GREEN, ORANGE, RED, CYAN, DIM, BOLD, RESET = ("\033[32m", "\033[33m", "\033[31m", "\033[36m",
											  "\033[2m", "\033[1m", "\033[0m")


def find_tool(name, given):
	if given:
		return given
	if shutil.which(name):
		return shutil.which(name)
	for p in sorted(Path("/nix/store").glob(f"*-iverilog-*/bin/{name}")):
		return str(p)
	sys.exit(f"{name} not found: install Icarus Verilog or pass --iverilog-bin")


class Chip:
	"""Talks to the running Verilog simulation through its stdin/stdout."""

	def __init__(self, iverilog):
		vvp = str(Path(iverilog).with_name("vvp"))
		subprocess.run([iverilog, "-o", str(SIM), str(TB), str(RTL)], check=True)
		self.sim = subprocess.Popen([vvp, "-n", str(SIM)], stdin=subprocess.PIPE,
									stdout=subprocess.PIPE, text=True, bufsize=1)
		self._wait_for("READY")

	def _wait_for(self, prefix):
		line = self.sim.stdout.readline()
		while line and not line.startswith(prefix):
			line = self.sim.stdout.readline()
		return line

	def write_rule(self, index, valid, is_v6, ip):
		self.sim.stdin.write(f"1 {index:x} {valid:x} {is_v6:x} {ip:032x}\n")
		self.sim.stdin.flush()
		self._wait_for("WROTE")

	def check_packet(self, f):
		"""Returns (drop, learned_slot_bits) as decided by the RTL."""
		import ipaddress
		src = int(ipaddress.ip_address(f["src_ip"]))
		dst = int(ipaddress.ip_address(f["dst_ip"]))
		v6 = 1 if f["ip_version"] == 6 else 0
		self.sim.stdin.write(f"0 {v6:x} {src:032x} {dst:032x} {f['protocol']:02x} "
							 f"{f['tcp_syn']:x} {f['dst_port']:04x}\n")
		self.sim.stdin.flush()
		line = self._wait_for("DECISION")
		return "drop=1" in line, line.split("learned=")[1].strip()

	def close(self):
		self.sim.stdin.close()
		self.sim.wait(timeout=5)


def main():
	ap = argparse.ArgumentParser(description="Software learns, hardware enforces")
	ap.add_argument("-i", "--iface", default=None)
	ap.add_argument("--pcap", default=None, help="replay a capture instead of live traffic")
	ap.add_argument("-c", "--count", type=int, default=0, help="stop after this many packets")
	ap.add_argument("--window", type=float, default=1.0, help="detection window in seconds")
	ap.add_argument("--scan-ports", type=int, default=20, help="distinct ports per window = port scan")
	ap.add_argument("--flood", type=int, default=100, help="packets per window from one source = flood")
	ap.add_argument("--ttl", type=float, default=5.0, help="seconds without new evidence before unblocking")
	ap.add_argument("--never-block", nargs="*", default=[], help="IPs the controller must never block")
	ap.add_argument("-v", "--verbose", action="store_true", help="print every packet")
	ap.add_argument("--iverilog-bin", default=None)
	args = ap.parse_args()

	chip = Chip(find_tool("iverilog", args.iverilog_bin))
	golden = PacketFilter()
	detector = Detector(args.window, args.scan_ports, args.flood)
	table = RuleTable(slots=4, ttl=args.ttl, never_block=args.never_block)

	per_src = defaultdict(Counter)    # src -> Counter of outcomes
	agree = disagree = 0
	t0 = None

	src_name = args.pcap or args.iface or conf.iface
	print(f"{BOLD}Software learns, hardware enforces{RESET}  (source: {src_name})")
	print(f"{DIM}window {args.window:g} s | scan >= {args.scan_ports} ports | flood >= {args.flood} pkts "
		  f"| ttl {args.ttl:g} s | 4 rule slots{RESET}\n")

	def apply(writes, msgs, t):
		for w in writes:
			chip.write_rule(*w)
		for m in msgs:
			if m:
				colour = RED if m.startswith("BLOCK") else CYAN
				print(f"{DIM}t={t:6.3f}s{RESET}  {colour}{BOLD}[control plane] {m}{RESET}")

	def handle(pkt):
		nonlocal agree, disagree, t0
		fields, g_action, g_reason = golden.classify(pkt)   # updates golden flood counters
		if fields is None:
			return
		now = float(pkt.time)
		t0 = now if t0 is None else t0
		t = now - t0

		# ---- control plane: may write rules BEFORE this packet reaches the chip
		writes, msgs = table.expire(now)
		apply(writes, msgs, t)
		for ip, version, reason in detector.observe(now, fields):
			w, m = table.block(ip, version, reason, now)
			apply(w, [m], t)

		# ---- data plane: the chip decides this packet
		hw_drop, learned = chip.check_packet(fields)

		# ---- golden check
		if table.is_blocked(fields["src_ip"]):
			exp_drop, reason = True, f"learned block (slot {table.slot_of(fields['src_ip'])})"
		else:
			exp_drop, reason = g_action == "DROP", g_reason
		ok = hw_drop == exp_drop
		agree += ok
		disagree += not ok

		outcome = ("dropped: learned" if "learned" in reason else "dropped: fixed rule") if hw_drop else "allowed"
		per_src[fields["src_ip"]][outcome] += 1

		if args.verbose or not ok:
			colour = ORANGE if hw_drop else GREEN
			syn = " SYN" if fields["tcp_syn"] else ""
			txt = (f"{fields['src_ip']} -> {fields['dst_ip']}:{fields['dst_port']} "
				   f"{proto_name(fields['protocol'], fields['ip_version'])}{syn}")
			mark = "" if ok else f"  {RED}MISMATCH{RESET}"
			print(f"{DIM}t={t:6.3f}s{RESET}  {txt:<48} {colour}{'DROP' if hw_drop else 'ALLOW':<5}{RESET} "
				  f"{DIM}slots={learned}{RESET} {reason}{mark}")

	try:
		source = {"offline": args.pcap} if args.pcap else {"iface": args.iface or conf.iface}
		sniff(**source, prn=handle, store=False,
			  stop_filter=lambda _p: bool(args.count) and agree + disagree >= args.count)
	except KeyboardInterrupt:
		pass
	finally:
		chip.close()

	total = agree + disagree
	print(f"\n{BOLD}=============== PER-SOURCE SUMMARY ==============={RESET}")
	print(f"{'source':<20} {'allowed':>8} {'fixed':>7} {'learned':>8}")
	for src, c in sorted(per_src.items(), key=lambda kv: -sum(kv[1].values())):
		print(f"{src:<20} {c['allowed']:>8} {c['dropped: fixed rule']:>7} {c['dropped: learned']:>8}")
	print(f"\n  Chip and golden model agree on {agree}/{total} packets")
	print(f"{BOLD}=================================================={RESET}")


if __name__ == "__main__":
	main()
