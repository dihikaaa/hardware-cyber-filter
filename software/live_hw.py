"""
Live capture through the Verilog chip ("hardware in the loop" simulation).

Python captures real packets and extracts the header fields; each header is
sent to a running Icarus Verilog simulation of packet_filter.v, and the
Verilog design decides ALLOW or DROP. The Python golden model decides the
same packet in parallel, so every line shows both answers and whether they
agree.

It only watches traffic and reports what the chip would do; nothing is
blocked on this computer.

Usage:
	python live_hw.py -i lo0 --demo       # only the demo_traffic.sh packets
	python live_hw.py -i en0 -c 100
Stop with Ctrl+C.
"""
import argparse
import ipaddress
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from scapy.all import conf, sniff

from golden_filter import PacketFilter, proto_name

HERE = Path(__file__).resolve().parent
RTL_DIR = HERE.parent / "rtl"
RTL = RTL_DIR / "packet_filter.v"
TB = RTL_DIR / "live_tb.v"
SIM = HERE / "live_sim.vvp"

GREEN, ORANGE, RED, DIM, BOLD, RESET = "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"


def find_tool(name, given):
	if given:
		return given
	path = shutil.which(name)
	if path:
		return path
	for p in sorted(Path("/nix/store").glob(f"*-iverilog-*/bin/{name}")):
		return str(p)
	sys.exit(f"{name} not found: install Icarus Verilog or pass --iverilog-bin")


DEMO_PORTS = {23, 8080, 8081, 9999}


def is_demo_packet(pkt):
	"""True for the packets demo_traffic.sh makes: pings and the demo ports."""
	from scapy.all import ICMP, TCP, UDP
	if ICMP in pkt or any(cls.__name__.startswith("ICMPv6") for cls in pkt.layers()):
		return True
	for proto in (TCP, UDP):
		if proto in pkt and (pkt[proto].sport in DEMO_PORTS or pkt[proto].dport in DEMO_PORTS):
			return True
	return False


def to_line(f):
	"""One header as the live testbench expects it (hex fields)."""
	src = int(ipaddress.ip_address(f["src_ip"]))
	dst = int(ipaddress.ip_address(f["dst_ip"]))
	v6 = 1 if f["ip_version"] == 6 else 0
	return f"{v6:x} {src:032x} {dst:032x} {f['protocol']:02x} {f['tcp_syn']:x} {f['dst_port']:04x}\n"


def main():
	ap = argparse.ArgumentParser(description="Live packets decided by the Verilog packet filter")
	ap.add_argument("-i", "--iface", default=None)
	ap.add_argument("-c", "--count", type=int, default=0)
	ap.add_argument("--bpf", default=None, help="optional capture filter")
	ap.add_argument("--pcap", default=None, help="replay a saved capture instead of live traffic (backup demo)")
	ap.add_argument("--demo", action="store_true", help="keep only ICMP/ICMPv6 and ports 23, 8080, 8081, 9999 (the demo traffic)")
	ap.add_argument("--iverilog-bin", default=None, help="folder or path of iverilog (vvp is taken from the same folder)")
	args = ap.parse_args()

	iverilog = find_tool("iverilog", args.iverilog_bin)
	vvp = str(Path(iverilog).with_name("vvp"))
	subprocess.run([iverilog, "-o", str(SIM), str(TB), str(RTL)], check=True)

	sim = subprocess.Popen([vvp, "-n", str(SIM)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
						   text=True, bufsize=1)
	while sim.stdout.readline().strip() != "READY":
		pass

	iface = args.iface or conf.iface
	pf = PacketFilter()
	counts, alerts = Counter(), Counter()
	agree = disagree = 0

	print(f"{BOLD}Live packets -> Verilog packet_filter.v (Icarus Verilog) on {iface}{RESET}  (Ctrl+C to stop)\n")
	print(f"{DIM}time          packet                                              CHIP     PYTHON{RESET}")

	def handle(pkt):
		try:
			decide(pkt)
		except Exception:
			import traceback
			traceback.print_exc()
			raise

	def decide(pkt):
		nonlocal agree, disagree
		if args.demo and not is_demo_packet(pkt):
			return
		fields, py_action, reason = pf.classify(pkt)
		if fields is None:
			return
		sim.stdin.write(to_line(fields))
		sim.stdin.flush()
		line = sim.stdout.readline()
		while line and not line.startswith("DECISION"):
			line = sim.stdout.readline()
		hw_drop = "drop=1" in line
		hw_action = "DROP" if hw_drop else "ALLOW"
		counts[hw_action] += 1
		if hw_drop:
			alerts[reason] += 1
		same = hw_action == py_action
		agree += same
		disagree += not same
		colour = ORANGE if hw_drop else GREEN
		mark = "" if same else f"  {RED}MISMATCH{RESET}"
		syn = " SYN" if fields["tcp_syn"] else ""
		pkt_txt = (f"IPv{fields['ip_version']} {fields['src_ip']}:{fields['src_port']} -> "
				   f"{fields['dst_ip']}:{fields['dst_port']} {proto_name(fields['protocol'], fields['ip_version'])}{syn}")
		stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
		print(f"{DIM}{stamp}{RESET}  {pkt_txt:<50}  {colour}{hw_action:<7}{RESET}  {py_action:<5} {reason}{mark}")

	try:
		# -c counts packets the chip decided, not every packet captured
		source = {"offline": args.pcap} if args.pcap else {"iface": iface, "filter": args.bpf}
		sniff(**source, prn=handle, store=False,
			  stop_filter=lambda _p: bool(args.count) and agree + disagree >= args.count)
	except KeyboardInterrupt:
		pass
	finally:
		sim.stdin.close()
		sim.wait(timeout=5)

	total = agree + disagree
	print(f"\n{BOLD}============ VERILOG CHIP, LIVE SUMMARY ============{RESET}")
	print(f"  Packets decided by the Verilog RTL : {total}")
	print(f"  {GREEN}Allowed : {counts['ALLOW']}{RESET}   {ORANGE}Dropped : {counts['DROP']}{RESET}")
	if alerts:
		for r, k in alerts.most_common():
			print(f"    {r:<24} {k:5}")
	print(f"  Chip and Python agree on {agree}/{total} packets")
	print(f"{BOLD}===================================================={RESET}")


if __name__ == "__main__":
	main()
