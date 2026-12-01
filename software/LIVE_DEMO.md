# Live demo

```bash
cd software
```

Terminal 1:
```bash
venv/bin/python live_hw.py -i lo0 --demo
```

Terminal 2:
```bash
cd software
./demo_traffic.sh
```

Terminal 1: press `Ctrl+C` for the summary.

Backup (no live capture):
```bash
venv/bin/python live_hw.py --pcap data/test_packets.pcap
```

Python only (alert boxes):
```bash
venv/bin/python live_ids.py -i lo0 --demo
```
