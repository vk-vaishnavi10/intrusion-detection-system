# attack_test.py — SAFE self-test traffic generator
# Sends crafted packets to YOUR OWN machine to trigger each detector.
# Only run against your own machine. Needs sudo (raw sockets).
#
#   sudo venv/bin/python3 attack_test.py brute     -> BRUTE_FORCE
#   sudo venv/bin/python3 attack_test.py spike      -> TRAFFIC_SPIKE
#   sudo venv/bin/python3 attack_test.py scan       -> PORT_SCAN (loud)
#   sudo venv/bin/python3 attack_test.py slowscan   -> SLOW_PORT_SCAN (stealth)
#
# Requires config.py INTERFACE = "lo0" and app.py running.

import sys
import time
from scapy.all import IP, TCP, send

TARGET = "127.0.0.1"


def brute_force(port=22, count=20):
    print(f"[*] Brute-force sim: {count} SYNs -> {TARGET}:{port}")
    send(IP(dst=TARGET) / TCP(dport=port, flags="S"), count=count, inter=0.05, verbose=False)
    print("[+] done")


def spike(count=300):
    print(f"[*] Spike sim: {count} packets -> {TARGET}")
    send(IP(dst=TARGET) / TCP(dport=80, flags="S"), count=count, inter=0.005, verbose=False)
    print("[+] done")


def port_scan(start=1, end=40):
    ports = list(range(start, end + 1))
    print(f"[*] Port-scan sim (loud): {len(ports)} ports fast -> {TARGET}")
    send([IP(dst=TARGET) / TCP(dport=p, flags="S") for p in ports], inter=0.02, verbose=False)
    print("[+] done")


def slow_scan(count=20, gap=2.0):
    """Spread ports out so the FAST window never sees enough at once, but the
    wide slow window accumulates them. Proves low-and-slow detection."""
    print(f"[*] Slow-scan sim: {count} ports, one every {gap}s -> {TARGET}")
    print("    (takes ~{}s — stays under the fast threshold on purpose)".format(int(count * gap)))
    for p in range(100, 100 + count):
        send(IP(dst=TARGET) / TCP(dport=p, flags="S"), verbose=False)
        time.sleep(gap)
    print("[+] done")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "brute"
    {
        "brute": brute_force,
        "spike": spike,
        "scan": port_scan,
        "slowscan": slow_scan,
    }.get(mode, lambda: print("usage: attack_test.py [brute|spike|scan|slowscan]"))()