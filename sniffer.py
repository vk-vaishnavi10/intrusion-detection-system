# sniffer.py — packet capture loop
# Captures live packets, extracts (src_ip, dst_port, flags), and runs them
# through every detector. A background thread evicts idle source state.

import time
import threading

from scapy.all import sniff, IP, TCP, UDP

from config import INTERFACE, EVICTION_SWEEP_INTERVAL
from detector import (
    PortScanDetector, SlowScanDetector, BruteForceDetector, SpikeDetector,
)

portscan   = PortScanDetector()
slowscan   = SlowScanDetector()
bruteforce = BruteForceDetector()
spike      = SpikeDetector()

_detectors = [portscan, slowscan, bruteforce, spike]


def process_packet(pkt):
    if IP not in pkt:
        return
    src_ip = pkt[IP].src

    # Every packet counts toward the spike detector
    spike.check(src_ip)

    dst_port = None
    tcp_flags = ""
    if TCP in pkt:
        dst_port = pkt[TCP].dport
        tcp_flags = str(pkt[TCP].flags)
    elif UDP in pkt:
        dst_port = pkt[UDP].dport

    if dst_port is not None:
        portscan.check(src_ip, dst_port)
        slowscan.check(src_ip, dst_port)
        if tcp_flags:
            bruteforce.check(src_ip, dst_port, tcp_flags)


def _eviction_loop():
    """Periodically drop tracking state for sources that have gone quiet."""
    while True:
        time.sleep(EVICTION_SWEEP_INTERVAL)
        now = time.time()
        for d in _detectors:
            d.evict(now)


def start_sniffing():
    threading.Thread(target=_eviction_loop, daemon=True).start()
    print(f"[sniffer] capturing on {INTERFACE} ...")
    sniff(iface=INTERFACE, prn=process_packet, store=False)


if __name__ == "__main__":
    from database import init_db
    init_db()
    start_sniffing()