# SENTRY / IDS

A real-time network **intrusion detection system** built from scratch in Python. It sniffs live packets, runs them through behavioral detectors for **port scans, brute-force attempts, and traffic spikes**, scores each alert by **severity**, maps it to a **MITRE ATT&CK** technique, and streams everything to a live security-console dashboard.

Not a signature matcher — it detects *behavior* using stateful sliding-window analysis, including a dedicated **low-and-slow scan detector** that catches stealth reconnaissance designed to evade a single fixed window.

<!-- Add a screenshot here: -->
<!-- ![SENTRY dashboard](docs/dashboard.png) -->

---

## Features

- **Live packet capture** on any interface via Scapy
- **Four behavioral detectors** — loud port scan, stealth (slow) port scan, brute force, traffic spike
- **Severity scoring** — every alert graded `low → critical` by how far it exceeds its threshold
- **MITRE ATT&CK mapping** — detections tagged with real technique IDs (T1046, T1110, T1498)
- **Trusted-IP allowlist** — infrastructure traffic is dropped before it reaches the detectors, killing false positives at the source
- **Bounded memory** — idle source state is evicted on a background sweep, so tracking dicts can't grow forever on a live network
- **Authenticated dashboard** — HTTP Basic auth on every route; the tool isn't the weak link
- **Config-driven UI** — the dashboard reads live thresholds from the API, so the explainers can never drift from the code
- **Interactive console** — click any metric to filter the log to that attack type and open an explainer panel describing the technique, the exact trigger rule, and the MITRE mapping

---

## Architecture

```
                       ┌──────────────────────┐
   Network traffic ───▶│   Scapy sniffer      │   (capture thread)
                       │   iface = lo0 / en0  │
                       └──────────┬───────────┘
                                  │ per packet: (src_ip, dst_port, flags)
                                  ▼
                       ┌──────────────────────┐
                       │   Allowlist filter   │   trusted IPs dropped here
                       └──────────┬───────────┘
                                  ▼
      ┌───────────────┬───────────────┬───────────────┬──────────────┐
      ▼               ▼               ▼               ▼              │
┌───────────┐  ┌────────────┐  ┌────────────┐  ┌────────────┐        │
│ Port scan │  │ Slow scan  │  │Brute force │  │  Spike     │        │
│ 15 / 10s  │  │ 15 / 90s   │  │ 10 / 30s   │  │ 200 / 5s   │        │
└─────┬─────┘  └─────┬──────┘  └─────┬──────┘  └─────┬──────┘        │
      └──────────────┴───────────────┴───────────────┘               │
                                  │ severity score + MITRE tag        │
                                  ▼                          ┌────────┴────────┐
                       ┌──────────────────────┐              │ Idle eviction   │
                       │   SQLite (alerts)     │              │ sweep (60s)     │
                       └──────────┬───────────┘              └─────────────────┘
                                  │
                       ┌──────────▼───────────┐
                       │   Flask API (auth)   │  /api/alerts /api/stats /api/config
                       └──────────┬───────────┘
                                  │ polled every 3s
                       ┌──────────▼───────────┐
                       │  Dashboard (browser) │  live console + drill-down
                       └──────────────────────┘
```

The capture thread and the Flask server run in one process; **SQLite is the handoff point** between them, which is why each DB call opens its own connection (connections aren't safe to share across threads).

---

## Detection logic

Each detector keeps a per-source **sliding window** (an `O(1)`-pruned deque) and fires a rate-limited alert when the window crosses its threshold.

| Detector | Signal | Trigger rule | MITRE |
|---|---|---|---|
| **Port scan** | one source hits many distinct ports fast | `> 15 distinct ports in 10s` | T1046 |
| **Slow scan** | ports probed gradually to dodge the fast window | `> 15 ports in 90s` | T1046 |
| **Brute force** | repeated *new* connection attempts to a login port | `> 10 SYN packets to 22/21/3389/23 in 30s` | T1110 |
| **Traffic spike** | abnormal packet rate from one source | `> 200 packets in 5s` | T1498 |

A few decisions worth calling out:

- **Brute force counts SYN packets only** (`flags == "S"`) — a SYN with no ACK means a connection is *just opening*, which is what a password-guessing loop generates. Established traffic is ignored.
- **Slow-scan suppression** — if the loud detector already flagged an IP, the slow detector stays quiet for that IP, so the same activity isn't reported twice.
- **Alert cooldown** (30s per type+IP) stops one scan from writing hundreds of duplicate rows.

### Severity

Severity is derived from how far past the threshold an event went — `ratio = observed / threshold`:

`low < 1.5 ≤ medium < 3 ≤ high < 6 ≤ critical`

So "16 ports in 10s" is `low`, but "67 ports in 90s" (4.5×) is `high`. Severity is deliberately **orthogonal** to category: an analyst triages by *how bad* first, then *what kind*.

---

## Tech stack

**Python · Scapy · Flask · SQLite** · vanilla JS + CSS dashboard (no framework)

---

## Getting started

### Prerequisites
- Python 3.9+
- Root/sudo (raw packet capture needs it)
- macOS or Linux (tested on macOS)

### Install

```bash
git clone https://github.com/<you>/sentry-ids.git
cd sentry-ids

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Configure

Edit `config.py`:
- `INTERFACE` — `"lo0"` for local testing, `"en0"` for live Wi-Fi (find yours with `ifconfig`)
- `TRUSTED_IPS` — add your gateway / DNS on a real network
- `DASHBOARD_USER` / `DASHBOARD_PASSWORD` — **change these**

### Run

```bash
sudo venv/bin/python3 app.py
```

Open **http://127.0.0.1:5000** and log in (default `admin` / `sentry`).

> `sudo venv/bin/python3` — not `sudo python3` — so root uses the virtualenv's interpreter.

---

## Testing it

A safe harness (`attack_test.py`) generates each attack against your own machine. Set `INTERFACE = "lo0"`, run the app, then in a second terminal:

```bash
sudo venv/bin/python3 attack_test.py scan       # loud port scan   -> PORT_SCAN
sudo venv/bin/python3 attack_test.py slowscan    # stealth scan     -> SLOW_PORT_SCAN (~40s)
sudo venv/bin/python3 attack_test.py brute       # SSH brute force  -> BRUTE_FORCE
sudo venv/bin/python3 attack_test.py spike       # packet flood     -> TRAFFIC_SPIKE
```

Each alert appears on the dashboard within ~3 seconds, color-coded by category and graded by severity.

---

## Project structure

```
sentry-ids/
├── app.py              # Flask entry point — auth, API, starts sniffer thread
├── sniffer.py          # Scapy capture loop + idle-eviction sweeper
├── detector.py         # the four detectors, severity scoring, MITRE tags
├── database.py         # SQLite storage + schema migration
├── config.py           # all thresholds, allowlist, auth — single source of truth
├── attack_test.py      # safe self-test traffic generator
├── requirements.txt
├── templates/
│   └── index.html      # dashboard markup + polling logic
└── static/
    └── style.css       # SOC-console styling
```

---

## Known limitations & roadmap

This is an honest scope statement — a lightweight behavioral IDS, not a replacement for Suricata or Zeek. Current gaps, and where it would go next:

- **Spoofed source IPs** defeat per-source tracking (a randomized-source SYN flood evades all four detectors). Real defense needs flow/rate analysis at the aggregate level.
- **Capture is pure-Python** — Scapy drops packets past a few thousand pps. Line-rate capture would move to AF_PACKET / libpcap / eBPF, or offload to Zeek.
- **Brute force is a connection-attempt heuristic**, not real failed-login detection. A production version would also parse `auth.log` events and cover app-layer (HTTP form) brute force, which never touches the watched ports.
- **Static thresholds** still generalize poorly across hosts; the next step is per-host baselining and alerting on *deviation* rather than a fixed number.
- **Runs as root** for raw sockets; production would drop privileges after opening the socket via `cap_net_raw`.

**Planned:** WebSocket push (replace 3s polling) · GeoIP enrichment on source IPs · email/Slack alerting · PCAP capture for forensic replay.

---

## License

MIT