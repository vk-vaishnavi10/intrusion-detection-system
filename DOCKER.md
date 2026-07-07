# Running SENTRY / IDS in Docker

The app is containerized for portable, reproducible deployment — no local Python, venv, or Scapy setup required. **Full live capture works on a Linux host.**

## Quick start (Linux)

```bash
# 1. Find your host network interface
ip link            # e.g. eth0, ens33, wlan0

# 2. Set it in docker-compose.yml  ->  IDS_INTERFACE: <your-iface>
#    and change DASHBOARD_PASSWORD

# 3. Build and run
docker compose up --build
```

Open **http://localhost:5000** and log in.

Or without compose:

```bash
docker build -t sentry-ids .
docker run --rm \
  --network host \
  --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -e IDS_INTERFACE=eth0 \
  -e DASHBOARD_PASSWORD=change-me \
  -v "$(pwd)/data:/app/data" \
  sentry-ids
```

## Why these flags

Packet capture is privileged and namespace-sensitive, so a container can't do it with defaults:

| Flag | Why it's needed |
|---|---|
| `--network host` | By default a container has its own network namespace and would only see *its own* traffic. Host networking lets the sniffer see the host's real packets. |
| `--cap-add=NET_RAW` | Opening raw sockets (what Scapy needs to sniff) requires this Linux capability. |
| `--cap-add=NET_ADMIN` | Interface-level access. |
| `-v ./data:/app/data` | Persists `alerts.db` on the host so alerts survive restarts. |

This is **least-privilege by design** — two specific capabilities instead of `--privileged`.

## macOS / Windows caveat

Docker Desktop runs Linux inside a hidden VM. "Host networking" there means the *VM's* network, **not your Mac's `en0`/`lo0`** — so live capture of your machine's traffic won't work the way the local run does.

On macOS you have two options:
- **Run locally** (not in Docker) for live-capture testing — see the main README.
- **Run the container on a real Linux host / VM / cloud instance** for full capture.

The dashboard, API, auth, and database all work in Docker on any platform; only the live sniffer is Linux-host-specific.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `IDS_INTERFACE` | `eth0` | Interface to capture on |
| `DASHBOARD_USER` | `admin` | Dashboard login |
| `DASHBOARD_PASSWORD` | `sentry` | Dashboard password — **change it** |
| `IDS_TRUSTED_IPS` | *(empty)* | Comma-separated allowlist, e.g. `192.168.1.1,8.8.8.8` |
| `DB_PATH` | `/app/data/alerts.db` | SQLite location |
| `FLASK_HOST` | `0.0.0.0` | Bind address |
| `FLASK_PORT` | `5000` | Dashboard port |

## Testing inside the container

```bash
# exec into the running container and fire the harness
docker exec -it sentry-ids python3 attack_test.py scan
docker exec -it sentry-ids python3 attack_test.py brute
docker exec -it sentry-ids python3 attack_test.py spike
```

(Set `IDS_INTERFACE=lo` when testing with the harness so the crafted loopback packets are captured.)