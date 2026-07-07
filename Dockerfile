# SENTRY / IDS container
# Live packet capture needs libpcap; raw sockets need CAP_NET_RAW (granted at
# runtime) and, on Linux, host networking to see real traffic.

FROM python:3.12-slim

# System deps for Scapy packet capture
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first so this layer caches across code changes
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App source
COPY . .

# alerts.db lives on a mounted volume so alerts survive container restarts
RUN mkdir -p /app/data

# Container-friendly defaults (override via compose / -e)
ENV DB_PATH=/app/data/alerts.db \
    FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000 \
    IDS_INTERFACE=eth0

EXPOSE 5000

CMD ["python3", "app.py"]