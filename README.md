# GRUMP — Game Routing Unified Mapping Proxy

**GRUMP** is a dynamic TCP/UDP port forwarder designed for game server networks. It is designed to allow safe exposure of private game servers to the public internet by relaying traffic to available internal hosts based on port activity. 

---

## Features

- Dynamic routing of incoming TCP/UDP traffic to multiple hosts within a subnet
- Redis-based port scan caching and client rate limiting
- CIDR-based IP filtering and disallowed host control
- JSON-based logging for easy log ingestion and threat detection
- CrowdSec integration: log parsing configs and an optional built-in stream bouncer
- Systemd-compatible for clean daemon operation

---

## Installation

1. **Build the binary:**

   ```bash
   go build -o grump ./src
   sudo mv grump /opt/grump/grump
   ```

2. **Create system user:**

   ```bash
   sudo useradd -r -s /usr/sbin/nologin grump
   sudo mkdir -p /opt/grump
   sudo chown -R grump:grump /opt/grump
   ```

3. **Add configuration:**
   Create `/opt/grump/config.json` with contents like:

   ```json
   {
     "target_cidr": "10.0.200.0/24",
     "redis_host": "localhost",
     "redis_port": 6379,
     "redis_ttl": 60,
     "redis_prefix": "grump",
     "listen_address": "10.0.100.10",
     "max_scans_per_ip": 10,
     "max_scans_per_ip_timeout": 60,
     "disallowed_hosts": ["10.0.200.1"],
     "port_ranges": [{ "start": 25565, "end": 25570 }],
     "timeouts": {
       "25565": 1500
     },
     "crowdsec_enabled": false,
     "crowdsec_api_url": "http://localhost:8080/",
     "crowdsec_api_key": "<bouncer api key>",
     "crowdsec_ticker_interval": "10s"
   }
   ```
---

## Docker

Images are published to GHCR on every merge to `main` (`:latest`, `:sha-<short>`) and on GitHub releases (`:<version>`).

```bash
docker run -d --name grump \
  --network host \
  -v /opt/grump/config.json:/opt/grump/config.json:ro \
  ghcr.io/paw-node/pawnode-grump:latest
```

### Docker Compose

A [`docker-compose.yml`](docker-compose.yml) is included that runs GRUMP alongside Redis and a CrowdSec agent pre-wired with the configs from `crowdsec/`:

```bash
docker compose up -d

# Register grump's built-in bouncer with the agent, then set the key in config.json
docker exec crowdsec cscli bouncers add grump
```

---

## Systemd Integration

1. **Create service file** at `/etc/systemd/system/grump.service`:

2. **Enable & start:**
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable grump
   sudo systemctl start grump
   ```

---

## UDP

GRUMP finds the backend of a port by connecting to it over TCP, for UDP traffic as well. A server that only listens on UDP is not found.

The backend sees every client on a source port of its own, which is how replies find their way back. A client that sends nothing for two minutes loses it.

The sender of a UDP packet can be forged, so `max_scans_per_ip` does not apply to UDP. Every port has these limits instead:

- One backend lookup at a time, and none while the backend answers. At most 8 lookups on all ports can scan the whole target range at once.
- 400 new clients a second, and as many again that were refused before and try again.
- 8192 clients at a time. When there are more, those that have been silent the longest have to go first. A client that sends 8 packets a second or more is safe.

Hosts with several addresses need some care, or replies get lost:

- Set `listen_address` to the address of the GRUMP host that player traffic arrives on. With `0.0.0.0`, replies may leave from another one.
- If a game node has several addresses in the target range, add all except the one its servers answer from to `disallowed_hosts`.

Your router should drop packets from the internet that claim to come from your own networks. GRUMP cannot tell them from real ones.

---

## Logging & Monitoring

GRUMP logs all activity as structured JSON to stdout (journal):

```bash
journalctl -u grump -f
```

Example log entries (CrowdSec-compatible):

```json
{"event_type":"connection","proto":"UDP","result":"RELAY","src_ip":"1.2.3.4","src_port":34567,"dst_ip":"10.0.55.2","dst_port":25565,"timestamp":"2025-04-23T17:52:31Z"}
{"event_type":"connection","proto":"TCP","result":"RATE_LIMIT","src_ip":"8.8.8.8","src_port":0,"dst_ip":"-","dst_port":25565,"timestamp":"2025-04-23T17:52:10Z"}
```

A UDP client is logged once, when GRUMP starts to relay it, and then only when a packet is dropped. There are at most 100 lines a second of either kind. `RATE_LIMIT` means that one of the [limits for UDP](#udp) was reached. `LOOP` marks packets from hosts in the target range, except those in `disallowed_hosts`. They are dropped because with a forged sender, they could make two servers answer each other without end. Game nodes can therefore not be UDP clients of GRUMP themselves.

---

## CrowdSec Integration

### Log ingestion

Ready-made CrowdSec configs live in [`crowdsec/`](crowdsec/):

- `acquis.yaml` — acquisition config for journald or Docker log sources
- `parsers/s01-parse/grump-logs.yaml` — parses GRUMP's JSON logs into CrowdSec events
- `scenarios/grump-portscan.yaml` — bans IPs that try several ports with nothing behind them. Only counts TCP, as anyone can forge the sender of a UDP packet

Copy them into the matching directories under `/etc/crowdsec/` and reload CrowdSec. They are not part of GRUMP's Docker image, so a new image does not update them. With the `docker-compose.yml` of this repository, they are mounted into the container, and CrowdSec only sees new versions after `docker compose restart crowdsec`.

### Built-in bouncer

GRUMP can also act as its own CrowdSec bouncer. When enabled, it streams ban
decisions from the Local API and drops TCP connections / UDP packets from
banned IPs before any forwarding occurs (logged with `"result":"BANNED"`).

1. Register a bouncer API key:

   ```bash
   sudo cscli bouncers add grump
   ```

2. Set the `crowdsec_*` keys in `config.json`:

   ```json
   "crowdsec_enabled": true,
   "crowdsec_api_url": "http://localhost:8080/",
   "crowdsec_api_key": "<key from cscli>",
   "crowdsec_ticker_interval": "10s"
   ```
