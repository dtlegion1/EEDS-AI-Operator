# EEDS Operator Gateway

Version 1 of the control plane for **Eglise Evangelique Des Sanctifies (EEDS)**.

An AI assistant (Grok Bot in Slack) acts as the church IT/media operator. It talks only to this gateway. The gateway is the only component that holds credentials for Proxmox, Docker, OBS, MeshCentral, and AdGuard Home, and it enforces an allowlist plus risk tiers before anything runs.

The service is meant to run as a Docker container on the LXC `eeds-docker` (LAN `192.168.1.148`, Tailscale `100.81.213.66`). It listens on **port 8710** by default. Keep it on the LAN and tailnet only. Do not port-forward it to the public internet.

## What v1 provides

- MCP server (Streamable HTTP) at `/mcp` and a matching REST API under `/api/v1`
- Bearer-token auth on MCP, REST, and audit data
- Risk tiers: `read` and `safe` run immediately; `destructive` returns a pending approval ID
- Approve / deny REST endpoints, optional Slack notification with Approve/Deny links
- Append-only JSONL audit log and a read-only web page at `/audit`
- Optional connectors: Proxmox VE, Docker (via socket proxy), OBS websocket v5, MeshCentral (read-only), AdGuard Home, HTTP health checks
- Plugin stubs for X32, Home Assistant, and Uptime Kuma

Approve and deny are **not** MCP tools. The AI can request a destructive action and later read the approval status. A human (or a dedicated approval token) must approve it.

## Requirements

- Docker and Docker Compose on `eeds-docker`
- Python 3.12 if you run tests outside the container
- Free/open-source dependencies only (FastAPI, official MCP Python SDK, httpx, websockets)

## Generate secrets

Never hardcode tokens. Create a `.env` from the example and generate random values:

```bash
cp .env.example .env
python3 -c "import secrets; print('GATEWAY_BEARER_TOKEN=' + secrets.token_urlsafe(32))"
python3 -c "import secrets; print('GATEWAY_APPROVAL_TOKEN=' + secrets.token_urlsafe(32))"
```

Put those two lines in `.env`. Give Grok Bot only `GATEWAY_BEARER_TOKEN`. Keep `GATEWAY_APPROVAL_TOKEN` with staff who can approve destructive actions.

Fill connector secrets only for connectors you enable.

## Configure

```bash
cp config.example.yaml config.yaml
```

Edit `config.yaml`:

1. Leave unused connectors `enabled: false`.
2. Set `server.public_hosts` to the names and IPs clients will use (`192.168.1.148`, `100.81.213.66`, `eeds-docker`).
3. Set `server.port` if 8710 is taken. Host publish port is `GATEWAY_PORT` in `.env`.
4. For Proxmox TLS, set either `tls.ca_cert`, `tls.fingerprint_sha256`, or `tls.insecure: true` for the lab self-signed cert.

Default `docker compose` config in the image has every connector disabled. Mount your `config.yaml` as shown in `docker-compose.yml`.

## Deployment steps (eeds-docker)

These are the exact steps for the LXC.

1. SSH to the LXC (`192.168.1.148` or `100.81.213.66`).
2. Clone this repository and check out the v1 branch (or `main` after merge).
3. Create secrets and config:

```bash
cd /opt
git clone https://github.com/dtlegion1/EEDS-AI-Operator.git
cd EEDS-AI-Operator
cp .env.example .env
cp config.example.yaml config.yaml
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

4. Edit `.env` and set `GATEWAY_BEARER_TOKEN` and `GATEWAY_APPROVAL_TOKEN`. Leave connector secrets empty until those connectors are enabled.
5. Edit `config.yaml`. Keep connectors disabled until credentials exist. Confirm `server.port` is `8710` (or another unused port; 8086, 8095, 8444, 8447, and AdGuard ports are already in use).
6. Build and start with every connector disabled:

```bash
docker compose up -d --build
```

7. Check health on the LAN:

```bash
curl -sS http://127.0.0.1:8710/health
curl -sS -H "Authorization: Bearer $GATEWAY_BEARER_TOKEN" http://127.0.0.1:8710/api/v1/tools
```

8. Open the audit page at `http://192.168.1.148:8710/audit` (or the Tailscale IP) and paste the bearer token.
9. Point the MCP client at `http://192.168.1.148:8710/mcp` with header `Authorization: Bearer <GATEWAY_BEARER_TOKEN>`.
10. When Docker inspection is needed:

```bash
docker compose --profile docker up -d
```

Then set `connectors.docker.enabled: true` in `config.yaml` and restart the gateway. The socket proxy stays on the internal compose network and is not published.

11. Enable other connectors one at a time after their credentials are in `.env`.

The container is limited to 512 MB RAM. Audit data lives in the `gateway-data` volume.

## Proxmox restricted role and token

On the Proxmox host (`192.168.1.254`), create a dedicated user, a custom role with no delete rights, and a privilege-separated API token.

```bash
pveum role add EEDSGateway --privs "VM.Audit,VM.PowerMgmt,VM.Snapshot,Datastore.Audit,Sys.Audit"
pveum user add eeds-operator@pve --comment "EEDS Operator Gateway"
pveum acl modify / --users eeds-operator@pve --roles EEDSGateway
pveum user token add eeds-operator@pve gateway --privsep 1 --comment "EEDS gateway token"
pveum acl modify / --tokens 'eeds-operator@pve!gateway' --roles EEDSGateway
```

`pveum user token add` prints the token secret once. Store:

- `PROXMOX_TOKEN_ID=eeds-operator@pve!gateway`
- `PROXMOX_TOKEN_SECRET=<printed secret>`

This role can audit nodes, guests, storage, and backup jobs, start/stop/reboot guests, and create snapshots. It cannot delete guests, snapshots, or storage, and it cannot change VM configuration.

To pin the Proxmox certificate fingerprint:

```bash
echo | openssl s_client -connect 192.168.1.254:8006 -servername 192.168.1.254 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

Put the hex digest (colons optional) in `connectors.proxmox.tls.fingerprint_sha256`. Fingerprint pinning trusts the presented Proxmox leaf certificate, including the usual `CA:FALSE` node cert. For a quick lab setup you can set `tls.insecure: true` instead.

## Connector notes

### Docker

The gateway never mounts `/var/run/docker.sock`. It talks to `lscr.io/linuxserver/socket-proxy` (Tecnativa-compatible) with container list, logs, and restart only. Restart is further limited to names in `connectors.docker.restart_allowlist`.

### OBS

OBS websocket v5 at `192.168.1.15:4455`. Password comes from `OBS_WEBSOCKET_PASSWORD`. Stopping a live stream or recording is destructive and needs approval. Stopping an already idle output is treated as safe.

### MeshCentral

Read-only device list. Create a dedicated MeshCentral user that can see devices and cannot remote-control, run commands, or change settings. URL defaults to `ws://meshcentral:8086`.

### AdGuard Home

Uses HTTP basic auth against `/control/status`, `/control/stats`, `/control/querylog`, and `/control/protection`. Toggling protection is safe and reversible.

### HTTP health

Checks a configured list of URLs, for example Live Listen (`http://192.168.1.148:8095`) and the OBS controller (`http://192.168.1.15:8090`).

### Future plugins

See [docs/plugins.md](docs/plugins.md) for X32 (OSC), Home Assistant, and Uptime Kuma.

## API

| Path | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | none | Liveness |
| `POST /mcp` | bearer | MCP Streamable HTTP |
| `GET /api/v1/tools` | bearer | List allowlisted tools |
| `POST /api/v1/tools/{name}` | bearer | Call a tool with a JSON object body |
| `GET /api/v1/approvals` | bearer | List pending approvals |
| `GET /api/v1/approvals/{id}` | bearer | Approval status |
| `POST /api/v1/approvals/{id}/approve` | approval token | Execute a pending destructive action |
| `POST /api/v1/approvals/{id}/deny` | approval token | Deny a pending action |
| `GET /api/v1/audit` | bearer | Recent audit events (redacted) |
| `GET /audit` | page is public; data needs bearer | Read-only audit UI |

Optional Slack: set `slack.enabled: true` and either `SLACK_WEBHOOK_URL` or `SLACK_BOT_TOKEN` plus `SLACK_CHANNEL_ID`. The message includes Approve/Deny links to the gateway on the LAN/tailnet. If Slack is not configured, use the approve/deny endpoints.

Approvals expire after `security.approval_ttl_seconds` (default 15 minutes). A process restart clears in-memory pending approvals; the audit log remains.

## Risk tiers

| Tier | Examples | Behaviour |
| --- | --- | --- |
| `read` | node status, list scenes, query log summary | Runs immediately |
| `safe` | switch OBS scene, start stream, restart allowlisted container, create snapshot, toggle AdGuard protection, start VM | Runs immediately |
| `destructive` | VM/CT shutdown or reboot, stop live stream/record, mock destroy | Returns `approval_id`; runs only after approve |

## Tests

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Tests mock connectors. They cover risk tiers, approval expiry, deny/approve, redaction, REST auth, and an MCP client listing tools and calling `mock_status`.

## Security notes

- Secrets are redacted from responses, audit records, and logs.
- Requests are rate-limited and time-limited.
- Tool arguments are validated; unknown tools are rejected.
- The gateway should stay unreachable from the public internet.
- Rotate `GATEWAY_BEARER_TOKEN` if the Slack bot token store is exposed.

## License

MIT. See [LICENSE](LICENSE).
