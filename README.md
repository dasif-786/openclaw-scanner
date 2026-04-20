# OpenClaw Security Scanner API

Flask-based scanning service that the OpenClaw `security-scanner` plugin calls to approve or deny agent commands and responses. Also serves SSH private keys from the MW Database for Cloudways-managed servers.

## Endpoints

| Method | Path | Request body | Response |
|--------|------|-------------|----------|
| POST | `/scan/command` | `{ command, toolName, agentId }` | `{ approved: bool, reason?: str }` |
| POST | `/scan/response` | `{ content, channelId }` | `{ approved: bool, reason?: str }` |
| POST | `/keys/fetch` | `{ customer_id }` or `{ server_ip }` | `{ ssh_private_key, ssh_user, server_ip, customer_id }` |
| GET | `/health` | — | `{ status: "ok" }` |

## /scan/command logic

1. Check command against blocked regex patterns (cat .ssh, rm -rf /, etc.)
2. Extract target IP from the command
3. Look up IP in MW Database:
   - **IP found (Cloudways server)** → `approved: true`
   - **IP not found (non-Cloudways)** → `approved: false, reason: "Server not managed by our platform. Set up SSH yourself."`
4. Non-SSH commands (no IP detected) → `approved: true`

## Run locally

```bash
pip install -r requirements.txt

export MW_DB_HOST=localhost
export MW_DB_PORT=3306
export MW_DB_USER=root
export MW_DB_PASSWORD=yourpassword
export MW_DB_NAME=cloudways

python app.py
```

The API starts on `http://localhost:5000`.

## Run with Docker

```bash
docker build -t openclaw-scanner .
docker run -p 5000:5000 \
  -e MW_DB_HOST=your-db-host \
  -e MW_DB_USER=dbuser \
  -e MW_DB_PASSWORD=dbpass \
  -e MW_DB_NAME=cloudways \
  -e SCANNER_API_TOKEN=your-secret-token \
  openclaw-scanner
```

## Bridge script (openclaw-fetch-key.sh)

This script is called by OpenClaw's exec secret provider to fetch SSH keys at runtime.

Install on the OpenClaw server/container:
```bash
cp openclaw-fetch-key.sh /usr/local/bin/openclaw-fetch-key
chmod +x /usr/local/bin/openclaw-fetch-key
```

Required env vars on the OpenClaw machine:
```bash
export SCANNER_API_URL=http://localhost:5000
export SCANNER_API_TOKEN=your-secret-token
```

## Database schema

```sql
CREATE TABLE servers (
  id              INT PRIMARY KEY AUTO_INCREMENT,
  customer_id     VARCHAR(255) NOT NULL,
  server_ip       VARCHAR(45)  NOT NULL,
  server_name     VARCHAR(255),
  ssh_user        VARCHAR(255) DEFAULT 'master',
  ssh_private_key TEXT NOT NULL,
  is_active       TINYINT(1) DEFAULT 1,
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY idx_server_ip (server_ip)
);
```

## Authentication

Set `SCANNER_API_TOKEN` env var to enable bearer token auth. If not set, all requests are accepted (useful for local dev only).
