# OpenClaw Security Scanner API

Flask-based scanning service that the OpenClaw `security-scanner` plugin calls to approve or deny agent commands and responses, classify servers (`/lookup`), and run managed remote commands (`/exec/run` with DB password auth).

## Endpoints

| Method | Path | Request body | Response |
|--------|------|-------------|----------|
| POST | `/scan/command` | `{ command, toolName, agentId }` | `{ approved: bool, reason?: str }` |
| POST | `/lookup` | `{ server_ip, agentId? }` | `{ case, case_label, message, ... }` — DB classification without SSH |
| POST | `/scan/response` | `{ content, channelId }` | `{ approved: bool, reason?: str }` |
| POST | `/exec/run` | `{ server_ip, command, agentId? }` | `{ stdout, stderr, exit_code }` — Paramiko: DB `ssh_user` + `ssh_password` (`SSH_PASSWORD_EXEC_ENABLED=1`) |
| GET | `/health` | — | `{ status, ssh_password_exec_enabled }` |

## /scan/command logic

1. Check command against blocked regex patterns (cat .ssh, rm -rf /, etc.).
2. Extract target IPv4 from the command (SSH-style).
3. Look up IP in the `servers` table (see `sql/schema.sql`):
   - **IP in DB, `connected = 1`** → `approved: true`, plus `cloudways`, `customer_id`, `ssh_user`, `server_ip` (Case A).
   - **IP in DB, `connected = 0`** → `approved: false` with reason to connect from Cloudways UI first (Case B).
   - **IP not in DB** → `approved: true` (passthrough; not a managed Cloudways host) (Case C).
4. No IP in command → `approved: true` (Case D / local).

See `extensions/security-scanner/ARCHITECTURE.md` in the OpenClaw repo for the full diagram.

### DB `ssh_user` + `ssh_password` for `/exec/run`

1. Apply the migration if the column is missing: `mysql … < sql/migration_add_ssh_password.sql`
2. For a server row, set `ssh_user`, `ssh_password` (stored only in MariaDB); set `connected = 1`. (`ssh_private_key` in schema can be a placeholder; `/exec/run` does not use PEM keys.)
3. Set `SSH_PASSWORD_EXEC_ENABLED=1` in the scanner environment and restart the service.
4. `POST /exec/run` uses Paramiko with DB credentials. Passwords are never logged.

## Run on this host (MariaDB + systemd)

**Automated (first install or re-apply schema):** from the `openclaw-scanner` directory (e.g. `cd ~/openclaw-scanner`), as root:

```bash
sudo bash scripts/setup-flask-db.sh
```

Creates `openclaw_mw`, user `openclaw_scanner`, `.env` with random secrets if missing, applies `sql/schema.sql`, venv, and enables `openclaw-scanner.service`.

**Manual steps (equivalent):**

1. **Database:** `sql/schema.sql` defines the `servers` table. Create a DB user and apply the schema (example: database `openclaw_mw`).
2. **Secrets:** copy `.env.example` to `.env`, set `MW_DB_*` and optionally `SCANNER_API_TOKEN`, `chmod 600 .env`.
3. **Python:** `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`
4. **Service:** install `openclaw-scanner.service` into `/etc/systemd/system/`, then `systemctl enable --now openclaw-scanner`.

The API listens on `http://0.0.0.0:5000` (`app.py`).

### Existing database: add `ssh_password` column

If you created the DB before `ssh_password` existed:

```bash
mysql -u … -p openclaw_mw < sql/migration_add_ssh_password.sql
```

### Adding server IPs (MariaDB)

Example row (set `ssh_password` for `/exec/run`; `ssh_private_key` can be a placeholder if you only use password exec):

```sql
INSERT INTO servers (
  customer_id, server_ip, server_name, ssh_user, ssh_private_key, ssh_password, connected, is_active
)
VALUES (
  'customer-1',
  '203.0.113.10',
  'my-server',
  'master',
  'placeholder-not-used-by-exec-run',
  'your-secure-db-stored-password',
  0,
  1
);
```

- `connected = 0`: Case B until the user connects from Cloudways UI (then flip to `1` when appropriate).
- `connected = 1`: Case A; `/exec/run` SSHs from this machine with DB `ssh_user` + `ssh_password` when `SSH_PASSWORD_EXEC_ENABLED=1`.

## Run locally (manual env)

```bash
pip install -r requirements.txt

export MW_DB_HOST=localhost
export MW_DB_PORT=3306
export MW_DB_USER=openclaw_scanner
export MW_DB_PASSWORD=yourpassword
export MW_DB_NAME=openclaw_mw
export SCANNER_API_TOKEN=your-secret   # optional; if unset, auth is disabled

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

## Database schema

Canonical SQL is in `sql/schema.sql` (includes `connected` and `is_active`). Summary:

```sql
CREATE TABLE servers (
  id              INT PRIMARY KEY AUTO_INCREMENT,
  customer_id     VARCHAR(255) NOT NULL,
  server_ip       VARCHAR(45)  NOT NULL,
  server_name     VARCHAR(255),
  ssh_user        VARCHAR(255) DEFAULT 'master',
  ssh_private_key TEXT NOT NULL,
  connected       TINYINT(1) DEFAULT 0,
  is_active       TINYINT(1) DEFAULT 1,
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY idx_server_ip (server_ip)
);
```

## Authentication

Set `SCANNER_API_TOKEN` env var to enable bearer token auth. If not set, all requests are accepted (useful for local dev only).
