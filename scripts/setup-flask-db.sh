#!/usr/bin/env bash
# Idempotent: MariaDB + openclaw_mw + servers schema + venv + systemd for openclaw-scanner.
# Run as root on Debian/Ubuntu. Safe to re-run (keeps existing .env credentials).

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export DEBIAN_FRONTEND=noninteractive
if ! command -v mariadb >/dev/null 2>&1 && ! command -v mysql >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y mariadb-server python3-venv python3-pip
fi

systemctl enable --now mariadb 2>/dev/null || systemctl enable --now mysql 2>/dev/null || true

if [[ ! -f "$ROOT/.env" ]]; then
  PW="$(openssl rand -hex 24)"
  API="$(openssl rand -hex 32)"
  mysql <<SQL
CREATE DATABASE IF NOT EXISTS openclaw_mw CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
DROP USER IF EXISTS 'openclaw_scanner'@'localhost';
CREATE USER 'openclaw_scanner'@'localhost' IDENTIFIED BY '${PW}';
GRANT ALL PRIVILEGES ON openclaw_mw.* TO 'openclaw_scanner'@'localhost';
FLUSH PRIVILEGES;
SQL
  umask 077
  cat >"$ROOT/.env" <<EOF
MW_DB_HOST=localhost
MW_DB_PORT=3306
MW_DB_USER=openclaw_scanner
MW_DB_PASSWORD=${PW}
MW_DB_NAME=openclaw_mw
SCANNER_API_TOKEN=${API}
EOF
  chmod 600 "$ROOT/.env"
  echo "Created $ROOT/.env (chmod 600). Save a backup of this file."
else
  echo "Using existing $ROOT/.env (not overwriting passwords)."
fi

mysql openclaw_mw <"$ROOT/sql/schema.sql"

if [[ ! -d "$ROOT/.venv" ]]; then
  python3 -m venv "$ROOT/.venv"
fi
"$ROOT/.venv/bin/pip" install -q -r "$ROOT/requirements.txt"

if [[ -f "$ROOT/openclaw-scanner.service" ]]; then
  cp -f "$ROOT/openclaw-scanner.service" /etc/systemd/system/openclaw-scanner.service
  systemctl daemon-reload
  systemctl enable --now openclaw-scanner.service
fi

echo "OK: $(curl -sS http://127.0.0.1:5000/health)"
echo "Check: systemctl status openclaw-scanner"
