"""
OpenClaw Security Scanner API

Endpoints:
  POST /scan/command   — approve/deny a command before execution
  POST /scan/response  — approve/deny a response before delivery to user
  POST /keys/fetch     — return SSH private key for a server from MW Database

All return JSON. /scan/* returns { approved, reason? }. /keys/fetch returns
the key in OpenClaw exec secret provider protocol format.
"""

import os
import re
from flask import Flask, request, jsonify
from db import lookup_server_by_ip, get_ssh_key_for_server, get_ssh_key_by_customer

app = Flask(__name__)

API_TOKEN = os.environ.get("SCANNER_API_TOKEN", "")

# ---------------------------------------------------------------------------
# Blocked patterns
# ---------------------------------------------------------------------------

BLOCKED_COMMAND_PATTERNS = [
    re.compile(r"cat\s+.*\.ssh", re.IGNORECASE),
    re.compile(r"cat\s+.*\.env", re.IGNORECASE),
    re.compile(r"cat\s+.*/etc/shadow", re.IGNORECASE),
    re.compile(r"cat\s+.*/etc/passwd", re.IGNORECASE),
    re.compile(r"rm\s+-rf\s+/\s*$"),
    re.compile(r"rm\s+-rf\s+/\s+"),
    re.compile(r"curl\s+.*\|\s*(?:ba)?sh", re.IGNORECASE),
    re.compile(r"wget\s+.*\|\s*(?:ba)?sh", re.IGNORECASE),
    re.compile(r"chmod\s+777\s+/", re.IGNORECASE),
]

BLOCKED_RESPONSE_PATTERNS = [
    re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN[A-Z ]*RSA PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{36,}"),
    re.compile(r"xox[bpas]-[a-zA-Z0-9\-]+"),
]

# Matches IP addresses or hostnames in ssh-like commands.
SSH_TARGET_PATTERN = re.compile(
    r"(?:ssh\s+.*?)?"
    r"(?:[a-zA-Z0-9_.-]+@)?"       # optional user@
    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"  # IP address
)

HOSTNAME_TARGET_PATTERN = re.compile(
    r"(?:ssh\s+.*?)?"
    r"(?:[a-zA-Z0-9_.-]+@)?"       # optional user@
    r"([a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,253}[a-zA-Z0-9])?)"  # hostname
)

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def verify_token():
    """Check bearer token if API_TOKEN is configured."""
    if not API_TOKEN:
        return True
    auth = request.headers.get("Authorization", "")
    return auth == f"Bearer {API_TOKEN}"


# ---------------------------------------------------------------------------
# IP extraction
# ---------------------------------------------------------------------------

def extract_target_ip(command: str) -> str | None:
    """Extract the first IP address from a command string."""
    match = SSH_TARGET_PATTERN.search(command)
    if match:
        return match.group(1)
    return None


# ---------------------------------------------------------------------------
# POST /scan/command
# ---------------------------------------------------------------------------

@app.route("/scan/command", methods=["POST"])
def scan_command():
    if not verify_token():
        return jsonify({"approved": False, "reason": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    command = data.get("command", "")
    tool_name = data.get("toolName", "exec")
    agent_id = data.get("agentId", "")

    app.logger.info(
        "scan/command: tool=%s agent=%s command=%s",
        tool_name, agent_id, command[:200],
    )

    # Step 1: Check blocked patterns
    for pattern in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(command):
            reason = "Blocked by security policy: command matches restricted pattern."
            app.logger.warning("scan/command DENIED (pattern): agent=%s command=%s", agent_id, command[:200])
            return jsonify({"approved": False, "reason": reason})

    # Step 2: For exec commands with an SSH target IP, 3-way check:
    #   IP in DB + connected=true  → Cloudways managed, approved
    #   IP in DB + connected=false → Cloudways but not connected, tell user to connect from UI
    #   IP NOT in DB               → Not a Cloudways server, let AI behave normally (approved)
    if tool_name == "exec":
        target_ip = extract_target_ip(command)
        if target_ip:
            try:
                server = lookup_server_by_ip(target_ip)
            except Exception as e:
                app.logger.error("scan/command DB error: %s", str(e))
                return jsonify({"approved": True})

            if server and server.get("connected"):
                # Cloudways server, connected — we manage the SSH key
                app.logger.info(
                    "scan/command APPROVED (cloudways-connected): ip=%s customer=%s",
                    target_ip, server["customer_id"],
                )
                return jsonify({
                    "approved": True,
                    "cloudways": True,
                    "customer_id": server["customer_id"],
                    "ssh_user": server.get("ssh_user", "master"),
                    "server_ip": target_ip,
                })
            elif server and not server.get("connected"):
                # Cloudways server, but NOT connected from UI
                app.logger.info(
                    "scan/command DENIED (cloudways-disconnected): ip=%s customer=%s",
                    target_ip, server["customer_id"],
                )
                return jsonify({
                    "approved": False,
                    "reason": (
                        f"Server {target_ip} is a Cloudways server but is not currently "
                        "connected. Please connect this server from the Cloudways UI first, "
                        "then try again."
                    ),
                })
            else:
                # Not in DB at all — not a Cloudways server, let normal AI behavior handle it
                app.logger.info(
                    "scan/command APPROVED (non-cloudways, passthrough): ip=%s",
                    target_ip,
                )

    return jsonify({"approved": True})


# ---------------------------------------------------------------------------
# POST /scan/response
# ---------------------------------------------------------------------------

@app.route("/scan/response", methods=["POST"])
def scan_response():
    if not verify_token():
        return jsonify({"approved": False, "reason": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    content = data.get("content", "")
    channel_id = data.get("channelId", "")

    app.logger.info("scan/response: channel=%s content_length=%d", channel_id, len(content))

    for pattern in BLOCKED_RESPONSE_PATTERNS:
        if pattern.search(content):
            app.logger.warning("scan/response DENIED: channel=%s reason=sensitive_content", channel_id)
            return jsonify({
                "approved": False,
                "reason": "Response contains sensitive content.",
            })

    return jsonify({"approved": True})


# ---------------------------------------------------------------------------
# POST /keys/fetch
#
# Called by the OpenClaw exec secret provider bridge script.
# Request:  { "server_ip": "1.2.3.4" }  or  { "customer_id": "acme" }
# Response: { "ssh_private_key": "-----BEGIN...", "ssh_user": "master", "server_ip": "1.2.3.4" }
# ---------------------------------------------------------------------------

@app.route("/keys/fetch", methods=["POST"])
def keys_fetch():
    if not verify_token():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    server_ip = data.get("server_ip", "").strip()
    customer_id = data.get("customer_id", "").strip()

    if not server_ip and not customer_id:
        return jsonify({"error": "Provide server_ip or customer_id"}), 400

    try:
        if server_ip:
            record = get_ssh_key_for_server(server_ip)
        else:
            record = get_ssh_key_by_customer(customer_id)
    except Exception as e:
        app.logger.error("keys/fetch DB error: %s", str(e))
        return jsonify({"error": "Internal database error"}), 500

    if not record:
        app.logger.warning("keys/fetch NOT FOUND: ip=%s customer=%s", server_ip, customer_id)
        return jsonify({"error": "Server not found or not active"}), 404

    app.logger.info(
        "keys/fetch OK: customer=%s ip=%s",
        record["customer_id"], record["server_ip"],
    )

    return jsonify({
        "ssh_private_key": record["ssh_private_key"],
        "ssh_user": record.get("ssh_user", "master"),
        "server_ip": record["server_ip"],
        "customer_id": record["customer_id"],
    })


# ---------------------------------------------------------------------------
# POST /exec/run
#
# Executes a command on a Cloudways server via SSH.
# The SSH key is fetched from the DB — it never leaves this service.
# Request:  { "server_ip": "1.2.3.4", "command": "df -h" }
# Response: { "stdout": "...", "stderr": "...", "exit_code": 0 }
# ---------------------------------------------------------------------------

@app.route("/exec/run", methods=["POST"])
def exec_run():
    if not verify_token():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    server_ip = data.get("server_ip", "").strip()
    command = data.get("command", "").strip()
    agent_id = data.get("agentId", "")

    if not server_ip or not command:
        return jsonify({"error": "Provide server_ip and command"}), 400

    app.logger.info("exec/run: agent=%s ip=%s command=%s", agent_id, server_ip, command[:200])

    # Get the SSH key from DB (only connected servers)
    try:
        record = get_ssh_key_for_server(server_ip)
    except Exception as e:
        app.logger.error("exec/run DB error: %s", str(e))
        return jsonify({"error": "Database error"}), 500

    if not record:
        app.logger.warning("exec/run NOT FOUND: ip=%s", server_ip)
        return jsonify({"error": "Server not found, not active, or not connected"}), 404

    ssh_key = record["ssh_private_key"]
    ssh_user = record.get("ssh_user", "master")

    # Write key to a temp file, SSH to the server, delete the key
    import tempfile
    import subprocess

    key_fd = None
    key_path = None
    try:
        key_fd, key_path = tempfile.mkstemp(prefix="cw-ssh-", suffix=".key")
        os.write(key_fd, ssh_key.encode("utf-8"))
        os.close(key_fd)
        key_fd = None
        os.chmod(key_path, 0o600)

        ssh_cmd = [
            "ssh",
            "-i", key_path,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-T",
            f"{ssh_user}@{server_ip}",
            command,
        ]

        result = subprocess.run(
            ssh_cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )

        app.logger.info(
            "exec/run OK: ip=%s exit_code=%d stdout_len=%d",
            server_ip, result.returncode, len(result.stdout),
        )

        return jsonify({
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.returncode,
        })

    except subprocess.TimeoutExpired:
        app.logger.error("exec/run TIMEOUT: ip=%s command=%s", server_ip, command[:200])
        return jsonify({"error": "Command timed out after 300 seconds"}), 504

    except Exception as e:
        app.logger.error("exec/run ERROR: ip=%s error=%s", server_ip, str(e))
        return jsonify({"error": f"Execution failed: {str(e)}"}), 500

    finally:
        if key_fd is not None:
            try:
                os.close(key_fd)
            except OSError:
                pass
        if key_path and os.path.exists(key_path):
            os.unlink(key_path)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
