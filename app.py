"""
OpenClaw Security Scanner API

Endpoints:
  POST /scan/command   — approve/deny a command before execution
  POST /scan/response  — approve/deny a response before delivery to user
  POST /lookup         — classify an IPv4 against the MW DB (cases A/B/C/inactive) without SSH
  POST /exec/run       — remote command via Paramiko using DB ssh_user + ssh_password (SSH_PASSWORD_EXEC_ENABLED)
  GET  /health         — liveness

All return JSON. /scan/* returns { approved, reason? }.
"""

import logging
import os
import re
import shlex
import sys
import uuid
from flask import Flask, g, request, jsonify
from db import (
    get_ssh_key_for_server,
    lookup_server_by_ip,
    lookup_server_by_ip_any_status,
)
from ssh_password_exec import SSHPasswordExecError, run_ssh_command_with_password

app = Flask(__name__)

# Ensure INFO lines (scanner_trace, scan/command, exec/run) show up in stderr/journald.
# Werkzeug alone is not enough; without this, only access-log lines may appear.
if not logging.getLogger().handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
        force=True,
    )
else:
    logging.getLogger().setLevel(logging.INFO)
app.logger.setLevel(logging.INFO)


def _trace_log(phase: str, **fields: object) -> None:
    """
    Greppable audit line for correlating HTTP calls with OpenClaw hooks.

    Example: scanner_trace id=a1b2c3d4e5f67012 endpoint=/scan/command phase=scan_command_end approved=true agent=main session_key=agent:dev:main
    """
    rid = getattr(g, "scanner_request_id", None) or "no-req"
    ep = getattr(request, "path", None) or "?"
    parts: list[str] = [
        "scanner_trace",
        f"id={rid}",
        f"endpoint={ep}",
        f"phase={phase}",
    ]
    for key, val in fields.items():
        if val is None or val == "":
            continue
        s = str(val).replace("\n", " ").strip()
        if len(s) > 300:
            s = s[:297] + "..."
        parts.append(f"{key}={s}")
    app.logger.info(" ".join(parts))


@app.before_request
def _scanner_trace_assign_id() -> None:
    g.scanner_request_id = (request.headers.get("X-Scanner-Request-Id") or uuid.uuid4().hex[:16])


@app.after_request
def _scanner_trace_response_header(response):
    rid = getattr(g, "scanner_request_id", None)
    if rid:
        response.headers["X-Scanner-Request-Id"] = str(rid)
    return response

API_TOKEN = os.environ.get("SCANNER_API_TOKEN", "")
SSH_PASSWORD_EXEC_ENABLED = os.environ.get("SSH_PASSWORD_EXEC_ENABLED", "0").strip().lower() in (
    "1",
    "true",
    "yes",
)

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

# Strict dotted-quad IPv4 for /lookup (must match plugin + DB classification).
IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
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


# Standard PATH for non-interactive SSH exec (login profiles are often skipped; `systemctl`
# lives under /usr/bin on Debian/Ubuntu/Cloudways).
_REMOTE_EXEC_PATH = (
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


def _strip_one_layer_outer_quotes(s: str) -> str:
    """
    If the string is wrapped in a matching pair of ' or ", strip them once.
    Otherwise e.g. PATH=...; 'df -h' makes the shell look for a single binary named "df -h"
    (error: /bin/sh: 1: df -h: not found).
    """
    s = s.strip()
    if len(s) >= 2 and s[0] in ("'", '"') and s[0] == s[-1]:
        return s[1:-1].strip()
    return s


def remote_command_for_ssh(command: str) -> str:
    """
    Run the user command under a POSIX shell on the remote host with a predictable PATH.

    Paramiko `exec_command` sends one string to sshd `exec`; without a shell, multi-word
    commands break (server looks for a single binary named `systemctl status nginx...`).
    We wrap with `sh -c` and export PATH so `systemctl`, `service`, etc. resolve even when
    login shells are not invoked (avoids `bash -lc` + empty/minimal PATH on some hosts).
    """
    inner = _strip_one_layer_outer_quotes(command)
    if not inner:
        return f"/bin/sh -c {shlex.quote('true')}"
    script = f"{_REMOTE_EXEC_PATH}; {inner}"
    return f"/bin/sh -c {shlex.quote(script)}"


# ---------------------------------------------------------------------------
# POST /scan/command
# ---------------------------------------------------------------------------

@app.route("/scan/command", methods=["POST"])
def scan_command():
    if not verify_token():
        _trace_log(
            "scan_command_end",
            approved="false",
            reason="unauthorized",
            hook_role="before_tool_execution",
        )
        return jsonify({"approved": False, "reason": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    command = data.get("command", "")
    tool_name = data.get("toolName", "exec")
    agent_id = data.get("agentId", "")
    session_key = (data.get("sessionKey") or data.get("session_key") or "").strip()

    _trace_log(
        "scan_command_begin",
        hook_role="before_tool_execution",
        agent=agent_id,
        session_key=session_key,
        tool=tool_name,
        command_preview=(command[:200] if command else ""),
    )
    app.logger.info(
        "scan/command: tool=%s agent=%s command=%s",
        tool_name, agent_id, command[:200],
    )

    # Step 1: Check blocked patterns
    for pattern in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(command):
            reason = "Blocked by security policy: command matches restricted pattern."
            app.logger.warning("scan/command DENIED (pattern): agent=%s command=%s", agent_id, command[:200])
            _trace_log(
                "scan_command_end",
                approved="false",
                reason="blocked_pattern",
                hook_role="before_tool_execution",
                agent=agent_id,
                session_key=session_key,
            )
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
                _trace_log(
                    "scan_command_end",
                    approved="true",
                    reason="db_error_fallback_approve",
                    hook_role="before_tool_execution",
                    agent=agent_id,
                    session_key=session_key,
                )
                return jsonify({"approved": True})

            if server and server.get("connected"):
                # Cloudways server, connected — we manage the SSH key
                app.logger.info(
                    "scan/command APPROVED (cloudways-connected): ip=%s customer=%s",
                    target_ip, server["customer_id"],
                )
                _trace_log(
                    "scan_command_end",
                    approved="true",
                    cloudways="true",
                    server_ip=target_ip,
                    hook_role="before_tool_execution",
                    agent=agent_id,
                    session_key=session_key,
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
                _trace_log(
                    "scan_command_end",
                    approved="false",
                    reason="cloudways_disconnected",
                    server_ip=target_ip,
                    hook_role="before_tool_execution",
                    agent=agent_id,
                    session_key=session_key,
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

    _trace_log(
        "scan_command_end",
        approved="true",
        hook_role="before_tool_execution",
        agent=agent_id,
        session_key=session_key,
    )
    return jsonify({"approved": True})


# ---------------------------------------------------------------------------
# POST /scan/response
# ---------------------------------------------------------------------------

@app.route("/scan/response", methods=["POST"])
def scan_response():
    if not verify_token():
        _trace_log(
            "scan_response_end",
            approved="false",
            reason="unauthorized",
            hook_role="before_outbound_delivery",
        )
        return jsonify({"approved": False, "reason": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    content = data.get("content", "")
    channel_id = data.get("channelId", "")
    conversation_id = (data.get("conversationId") or data.get("conversation_id") or "").strip()
    session_key = (data.get("sessionKey") or data.get("session_key") or "").strip()
    to_addr = (data.get("to") or "").strip()

    _trace_log(
        "scan_response_begin",
        hook_role="before_outbound_delivery",
        channel=channel_id,
        conversation_id=conversation_id,
        session_key=session_key,
        to=to_addr,
        content_length=len(content),
    )
    app.logger.info("scan/response: channel=%s content_length=%d", channel_id, len(content))

    for pattern in BLOCKED_RESPONSE_PATTERNS:
        if pattern.search(content):
            app.logger.warning("scan/response DENIED: channel=%s reason=sensitive_content", channel_id)
            _trace_log(
                "scan_response_end",
                approved="false",
                reason="sensitive_content",
                hook_role="before_outbound_delivery",
                channel=channel_id,
                session_key=session_key,
            )
            return jsonify({
                "approved": False,
                "reason": "Response contains sensitive content.",
            })

    _trace_log(
        "scan_response_end",
        approved="true",
        hook_role="before_outbound_delivery",
        channel=channel_id,
        session_key=session_key,
    )
    return jsonify({"approved": True})


# ---------------------------------------------------------------------------
# POST /lookup
#
# Classify an IPv4 against the MW database without running SSH or exec.
# Used by the OpenClaw plugin tool `cloudways_server_lookup` for chat Q&A.
# Request:  { "server_ip": "1.2.3.4", "agentId": "..." optional }
# Response: { case, case_label, in_database, cloudways_managed, connected, ... }
# ---------------------------------------------------------------------------

@app.route("/lookup", methods=["POST"])
def lookup_server_endpoint():
    if not verify_token():
        _trace_log("lookup_end", ok="false", reason="unauthorized", hook_role="lookup_tool")
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    server_ip = data.get("server_ip", "").strip()
    agent_id = data.get("agentId", "")

    if not server_ip:
        _trace_log("lookup_end", ok="false", reason="missing_server_ip", hook_role="lookup_tool")
        return jsonify({"error": "Provide server_ip"}), 400
    if not IPV4_PATTERN.match(server_ip):
        _trace_log("lookup_end", ok="false", reason="invalid_ipv4", hook_role="lookup_tool")
        return jsonify({"error": "server_ip must be a dotted IPv4 address"}), 400

    _trace_log(
        "lookup_begin",
        hook_role="lookup_tool",
        server_ip=server_ip,
        agent=agent_id,
    )

    try:
        row = lookup_server_by_ip_any_status(server_ip)
    except Exception as e:
        app.logger.error("lookup DB error: %s", str(e))
        _trace_log("lookup_end", ok="false", reason="database_error", hook_role="lookup_tool", server_ip=server_ip)
        return jsonify({"error": "Database error"}), 500

    if not row:
        app.logger.info("lookup case=C ip=%s agent=%s", server_ip, agent_id)
        _trace_log("lookup_end", ok="true", case="C", hook_role="lookup_tool", server_ip=server_ip, agent=agent_id)
        return jsonify({
            "case": "C",
            "case_label": "non_cloudways",
            "in_database": False,
            "cloudways_managed": False,
            "connected": None,
            "is_active": None,
            "customer_id": None,
            "ssh_user": None,
            "server_ip": server_ip,
            "message": (
                "This IPv4 is not registered as a managed Cloudways server in the addon database."
            ),
        })

    is_active = bool(row.get("is_active"))
    connected = bool(row.get("connected"))

    if not is_active:
        app.logger.info("lookup case=inactive ip=%s agent=%s", server_ip, agent_id)
        _trace_log(
            "lookup_end",
            ok="true",
            case="inactive",
            hook_role="lookup_tool",
            server_ip=server_ip,
            agent=agent_id,
        )
        return jsonify({
            "case": "inactive",
            "case_label": "cloudways_inactive",
            "in_database": True,
            "cloudways_managed": True,
            "connected": None,
            "is_active": False,
            "customer_id": row["customer_id"],
            "ssh_user": row.get("ssh_user", "master"),
            "server_ip": row["server_ip"],
            "message": (
                "Server record exists but is inactive (is_active=0). "
                "It is not eligible for managed execution until reactivated."
            ),
        })

    if connected:
        app.logger.info("lookup case=A ip=%s customer=%s agent=%s", server_ip, row["customer_id"], agent_id)
        _trace_log(
            "lookup_end",
            ok="true",
            case="A",
            hook_role="lookup_tool",
            server_ip=server_ip,
            agent=agent_id,
        )
        return jsonify({
            "case": "A",
            "case_label": "cloudways_connected",
            "in_database": True,
            "cloudways_managed": True,
            "connected": True,
            "is_active": True,
            "customer_id": row["customer_id"],
            "ssh_user": row.get("ssh_user", "master"),
            "server_ip": row["server_ip"],
            "message": (
                "Cloudways managed server: connected in the addon. "
                "Remote commands go through the scanner API (exec + /exec/run); OpenClaw does not SSH directly."
            ),
        })

    app.logger.info("lookup case=B ip=%s customer=%s agent=%s", server_ip, row["customer_id"], agent_id)
    _trace_log(
        "lookup_end",
        ok="true",
        case="B",
        hook_role="lookup_tool",
        server_ip=server_ip,
        agent=agent_id,
    )
    return jsonify({
        "case": "B",
        "case_label": "cloudways_disconnected",
        "in_database": True,
        "cloudways_managed": True,
        "connected": False,
        "is_active": True,
        "customer_id": row["customer_id"],
        "ssh_user": row.get("ssh_user", "master"),
        "server_ip": row["server_ip"],
        "message": (
            "Cloudways managed server exists but is not connected in the addon UI. "
            "Ask the user to connect it from the Cloudways dashboard first."
        ),
    })


# ---------------------------------------------------------------------------
# POST /exec/run
#
# Executes a command on a Cloudways server via SSH from this host.
# Auth: servers.ssh_user + servers.ssh_password (Paramiko) only; PEM/key files are not used.
# Requires SSH_PASSWORD_EXEC_ENABLED=1. Passwords are never logged.
# Request:  { "server_ip": "1.2.3.4", "command": "df -h" }
# Response: { "stdout": "...", "stderr": "...", "exit_code": 0 }
# ---------------------------------------------------------------------------

@app.route("/exec/run", methods=["POST"])
def exec_run():
    if not verify_token():
        _trace_log("exec_run_end", ok="false", reason="unauthorized", hook_role="remote_exec")
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    server_ip = data.get("server_ip", "").strip()
    command = data.get("command", "").strip()
    agent_id = data.get("agentId", "")
    session_key = (data.get("sessionKey") or data.get("session_key") or "").strip()

    if not server_ip or not command:
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="missing_server_or_command",
            hook_role="remote_exec",
            agent=agent_id,
        )
        return jsonify({"error": "Provide server_ip and command"}), 400

    remote_cmd = remote_command_for_ssh(command)

    _trace_log(
        "exec_run_begin",
        hook_role="remote_exec",
        agent=agent_id,
        session_key=session_key,
        server_ip=server_ip,
        command_preview=command[:200],
    )
    app.logger.info("exec/run: agent=%s ip=%s command=%s", agent_id, server_ip, command[:200])

    # Server row from DB (connected active servers only)
    try:
        record = get_ssh_key_for_server(server_ip)
    except Exception as e:
        app.logger.error("exec/run DB error: %s", str(e))
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="database_error",
            hook_role="remote_exec",
            server_ip=server_ip,
            agent=agent_id,
            session_key=session_key,
        )
        return jsonify({"error": "Database error"}), 500

    if not record:
        app.logger.warning("exec/run NOT FOUND: ip=%s", server_ip)
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="server_not_found",
            hook_role="remote_exec",
            server_ip=server_ip,
            agent=agent_id,
            session_key=session_key,
        )
        return jsonify({"error": "Server not found, not active, or not connected"}), 404

    ssh_password = (record.get("ssh_password") or "").strip()
    ssh_user = record.get("ssh_user", "master")

    if not ssh_password:
        app.logger.warning("exec/run NO AUTH: ip=%s (no ssh_password in DB)", server_ip)
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="no_auth",
            hook_role="remote_exec",
            server_ip=server_ip,
            agent=agent_id,
            session_key=session_key,
        )
        return jsonify({
            "error": (
                "No ssh_password in database for this server. "
                "Remote exec uses DB ssh_user + ssh_password only; add ssh_password to the row."
            ),
        }), 400

    if not SSH_PASSWORD_EXEC_ENABLED:
        app.logger.warning("exec/run PASSWORD DISABLED: ip=%s", server_ip)
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="password_exec_disabled",
            hook_role="remote_exec",
            server_ip=server_ip,
        )
        return jsonify({
            "error": (
                "Set SSH_PASSWORD_EXEC_ENABLED=1 on the scanner service "
                "(passwords are never logged)."
            ),
        }), 403

    try:
        stdout, stderr, exit_code = run_ssh_command_with_password(
            server_ip,
            ssh_user,
            ssh_password,
            remote_cmd,
        )
        app.logger.info(
            "exec/run OK (password): ip=%s exit_code=%d stdout_len=%d",
            server_ip,
            exit_code,
            len(stdout),
        )
        _trace_log(
            "exec_run_end",
            ok="true",
            exit_code=exit_code,
            hook_role="remote_exec",
            auth="password",
            server_ip=server_ip,
            agent=agent_id,
            session_key=session_key,
        )
        return jsonify({
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
        })
    except SSHPasswordExecError as e:
        app.logger.warning("exec/run password SSH failed: %s", str(e))
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="ssh_password_exec_error",
            hook_role="remote_exec",
            auth="password",
            server_ip=server_ip,
        )
        return jsonify({"error": str(e)}), 502
    except Exception as e:
        app.logger.error("exec/run ERROR (password): ip=%s error=%s", server_ip, str(e))
        _trace_log(
            "exec_run_end",
            ok="false",
            reason="password_path_exception",
            hook_role="remote_exec",
            auth="password",
            server_ip=server_ip,
        )
        return jsonify({"error": "Execution failed"}), 500


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "ssh_password_exec_enabled": SSH_PASSWORD_EXEC_ENABLED,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
