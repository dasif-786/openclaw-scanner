"""
PoC: run a remote shell command over SSH using username + password.

Uses Paramiko (no sshpass). Passwords must never be logged.

Production path should migrate to Ansible or key-based auth; this module exists
to unblock pipeline testing only.
"""

from __future__ import annotations

import logging
import socket
from typing import Tuple

logger = logging.getLogger(__name__)

try:
    import paramiko
except ImportError as e:  # pragma: no cover
    paramiko = None  # type: ignore
    _IMPORT_ERROR = e
else:
    _IMPORT_ERROR = None


def run_ssh_command_with_password(
    host: str,
    user: str,
    password: str,
    command: str,
    *,
    port: int = 22,
    connect_timeout: int = 30,
    command_timeout: int = 300,
) -> Tuple[str, str, int]:
    """
    Execute a non-interactive command on a remote host via SSH password auth.

    Returns (stdout, stderr, exit_code). On transport/SSH errors, raises
    SSHPasswordExecError with a safe message (no secrets).
    """
    if paramiko is None:
        raise SSHPasswordExecError(
            "paramiko is not installed. Install requirements (pip install -r requirements.txt)."
        ) from _IMPORT_ERROR

    if not host or not user or not command:
        raise SSHPasswordExecError("host, user, and command are required")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            hostname=host,
            port=port,
            username=user,
            password=password,
            timeout=connect_timeout,
            banner_timeout=connect_timeout,
            auth_timeout=connect_timeout,
            allow_agent=False,
            look_for_keys=False,
        )
        _stdin, stdout, stderr = client.exec_command(command, timeout=command_timeout)
        exit_code = stdout.channel.recv_exit_status()
        out_b = stdout.read()
        err_b = stderr.read()
        out = out_b.decode("utf-8", errors="replace")
        err = err_b.decode("utf-8", errors="replace")
        logger.info(
            "ssh_password_exec OK host=%s user=%s exit_code=%d stdout_len=%d",
            host,
            user,
            exit_code,
            len(out),
        )
        return (out, err, exit_code)
    except paramiko.AuthenticationException as e:
        raise SSHPasswordExecError("SSH authentication failed (check user/password).") from e
    except (paramiko.SSHException, socket.error, OSError) as e:
        raise SSHPasswordExecError(f"SSH connection or execution failed: {e!s}") from e
    finally:
        client.close()


class SSHPasswordExecError(Exception):
    """Non-secret error for API responses."""
