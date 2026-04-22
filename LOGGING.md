# Scanner logging and correlation

## What Flask sees (vs OpenClaw hooks)

The **Flask API** only handles HTTP calls from the **security-scanner** plugin. It does **not** see the model prompt text or `before_prompt_build` (those run only on the OpenClaw gateway).

| OpenClaw hook (gateway) | Flask endpoint | `scanner_trace` `hook_role` |
|-------------------------|----------------|-----------------------------|
| `before_tool_call` (exec/read scan) | `POST /scan/command` | `before_tool_execution` |
| Remote Cloudways exec | `POST /exec/run` | `remote_exec` |
| `message_sending` (outbound scan) | `POST /scan/response` | `before_outbound_delivery` |
| `cloudways_server_lookup` tool | `POST /lookup` | `lookup_tool` |

There is **no** separate Flask “after” hook: each request logs a **`_*_begin`** line (where applicable) and a **`_*_end`** line with the outcome.

## Greppable lines

Every line starts with **`scanner_trace`** and includes:

- `id=<16 hex>` — request id (also returned as response header **`X-Scanner-Request-Id`**)
- `endpoint=/scan/command` (etc.)
- `phase=...` — e.g. `scan_command_begin`, `scan_command_end`, `exec_run_end`
- `hook_role=...` — see table above
- Correlation: `agent`, `session_key`, `server_ip`, `channel`, `to`, `approved` / `ok`, etc.

Example:

```text
scanner_trace id=a1b2c3d4e5f67012 endpoint=/scan/command phase=scan_command_begin hook_role=before_tool_execution agent=main session_key=agent:dev:main tool=exec command_preview=ssh ...
scanner_trace id=a1b2c3d4e5f67012 endpoint=/scan/command phase=scan_command_end hook_role=before_tool_execution approved=true cloudways=true server_ip=1.2.3.4
```

Follow one turn:

```bash
sudo journalctl -u openclaw-scanner.service -f | grep scanner_trace
```

Or filter by request id after you see it once:

```bash
sudo journalctl -u openclaw-scanner.service --since "5 min ago" | grep 'id=a1b2c3d4e5f67012'
```

## Clearing old journal entries

`journald` does **not** support deleting logs for a **single** unit only. Options:

1. **Tail only new lines** (no delete): `journalctl -u openclaw-scanner.service -f --since "now"`
2. **Vacuum entire journal** (affects **all** services on the machine — use with care):

   ```bash
   sudo journalctl --rotate
   sudo journalctl --vacuum-time=1s
   ```

3. If you configure the service to log to a **file**, truncate that file instead.

After changing `app.py`, restart the service:

```bash
sudo systemctl restart openclaw-scanner.service
```
