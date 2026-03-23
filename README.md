# SOC Insider Threat Dashboard (FastAPI)

A lightweight, Wazuh-inspired SOC dashboard UI (navbar + sidebar + overview + alerts) with real-time log streaming via WebSockets.

## Run

```powershell
# from this folder
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# start server
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open:
- http://127.0.0.1:8000

## Real-time sources

By default it runs in live mode:
- Streams Windows Event Logs (`System,Application`) into the Live Logs view.
- Generates Alerts in real-time from those events using simple detection rules.

Optional environment variables:
- `SOC_LOG_FILE` : path to a log file to tail (new lines are streamed to the UI)
- `SOC_DEMO_MODE` : `0` (default) or `1` to enable demo generator
- `SOC_WINDOWS_EVENTLOGS` : comma-separated Windows Event Logs to monitor (default includes: `Security,System,Application,Microsoft-Windows-Sysmon/Operational,Windows PowerShell,Microsoft-Windows-PowerShell/Operational`)
- `SOC_WINDOWS_EVENT_POLL_S` : poll interval seconds for Windows Event Logs (default: `1.0`)
\
If a channel doesn’t exist (e.g., Sysmon not installed) or can’t be read (e.g., Security without elevation), it will be logged and that source will be disabled to avoid spam.

## Insider-threat rules

The rules are implemented in [app/core/rules.py](app/core/rules.py). Example detections:
- Security audit log cleared (Event 1102)
- Multiple failed logons in 5 minutes (Event 4625)
- Privileged logon (Event 4672)
- Service installed (System Event 7045)

More signals (when available):
- Security object access (4663) burst + off-hours (requires auditing + SACL on folders)
- Process creation (4688) suspicious PowerShell command lines (requires auditing)
- PowerShell operational events (4103/4104)
- Sysmon (Event 1/11) if installed

Example:

```powershell
$env:SOC_LOG_FILE = "D:\\logs\\security.log"
$env:SOC_DEMO_MODE = "0"
uvicorn app.main:app --reload
```

## API

- `GET /api/stats`
- `GET /api/alerts?limit=100`
- `POST /api/alerts` (ingest an alert JSON)
- WebSocket: `ws://127.0.0.1:8000/ws/events`
