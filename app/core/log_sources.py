from __future__ import annotations

import asyncio
import os
import random
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

from fastapi import FastAPI

from app.core.config import Settings
from app.core.models import InsiderAlert, Severity
from app.core.rules import RuleEngine
from app.routers.ws import ensure_store, get_hub


async def _demo_generator(app: FastAPI, settings: Settings, stop_event: asyncio.Event) -> None:
    store = ensure_store(app, settings)
    hub = get_hub(app)

    users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    hosts = ["HR-LT-11", "FIN-SRV-02", "ENG-LT-07", "DC-01", "VPN-GW"]
    rules = [
        "it.data_exfil.suspicious_upload",
        "it.privilege.escalation_attempt",
        "it.auth.impossible_travel",
        "it.data_access.after_hours",
        "it.endpoint.usb_mass_storage",
    ]
    actions = [
        "Large upload to external storage",
        "Multiple failed admin elevation attempts",
        "Login from new geo within 5 minutes",
        "Sensitive file access outside business hours",
        "USB mass storage connected and copied files",
    ]
    techniques = [
        "Collection",
        "Exfiltration",
        "Privilege Escalation",
        "Credential Access",
        "Defense Evasion",
    ]

    while not stop_event.is_set():
        # logs every ~0.4s
        await asyncio.sleep(0.4)
        line = random.choice(
            [
                "agent=endpoint event=process_start name=powershell.exe",
                "agent=endpoint event=file_access path=C:\\Users\\...\\Documents",
                "agent=vpn event=auth_success",
                "agent=dc event=kerberos_tgt_issued",
                "agent=proxy event=http_request",
            ]
        )
        await store.logs.append(line)
        await hub.broadcast_json({"type": "log", "payload": {"line": line}})

        # alert every few seconds
        if random.random() < 0.13:
            sev = random.choices(
                [Severity.low, Severity.medium, Severity.high, Severity.critical],
                weights=[50, 30, 15, 5],
            )[0]
            idx = random.randrange(len(rules))
            user = random.choice(users)
            host = random.choice(hosts)
            risk = {Severity.low: 25, Severity.medium: 55, Severity.high: 80, Severity.critical: 95}[sev]
            risk_score = max(1, min(100, int(random.gauss(risk, 8))))

            alert = InsiderAlert(
                id=str(uuid.uuid4()),
                ts=datetime.now(timezone.utc),
                severity=sev,
                title=actions[idx],
                rule=rules[idx],
                user=user,
                host=host,
                source_ip=f"10.0.{random.randint(0, 25)}.{random.randint(2, 254)}",
                technique=random.choice(techniques),
                action=actions[idx],
                status="open",
                risk_score=risk_score,
            )

            await store.alerts.add(alert)
            await store.logs.append(
                f"ALERT severity={alert.severity} user={alert.user} host={alert.host} rule={alert.rule} risk={alert.risk_score}"
            )
            await hub.broadcast_json({"type": "alert", "payload": alert.model_dump()})


async def _tail_file(app: FastAPI, settings: Settings, stop_event: asyncio.Event, path: Path) -> None:
    store = ensure_store(app, settings)
    hub = get_hub(app)

    # Start tailing from end-of-file
    position = 0
    try:
        position = path.stat().st_size
    except FileNotFoundError:
        position = 0

    while not stop_event.is_set():
        await asyncio.sleep(0.25)

        try:
            size = path.stat().st_size
        except FileNotFoundError:
            continue

        if size < position:
            # log rotated/truncated
            position = 0

        if size == position:
            continue

        with path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(position)
            chunk = f.read(size - position)
            position = f.tell()

        for line in chunk.splitlines():
            clean = line.strip()
            if not clean:
                continue
            await store.logs.append(clean)
            await hub.broadcast_json({"type": "log", "payload": {"line": clean}})


def _level_name(level: int | None) -> str:
    mapping = {
        1: "Critical",
        2: "Error",
        3: "Warning",
        4: "Information",
        5: "Verbose",
    }
    return mapping.get(int(level or 0), "Info")


def _parse_rendered_events(xml_text: str) -> list[dict]:
    xml_text = (xml_text or "").strip()
    if not xml_text:
        return []

    # wevtutil may return multiple <Event> docs back-to-back.
    wrapper = f"<Events>{xml_text}</Events>"
    try:
        root = ET.fromstring(wrapper)
    except ET.ParseError:
        # best effort: ignore malformed output
        return []

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    out: list[dict] = []

    for ev in root.findall("e:Event", ns):
        sys = ev.find("e:System", ns)
        if sys is None:
            continue

        record_id = (sys.findtext("e:EventRecordID", default="0", namespaces=ns) or "0").strip()
        event_id = (sys.findtext("e:EventID", default="0", namespaces=ns) or "0").strip()
        level = (sys.findtext("e:Level", default="4", namespaces=ns) or "4").strip()

        provider_el = sys.find("e:Provider", ns)
        provider = provider_el.attrib.get("Name") if provider_el is not None else None

        computer = (sys.findtext("e:Computer", default="", namespaces=ns) or "").strip() or None
        time_el = sys.find("e:TimeCreated", ns)
        system_time = time_el.attrib.get("SystemTime") if time_el is not None else None

        # Rendered message is usually under RenderingInfo/Message in RenderedXml
        msg_el = ev.find("e:RenderingInfo/e:Message", ns)
        message = (msg_el.text or "").strip() if msg_el is not None and msg_el.text else None

        data_dict: dict[str, str] = {}
        ev_data = ev.find("e:EventData", ns)
        if ev_data is not None:
            for data_el in ev_data.findall("e:Data", ns):
                name = data_el.attrib.get("Name") or ""
                val = (data_el.text or "").strip() if data_el.text else ""
                if name:
                    data_dict[name] = val

        out.append(
            {
                "record_id": int(record_id) if record_id.isdigit() else 0,
                "event_id": int(event_id) if event_id.isdigit() else 0,
                "level": int(level) if level.isdigit() else 4,
                "level_name": _level_name(int(level) if level.isdigit() else 4),
                "provider": provider,
                "computer": computer,
                "time": system_time,
                "message": message,
                "data": data_dict,
            }
        )

    return out


def _wevtutil_query(log_name: str, xpath_query: str | None, count: int) -> str:
    cmd = ["wevtutil", "qe", log_name, "/f:RenderedXml", f"/c:{count}"]
    if xpath_query:
        cmd.append(f"/q:{xpath_query}")
    # Important: /rd:false gives ascending order (older->newer) for stable streaming.
    cmd.append("/rd:false")

    cp = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if cp.returncode != 0:
        stderr = (cp.stderr or "").strip()
        raise RuntimeError(stderr or f"wevtutil failed ({cp.returncode})")
    return cp.stdout or ""


async def _windows_eventlog_poller(app: FastAPI, settings: Settings, stop_event: asyncio.Event, log_name: str) -> None:
    store = ensure_store(app, settings)
    hub = get_hub(app)
    sensitive = [p.strip() for p in (settings.sensitive_paths or "").split(",") if p.strip()]
    rules = RuleEngine(
        sensitive_paths=sensitive,
        business_start_hour=settings.business_start_hour,
        business_end_hour=settings.business_end_hour,
        failed_logon_burst_threshold=settings.failed_logon_burst_threshold,
        failed_logon_window_minutes=settings.failed_logon_window_minutes,
        file_access_burst_threshold=settings.file_access_burst_threshold,
        file_access_window_minutes=settings.file_access_window_minutes,
    )

    last_record_id = 0
    async def emit_one(e: dict) -> None:
        payload = {
            "source": "windows_eventlog",
            "log": log_name,
            **e,
        }

        # Structured event (available for future UI upgrades)
        await hub.broadcast_json({"type": "sys_event", "payload": payload})

        # Mirror into the plain log stream for the current UI
        msg = e.get("message") or "(no message)"
        line = (
            f"WinEvent[{log_name}] id={e.get('event_id')} level={e.get('level_name')} "
            f"provider={e.get('provider') or '-'} :: {msg}"
        )
        await store.logs.append(line)
        await hub.broadcast_json({"type": "log", "payload": {"line": line}})

        # Rules -> realtime alerts from real events
        for alert in rules.evaluate_windows_event(payload):
            await store.alerts.add(alert)
            await hub.broadcast_json({"type": "alert", "payload": alert.model_dump()})

    # Preload a small snapshot of real events so the UI isn't empty after startup.
    # Then continue streaming only new events.
    try:
        preload_xml = subprocess.run(
            ["wevtutil", "qe", log_name, "/f:RenderedXml", "/c:20", "/rd:true"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if preload_xml.returncode == 0:
            parsed = _parse_rendered_events(preload_xml.stdout or "")
            parsed = sorted(parsed, key=lambda x: int(x.get("record_id") or 0))
            for e in parsed:
                rid = int(e.get("record_id") or 0)
                last_record_id = max(last_record_id, rid)
                await emit_one(e)
    except Exception:
        last_record_id = 0

    # Poll and stream new events
    while not stop_event.is_set():
        await asyncio.sleep(max(0.2, float(settings.windows_event_poll_s)))

        try:
            xpath = None
            if last_record_id > 0:
                xpath = f"*[System[(EventRecordID>{last_record_id})]]"

            xml_out = _wevtutil_query(log_name, xpath, count=30)
            events = _parse_rendered_events(xml_out)

            for e in events:
                rid = int(e.get("record_id") or 0)
                if rid <= last_record_id:
                    continue
                last_record_id = max(last_record_id, rid)

                await emit_one(e)

        except Exception as exc:
            # Common on Windows: Security log requires elevation. Avoid spamming.
            msg = str(exc)
            line = f"WinEvent[{log_name}] error: {msg}"
            await store.logs.append(line)
            await hub.broadcast_json({"type": "log", "payload": {"line": line}})

            lower = msg.lower()
            if "access" in lower and "denied" in lower:
                # Disable this log source to avoid confusing repeated errors.
                await store.logs.append(f"WinEvent[{log_name}] disabled (insufficient permissions)")
                await hub.broadcast_json(
                    {"type": "log", "payload": {"line": f"WinEvent[{log_name}] disabled (insufficient permissions)"}}
                )
                return

            await asyncio.sleep(3.0)


async def start_event_producers(app: FastAPI, settings: Settings, stop_event: asyncio.Event) -> None:
    # Ensure hub+store exist
    ensure_store(app, settings)

    tasks: list[asyncio.Task] = []
    if settings.log_file:
        tasks.append(asyncio.create_task(_tail_file(app, settings, stop_event, Path(settings.log_file))))

    # Windows Event Logs -> realtime system events
    if os.name == "nt":
        raw = (settings.windows_eventlogs or "").strip()
        if raw:
            log_names = [p.strip() for p in raw.split(",") if p.strip()]
            for ln in log_names:
                tasks.append(asyncio.create_task(_windows_eventlog_poller(app, settings, stop_event, ln)))

    if settings.demo_mode:
        tasks.append(asyncio.create_task(_demo_generator(app, settings, stop_event)))

    if not tasks:
        # If nothing configured, still idle so WS works.
        while not stop_event.is_set():
            await asyncio.sleep(1.0)
        return

    try:
        await stop_event.wait()
    finally:
        for t in tasks:
            t.cancel()
