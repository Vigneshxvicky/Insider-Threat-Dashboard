from __future__ import annotations

from datetime import datetime, timezone
import uuid

from fastapi import APIRouter, HTTPException, Request

from app.core.models import InsiderAlert, Severity
from app.routers.ws import get_hub

router = APIRouter(prefix="/api", tags=["api"])


def _store(request: Request):
    return request.app.state.hub["store"]


@router.get("/stats")
async def stats(request: Request):
    store = _store(request)
    return (await store.alerts.stats()).model_dump()


@router.get("/alerts")
async def list_alerts(request: Request, limit: int = 100):
    store = _store(request)
    alerts = await store.alerts.list(limit=limit)
    return [a.model_dump() for a in alerts]


@router.post("/alerts", status_code=201)
async def ingest_alert(request: Request, body: dict):
    store = _store(request)

    try:
        severity = Severity(body.get("severity", "medium"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid severity") from exc

    alert = InsiderAlert(
        id=body.get("id") or str(uuid.uuid4()),
        ts=datetime.now(timezone.utc),
        severity=severity,
        title=str(body.get("title") or "Insider threat alert"),
        rule=str(body.get("rule") or "custom.ingest"),
        user=str(body.get("user") or "unknown"),
        host=str(body.get("host") or "unknown"),
        source_ip=body.get("source_ip"),
        technique=body.get("technique"),
        action=str(body.get("action") or "event"),
        status=str(body.get("status") or "open"),
        risk_score=int(body.get("risk_score") or 50),
    )

    await store.alerts.add(alert)
    await store.logs.append(f"ALERT ingest severity={alert.severity} user={alert.user} host={alert.host} rule={alert.rule}")

    hub = get_hub(request.app)
    await hub.broadcast_json({"type": "alert", "payload": alert.model_dump()})

    return alert.model_dump()
