from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, FastAPI, WebSocket, WebSocketDisconnect

from app.core.config import Settings
from app.core.storage import AlertStore, LogBuffer

router = APIRouter()


class WsHub:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast_json(self, data: dict[str, Any]) -> None:
        message = json.dumps(data, default=str)
        async with self._lock:
            conns = list(self._connections)

        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)


@dataclass
class StoreBundle:
    alerts: AlertStore
    logs: LogBuffer


def get_hub(app: FastAPI) -> WsHub:
    return app.state.hub["hub"]


def ensure_store(app: FastAPI, settings: Settings) -> StoreBundle:
    hub_state = getattr(app.state, "hub", None)
    if hub_state is None:
        app.state.hub = {}

    if "hub" not in app.state.hub:
        app.state.hub["hub"] = WsHub()

    if "store" not in app.state.hub:
        app.state.hub["store"] = StoreBundle(
            alerts=AlertStore(max_alerts=settings.max_alerts),
            logs=LogBuffer(max_lines=settings.max_log_lines),
        )

    return app.state.hub["store"]


@router.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    app: FastAPI = ws.scope["app"]
    settings: Settings = app.state.settings
    store = ensure_store(app, settings)
    hub = get_hub(app)

    await hub.connect(ws)

    try:
        snapshot = await store.logs.snapshot(limit=250)
        await ws.send_text(json.dumps({"type": "log_snapshot", "payload": {"lines": snapshot}}))

        await ws.send_text(json.dumps({"type": "hello", "payload": {"demo_mode": settings.demo_mode}}))

        while True:
            _ = await ws.receive_text()
            # keep-alive / client messages ignored for now
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect(ws)
