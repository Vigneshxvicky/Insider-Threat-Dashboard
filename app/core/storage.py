from __future__ import annotations

import asyncio
from collections import Counter, deque
from datetime import datetime
from typing import Deque, Iterable

from app.core.models import InsiderAlert, Severity, Stats


class AlertStore:
    def __init__(self, max_alerts: int) -> None:
        self._max_alerts = max_alerts
        self._alerts: Deque[InsiderAlert] = deque(maxlen=max_alerts)
        self._lock = asyncio.Lock()

    async def add(self, alert: InsiderAlert) -> None:
        async with self._lock:
            self._alerts.appendleft(alert)

    async def list(self, limit: int = 100) -> list[InsiderAlert]:
        async with self._lock:
            return list(list(self._alerts)[: max(0, min(limit, self._max_alerts))])

    async def stats(self) -> Stats:
        async with self._lock:
            alerts = list(self._alerts)

        total = len(alerts)
        open_alerts = sum(1 for a in alerts if a.status == "open")
        counts = Counter(a.severity for a in alerts)

        by_sev: dict[Severity, int] = {
            Severity.low: int(counts.get(Severity.low, 0)),
            Severity.medium: int(counts.get(Severity.medium, 0)),
            Severity.high: int(counts.get(Severity.high, 0)),
            Severity.critical: int(counts.get(Severity.critical, 0)),
        }

        return Stats(total_alerts=total, open_alerts=open_alerts, by_severity=by_sev)


class LogBuffer:
    def __init__(self, max_lines: int) -> None:
        self._lines: Deque[str] = deque(maxlen=max_lines)
        self._lock = asyncio.Lock()

    async def append(self, line: str) -> None:
        async with self._lock:
            ts = datetime.utcnow().isoformat(timespec="seconds") + "Z"
            self._lines.append(f"{ts} {line}")

    async def snapshot(self, limit: int = 300) -> list[str]:
        async with self._lock:
            data = list(self._lines)
        return data[-max(1, limit) :]
