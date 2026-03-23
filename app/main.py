from __future__ import annotations

import asyncio
import contextlib
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.core.config import Settings
from app.core.log_sources import start_event_producers
from app.routers import api, pages, ws


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings

    stop_event = asyncio.Event()
    app.state.stop_event = stop_event

    producer_task = asyncio.create_task(start_event_producers(app, settings, stop_event))

    try:
        yield
    finally:
        stop_event.set()
        producer_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await producer_task


app = FastAPI(title="SOC Insider Threat Dashboard", lifespan=lifespan)

app.mount("/static", StaticFiles(directory="app/static"), name="static")

app.include_router(pages.router)
app.include_router(api.router)
app.include_router(ws.router)
