"""FastAPI transport for the AutoShield Hybrid-v4 local POC."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from api.schemas import FrameInput, ResetRequest
from autoshield.config import settings
from autoshield.model_runtime import ArtifactIntegrityError
from autoshield.service import AutoShieldService, ModelUnavailableError


import utils.transport
import utils.session
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
LOGGER = logging.getLogger(__name__)

service = AutoShieldService(
    model_dir=settings.model_dir,
    decision_policy_file=settings.decision_policy_file,
    event_queue_size=settings.event_queue_size,
    incident_history_limit=settings.incident_history_limit,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    service.load_model()
    if service.ready:
        LOGGER.info("AutoShield API online with verified Hybrid-v4 artifacts")
    else:
        LOGGER.error("AutoShield API started in MODEL ERROR state: %s", service.model_error)
    yield


app = FastAPI(
    title="AutoShield Edge AI API",
    description="Local Hybrid-v4 CAN detection service for the Stage-2 virtual POC",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/api/health")
async def health():
    return service.health()


@app.get("/api/model/info")
async def model_info():
    try:
        return service.model_info()
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/system/status")
async def system_status():
    return service.system_status()


@app.get("/api/metrics")
async def metrics():
    return service.metrics()


@app.get("/api/incidents")
async def incidents(limit: int = 100):
    return service.incidents(limit)


@app.post("/api/frame")
async def ingest_frame(frame: FrameInput):
    try:
        return await service.ingest_frame(frame.timestamp, frame.can_id, frame.payload)
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except (ValueError, ArtifactIntegrityError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/simulation/reset")
async def reset_simulation(_: ResetRequest | None = None):
    return await service.reset()


@app.websocket("/api/events")
async def event_stream(websocket: WebSocket):
    await websocket.accept()
    queue = service.events.subscribe()
    status = service.system_status()
    try:
        await websocket.send_json(
            {
                "schema_version": 1,
                "sequence": 0,
                "event_type": "system_status",
                "emitted_at": status["started_at"],
                "run_id": status["run_id"],
                "scenario": None,
                "data": status,
            }
        )
        client_task = asyncio.create_task(websocket.receive())
        try:
            while True:
                event_task = asyncio.create_task(queue.get())
                done, _ = await asyncio.wait(
                    {event_task, client_task}, return_when=asyncio.FIRST_COMPLETED
                )

                if client_task in done:
                    event_task.cancel()
                    await asyncio.gather(event_task, return_exceptions=True)
                    message = client_task.result()
                    if message["type"] == "websocket.disconnect":
                        break
                    client_task = asyncio.create_task(websocket.receive())
                    continue

                await websocket.send_json(event_task.result())
        finally:
            if not client_task.done():
                client_task.cancel()
                await asyncio.gather(client_task, return_exceptions=True)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        service.events.unsubscribe(queue)


@app.websocket("/ws/stream")
async def legacy_stream(websocket: WebSocket):
    """Fail explicitly instead of silently serving the obsolete detector."""
    await websocket.accept()
    await websocket.send_json(
        {
            "type": "error",
            "message": "Legacy stream protocol is disabled; use /api/events with Hybrid-v4.",
        }
    )
    await websocket.close(code=1008)
