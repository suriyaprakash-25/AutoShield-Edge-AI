"""Authoritative application service for Hybrid-v4 frame ingestion."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .defense_engine import VirtualDefenseEngine
from .events import EventBroker
from .model_runtime import ArtifactIntegrityError, FrozenHybridV4, parse_can_id, parse_payload
from .risk_fusion import RiskFusion
from .safety_policy import SafetyPolicy


LOGGER = logging.getLogger(__name__)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ModelUnavailableError(RuntimeError):
    pass


class AutoShieldService:
    """Owns the single mutable Hybrid-v4 runtime used by the local POC."""

    def __init__(
        self,
        model_dir: Path,
        decision_policy_file: Path,
        event_queue_size: int = 512,
        incident_history_limit: int = 500,
    ):
        self.model_dir = model_dir
        self.decision_policy_file = decision_policy_file
        self.events = EventBroker(event_queue_size)
        self.model: FrozenHybridV4 | None = None
        self.risk_fusion: RiskFusion | None = None
        self.safety_policy: SafetyPolicy | None = None
        self.defense = VirtualDefenseEngine()
        self.model_error: str | None = None
        self._lock = asyncio.Lock()
        self._sequence = 0
        self._run_id = str(uuid4())
        self._started_at = utc_now()
        self._last_frame_at: str | None = None
        self._frame_timestamps: deque[float] = deque()
        self._metrics = self._new_metrics()
        self._incidents: deque[dict[str, Any]] = deque(maxlen=incident_history_limit)

    @staticmethod
    def _new_metrics() -> dict[str, int]:
        return {
            "frames_processed": 0,
            "detection_windows": 0,
            "model_alerts": 0,
        }

    def load_model(self) -> None:
        try:
            self.model = FrozenHybridV4(self.model_dir)
            self.risk_fusion = RiskFusion(self.decision_policy_file)
            self.safety_policy = SafetyPolicy(self.decision_policy_file)
            self.defense.reset()
            self.model_error = None
            LOGGER.info(
                "Hybrid-v4 and Phase-D decision policy loaded from %s and %s",
                self.model_dir,
                self.decision_policy_file,
            )
        except (ArtifactIntegrityError, OSError, ValueError, KeyError) as exc:
            self.model = None
            self.risk_fusion = None
            self.safety_policy = None
            self.model_error = str(exc)
            LOGGER.exception("Hybrid-v4 or Phase-D decision policy failed to load")

    @property
    def ready(self) -> bool:
        return (
            self.model is not None
            and self.risk_fusion is not None
            and self.safety_policy is not None
            and self.model_error is None
        )

    def health(self) -> dict[str, Any]:
        return {
            "status": "online" if self.ready else "model_error",
            "backend": "online",
            "model_ready": self.ready,
            "model": "Hybrid-v4",
            "artifact_integrity": "verified" if self.ready else "failed",
            "decision_pipeline": "ready" if self.ready else "unavailable",
            "enforcement_scope": "virtual_simulation_only",
            "error": self.model_error,
        }

    def model_info(self) -> dict[str, Any]:
        if not self.ready:
            raise ModelUnavailableError(self.model_error or "Hybrid-v4 is not loaded")
        assert self.model is not None
        assert self.risk_fusion is not None
        assert self.safety_policy is not None
        return self.model.info

    def metrics(self) -> dict[str, Any]:
        return {
            **self._metrics,
            **self.defense.counters,
            "current_bus_rate_fps": len(self._frame_timestamps),
            "active_incidents": len(self._incidents),
            "last_frame_at": self._last_frame_at,
        }

    def incidents(self, limit: int = 100) -> dict[str, Any]:
        bounded_limit = max(1, min(int(limit), self._incidents.maxlen or 500))
        items = list(reversed(self._incidents))[:bounded_limit]
        return {"incidents": items, "total": len(self._incidents)}

    def system_status(self) -> dict[str, Any]:
        return {
            "status": "online" if self.ready else "model_error",
            "run_id": self._run_id,
            "started_at": self._started_at,
            "pipeline_stage": "virtual_defense",
            "simulation": {"state": "stopped", "scenario": None},
            "metrics": self.metrics(),
            "model_error": self.model_error,
        }

    def _event(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        self._sequence += 1
        return {
            "schema_version": 1,
            "sequence": self._sequence,
            "event_type": event_type,
            "emitted_at": utc_now(),
            "run_id": self._run_id,
            "scenario": None,
            "data": data,
        }

    async def ingest_frame(
        self, timestamp: float, can_id: int | str, payload: list[int | str]
    ) -> dict[str, Any]:
        if not self.ready:
            raise ModelUnavailableError(self.model_error or "Hybrid-v4 is not loaded")
        assert self.model is not None
        assert self.risk_fusion is not None
        assert self.safety_policy is not None

        parsed_id = parse_can_id(can_id)
        parsed_payload = parse_payload(payload)
        async with self._lock:
            decisions = self.model.push(timestamp, parsed_id, parsed_payload)
            if self._frame_timestamps and timestamp < self._frame_timestamps[-1]:
                self._frame_timestamps.clear()
            self._frame_timestamps.append(float(timestamp))
            cutoff = float(timestamp) - 1.0
            while self._frame_timestamps and self._frame_timestamps[0] < cutoff:
                self._frame_timestamps.popleft()
            self._metrics["frames_processed"] += 1
            self._metrics["detection_windows"] += len(decisions)
            self._metrics["model_alerts"] += sum(bool(item["alert"]) for item in decisions)
            self._last_frame_at = utc_now()

            frame_data = {
                "timestamp": float(timestamp),
                "can_id": f"0x{parsed_id:03X}",
                "can_id_numeric": parsed_id,
                "dlc": len(parsed_payload),
                "payload": [f"{value:02X}" for value in parsed_payload],
                "status": "INGESTED",
            }
            frame_event = self._event("frame", frame_data)
            self.events.publish(frame_event)

            decision_events = []
            pipeline_events = []
            for decision in decisions:
                normalized = {
                    "window": int(decision["window"]),
                    "can_id": f"0x{int(decision['can_id']):03X}",
                    "can_id_numeric": int(decision["can_id"]),
                    "alert": bool(decision["alert"]),
                    "reasons": list(decision["reasons"]),
                    "specialist_probability": decision["specialist_probability"],
                    "pipeline_stage": "DETECTION",
                }
                event = self._event("detection", normalized)
                decision_events.append(event)
                self.events.publish(event)

                risk = self.risk_fusion.assess(decision)
                safety = self.safety_policy.authorize(decision, risk)
                defense = self.defense.execute(safety)
                decision_time = utc_now()
                pipeline_data = {
                    "timestamp": decision_time,
                    "window": normalized["window"],
                    "can_id": normalized["can_id"],
                    "can_id_numeric": normalized["can_id_numeric"],
                    "detection": {
                        "alert": normalized["alert"],
                        "reasons": normalized["reasons"],
                        "specialist_probability": normalized["specialist_probability"],
                    },
                    "risk": risk.as_dict(),
                    "safety_policy": safety.as_dict(),
                    "defense": defense.as_dict(),
                }
                pipeline_event = self._event("pipeline_decision", pipeline_data)
                pipeline_events.append(pipeline_event)
                self.events.publish(pipeline_event)

                if defense.action.value != "ALLOW":
                    incident = {
                        "incident_id": str(uuid4()),
                        "timestamp": decision_time,
                        "window": normalized["window"],
                        "can_id": normalized["can_id"],
                        "can_id_numeric": normalized["can_id_numeric"],
                        "detection_reasons": normalized["reasons"],
                        "specialist_probability": normalized["specialist_probability"],
                        "risk": risk.as_dict(),
                        "safety_policy": safety.as_dict(),
                        "final_action": defense.action.value,
                        "forwarded": defense.forwarded,
                        "enforcement_scope": "virtual_simulation_only",
                    }
                    self._incidents.append(incident)
                    self.events.publish(self._event("incident", incident))

            if decisions:
                self.events.publish(self._event("metrics", self.metrics()))

            return {
                "accepted": True,
                "frame": frame_event,
                "decisions": decision_events,
                "pipeline_decisions": pipeline_events,
            }

    async def reset(self) -> dict[str, Any]:
        async with self._lock:
            if self.model:
                self.model.reset()
            if self.risk_fusion:
                self.risk_fusion.reset()
            self.defense.reset()
            self._metrics = self._new_metrics()
            self._frame_timestamps.clear()
            self._incidents.clear()
            self._last_frame_at = None
            self._run_id = str(uuid4())
            event = self._event("system_status", self.system_status())
            self.events.publish(event)
            return event
