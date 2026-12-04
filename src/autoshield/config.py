"""Application configuration for the local AutoShield POC."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _configured_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(value).expanduser().resolve() if value else default.resolve()


def _cors_origins() -> tuple[str, ...]:
    raw = os.environ.get(
        "AUTOSHIELD_CORS_ORIGINS",
        (
            "http://127.0.0.1:5173,http://localhost:5173,"
            "http://127.0.0.1:4173,http://localhost:4173"
        ),
    )
    return tuple(origin.strip() for origin in raw.split(",") if origin.strip())


@dataclass(frozen=True)
class Settings:
    model_dir: Path = _configured_path(
        "AUTOSHIELD_MODEL_DIR", PROJECT_ROOT / "AutoShield_Model"
    )
    cors_origins: tuple[str, ...] = _cors_origins()
    event_queue_size: int = int(os.environ.get("AUTOSHIELD_EVENT_QUEUE_SIZE", "512"))
    incident_history_limit: int = int(
        os.environ.get("AUTOSHIELD_INCIDENT_HISTORY_LIMIT", "500")
    )
    decision_policy_file: Path = _configured_path(
        "AUTOSHIELD_DECISION_POLICY_FILE", PROJECT_ROOT / "config" / "poc_policy.json"
    )


settings = Settings()
