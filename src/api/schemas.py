"""FastAPI request schemas for the AutoShield local API."""

from __future__ import annotations

import math

from pydantic import BaseModel, ConfigDict, Field, field_validator


class FrameInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: float = Field(description="Non-negative monotonic scenario timestamp in seconds")
    can_id: int | str = Field(description="11-bit integer or hexadecimal string such as 0x316")
    payload: list[int | str] = Field(default_factory=list, max_length=8)

    @field_validator("timestamp")
    @classmethod
    def timestamp_is_finite(cls, value: float) -> float:
        if not math.isfinite(value) or value < 0:
            raise ValueError("timestamp must be finite and non-negative")
        return value


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
