"""Typed contracts shared by the Phase-D decision pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class DefenseAction(str, Enum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    RATE_LIMIT = "RATE_LIMIT"
    DROP = "DROP"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class RiskAssessment:
    level: RiskLevel
    score: int
    evidence: tuple[str, ...]
    persistence_count: int
    calculation: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["level"] = self.level.value
        result["evidence"] = list(self.evidence)
        result["calculation"] = list(self.calculation)
        return result


@dataclass(frozen=True)
class SafetyDecision:
    requested_action: DefenseAction
    permitted_action: DefenseAction
    reasoning: tuple[str, ...]
    virtual_enforcement: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "requested_action": self.requested_action.value,
            "permitted_action": self.permitted_action.value,
            "reasoning": list(self.reasoning),
            "virtual_enforcement": self.virtual_enforcement,
        }


@dataclass(frozen=True)
class DefenseResult:
    action: DefenseAction
    forwarded: bool
    protected_stream_status: str
    virtual_enforcement: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "forwarded": self.forwarded,
            "protected_stream_status": self.protected_stream_status,
            "virtual_enforcement": self.virtual_enforcement,
        }
