"""Safety authorization layer between risk assessment and virtual defense."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .contracts import DefenseAction, RiskAssessment, SafetyDecision


class SafetyPolicy:
    def __init__(self, policy_file: Path):
        policy = json.loads(policy_file.read_text(encoding="utf-8"))["safety"]
        self.virtual_enforcement_enabled = bool(policy["virtual_enforcement_enabled"])
        self.semantic_reasons = frozenset(str(item) for item in policy["semantic_reasons"])

    @staticmethod
    def requested_action(reasons: set[str]) -> DefenseAction:
        if "UNKNOWN_ID" in reasons:
            return DefenseAction.DROP
        if "RATE_LIMIT_EXCEEDED" in reasons:
            return DefenseAction.RATE_LIMIT
        if reasons:
            return DefenseAction.ALERT
        return DefenseAction.ALLOW

    def authorize(
        self, decision: dict[str, Any], risk: RiskAssessment
    ) -> SafetyDecision:
        reasons = set(str(reason) for reason in decision.get("reasons", ()))
        requested = self.requested_action(reasons)

        # Semantic specialist output is evidence, never direct destructive authority.
        semantic = sorted(reasons & self.semantic_reasons)
        if semantic:
            return SafetyDecision(
                requested_action=requested,
                permitted_action=DefenseAction.ALERT,
                reasoning=(
                    f"semantic specialist evidence ({', '.join(semantic)}) is monitor-only",
                    "safety-critical semantic traffic is forwarded and recorded",
                    f"risk {risk.level.value} does not bypass the safety policy",
                ),
            )

        if not self.virtual_enforcement_enabled and requested in {
            DefenseAction.DROP,
            DefenseAction.RATE_LIMIT,
        }:
            return SafetyDecision(
                requested_action=requested,
                permitted_action=DefenseAction.ALERT,
                reasoning=("virtual enforcement is disabled; downgraded to ALERT",),
                virtual_enforcement=False,
            )

        if requested is DefenseAction.DROP:
            reasoning = ("unknown ID is not permitted on the configured virtual bus",)
        elif requested is DefenseAction.RATE_LIMIT:
            reasoning = ("frozen per-ID rate policy was exceeded",)
        elif requested is DefenseAction.ALERT:
            reasoning = ("policy anomaly is recorded while traffic remains forwarded",)
        else:
            reasoning = ("no Hybrid-v4 anomaly evidence",)

        return SafetyDecision(requested, requested, reasoning)
