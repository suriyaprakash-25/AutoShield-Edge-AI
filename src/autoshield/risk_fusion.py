"""Transparent deterministic risk fusion for Hybrid-v4 decisions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .contracts import RiskAssessment, RiskLevel


class RiskFusion:
    """Fuses detector evidence and per-ID persistence using configured scores."""

    def __init__(self, policy_file: Path):
        policy = json.loads(policy_file.read_text(encoding="utf-8"))["risk"]
        self.reason_scores = {
            str(reason): int(score) for reason, score in policy["reason_scores"].items()
        }
        self.additional_reason_score = int(policy["additional_reason_score"])
        self.persistence_bonuses = sorted(
            ((int(count), int(score)) for count, score in policy["persistence_bonuses"].items()),
            key=lambda item: item[0],
        )
        self.level_thresholds = {
            str(level): int(score) for level, score in policy["level_thresholds"].items()
        }
        self._persistence: dict[int, tuple[int, int | None]] = {}

    def assess(self, decision: dict[str, Any]) -> RiskAssessment:
        can_id = int(decision["can_id"])
        reasons = tuple(str(reason) for reason in decision.get("reasons", ()))

        if not reasons:
            self._persistence.pop(can_id, None)
            return RiskAssessment(RiskLevel.LOW, 0, (), 0, ("no detector evidence: +0",))

        window = int(decision["window"]) if "window" in decision else None
        previous_count, previous_window = self._persistence.get(can_id, (0, None))
        is_consecutive = (
            window is None
            or previous_window is None
            or window == previous_window + 1
        )
        persistence = previous_count + 1 if is_consecutive else 1
        self._persistence[can_id] = (persistence, window)

        configured = [(reason, self.reason_scores.get(reason, 25)) for reason in reasons]
        primary_reason, primary_score = max(configured, key=lambda item: item[1])
        calculation = [f"{primary_reason}: +{primary_score}"]
        score = primary_score

        if len(reasons) > 1:
            extra = self.additional_reason_score * (len(reasons) - 1)
            score += extra
            calculation.append(f"additional detector reasons ({len(reasons) - 1}): +{extra}")

        persistence_bonus = 0
        for threshold, bonus in self.persistence_bonuses:
            if persistence >= threshold:
                persistence_bonus = bonus
        if persistence_bonus:
            score += persistence_bonus
            calculation.append(f"persistence count {persistence}: +{persistence_bonus}")

        score = min(100, score)
        evidence = list(reasons)
        if persistence > 1:
            evidence.append(f"PERSISTENT_VIOLATION_{persistence}")

        return RiskAssessment(
            level=self._level(score),
            score=score,
            evidence=tuple(evidence),
            persistence_count=persistence,
            calculation=tuple(calculation),
        )

    def _level(self, score: int) -> RiskLevel:
        if score >= self.level_thresholds["CRITICAL"]:
            return RiskLevel.CRITICAL
        if score >= self.level_thresholds["HIGH"]:
            return RiskLevel.HIGH
        if score >= self.level_thresholds["MEDIUM"]:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def reset(self) -> None:
        self._persistence.clear()
