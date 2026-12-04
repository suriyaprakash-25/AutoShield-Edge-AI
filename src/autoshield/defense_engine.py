"""Virtual-only executor for safety-authorized defense actions."""

from __future__ import annotations

from .contracts import DefenseAction, DefenseResult, SafetyDecision


class VirtualDefenseEngine:
    def __init__(self):
        self._counters = self._new_counters()

    @staticmethod
    def _new_counters() -> dict[str, int]:
        return {"allowed": 0, "alerted": 0, "rate_limited": 0, "dropped": 0}

    @property
    def counters(self) -> dict[str, int]:
        return dict(self._counters)

    def execute(self, safety: SafetyDecision) -> DefenseResult:
        action = safety.permitted_action
        mapping = {
            DefenseAction.ALLOW: ("allowed", True, "FORWARDED"),
            DefenseAction.ALERT: ("alerted", True, "FORWARDED_WITH_ALERT"),
            DefenseAction.RATE_LIMIT: ("rate_limited", False, "SUPPRESSED_BY_VIRTUAL_RATE_LIMIT"),
            DefenseAction.DROP: ("dropped", False, "SUPPRESSED_BY_VIRTUAL_DROP"),
        }
        counter, forwarded, status = mapping[action]
        self._counters[counter] += 1
        return DefenseResult(
            action=action,
            forwarded=forwarded,
            protected_stream_status=status,
            virtual_enforcement=safety.virtual_enforcement,
        )

    def reset(self) -> None:
        self._counters = self._new_counters()
