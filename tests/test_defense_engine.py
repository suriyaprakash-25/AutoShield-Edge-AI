import pytest

from autoshield.contracts import DefenseAction, SafetyDecision
from autoshield.defense_engine import VirtualDefenseEngine


@pytest.mark.parametrize(
    ("action", "forwarded", "counter"),
    [
        (DefenseAction.ALLOW, True, "allowed"),
        (DefenseAction.ALERT, True, "alerted"),
        (DefenseAction.RATE_LIMIT, False, "rate_limited"),
        (DefenseAction.DROP, False, "dropped"),
    ],
)
def test_virtual_defense_executes_only_authorized_action(action, forwarded, counter):
    engine = VirtualDefenseEngine()
    safety = SafetyDecision(action, action, ("test authorization",))

    result = engine.execute(safety)

    assert result.action is action
    assert result.forwarded is forwarded
    assert result.virtual_enforcement is True
    assert engine.counters[counter] == 1
    assert sum(engine.counters.values()) == 1


def test_reset_clears_all_defense_counters():
    engine = VirtualDefenseEngine()
    engine.execute(SafetyDecision(DefenseAction.DROP, DefenseAction.DROP, ("test",)))
    engine.reset()
    assert engine.counters == {
        "allowed": 0,
        "alerted": 0,
        "rate_limited": 0,
        "dropped": 0,
    }
