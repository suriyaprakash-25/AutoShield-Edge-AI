from pathlib import Path

from autoshield.contracts import DefenseAction, RiskAssessment, RiskLevel
from autoshield.safety_policy import SafetyPolicy


POLICY = Path(__file__).resolve().parents[1] / "config" / "poc_policy.json"
RISK = RiskAssessment(RiskLevel.CRITICAL, 95, ("test",), 5, ("test: +95",))


def test_policy_maps_rule_evidence_to_virtual_actions():
    policy = SafetyPolicy(POLICY)

    assert policy.authorize({"reasons": []}, RISK).permitted_action is DefenseAction.ALLOW
    assert policy.authorize(
        {"reasons": ["UNKNOWN_ID"]}, RISK
    ).permitted_action is DefenseAction.DROP
    assert policy.authorize(
        {"reasons": ["RATE_LIMIT_EXCEEDED"]}, RISK
    ).permitted_action is DefenseAction.RATE_LIMIT
    assert policy.authorize(
        {"reasons": ["DLC_POLICY_VIOLATION"]}, RISK
    ).permitted_action is DefenseAction.ALERT


def test_ml_semantic_evidence_cannot_bypass_safety_policy():
    policy = SafetyPolicy(POLICY)
    result = policy.authorize({"reasons": ["UNKNOWN_ID", "ML_RPM"]}, RISK)

    assert result.requested_action is DefenseAction.DROP
    assert result.permitted_action is DefenseAction.ALERT
    assert any("monitor-only" in reason for reason in result.reasoning)
