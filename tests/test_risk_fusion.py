from pathlib import Path

from autoshield.contracts import RiskLevel
from autoshield.risk_fusion import RiskFusion


POLICY = Path(__file__).resolve().parents[1] / "config" / "poc_policy.json"


def decision(can_id=0x700, reasons=None, window=0):
    return {"can_id": can_id, "reasons": reasons or [], "window": window}


def test_risk_is_deterministic_and_explains_calculation():
    fusion = RiskFusion(POLICY)
    result = fusion.assess(decision(reasons=["UNKNOWN_ID"]))

    assert result.level is RiskLevel.HIGH
    assert result.score == 65
    assert result.evidence == ("UNKNOWN_ID",)
    assert result.calculation == ("UNKNOWN_ID: +65",)


def test_persistent_violation_raises_risk_and_benign_window_resets_it():
    fusion = RiskFusion(POLICY)
    fusion.assess(decision(reasons=["RATE_LIMIT_EXCEEDED"], window=0))
    second = fusion.assess(decision(reasons=["RATE_LIMIT_EXCEEDED"], window=1))
    third = fusion.assess(decision(reasons=["RATE_LIMIT_EXCEEDED"], window=2))

    assert second.persistence_count == 2
    assert second.score == 65
    assert "PERSISTENT_VIOLATION_2" in second.evidence
    assert third.level is RiskLevel.HIGH
    assert third.score == 70

    fusion.assess(decision(reasons=[], window=3))
    after_reset = fusion.assess(decision(reasons=["RATE_LIMIT_EXCEEDED"], window=4))
    assert after_reset.persistence_count == 1
    assert after_reset.score == 55


def test_specialist_probability_is_context_not_a_risk_score():
    fusion = RiskFusion(POLICY)
    low_probability = fusion.assess(
        {"can_id": 0x316, "reasons": ["ML_RPM"], "specialist_probability": 0.51}
    )
    fusion.reset()
    high_probability = fusion.assess(
        {"can_id": 0x316, "reasons": ["ML_RPM"], "specialist_probability": 0.99}
    )
    assert low_probability.score == high_probability.score == 50
