import json
import shutil
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autoshield.model_runtime import ArtifactIntegrityError, FrozenHybridV4  # noqa: E402


def test_frozen_model_integrity_and_metadata():
    model = FrozenHybridV4(ROOT / "AutoShield_Model")
    info = model.info
    assert info["model"] == "Hybrid-v4"
    assert info["artifact_integrity"]["status"] == "verified"
    assert info["allowlisted_ids"] == 38
    assert {item["can_id"] for item in info["specialists"]} == {"0x316", "0x43F"}
    assert all(item["feature_count"] == 23 for item in info["specialists"])


def test_known_benign_policy_smoke_window_is_allowed():
    model = FrozenHybridV4(ROOT / "AutoShield_Model")
    assert model.push(0.0, "0x002", [0] * 8) == []
    decisions = model.push(0.11, "0x002", [0] * 8)
    assert len(decisions) == 1
    assert decisions[0]["can_id"] == 0x002
    assert decisions[0]["alert"] is False
    assert decisions[0]["reasons"] == []


def test_unknown_id_uses_real_hybrid_reason():
    model = FrozenHybridV4(ROOT / "AutoShield_Model")
    model.push(0.0, "0x777", [0] * 8)
    decisions = model.push(0.11, "0x002", [0] * 8)
    assert decisions[0]["alert"] is True
    assert decisions[0]["reasons"] == ["UNKNOWN_ID"]


def test_corrupted_artifact_is_rejected(tmp_path):
    package = tmp_path / "AutoShield_Model"
    shutil.copytree(ROOT / "AutoShield_Model", package)
    artifact = package / "hybrid_policy.json"
    policy = json.loads(artifact.read_text(encoding="utf-8"))
    policy["window_seconds"] = 0.2
    artifact.write_text(json.dumps(policy), encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError, match="checksum mismatch"):
        FrozenHybridV4(package)
