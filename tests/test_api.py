import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from api.main import app  # noqa: E402


def test_health_and_model_info_report_verified_hybrid_v4():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "online"
        assert health.json()["artifact_integrity"] == "verified"

        info = client.get("/api/model/info")
        assert info.status_code == 200
        assert info.json()["model"] == "Hybrid-v4"
        assert info.json()["allowlisted_ids"] == 38


def test_local_frontend_dev_and_preview_origins_are_allowed():
    with TestClient(app) as client:
        for origin in ("http://127.0.0.1:5173", "http://127.0.0.1:4173"):
            response = client.options(
                "/api/health",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert response.status_code == 200
            assert response.headers["access-control-allow-origin"] == origin


def test_frame_ingestion_emits_real_window_decision_and_updates_metrics():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        first = client.post(
            "/api/frame",
            json={"timestamp": 0.0, "can_id": "0x002", "payload": [0] * 8},
        )
        assert first.status_code == 200
        assert first.json()["decisions"] == []

        second = client.post(
            "/api/frame",
            json={"timestamp": 0.11, "can_id": "0x002", "payload": [0] * 8},
        )
        assert second.status_code == 200
        decision = second.json()["decisions"][0]["data"]
        assert decision["can_id"] == "0x002"
        assert decision["alert"] is False
        assert decision["reasons"] == []

        metrics = client.get("/api/metrics").json()
        assert metrics["frames_processed"] == 2
        assert metrics["detection_windows"] == 1
        assert metrics["model_alerts"] == 0
        assert metrics["current_bus_rate_fps"] == 2


def test_malformed_frame_is_rejected():
    with TestClient(app) as client:
        response = client.post(
            "/api/frame",
            json={"timestamp": 0.0, "can_id": "0x800", "payload": [0] * 8},
        )
        assert response.status_code == 422

        too_long = client.post(
            "/api/frame",
            json={"timestamp": 0.0, "can_id": "0x002", "payload": [0] * 9},
        )
        assert too_long.status_code == 422


def test_event_websocket_uses_versioned_envelope():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        with client.websocket_connect("/api/events") as websocket:
            initial = websocket.receive_json()
            assert initial["schema_version"] == 1
            assert initial["event_type"] == "system_status"
            assert initial["data"]["status"] == "online"

            response = client.post(
                "/api/frame",
                json={"timestamp": 0.0, "can_id": "0x002", "payload": [0] * 8},
            )
            assert response.status_code == 200
            event = websocket.receive_json()
            assert event["schema_version"] == 1
            assert event["event_type"] == "frame"
            assert event["data"]["can_id"] == "0x002"
