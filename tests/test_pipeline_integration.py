from fastapi.testclient import TestClient

from api.main import app


def post_frame(client, timestamp, can_id, payload=None):
    return client.post(
        "/api/frame",
        json={
            "timestamp": timestamp,
            "can_id": can_id,
            "payload": payload if payload is not None else [0] * 8,
        },
    )


def test_real_unknown_id_flows_through_all_phase_d_stages():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        assert post_frame(client, 0.0, "0x700").status_code == 200
        response = post_frame(client, 0.11, "0x002").json()

        pipeline = response["pipeline_decisions"][0]["data"]
        assert pipeline["detection"]["reasons"] == ["UNKNOWN_ID"]
        assert pipeline["risk"]["level"] == "HIGH"
        assert pipeline["safety_policy"]["requested_action"] == "DROP"
        assert pipeline["safety_policy"]["permitted_action"] == "DROP"
        assert pipeline["defense"]["action"] == "DROP"
        assert pipeline["defense"]["forwarded"] is False
        assert pipeline["defense"]["virtual_enforcement"] is True

        metrics = client.get("/api/metrics").json()
        assert metrics["dropped"] == 1
        assert metrics["active_incidents"] == 1

        history = client.get("/api/incidents").json()
        assert history["total"] == 1
        assert history["incidents"][0]["final_action"] == "DROP"
        assert history["incidents"][0]["enforcement_scope"] == "virtual_simulation_only"


def test_benign_decision_is_allowed_and_not_recorded_as_incident():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        post_frame(client, 0.0, "0x002")
        response = post_frame(client, 0.11, "0x002").json()

        pipeline = response["pipeline_decisions"][0]["data"]
        assert pipeline["risk"]["level"] == "LOW"
        assert pipeline["defense"]["action"] == "ALLOW"
        assert pipeline["defense"]["forwarded"] is True
        assert client.get("/api/metrics").json()["allowed"] == 1
        assert client.get("/api/incidents").json()["total"] == 0


def test_real_rate_violation_is_virtually_rate_limited():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        for index in range(14):
            post_frame(client, index * 0.006, "0x002")
        response = post_frame(client, 0.11, "0x002").json()

        pipeline = response["pipeline_decisions"][0]["data"]
        assert pipeline["detection"]["reasons"] == ["RATE_LIMIT_EXCEEDED"]
        assert pipeline["safety_policy"]["permitted_action"] == "RATE_LIMIT"
        assert pipeline["defense"]["action"] == "RATE_LIMIT"
        assert pipeline["defense"]["forwarded"] is False
        assert client.get("/api/metrics").json()["rate_limited"] == 1


def test_real_dlc_violation_alerts_but_remains_forwarded():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        post_frame(client, 0.0, "0x002", [0] * 7)
        response = post_frame(client, 0.11, "0x002").json()

        pipeline = response["pipeline_decisions"][0]["data"]
        assert pipeline["detection"]["reasons"] == ["DLC_POLICY_VIOLATION"]
        assert pipeline["defense"]["action"] == "ALERT"
        assert pipeline["defense"]["forwarded"] is True
        assert client.get("/api/metrics").json()["alerted"] == 1


def test_repeated_real_alerts_are_persistent_and_history_is_bounded_by_request():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        post_frame(client, 0.0, "0x700")
        first = post_frame(client, 0.11, "0x700").json()
        second = post_frame(client, 0.21, "0x700").json()

        assert first["pipeline_decisions"][0]["data"]["risk"]["persistence_count"] == 1
        repeated = second["pipeline_decisions"][0]["data"]["risk"]
        assert repeated["persistence_count"] == 2
        assert repeated["level"] == "CRITICAL"
        assert "PERSISTENT_VIOLATION_2" in repeated["evidence"]

        history = client.get("/api/incidents", params={"limit": 1}).json()
        assert history["total"] == 2
        assert len(history["incidents"]) == 1


def test_reset_clears_model_pipeline_counters_persistence_and_incidents():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        post_frame(client, 0.0, "0x700")
        post_frame(client, 0.11, "0x002")

        reset = client.post("/api/simulation/reset", json={})
        assert reset.status_code == 200
        metrics = client.get("/api/metrics").json()
        assert metrics["frames_processed"] == 0
        assert metrics["current_bus_rate_fps"] == 0
        assert metrics["allowed"] == 0
        assert metrics["alerted"] == 0
        assert metrics["rate_limited"] == 0
        assert metrics["dropped"] == 0
        assert metrics["active_incidents"] == 0
        assert client.get("/api/incidents").json()["total"] == 0


def test_phase_d_pipeline_and_incident_are_published_in_real_time():
    with TestClient(app) as client:
        client.post("/api/simulation/reset", json={})
        with client.websocket_connect("/api/events") as websocket:
            assert websocket.receive_json()["event_type"] == "system_status"

            post_frame(client, 0.0, "0x700")
            assert websocket.receive_json()["event_type"] == "frame"

            post_frame(client, 0.11, "0x002")
            events = [websocket.receive_json() for _ in range(5)]
            assert [event["event_type"] for event in events] == [
                "frame",
                "detection",
                "pipeline_decision",
                "incident",
                "metrics",
            ]
            pipeline = events[2]["data"]
            assert pipeline["risk"]["level"] == "HIGH"
            assert pipeline["defense"]["action"] == "DROP"
