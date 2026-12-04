"""Low-dependency streaming runtime for AutoShield Hybrid v4.

Dependencies: Python standard library + NumPy.
No pandas, scikit-learn, PyTorch, ONNX Runtime, or GPU is required.
The runtime emits decisions only when a 100 ms CAN window completes.
"""
from __future__ import annotations
import json, math
from pathlib import Path
import numpy as np

WINDOW_SECONDS = 0.1

class Specialist:
    def __init__(self, artifact):
        self.name = artifact["name"]
        self.target_id = int(artifact["target_id"])
        self.features = tuple(artifact["features"])
        self.mean = np.asarray(artifact["mean"], dtype=np.float64)
        self.scale = np.asarray(artifact["scale"], dtype=np.float64)
        self.coef = np.asarray(artifact["coef"], dtype=np.float64)
        self.intercept = float(artifact["intercept"])
        self.threshold = float(artifact["probability_threshold"])

    def probability(self, row):
        x = np.fromiter((row[k] for k in self.features), dtype=np.float64)
        z = float(((x - self.mean) / self.scale) @ self.coef + self.intercept)
        z = min(60.0, max(-60.0, z))
        return 1.0 / (1.0 + math.exp(-z))

class StreamingWindow:
    def __init__(self, window_seconds=WINDOW_SECONDS):
        self.window_seconds = float(window_seconds)
        self.current_window = None
        self.last_timestamp = None
        self.states = {}

    @staticmethod
    def _std(total, squared, count):
        if count <= 1:
            return 0.0
        return math.sqrt(max(0.0, (squared - total * total / count) / (count - 1)))

    def reset(self):
        self.current_window = None
        self.last_timestamp = None
        self.states.clear()
    def push(self, timestamp, can_id, payload):
        timestamp = float(timestamp)
        can_id = int(can_id)
        payload = tuple(int(v) for v in payload)
        if not math.isfinite(timestamp) or not 0 <= can_id <= 0x7FF:
            raise ValueError("Invalid CAN frame")
        if len(payload) > 8 or any(v < 0 or v > 255 for v in payload):
            raise ValueError("Invalid CAN payload")
        if self.last_timestamp is not None and timestamp < self.last_timestamp:
            raise ValueError("Timestamp moved backwards; reset at session boundary")

        window = int(math.floor(timestamp / self.window_seconds))
        emitted = None
        if self.current_window is not None and window != self.current_window:
            emitted = self.finish()

        self.current_window = window
        self.last_timestamp = timestamp
        state = self.states.setdefault(can_id, {
            "n": 0, "last": None, "iat": 0.0, "iat2": 0.0,
            "dlc": 0.0, "dlc2": 0.0,
            "sum": [0.0] * 8, "sum2": [0.0] * 8, "valid": [0] * 8,
        })
        if state["last"] is not None:
            delta = timestamp - state["last"]
            state["iat"] += delta
            state["iat2"] += delta * delta
        state["last"] = timestamp
        state["n"] += 1
        dlc = len(payload)
        state["dlc"] += dlc
        state["dlc2"] += dlc * dlc
        for i, value in enumerate(payload):
            state["sum"][i] += value
            state["sum2"][i] += value * value
            state["valid"][i] += 1
        return emitted

    def finish(self):
        if self.current_window is None:
            return []
        bus_count = sum(s["n"] for s in self.states.values())
        bus_ids = len(self.states)
        rows = []
        for can_id in sorted(self.states):
            s = self.states[can_id]
            n = s["n"]
            row = {
                "id": can_id, "window": self.current_window, "count": n,
                "log_count": math.log1p(n), "log_bus_count": math.log1p(bus_count),
                "bus_ids": bus_ids,
                "iat_mean": s["iat"] / max(1, n - 1) / self.window_seconds,
                "iat_std": self._std(s["iat"], s["iat2"], n - 1) / self.window_seconds,
                "dlc_mean": s["dlc"] / n / 8.0,
                "dlc_std": self._std(s["dlc"], s["dlc2"], n) / 8.0,
            }
            for i in range(8):
                valid = s["valid"][i]
                row[f"b{i}_mean"] = s["sum"][i] / max(1, valid) / 255.0
                row[f"b{i}_std"] = self._std(
                    s["sum"][i], s["sum2"][i], valid
                ) / 255.0
            rows.append(row)
        self.states = {}
        return rows

class HybridV4EdgeRuntime:
    def __init__(self, directory):
        directory = Path(directory)
        policy = json.loads((directory / "hybrid_policy.json").read_text())
        self.allowlist = set(int(v) for v in policy["allowlist"])
        self.rate_limit = {
            int(k): int(v) for k, v in policy["rate_limit_count_per_100ms"].items()
        }
        self.dlc_range = {
            int(k): (float(v[0]), float(v[1]))
            for k, v in policy["dlc_mean_range"].items()
        }
        self.specialists = {}
        for filename in policy["specialist_files"]:
            spec = Specialist(json.loads((directory / filename).read_text()))
            self.specialists[spec.target_id] = spec
        self.accumulator = StreamingWindow(float(policy["window_seconds"]))

    def evaluate_rows(self, rows):
        decisions = []
        for row in rows:
            can_id = int(row["id"])
            reasons = []
            score = None
            if can_id not in self.allowlist:
                reasons.append("UNKNOWN_ID")
            else:
                if row["count"] > self.rate_limit[can_id]:
                    reasons.append("RATE_LIMIT_EXCEEDED")
                lo, hi = self.dlc_range[can_id]
                if not lo <= row["dlc_mean"] <= hi:
                    reasons.append("DLC_POLICY_VIOLATION")
            specialist = self.specialists.get(can_id)
            if specialist is not None:
                score = specialist.probability(row)
                if score > specialist.threshold:
                    reasons.append(f"ML_{specialist.name.upper()}")
            decisions.append({
                "window": row["window"], "can_id": can_id,
                "alert": bool(reasons), "reasons": reasons,
                "specialist_probability": score,
            })
        return decisions
    def push(self, timestamp, can_id, payload):
        completed = self.accumulator.push(timestamp, can_id, payload)
        if completed is None:
            return []
        return self.evaluate_rows(completed)

    def flush(self):
        return self.evaluate_rows(self.accumulator.finish())

    def reset(self):
        self.accumulator.reset()
