"""Portable runtime for AutoShield Hybrid v4 development artifact."""
from __future__ import annotations
import json
from pathlib import Path
import numpy as np
import pandas as pd

class LogisticSpecialist:
    def __init__(self, artifact):
        self.name = artifact["name"]
        self.target_id = int(artifact["target_id"])
        self.features = artifact["features"]
        self.mean = np.asarray(artifact["mean"], dtype=np.float64)
        self.scale = np.asarray(artifact["scale"], dtype=np.float64)
        self.coef = np.asarray(artifact["coef"], dtype=np.float64)
        self.intercept = float(artifact["intercept"])
        self.threshold = float(artifact["probability_threshold"])

    def probability(self, frame):
        x = frame[self.features].to_numpy(dtype=np.float64)
        z = ((x - self.mean) / self.scale) @ self.coef + self.intercept
        z = np.clip(z, -60.0, 60.0)
        return 1.0 / (1.0 + np.exp(-z))

class HybridV4Predictor:
    def __init__(self, directory):
        directory = Path(directory)
        policy = json.loads((directory / "hybrid_policy.json").read_text())
        self.window_seconds = float(policy["window_seconds"])
        self.allowlist = set(int(v) for v in policy["allowlist"])
        self.rate_limit = {
            int(k): int(v) for k,v in policy["rate_limit_count_per_100ms"].items()
        }
        self.dlc_range = {
            int(k): (float(v[0]), float(v[1]))
            for k,v in policy["dlc_mean_range"].items()
        }
        self.specialists = []
        for filename in policy["specialist_files"]:
            artifact = json.loads((directory / filename).read_text())
            self.specialists.append(LogisticSpecialist(artifact))
    def predict(self, windows):
        n = len(windows)
        alert = np.zeros(n, dtype=bool)
        reasons = [[] for _ in range(n)]
        scores = {}

        ids = windows.id.to_numpy()
        counts = windows["count"].to_numpy()
        dlc_means = windows["dlc_mean"].to_numpy()

        for i,(can_id,count,dlc_mean) in enumerate(zip(ids, counts, dlc_means)):
            can_id = int(can_id)
            if can_id not in self.allowlist:
                alert[i] = True
                reasons[i].append("UNKNOWN_ID")
            else:
                if count > self.rate_limit[can_id]:
                    alert[i] = True
                    reasons[i].append("RATE_LIMIT_EXCEEDED")
                lo,hi = self.dlc_range[can_id]
                if not (lo <= dlc_mean <= hi):
                    alert[i] = True
                    reasons[i].append("DLC_POLICY_VIOLATION")

        for specialist in self.specialists:
            mask = ids == specialist.target_id
            if not np.any(mask):
                continue
            probs = specialist.probability(windows.loc[mask])
            scores[specialist.name] = probs
            indices = np.flatnonzero(mask)
            hits = probs > specialist.threshold
            for idx, hit in zip(indices, hits):
                if hit:
                    alert[idx] = True
                    reasons[idx].append(f"ML_{specialist.name.upper()}")

        return {
            "alert": alert,
            "reasons": reasons,
            "specialist_scores": scores,
        }
