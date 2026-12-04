import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from edge_model import (  # noqa: E402
    FeatureScaler,
    build_prediction_sequences,
    chronological_split,
)
from feature_extraction import _compute_entropy_vectorized  # noqa: E402
from normalize_hcrl import _parse_hcrl_fields  # noqa: E402


FEATURES = ["f1", "f2"]


def _feature_table() -> pd.DataFrame:
    rows = []
    for window in range(20):
        for can_id in ("0100", "0200"):
            rows.append(
                {
                    "window_start": float(window),
                    "CAN_ID": can_id,
                    "f1": float(window),
                    "f2": float(window + 1),
                    "is_new_id": 0,
                    "label": int(window >= 15),
                }
            )
    return pd.DataFrame(rows)


def test_chronological_split_has_disjoint_boundaries():
    train, validation, calibration = chronological_split(_feature_table())
    assert train["window_start"].max() < validation["window_start"].min()
    assert validation["window_start"].max() < calibration["window_start"].min()


def test_sequences_never_cross_partition_boundary():
    train, validation, _ = chronological_split(_feature_table())
    scaler = FeatureScaler.fit(train[FEATURES].to_numpy())
    history, target, labels, index = build_prediction_sequences(
        validation, FEATURES, scaler, seq_len=2
    )
    assert len(history) == len(target) == len(labels) == len(index)
    validation_start = validation["window_start"].min()
    assert all(window >= validation_start + 2 for _, window, _ in index)


def test_scaler_is_fitted_only_from_supplied_values():
    scaler = FeatureScaler.fit(np.array([[1.0, 4.0], [3.0, 8.0]], dtype=np.float32))
    np.testing.assert_allclose(scaler.mean, [2.0, 6.0])
    np.testing.assert_allclose(scaler.transform([[2.0, 6.0]]), [[0.0, 0.0]])


def test_variable_dlc_entropy_ignores_padding():
    frame = pd.DataFrame(
        [{"DLC": 2, "DATA0": "00", "DATA1": "FF", **{f"DATA{i}": "00" for i in range(2, 8)}}]
    )
    entropy = _compute_entropy_vectorized(frame, [f"DATA{i}" for i in range(8)])
    np.testing.assert_allclose(entropy, [1.0])


def test_hcrl_short_payload_keeps_flag_in_last_column():
    row = _parse_hcrl_fields(["1.0", "abc", "3", "01", "02", "03", "T"])
    assert row is not None
    assert row["CAN_ID"] == "0ABC"
    assert row["DLC"] == "3"
    assert row["DATA2"] == "03"
    assert row["DATA3"] == "00"
    assert row["Flag"] == "T"

