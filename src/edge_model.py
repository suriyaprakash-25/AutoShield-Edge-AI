"""Compact causal model and sequence utilities for AutoShield Edge AI.

The B200 is used to search and train this model quickly.  The deployed model is
deliberately small: it predicts the next per-CAN-ID feature vector from recent
history and treats a large prediction error as anomalous.  Prediction is causal,
so offline evaluation and live inference use the same information boundary.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch import nn


@dataclass(frozen=True)
class EdgeModelConfig:
    seq_len: int = 16
    hidden_dim: int = 32
    num_layers: int = 1
    dropout: float = 0.0


@dataclass
class FeatureScaler:
    mean: np.ndarray
    scale: np.ndarray

    @classmethod
    def fit(cls, values: np.ndarray) -> "FeatureScaler":
        values = np.asarray(values, dtype=np.float32)
        mean = values.mean(axis=0, dtype=np.float64).astype(np.float32)
        scale = values.std(axis=0, dtype=np.float64).astype(np.float32)
        scale[scale < 1e-6] = 1.0
        return cls(mean=mean, scale=scale)

    def transform(self, values: np.ndarray) -> np.ndarray:
        return (np.asarray(values, dtype=np.float32) - self.mean) / self.scale

    def inverse_transform(self, values: np.ndarray) -> np.ndarray:
        return np.asarray(values, dtype=np.float32) * self.scale + self.mean

    def to_dict(self) -> dict:
        return {"mean": self.mean.tolist(), "scale": self.scale.tolist()}

    @classmethod
    def from_dict(cls, value: dict) -> "FeatureScaler":
        return cls(
            mean=np.asarray(value["mean"], dtype=np.float32),
            scale=np.asarray(value["scale"], dtype=np.float32),
        )


class TinyGRUPredictor(nn.Module):
    """Predict the next feature vector from a fixed causal history."""

    def __init__(self, n_features: int, config: EdgeModelConfig):
        super().__init__()
        dropout = config.dropout if config.num_layers > 1 else 0.0
        self.gru = nn.GRU(
            input_size=n_features,
            hidden_size=config.hidden_dim,
            num_layers=config.num_layers,
            dropout=dropout,
            batch_first=True,
        )
        self.head = nn.Sequential(
            nn.LayerNorm(config.hidden_dim),
            nn.Linear(config.hidden_dim, n_features),
        )

    def forward(self, history: torch.Tensor) -> torch.Tensor:
        output, _ = self.gru(history)
        return self.head(output[:, -1, :])


def chronological_split(
    feature_df: pd.DataFrame,
    train_fraction: float = 0.70,
    validation_fraction: float = 0.15,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split by time boundaries before sequence construction.

    This prevents overlapping sequences from sharing observations across train,
    validation, and calibration partitions.
    """
    if feature_df.empty:
        raise ValueError("Cannot split an empty feature table")
    if not 0 < train_fraction < 1 or not 0 < validation_fraction < 1:
        raise ValueError("Split fractions must be between zero and one")
    if train_fraction + validation_fraction >= 1:
        raise ValueError("Train and validation fractions must leave calibration data")

    windows = np.sort(feature_df["window_start"].unique())
    train_index = max(1, min(len(windows) - 2, int(len(windows) * train_fraction)))
    validation_index = max(
        train_index + 1,
        min(len(windows) - 1, int(len(windows) * (train_fraction + validation_fraction))),
    )
    train_end = windows[train_index]
    validation_end = windows[validation_index]
    return (
        feature_df[feature_df["window_start"] < train_end].copy(),
        feature_df[
            (feature_df["window_start"] >= train_end)
            & (feature_df["window_start"] < validation_end)
        ].copy(),
        feature_df[feature_df["window_start"] >= validation_end].copy(),
    )


def split_attack_validation_test(feature_df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Create chronological model-selection and untouched final-test halves."""
    windows = np.sort(feature_df["window_start"].unique())
    if len(windows) < 2:
        raise ValueError("Attack dataset needs at least two windows")
    boundary = windows[len(windows) // 2]
    return (
        feature_df[feature_df["window_start"] < boundary].copy(),
        feature_df[feature_df["window_start"] >= boundary].copy(),
    )


def build_prediction_sequences(
    feature_df: pd.DataFrame,
    feature_columns: list[str],
    scaler: FeatureScaler,
    seq_len: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[tuple[str, float, int]]]:
    """Build complete causal histories within one already-isolated partition.

    No padding is used.  A new CAN ID therefore has an explicit warm-up period
    of ``seq_len`` observations before neural scoring; deterministic new-ID
    policy can still flag it immediately in the hybrid detector.
    """
    histories: list[np.ndarray] = []
    targets: list[np.ndarray] = []
    labels: list[int] = []
    index: list[tuple[str, float, int]] = []

    for can_id, group in feature_df.groupby("CAN_ID", sort=False):
        group = group.sort_values("window_start")
        raw = group[feature_columns].fillna(0).to_numpy(dtype=np.float32)
        scaled = scaler.transform(raw)
        group_labels = group.get("label", pd.Series(0, index=group.index)).fillna(0).astype(int).to_numpy()
        group_windows = group["window_start"].to_numpy(dtype=np.float64)
        group_new_ids = group["is_new_id"].fillna(0).astype(int).to_numpy()

        for position in range(seq_len, len(group)):
            histories.append(scaled[position - seq_len : position])
            targets.append(scaled[position])
            labels.append(int(group_labels[position]))
            index.append((str(can_id), float(group_windows[position]), int(group_new_ids[position])))

    n_features = len(feature_columns)
    if not histories:
        return (
            np.empty((0, seq_len, n_features), dtype=np.float32),
            np.empty((0, n_features), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
            [],
        )
    return (
        np.asarray(histories, dtype=np.float32),
        np.asarray(targets, dtype=np.float32),
        np.asarray(labels, dtype=np.int64),
        index,
    )


def reconstruction_errors(
    model: nn.Module,
    histories: np.ndarray,
    targets: np.ndarray,
    device: torch.device,
    batch_size: int = 4096,
) -> np.ndarray:
    model.eval()
    scores: list[np.ndarray] = []
    with torch.inference_mode():
        for start in range(0, len(histories), batch_size):
            x = torch.from_numpy(histories[start : start + batch_size]).to(device)
            y = torch.from_numpy(targets[start : start + batch_size]).to(device)
            prediction = model(x)
            error = torch.mean((prediction - y) ** 2, dim=1)
            scores.append(error.float().cpu().numpy())
    return np.concatenate(scores) if scores else np.empty((0,), dtype=np.float32)


def count_parameters(model: nn.Module) -> int:
    return sum(parameter.numel() for parameter in model.parameters())


def save_edge_bundle(
    output_dir: str | Path,
    model: TinyGRUPredictor,
    config: EdgeModelConfig,
    scaler: FeatureScaler,
    feature_columns: list[str],
    threshold: float,
    metadata: dict,
) -> None:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    model = model.cpu().eval()
    torch.save(model.state_dict(), output / "model.pt")
    example = torch.zeros(1, config.seq_len, len(feature_columns), dtype=torch.float32)
    scripted = torch.jit.trace(model, example)
    scripted.save(str(output / "model.ts"))
    onnx_exported = False
    try:
        import onnx  # noqa: F401

        torch.onnx.export(
            model,
            example,
            output / "model.onnx",
            input_names=["history"],
            output_names=["prediction"],
            dynamic_axes={"history": {0: "batch"}, "prediction": {0: "batch"}},
            opset_version=17,
        )
        onnx_exported = True
    except ImportError:
        pass
    bundle = {
        "schema_version": 1,
        "architecture": "tiny_gru_predictor",
        "config": asdict(config),
        "feature_columns": feature_columns,
        "scaler": scaler.to_dict(),
        "threshold": float(threshold),
        "parameters": count_parameters(model),
        "artifacts": {
            "pytorch_state_dict": "model.pt",
            "torchscript": "model.ts",
            "onnx": "model.onnx" if onnx_exported else None,
        },
        "metadata": metadata,
    }
    (output / "model.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")

