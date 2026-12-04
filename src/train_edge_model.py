"""Leakage-resistant B200 training and model-selection pipeline.

The neural model is fitted only on chronological normal-traffic training data.
Normal validation data controls early stopping, a separate normal calibration
partition fixes the anomaly threshold, and attack recordings are split into
model-selection and final-test halves before candidate comparison.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import time
from dataclasses import asdict
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import precision_recall_fscore_support
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from edge_model import (
    EdgeModelConfig,
    FeatureScaler,
    TinyGRUPredictor,
    build_prediction_sequences,
    chronological_split,
    count_parameters,
    reconstruction_errors,
    save_edge_bundle,
    split_attack_validation_test,
)
from feature_extraction import (
    FEATURE_COLUMNS,
    build_baseline_profile,
    extract_window_features,
    load_can_csv,
)


DEFAULT_CANDIDATES = (
    EdgeModelConfig(seq_len=8, hidden_dim=16),
    EdgeModelConfig(seq_len=16, hidden_dim=24),
    EdgeModelConfig(seq_len=16, hidden_dim=32),
    EdgeModelConfig(seq_len=32, hidden_dim=32),
    EdgeModelConfig(seq_len=16, hidden_dim=48),
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="../data")
    parser.add_argument("--output-dir", default="../models/edge_v1")
    parser.add_argument("--report", default="../reports/edge_training_report.json")
    parser.add_argument("--epochs", type=int, default=80)
    parser.add_argument("--batch-size", type=int, default=4096)
    parser.add_argument("--learning-rate", type=float, default=1e-3)
    parser.add_argument("--threshold-quantile", type=float, default=0.995)
    parser.add_argument("--seeds", default="17,29,41")
    parser.add_argument("--smoke", action="store_true", help="Run one tiny candidate for two epochs")
    return parser.parse_args()


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def metrics(labels: np.ndarray, predictions: np.ndarray) -> dict:
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0
    )
    tn = int(np.sum((labels == 0) & (predictions == 0)))
    fp = int(np.sum((labels == 0) & (predictions == 1)))
    fn = int(np.sum((labels == 1) & (predictions == 0)))
    tp = int(np.sum((labels == 1) & (predictions == 1)))
    return {
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
    }


def train_one(
    config: EdgeModelConfig,
    seed: int,
    train_arrays: tuple[np.ndarray, np.ndarray],
    validation_arrays: tuple[np.ndarray, np.ndarray],
    device: torch.device,
    epochs: int,
    batch_size: int,
    learning_rate: float,
) -> tuple[TinyGRUPredictor, dict]:
    set_seed(seed)
    train_x, train_y = train_arrays
    val_x, val_y = validation_arrays
    model = TinyGRUPredictor(train_y.shape[1], config).to(device)
    loader = DataLoader(
        TensorDataset(torch.from_numpy(train_x), torch.from_numpy(train_y)),
        batch_size=batch_size,
        shuffle=True,
        pin_memory=device.type == "cuda",
        num_workers=min(4, os.cpu_count() or 1),
        persistent_workers=(os.cpu_count() or 1) > 1,
    )
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=1e-5)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)
    loss_fn = nn.SmoothL1Loss(beta=0.5)
    best_loss = float("inf")
    best_state: dict[str, torch.Tensor] | None = None
    patience = 10
    stale_epochs = 0
    start = time.perf_counter()

    for epoch in range(1, epochs + 1):
        model.train()
        for history, target in loader:
            history = history.to(device, non_blocking=True)
            target = target.to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)
            with torch.autocast(
                device_type=device.type,
                dtype=torch.bfloat16,
                enabled=device.type == "cuda",
            ):
                loss = loss_fn(model(history), target)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
        scheduler.step()

        validation_error = reconstruction_errors(model, val_x, val_y, device, batch_size)
        validation_loss = float(validation_error.mean())
        if validation_loss < best_loss - 1e-7:
            best_loss = validation_loss
            stale_epochs = 0
            best_state = {name: value.detach().cpu().clone() for name, value in model.state_dict().items()}
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                break

    if best_state is None:
        raise RuntimeError("Training did not produce a checkpoint")
    model.load_state_dict(best_state)
    return model, {
        "best_normal_validation_mse": best_loss,
        "epochs_completed": epoch,
        "training_seconds": time.perf_counter() - start,
    }


def prepare_features(data_dir: Path) -> tuple[dict, dict, dict]:
    paths = {name: data_dir / f"can_{name}.csv" for name in ("normal", "dos", "fuzzy")}
    separate_spoof = {
        "spoof_rpm": data_dir / "can_spoof_rpm.csv",
        "spoof_gear": data_dir / "can_spoof_gear.csv",
    }
    if all(path.exists() for path in separate_spoof.values()):
        paths.update(separate_spoof)
    else:
        paths["spoof"] = data_dir / "can_spoof.csv"
    missing = [str(path) for path in paths.values() if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Missing datasets: {missing}")

    normal_frames = load_can_csv(str(paths["normal"]))
    ordered_windows = np.floor(
        (normal_frames["Timestamp"] - normal_frames["Timestamp"].min()) / 0.2
    )
    boundary = np.quantile(ordered_windows, 0.70)
    baseline_frames = normal_frames[ordered_windows < boundary].copy()
    profile, known_ids = build_baseline_profile(baseline_frames)
    normal_features = extract_window_features(normal_frames, 200, profile, known_ids)

    attack_features = {}
    for scenario in (name for name in paths if name != "normal"):
        frames = load_can_csv(str(paths[scenario]))
        attack_features[scenario] = extract_window_features(frames, 200, profile, known_ids)
    manifest = {
        name: {"path": str(path.resolve()), "bytes": path.stat().st_size, "sha256": sha256(path)}
        for name, path in paths.items()
    }
    return {"normal": normal_features, **attack_features}, manifest, {
        "known_ids": sorted(known_ids),
        "baseline_training_frames": len(baseline_frames),
    }


def make_arrays(feature_sets: dict, config: EdgeModelConfig, scaler: FeatureScaler) -> dict:
    result = {}
    for name, frame in feature_sets.items():
        result[name] = build_prediction_sequences(frame, FEATURE_COLUMNS, scaler, config.seq_len)
    return result


def score_scenarios(
    model: TinyGRUPredictor,
    arrays: dict,
    threshold: float,
    device: torch.device,
    batch_size: int,
) -> dict:
    report = {}
    for scenario, (history, target, labels, index) in arrays.items():
        errors = reconstruction_errors(model, history, target, device, batch_size)
        new_id = np.asarray([item[2] for item in index], dtype=bool)
        predictions = (errors > threshold) | new_id
        report[scenario] = metrics(labels, predictions.astype(np.int64))
        report[scenario]["scored_rows"] = int(len(labels))
    return report


def macro_f1(report: dict) -> float:
    return float(np.mean([value["f1"] for value in report.values()]))


def minimum_recall(report: dict) -> float:
    return float(min(value["recall"] for value in report.values()))


def main() -> None:
    args = parse_args()
    if not 0.9 <= args.threshold_quantile < 1:
        raise ValueError("--threshold-quantile must be in [0.9, 1.0)")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Training device: {device}")
    if device.type == "cuda":
        print(f"GPU: {torch.cuda.get_device_name(0)}")

    feature_sets, dataset_manifest, baseline_meta = prepare_features(Path(args.data_dir))
    normal_train, normal_validation, normal_calibration = chronological_split(feature_sets.pop("normal"))
    attacks = {
        name: split_attack_validation_test(frame)
        for name, frame in feature_sets.items()
    }
    attack_validation = {name: parts[0] for name, parts in attacks.items()}
    attack_test = {name: parts[1] for name, parts in attacks.items()}
    scaler = FeatureScaler.fit(normal_train[FEATURE_COLUMNS].fillna(0).to_numpy(dtype=np.float32))

    candidates = (EdgeModelConfig(seq_len=8, hidden_dim=8),) if args.smoke else DEFAULT_CANDIDATES
    seeds = [17] if args.smoke else [int(value) for value in args.seeds.split(",") if value.strip()]
    epochs = 2 if args.smoke else args.epochs
    leaderboard = []
    checkpoints: dict[tuple, TinyGRUPredictor] = {}

    for config in candidates:
        normal_arrays = make_arrays(
            {
                "train": normal_train,
                "validation": normal_validation,
                "calibration": normal_calibration,
            },
            config,
            scaler,
        )
        validation_arrays = make_arrays(attack_validation, config, scaler)
        test_arrays = make_arrays(attack_test, config, scaler)
        for seed in seeds:
            print(f"Candidate {asdict(config)}, seed={seed}")
            model, training = train_one(
                config,
                seed,
                normal_arrays["train"][:2],
                normal_arrays["validation"][:2],
                device,
                epochs,
                args.batch_size,
                args.learning_rate,
            )
            calibration_errors = reconstruction_errors(
                model,
                normal_arrays["calibration"][0],
                normal_arrays["calibration"][1],
                device,
                args.batch_size,
            )
            if not len(calibration_errors):
                raise RuntimeError("Calibration partition produced no complete sequences")
            threshold = float(np.quantile(calibration_errors, args.threshold_quantile))
            validation_report = score_scenarios(
                model, validation_arrays, threshold, device, args.batch_size
            )
            test_report = score_scenarios(model, test_arrays, threshold, device, args.batch_size)
            row = {
                "config": asdict(config),
                "seed": seed,
                "parameters": count_parameters(model),
                "threshold": threshold,
                "validation_macro_f1": macro_f1(validation_report),
                "validation_minimum_recall": minimum_recall(validation_report),
                "validation": validation_report,
                "final_test": test_report,
                **training,
            }
            leaderboard.append(row)
            checkpoints[(config.seq_len, config.hidden_dim, config.num_layers, seed)] = model.cpu()

    config_summaries = []
    for config in candidates:
        rows = [row for row in leaderboard if row["config"] == asdict(config)]
        config_summaries.append(
            {
                "config": asdict(config),
                "parameters": rows[0]["parameters"],
                "mean_validation_macro_f1": float(
                    np.mean([row["validation_macro_f1"] for row in rows])
                ),
                "std_validation_macro_f1": float(
                    np.std([row["validation_macro_f1"] for row in rows])
                ),
                "mean_validation_minimum_recall": float(
                    np.mean([row["validation_minimum_recall"] for row in rows])
                ),
            }
        )

    recall_ready = [
        summary for summary in config_summaries
        if summary["mean_validation_minimum_recall"] >= 0.99
    ]
    pool = recall_ready or config_summaries
    best_f1 = max(summary["mean_validation_macro_f1"] for summary in pool)
    eligible = [
        summary for summary in pool
        if summary["mean_validation_macro_f1"] >= best_f1 - 0.005
    ]
    selected_summary = min(
        eligible,
        key=lambda summary: (summary["parameters"], -summary["mean_validation_macro_f1"]),
    )
    # Architecture is selected from repeated-seed means; use the lowest fixed
    # seed for the saved artifact rather than cherry-picking the luckiest seed.
    selected = next(
        row for row in leaderboard
        if row["config"] == selected_summary["config"] and row["seed"] == min(seeds)
    )
    selected_config = EdgeModelConfig(**selected["config"])
    key = (
        selected_config.seq_len,
        selected_config.hidden_dim,
        selected_config.num_layers,
        selected["seed"],
    )
    selected_model = checkpoints[key]

    report = {
        "schema_version": 1,
        "selection_rule": (
            "require mean minimum per-scenario validation recall >= 0.99 when possible; "
            "then highest repeated-seed mean macro-F1; within 0.005 choose fewest parameters; "
            "save the lowest fixed seed"
        ),
        "model_training_uses_attack_labels": False,
        "attack_validation_used_for_architecture_selection": True,
        "final_test_used_for_selection": False,
        "device": str(device),
        "dataset_manifest": dataset_manifest,
        "baseline": baseline_meta,
        "normal_feature_rows": {
            "train": len(normal_train),
            "validation": len(normal_validation),
            "calibration": len(normal_calibration),
        },
        "threshold_quantile": args.threshold_quantile,
        "selected": selected,
        "selected_config_summary": selected_summary,
        "config_summaries": sorted(
            config_summaries,
            key=lambda summary: summary["mean_validation_macro_f1"],
            reverse=True,
        ),
        "leaderboard": sorted(leaderboard, key=lambda row: row["validation_macro_f1"], reverse=True),
    }
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    save_edge_bundle(
        args.output_dir,
        selected_model,
        selected_config,
        scaler,
        FEATURE_COLUMNS,
        selected["threshold"],
        {
            "selected_seed": selected["seed"],
            "validation_macro_f1": selected["validation_macro_f1"],
            "final_test": selected["final_test"],
            "dataset_sha256": {name: item["sha256"] for name, item in dataset_manifest.items()},
        },
    )
    print(f"Selected model: {selected_config}, seed={selected['seed']}")
    print(f"Report: {report_path}")
    print(f"Bundle: {Path(args.output_dir)}")


if __name__ == "__main__":
    main()

