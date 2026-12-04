"""Verified adapter around the immutable Hybrid-v4 edge runtime."""

from __future__ import annotations

import hashlib
import json
import math
import re
import types
from pathlib import Path
from threading import RLock
from typing import Any, Iterable


REQUIRED_ARTIFACTS = {
    "hybrid_policy.json",
    "gear_specialist.json",
    "rpm_specialist.json",
    "hybrid_v4_edge_runtime.py",
    "SHA256SUMS",
}
CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


class ArtifactIntegrityError(RuntimeError):
    """Raised when the frozen deployment package is missing or corrupted."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifacts(directory: Path) -> dict[str, Any]:
    directory = directory.resolve()
    if not directory.is_dir():
        raise ArtifactIntegrityError(f"Hybrid-v4 model directory not found: {directory}")

    missing = sorted(name for name in REQUIRED_ARTIFACTS if not (directory / name).is_file())
    if missing:
        raise ArtifactIntegrityError(
            f"Hybrid-v4 package is incomplete; missing: {', '.join(missing)}"
        )

    checksum_path = directory / "SHA256SUMS"
    expected: dict[str, str] = {}
    for line_number, raw_line in enumerate(checksum_path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw_line.strip():
            continue
        match = CHECKSUM_LINE.match(raw_line)
        if not match:
            raise ArtifactIntegrityError(
                f"Malformed SHA256SUMS entry at line {line_number}"
            )
        expected[match.group(2)] = match.group(1).lower()

    if not expected:
        raise ArtifactIntegrityError("SHA256SUMS contains no artifact entries")

    checked: dict[str, str] = {}
    failures: list[str] = []
    for name, wanted in expected.items():
        path = directory / name
        if not path.is_file():
            failures.append(f"{name}: missing")
            continue
        actual = _sha256(path)
        checked[name] = actual
        if actual != wanted:
            failures.append(f"{name}: checksum mismatch")

    if failures:
        raise ArtifactIntegrityError(
            "Hybrid-v4 artifact integrity check failed: " + "; ".join(failures)
        )

    return {
        "status": "verified",
        "manifest": str(checksum_path),
        "files_verified": len(checked),
        "sha256": checked,
    }


def _load_runtime_class(source_path: Path):
    """Load authoritative source without creating files in the frozen directory."""
    module = types.ModuleType("autoshield_frozen_hybrid_v4_edge_runtime")
    module.__file__ = str(source_path)
    source = source_path.read_text(encoding="utf-8")
    exec(compile(source, str(source_path), "exec"), module.__dict__)
    try:
        return module.HybridV4EdgeRuntime
    except AttributeError as exc:
        raise ArtifactIntegrityError(
            "hybrid_v4_edge_runtime.py does not expose HybridV4EdgeRuntime"
        ) from exc


def parse_can_id(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError("CAN ID must be an integer or hexadecimal string")
    if isinstance(value, int):
        can_id = value
    elif isinstance(value, str):
        text = value.strip().lower()
        if not text:
            raise ValueError("CAN ID cannot be empty")
        if text.startswith("0x"):
            text = text[2:]
        try:
            can_id = int(text, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid hexadecimal CAN ID: {value!r}") from exc
    else:
        raise ValueError("CAN ID must be an integer or hexadecimal string")
    if not 0 <= can_id <= 0x7FF:
        raise ValueError("CAN ID must be an 11-bit value from 0x000 to 0x7FF")
    return can_id


def parse_payload(values: Iterable[int | str]) -> list[int]:
    payload: list[int] = []
    for value in values:
        if isinstance(value, bool):
            raise ValueError("Payload bytes must be integers or hexadecimal strings")
        if isinstance(value, int):
            byte = value
        elif isinstance(value, str):
            text = value.strip().lower()
            if text.startswith("0x"):
                text = text[2:]
            try:
                byte = int(text, 16)
            except ValueError as exc:
                raise ValueError(f"Invalid hexadecimal payload byte: {value!r}") from exc
        else:
            raise ValueError("Payload bytes must be integers or hexadecimal strings")
        if not 0 <= byte <= 0xFF:
            raise ValueError("Payload bytes must be from 0x00 to 0xFF")
        payload.append(byte)
    if len(payload) > 8:
        raise ValueError("Classical CAN payload cannot exceed 8 bytes")
    return payload


class FrozenHybridV4:
    """Thread-safe, single-source-of-truth adapter for Hybrid-v4 inference."""

    def __init__(self, directory: Path):
        self.directory = directory.resolve()
        self.integrity = verify_artifacts(self.directory)

        policy = json.loads((self.directory / "hybrid_policy.json").read_text(encoding="utf-8"))
        runtime_class = _load_runtime_class(self.directory / "hybrid_v4_edge_runtime.py")
        self._runtime = runtime_class(self.directory)
        self._lock = RLock()

        specialist_details = []
        for filename in policy["specialist_files"]:
            artifact = json.loads((self.directory / filename).read_text(encoding="utf-8"))
            specialist_details.append(
                {
                    "name": artifact["name"],
                    "can_id": f"0x{int(artifact['target_id']):03X}",
                    "target_id": int(artifact["target_id"]),
                    "feature_count": len(artifact["features"]),
                    "features": list(artifact["features"]),
                    "probability_threshold": float(artifact["probability_threshold"]),
                }
            )

        self._info = {
            "model": "Hybrid-v4",
            "schema_version": int(policy["schema_version"]),
            "runtime": "Python + NumPy",
            "runtime_file": "hybrid_v4_edge_runtime.py",
            "window_ms": int(round(float(policy["window_seconds"]) * 1000)),
            "allowlisted_ids": len(policy["allowlist"]),
            "specialists": specialist_details,
            "artifact_integrity": {
                "status": self.integrity["status"],
                "files_verified": self.integrity["files_verified"],
            },
            "enforcement_scope": "virtual_simulation_only",
        }

    @property
    def info(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._info))

    def push(
        self, timestamp: float, can_id: int | str, payload: Iterable[int | str]
    ) -> list[dict[str, Any]]:
        timestamp = float(timestamp)
        if not math.isfinite(timestamp) or timestamp < 0:
            raise ValueError("Timestamp must be a finite non-negative number")
        parsed_id = parse_can_id(can_id)
        parsed_payload = parse_payload(payload)
        with self._lock:
            return list(self._runtime.push(timestamp, parsed_id, parsed_payload))

    def flush(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._runtime.flush())

    def reset(self) -> None:
        with self._lock:
            self._runtime.reset()
