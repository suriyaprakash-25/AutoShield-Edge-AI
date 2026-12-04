# AutoShield Hybrid v4 — Development Release

This is the current compact AutoShield CAN detector artifact for virtual-POC integration.

## Architecture
- Deterministic fast path: allowlist, per-ID rate policy, DLC policy.
- ML specialists: compact logistic detectors for configured semantic-spoof targets.
- Gear specialist CAN ID: `0x43F`.
- RPM specialist CAN ID: `0x316`.
- Decision: alert if deterministic evidence OR an applicable specialist crosses its frozen threshold.

## Runtime files
- `hybrid_policy.json` — deterministic policy and specialist manifest.
- `gear_specialist.json` — scaler, coefficients, intercept, threshold.
- `rpm_specialist.json` — scaler, coefficients, intercept, threshold.
- `hybrid_v4_runtime.py` — portable runtime.
- `SHA256SUMS` — artifact integrity hashes.

## Runtime footprint
The three JSON inference artifacts total about 7.5 KB. The Python runtime is separate.

## Development benchmark
On 50,000 replayed raw CAN frames, Python/pandas replay including online 100 ms feature accumulation and hybrid decisions processed about 46,076 frames/s on the DGX server CPU.

## External Survival validation
The frozen artifact was evaluated without retraining, threshold tuning, or policy commissioning on a separate HCRL Survival Hyundai YF Sonata recording:
- Free driving: 0 false alerts across 601 bus windows.
- Flooding: 100% bus-window recall, 0 false-positive bus windows.
- Fuzzy: 100% bus-window recall, 0 false-positive bus windows.
- Malfunction: 100% bus-window recall, 0 false-positive bus windows.
- On malfunction traffic, both `0x43F` and `0x316` specialists independently achieved 100% recall and 0 false positives across 603 target-ID windows each (204 positive windows per target).

## Scientific status
- Development artifact, not a production or safety-certified model.
- Supervised known-attack protection; no zero-day guarantee.
- Policies and semantic specialists are vehicle/configuration specific.
- The earlier normal recording used during v4 development is not independent validation.
- The Survival recording was not used for model fitting, threshold tuning, or policy commissioning before the reported evaluation.
- Physical ECU attribution and autonomous safety-critical mitigation are outside this model artifact.
- The 100 ms observation window precedes the decision latency.

## Intended POC use
Use this model behind the AutoShield Safety Policy/Risk Fusion layer. It should generate evidence/recommendations; controlled enforcement must remain policy-gated.

## Low-dependency edge runtime
`hybrid_v4_edge_runtime.py` reproduces the online 100 ms feature calculations and v4 decisions using only Python + NumPy. A 50,000-frame parity check matched the pandas/offline features and decisions exactly.

On the DGX server CPU, a 100,000-frame raw Fuzzy replay including CSV parsing, online feature accumulation, and hybrid decisions processed about 152,752 frames/s. `/usr/bin/time` measured about 30,464 KB maximum RSS for this low-dependency process. These are server-CPU measurements; Raspberry Pi 4/5 benchmarking remains required before claiming target-edge latency or memory.
