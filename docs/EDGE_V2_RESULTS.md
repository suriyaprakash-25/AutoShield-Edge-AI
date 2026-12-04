# AutoShield compact edge-model experiment — 29 September 2026

## Outcome

Training completed on the NVIDIA B200 server. Six supervised MLP candidates were
compared using validation data. The selected 25 → 128 → 64 → 1 network has
11,649 parameters. It is an experimental known-attack detector, not a validated
vehicle-security product. The independent normal recording exposed a material
generalization failure; do not connect its alerts directly to ECU isolation.

The original frozen model is in `models/edge_v2/`; machine-readable evidence is
in `reports/edge_v2_20260929/`. Generated files are locally retained and Git-ignored.
The server run is `/data/user/sece2026-student30/autoshield-training/runs/edge_v2_20260929`.

## Dataset integrity and protocol

- Parsed 16,569,475 raw frames across DoS, fuzzy, gear and RPM recordings.
- Found 891,068 exact shared frames in **each** recording; removed all four
  copies before splitting (3,564,272 frame occurrences).
- Purged 79,470 additional frames around chronological split boundaries.
- Preserved variable-DLC records. The independent normal file ended with one
  truncated record at line 988872; it is explicitly quarantined in the manifest.
- Training/validation/calibration/test contain 1,461,519 / 319,704 / 211,422 /
  334,845 per-ID windows. The window duration is 100 ms.
- Fit scaling and benign per-ID count profiles using training data only.
  Selection and early stopping use validation; the original threshold uses
  benign calibration data. The selected model is frozen before original testing.
- No raw timestamp, CAN ID, source name or label is an input feature. CAN IDs
  index training-derived baseline counts, so the model is still vehicle-specific.
- Reference dataset documentation: [HCRL Car-Hacking Dataset](https://ocslab.hksecurity.net/Datasets/CAN-intrusion-dataset).
  These measurements use local files identified by hashes; they do not establish
  independent provenance beyond those supplied files.

## Original frozen test result

Metrics refer to **per-ID windows**, not individual frames, attack episodes,
vehicles, or independent trials. A window is positive when it contains at least
one injected frame.

| Scenario | Attack recall | False positives | False negatives |
|---|---:|---:|---:|
| DoS | 100% | 3 | 0 |
| Fuzzy | 99.9983% | 263 | 1 |
| Gear | 100% | 5 | 0 |
| RPM | 100% | 3 | 0 |
| Overall | 99.9985% | 274 | 1 |

Overall precision: 99.5812%; F1: 99.7894%; benign-window false-positive rate:
0.1016%. The separate normal recording has **4,995 false positives among 127,625
windows (3.9138%)**. Its IDs are all known to the profile, so unknown IDs alone do
not explain this failure. The same-capture headline numbers must be presented
together with this external result.

The prespecified histogram-tree comparator is also recorded in `report.json`.
Its test result was not used to reselect the neural model.

## Exploratory operating-point follow-up

After observing the original report, a stricter threshold was derived solely
from the existing calibration partition, requiring at least 99.9% attack recall
within each calibration scenario. Weights were unchanged. The follow-up is
explicitly labeled **reused-holdout exploratory evaluation**, not a second
untouched test.

On that reused attack holdout: 99.9785% recall, 99.9969% precision, 2 false
positives and 14 false negatives. On the reused independent normal recording:
3,210 false positives (2.5152%). This improves the operating point but does not
resolve the cross-recording false-alert problem. The alternative bundle is
`models/edge_v2/recall_calibrated/`; the original bundle/report remain intact.

## Edge measurements and verification

- ONNX model: 47,706 bytes; TorchScript model: 57,659 bytes. Metadata is additional.
- Laptop CPU ONNX inference, one thread, batch one: median 0.0408 ms, p95
  0.0466 ms. This excludes window accumulation and feature extraction.
- In-memory sequential replay of 50,000 raw fuzzy-recording frames, including
  online feature extraction and TorchScript inference: 8,746 frames/second.
  File parsing, CAN hardware I/O and dashboard rendering are excluded.
- Online/offline feature parity and TorchScript/ONNX decision parity passed on
  that replay. ONNX numerical parity also passed across batches 1, 32 and 1024.
- Thirteen tests passed, covering parsing, duplicate removal, temporal split
  purges, label exclusion, payload padding, online parity and calibration ties.

These are laptop/server measurements, not Raspberry Pi, Jetson, or automotive
ECU benchmarks. Completed-window detection adds up to about 100 ms observation
delay before processing. No power or worst-case hardware latency measurement
has been performed.

## Prioritized next work

1. Obtain additional independent benign driving captures and an untouched
   evaluation recording. Cover idle, acceleration, braking, gear changes and
   differing payload ranges. Existing external results are now known and cannot
   serve as fresh confirmation after tuning.
2. Diagnose which per-ID timing/payload features cause false alerts; compare
   timing-only and payload-normalized ablations using development captures.
   Require both attack recall and a practical false-alerts-per-hour limit.
3. Compare a normal-only novelty detector alongside the supervised model, then
   test held-out attack types and an additional vehicle/dataset. Do not claim
   zero-day coverage from the present supervised experiment.
4. Benchmark feature extraction, inference, memory and power on the chosen edge
   hardware. Use a compact native extractor if Python overhead is excessive.
5. Integrate the selected artifact into the canonical Python replay backend in
   monitoring mode, with explicit model/version display and failure handling.
   The current dashboard/backend was not switched to this experiment.
6. Validate response logic separately: CAN IDs do not identify physical senders,
   and current isolation remains simulated. Test collateral alerts and safe
   response before presenting autonomous protection claims.

Likely jury questions: Why does independent normal traffic trigger alerts? How
were duplicates removed? Was the final test used for tuning? Are metrics per
frame or per window? What is the full detection delay? Which edge device was
measured? How can an injected CAN ID identify the attacker ECU? The evidence
above provides an honest answer and makes the remaining work explicit.
