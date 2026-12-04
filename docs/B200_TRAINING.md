# DGX B200 training workflow

## Current experiment: edge_v2

Use `scripts/run_b200_edge_v2.sh` for the current compact supervised experiment.
The older GRU workflow below is retained for historical reference: its candidate
loop evaluates final-test data during selection, and its sequence warmup omits
some observations. Do not use it to claim an untouched final-test result.

The v2 experiment reads the original four attack recordings in `data/_hcrl_raw`
and evaluates `normal_run_data/normal_run_data.txt` only as an external normal
holdout. It excludes exact frames shared across recordings from **all** copies,
splits each continuous recording chronologically (60/15/10/15 percent elapsed
time), and purges two seconds on each side of split boundaries. It uses 100 ms
completed per-ID windows, with no sequence warmup omissions. No timestamp, raw
CAN ID, source name, or label is an input feature. The per-ID benign count
profile and scaling are fitted on training data only.

Six small MLP candidates (widths 32/64/128, seeds 17/29) are trained on labeled
traffic. Validation chooses the architecture/checkpoint; separate benign
calibration windows set the threshold at a nominal 0.1% window false-positive
budget. The selected model is frozen before testing. A prespecified histogram
tree comparator is reported separately, without using its test result to
reselect the neural model. This is **supervised known-attack detection**, not a
zero-day result. Temporal splits from the same captures also do not demonstrate
cross-vehicle generalization or safe physical mitigation.

```bash
AUTOSHIELD_GPU=2 bash scripts/run_b200_edge_v2.sh
```

Choose a currently available GPU; the example does not reserve GPU 2. Keep all
artifacts and temporary files under the account's `/data/user/...` directory.
Use a private environment if dependencies are missing; do not change the shared
server environment. The verified server environment already supplied PyTorch,
NumPy, pandas and scikit-learn for this run.

Artifacts include dataset hashes/exclusion counts, candidate validation results,
a frozen selection record, a complete model/scaler/profile bundle, held-out
predictions, and a machine-readable report. Export locally with:

```bash
python src/export_edge_v2.py models/edge_v2
```

`EdgePredictor` loads the TorchScript bundle on CPU. `WindowAccumulator` computes
matching online features and is tested against offline extraction. Returned
scores are logits, not probabilities. A CAN ID is not proof of the sender ECU.
The existing dashboard/backend still uses its previous detector until a separate
integration is implemented and validated.

## Historical GRU experiment (do not use for final claims)

The B200 accelerates candidate search and repeated training. The selected model
remains a compact causal GRU predictor intended for later benchmarking on the
actual edge target.

## Data and storage rules

- Store datasets, caches, checkpoints, and reports under
  `/data/user/<assigned-user>/`, not the server root filesystem.
- Do not call a result "final" unless the report contains dataset hashes and an
  untouched final-test result.
- Do not select a model using the final-test half of an attack recording.
- Treat browser-demo synthetic CSVs and full HCRL captures as different
  datasets. Never combine their metrics.

## Server setup

```bash
ssh <assigned-user>@aicentre.sece.ac.in
source /opt/llm-training/bin/activate
python --version
nvidia-smi
df -h / /data/user/$USER
```

Clone or upload the `dev` branch into your assigned data directory. Place the
four normalized CSVs in a data directory containing:

```text
can_normal.csv
can_dos.csv
can_fuzzy.csv
can_spoof_rpm.csv
can_spoof_gear.csv
```

Install only missing project dependencies inside the activated environment:

```bash
cd /data/user/$USER/autoshield_edge_ai
python -m pip install -r src/requirements.txt
```

When starting from the repository's raw HCRL files, normalize them first. This
uses the independent attack-free recording, retains variable-DLC fuzzy frames,
and keeps RPM and gear spoofing as separate sessions:

```bash
cd src
python normalize_hcrl.py --raw-dir ../data/_hcrl_raw --out-dir ../data
```

Run a short integrity check first:

```bash
cd src
python train_edge_model.py --data-dir ../data --smoke \
  --output-dir /data/user/$USER/autoshield-runs/smoke/model \
  --report /data/user/$USER/autoshield-runs/smoke/report.json
```

Then launch the complete candidate search:

```bash
cd /data/user/$USER/autoshield_edge_ai
chmod +x scripts/run_b200_training.sh
AUTOSHIELD_DATA_DIR=/data/user/$USER/autoshield-data \
  scripts/run_b200_training.sh
```

The run produces a self-describing model bundle and JSON report under a UTC
timestamped directory. The selection rule chooses the smallest model within
0.005 macro-F1 of the best validation candidate. Attack labels are used only
for architecture selection and final reporting; neural-network fitting and
threshold calibration use normal traffic only.

## Evidence required after the run

Save these outputs with the competition material:

1. `nvidia-smi` output and the full command used.
2. `edge_training_report.json` with the dataset hashes.
3. The selected `model.pt` and `model.json` bundle.
4. A later latency benchmark on the actual target edge device. B200 latency is
   not edge latency and must not be presented as such.

