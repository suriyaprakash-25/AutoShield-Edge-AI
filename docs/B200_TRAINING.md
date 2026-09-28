# DGX B200 training workflow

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

