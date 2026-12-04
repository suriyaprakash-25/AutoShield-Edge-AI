#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root on the DGX B200.  Keep artifacts under the
# assigned data volume because the server root filesystem may be nearly full.
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ROOT="${AUTOSHIELD_RUN_ROOT:-/data/user/${USER}/autoshield-runs}"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="${RUN_ROOT}/${RUN_ID}"

source /opt/llm-training/bin/activate
python --version
nvidia-smi

mkdir -p "${RUN_DIR}/models" "${RUN_DIR}/reports"
cd "${PROJECT_DIR}/src"

python train_edge_model.py \
  --data-dir "${AUTOSHIELD_DATA_DIR:-${PROJECT_DIR}/data}" \
  --output-dir "${RUN_DIR}/models/edge_v1" \
  --report "${RUN_DIR}/reports/edge_training_report.json" \
  --epochs "${AUTOSHIELD_EPOCHS:-80}" \
  --batch-size "${AUTOSHIELD_BATCH_SIZE:-4096}" \
  --seeds "${AUTOSHIELD_SEEDS:-17,29,41}"

echo "Training complete: ${RUN_DIR}"

