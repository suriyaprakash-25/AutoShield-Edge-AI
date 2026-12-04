#!/usr/bin/env bash
set -euo pipefail

# Choose an available GPU explicitly on this shared server.
: "${AUTOSHIELD_GPU:?Set AUTOSHIELD_GPU to an available GPU index}"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ROOT="${AUTOSHIELD_RUN_ROOT:-/data/user/${USER}/autoshield-runs}"
RUN_DIR="${RUN_ROOT}/edge_v2_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${RUN_DIR}/tmp"
source /opt/llm-training/bin/activate
export CUDA_VISIBLE_DEVICES="${AUTOSHIELD_GPU}"
export OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4
export PYTHONDONTWRITEBYTECODE=1 TMPDIR="${RUN_DIR}/tmp"
python -u "${PROJECT_DIR}/src/train_edge_v2.py" \
  --raw "${AUTOSHIELD_RAW_DIR:-${PROJECT_DIR}/data/_hcrl_raw}" \
  --output "${RUN_DIR}" --epochs "${AUTOSHIELD_EPOCHS:-50}" \
  2>&1 | tee "${RUN_DIR}/training.log"
echo "Completed: ${RUN_DIR}"
