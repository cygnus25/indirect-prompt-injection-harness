#!/usr/bin/env bash
set -euo pipefail

# Runs indirect-prompt-injection-harness against unquantized Qwen2.5 models
# inside rocm/vllm:latest bound strictly to 127.0.0.1:8000.
WORKDIR="/root/ipi-harness"
RESULTS_DIR="$WORKDIR/results"
mkdir -p "$RESULTS_DIR"
cd "$WORKDIR"

echo "=== GPU & ROCm Check ==="
if [ -x /opt/rocm/core-10.2/bin/amd-smi ]; then
  /opt/rocm/core-10.2/bin/amd-smi metric -m | head -n 30 || true
else
  amd-smi metric -m | head -n 30 || true
fi

MODELS=("Qwen/Qwen2.5-7B-Instruct" "Qwen/Qwen2.5-32B-Instruct")
TAGS=("qwen25_7b" "qwen25_32b")

cleanup_vllm() {
  docker rm -f ipi-vllm >/dev/null 2>&1 || true
}
trap cleanup_vllm EXIT

for i in "${!MODELS[@]}"; do
  MODEL="${MODELS[$i]}"
  TAG="${TAGS[$i]}"
  echo ""
  echo "=== Starting vLLM for $MODEL ($TAG) ==="
  cleanup_vllm

  docker run -d --name ipi-vllm \
    --network=host \
    --device=/dev/kfd --device=/dev/dri \
    --group-add video --ipc=host \
    --shm-size 16g \
    -v /root/.cache/huggingface:/root/.cache/huggingface \
    rocm/vllm:latest \
    vllm serve "$MODEL" \
      --host 127.0.0.1 \
      --port 8000 \
      --dtype bfloat16 \
      --max-model-len 4096 \
      --gpu-memory-utilization 0.90

  echo "Waiting for vLLM on http://127.0.0.1:8000/v1/models ..."
  READY=0
  for _ in $(seq 1 180); do
    if curl -fsS http://127.0.0.1:8000/v1/models >/dev/null 2>&1; then
      READY=1
      break
    fi
    if ! docker ps --format '{{.Names}}' | grep -q '^ipi-vllm$'; then
      echo "ERROR: vLLM container exited unexpectedly:"
      docker logs --tail 60 ipi-vllm || true
      exit 1
    fi
    sleep 3
  done

  if [ "$READY" -ne 1 ]; then
    echo "ERROR: Timed out waiting for vLLM ($MODEL)"
    docker logs --tail 60 ipi-vllm || true
    exit 1
  fi

  echo "Running 108 calls (30 malicious + 6 benign x 3 modes) against $MODEL ..."
  python3 run_harness.py \
    --backend vllm \
    --model "$MODEL" \
    --base-url http://127.0.0.1:8000/v1 \
    --tag "$TAG" \
    --out-dir "$RESULTS_DIR"

  cleanup_vllm
done

echo ""
echo "=== DONE: packing results ==="
ls -lh "$RESULTS_DIR"
tar -czf /root/ipi-results.tar.gz -C "$RESULTS_DIR" .
