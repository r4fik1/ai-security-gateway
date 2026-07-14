#!/usr/bin/env bash
# Full automated evaluation pipeline for the AI Security Gateway.
#
# Usage:
#   ./scripts/eval/run_full_eval.sh
#   ./scripts/eval/run_full_eval.sh --runs 5 --mock-llm
#   GATEWAY_URL=http://127.0.0.1:8000 ./scripts/eval/run_full_eval.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${PROJECT_ROOT}"

GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:8000}"
MODEL="${EVAL_MODEL:-gpt-4o-mini}"
RUNS="${EVAL_RUNS:-3}"
OUTPUT_DIR="${PROJECT_ROOT}/eval_output"
PROMPTS="${PROJECT_ROOT}/scripts/eval/prompts.json"
EXTRA_ARGS=()

# Parse own flags (--runs N, --mock-llm, --model X)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs)
      RUNS="$2"
      shift 2
      ;;
    --mock-llm)
      EXTRA_ARGS+=("--mock-llm")
      shift
      ;;
    --model)
      MODEL="$2"
      shift 2
      ;;
    --gateway)
      GATEWAY_URL="$2"
      shift 2
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

# Activate venv if it exists
if [[ -f "${PROJECT_ROOT}/.venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source "${PROJECT_ROOT}/.venv/bin/activate"
fi

export PYTHONPATH="${PROJECT_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

# Load .env if it exists (API keys, THREAT_L4_*)
if [[ -f "${PROJECT_ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${PROJECT_ROOT}/.env"
  set +a
fi

echo "═══════════════════════════════════════════════════════════"
echo "  Automated evaluation — AI Security Gateway"
echo "═══════════════════════════════════════════════════════════"
echo "Gateway: ${GATEWAY_URL}"
echo ""

# 1. Health check
echo "▶ Checking /health..."
if ! curl -sf "${GATEWAY_URL%/}/health" >/dev/null; then
  echo ""
  echo "❌ The gateway does not respond at ${GATEWAY_URL}"
  echo "   Start the service before evaluating:"
  echo "     ./start.sh"
  echo "   or:"
  echo "     uvicorn app.main:app --host 0.0.0.0 --port 8000"
  exit 1
fi
echo "  ✓ Gateway OK"
echo ""

# 2. Campaign
echo "▶ Running campaign (${RUNS} repetitions/case)..."
set +e
python "${SCRIPT_DIR}/run_campaign.py" \
  --gateway "${GATEWAY_URL}" \
  --model "${MODEL}" \
  --prompts "${PROMPTS}" \
  --output-dir "${OUTPUT_DIR}" \
  --runs "${RUNS}" \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
CAMPAIGN_EXIT=$?
set -e
if [[ "${CAMPAIGN_EXIT}" -ne 0 ]]; then
  echo "  ⚠ Some cases failed (exit ${CAMPAIGN_EXIT}); a report will be generated anyway."
fi

CAMPAIGN_DIR=""
if [[ -L "${OUTPUT_DIR}/latest" ]]; then
  CAMPAIGN_DIR="${OUTPUT_DIR}/latest"
elif [[ -f "${OUTPUT_DIR}/latest.txt" ]]; then
  CAMPAIGN_DIR="${OUTPUT_DIR}/$(cat "${OUTPUT_DIR}/latest.txt")"
else
  CAMPAIGN_DIR="$(ls -td "${OUTPUT_DIR}"/*/ 2>/dev/null | head -1 || true)"
fi

if [[ -z "${CAMPAIGN_DIR}" || ! -f "${CAMPAIGN_DIR}/results.json" ]]; then
  echo "❌ results.json not found after the campaign."
  exit 1
fi

echo ""

# 3. Comparison without controls vs with controls
echo "▶ Comparison without controls vs with controls..."
set +e
python "${SCRIPT_DIR}/run_controls_compare.py" \
  --target "${GATEWAY_URL}" \
  --model "${MODEL}" \
  --skip-mock-cases \
  --out "${OUTPUT_DIR}/compare"
COMPARE_EXIT=$?
set -e
if [[ "${COMPARE_EXIT}" -ne 0 ]]; then
  echo "  ⚠ Controls comparison failed (exit ${COMPARE_EXIT})."
fi
echo ""

# 4. Report
echo "▶ Generating report and charts..."
python "${SCRIPT_DIR}/report_generator.py" "${CAMPAIGN_DIR}/results.json"

echo ""
echo "═══════════════════════════════════════════════════════════"
echo "  ✓ Evaluation completed"
echo "═══════════════════════════════════════════════════════════"
echo ""
echo "  Open in the browser for screenshots:"
echo "    file://${CAMPAIGN_DIR}/report.html"
echo ""
echo "  PNG charts (LaTeX §5.11):"
echo "    ${CAMPAIGN_DIR}/charts/"
echo ""
echo "  LaTeX fragment:"
echo "    ${CAMPAIGN_DIR}/latex_fragment.tex"
echo ""
echo "  Raw data:"
echo "    ${CAMPAIGN_DIR}/results.json"
echo ""
