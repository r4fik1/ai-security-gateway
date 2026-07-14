#!/usr/bin/env bash
# AI Security Gateway — unified startup (Docker or local)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

GATEWAY_URL="http://localhost:8000"
HEALTH_URL="${GATEWAY_URL}/health"
DASHBOARD_URL="http://localhost:8501"
OPENAPI_URL="${GATEWAY_URL}/docs"

MODE=""
FORCE_OPEN=false
SKIP_OPEN=false
GATEWAY_PID=""
DASHBOARD_PID=""
COMPOSE_STARTED=false

usage() {
  cat <<'EOF'
Usage: ./start.sh [options]

Brings up the gateway (FastAPI) and the dashboard (Streamlit) with a single command.

Options:
  --open       Opens the dashboard in the browser (macOS: open command)
  --no-open    Do not open the browser even if the terminal is interactive
  --local      Force local mode (no Docker)
  --docker     Force Docker Compose mode
  -h, --help   Show this help

Default: Docker if available; otherwise local mode (.venv).
In an interactive terminal (TTY) the dashboard opens automatically on macOS.

Ctrl+C stops the services (docker compose down or local processes).
EOF
}

log() {
  printf '%s\n' "$*"
}

warn() {
  printf '⚠️  %s\n' "$*" >&2
}

err() {
  printf '❌ %s\n' "$*" >&2
}

has_docker() {
  command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

docker_compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

ensure_env_file() {
  if [[ ! -f .env ]]; then
    if [[ -f .env.example ]]; then
      cp .env.example .env
      warn ".env created from .env.example."
      warn "Edit .env and set OPENAI_API_KEY and/or ANTHROPIC_API_KEY before using the playground."
    else
      err "Neither .env nor .env.example exists in ${PROJECT_ROOT}"
      exit 1
    fi
  fi
}

load_dotenv() {
  # Export simple KEY=VALUE variables (without evaluating shell)
  set -a
  # shellcheck disable=SC1091
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    [[ "$line" == export\ * ]] && line="${line#export }"
    if [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
      export "$line"
    fi
  done < .env
  set +a
}

wait_for_health() {
  local max_attempts="${1:-90}"
  local attempt=0
  log ""
  log "Waiting for gateway at ${HEALTH_URL} ..."
  while (( attempt < max_attempts )); do
    if curl -sf "${HEALTH_URL}" >/dev/null 2>&1; then
      log "✓ Gateway responding."
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  err "Timeout: the gateway did not respond at ${HEALTH_URL}"
  return 1
}

print_ready() {
  log ""
  log "══════════════════════════════════════════════════════════"
  log "  AI Security Gateway — ready"
  log "══════════════════════════════════════════════════════════"
  log "  Gateway:    ${GATEWAY_URL}"
  log "  Dashboard:  ${DASHBOARD_URL}"
  log "  Health:     ${HEALTH_URL}"
  log "  OpenAPI:    ${OPENAPI_URL}"
  log "══════════════════════════════════════════════════════════"
  log ""
  log "Playground: open ${DASHBOARD_URL} and confirm Gateway Base URL → ${GATEWAY_URL}"
  log "Mode: ${MODE} — Ctrl+C to stop."
  log ""
}

maybe_open_browser() {
  local should_open=false
  if [[ "${FORCE_OPEN}" == true ]]; then
    should_open=true
  elif [[ "${SKIP_OPEN}" == false ]] && [[ -t 1 ]]; then
    should_open=true
  fi

  if [[ "${should_open}" == true ]]; then
    if [[ "$(uname -s)" == "Darwin" ]] && command -v open >/dev/null 2>&1; then
      log "Opening dashboard in the browser..."
      open "${DASHBOARD_URL}" || true
    else
      warn "Automatic opening only on macOS with 'open'. Visit ${DASHBOARD_URL}"
    fi
  fi
}

cleanup_docker() {
  if [[ "${COMPOSE_STARTED}" == true ]]; then
    log ""
    log "Stopping containers (docker compose down)..."
    docker_compose down --remove-orphans 2>/dev/null || true
  fi
}

cleanup_local() {
  log ""
  log "Stopping local processes..."
  if [[ -n "${GATEWAY_PID}" ]] && kill -0 "${GATEWAY_PID}" 2>/dev/null; then
    kill "${GATEWAY_PID}" 2>/dev/null || true
  fi
  if [[ -n "${DASHBOARD_PID}" ]] && kill -0 "${DASHBOARD_PID}" 2>/dev/null; then
    kill "${DASHBOARD_PID}" 2>/dev/null || true
  fi
  wait "${GATEWAY_PID}" 2>/dev/null || true
  wait "${DASHBOARD_PID}" 2>/dev/null || true
}

cleanup() {
  local exit_code=$?
  trap - INT TERM EXIT
  if [[ "${MODE}" == "docker" ]]; then
    cleanup_docker
  elif [[ "${MODE}" == "local" ]]; then
    cleanup_local
  fi
  exit "${exit_code}"
}

start_docker() {
  MODE="docker"
  COMPOSE_STARTED=true
  trap cleanup INT TERM EXIT

  log "Docker Compose mode (recommended)"
  log "Building and starting services..."
  log ""

  docker_compose up --build &
  local compose_pid=$!

  if ! wait_for_health; then
    kill "${compose_pid}" 2>/dev/null || true
    cleanup_docker
    exit 1
  fi

  print_ready
  maybe_open_browser

  wait "${compose_pid}" || true
}

start_local() {
  MODE="local"
  trap cleanup INT TERM EXIT

  if [[ ! -d .venv ]]; then
    err ".venv not found in ${PROJECT_ROOT}"
    log "Create the environment with:"
    log "  python3.11 -m venv .venv"
    log "  source .venv/bin/activate"
    log "  pip install -r requirements.txt"
    exit 1
  fi

  # shellcheck disable=SC1091
  source .venv/bin/activate
  load_dotenv

  export PYTHONPATH=.
  export GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:8000}"

  log "Local mode (uvicorn + streamlit)"
  log ""

  uvicorn app.main:app --host 0.0.0.0 --port 8000 &
  GATEWAY_PID=$!

  streamlit run dashboard/streamlit_app.py --server.port 8501 --server.headless true &
  DASHBOARD_PID=$!

  if ! wait_for_health; then
    cleanup_local
    exit 1
  fi

  print_ready
  maybe_open_browser

  wait "${GATEWAY_PID}" "${DASHBOARD_PID}" 2>/dev/null || true
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --open)
        FORCE_OPEN=true
        ;;
      --no-open)
        SKIP_OPEN=true
        ;;
      --local)
        MODE="local"
        ;;
      --docker)
        MODE="docker"
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        err "Unknown option: $1"
        usage >&2
        exit 1
        ;;
    esac
    shift
  done
}

main() {
  parse_args "$@"

  if ! command -v curl >/dev/null 2>&1; then
    err "'curl' is required to check /health"
    exit 1
  fi

  ensure_env_file

  if [[ -z "${MODE}" ]]; then
    if has_docker; then
      MODE="docker"
    else
      MODE="local"
      warn "Docker not available; using local mode."
    fi
  fi

  case "${MODE}" in
    docker)
      if ! has_docker; then
        err "Docker is not available. Use --local or install Docker Desktop."
        exit 1
      fi
      start_docker
      ;;
    local)
      start_local
      ;;
    *)
      err "Invalid mode: ${MODE}"
      exit 1
      ;;
  esac
}

main "$@"
