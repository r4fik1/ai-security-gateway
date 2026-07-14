#!/usr/bin/env bash
# Delegates to the main script in scripts/start.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${ROOT}/scripts/start.sh" "$@"
