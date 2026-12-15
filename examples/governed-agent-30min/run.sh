#!/usr/bin/env bash
# 宿主一条命令入口（不装 docker 也能跑）：bash examples/governed-agent-30min/run.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${here}/run.py" "$@"
