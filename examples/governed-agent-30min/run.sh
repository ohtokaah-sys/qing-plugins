#!/usr/bin/env bash
# 宿主一条命令入口（不装 docker 也能跑）：bash examples/governed-agent-30min/run.sh
set -euo pipefail
# 依赖自检：本目录只要 bash + python3 + jq 三个系统命令，无 Python 包依赖。
# jq 只有 --check / --json 的夹具（含 jq 反向样本）用得到，故按模式查；
# 缺什么在入口就点名，不等跑进夹具深处才报。
need="bash python3"
case " $* " in
  *" --check "*|*" --json "*) need="bash python3 jq" ;;
esac
missing=""
for b in $need; do command -v "$b" >/dev/null 2>&1 || missing="${missing} ${b}"; done
if [ -n "${missing}" ]; then
  echo "ERROR DependencyError: run.sh 需要 bash + python3 + jq（无 Python 包依赖）：当前环境缺${missing}" >&2
  echo "  装齐后重跑；只想看判据表不比对，可以不带 --check/--json（那条路径不需要 jq）。" >&2
  exit 2
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${here}/run.py" "$@"
