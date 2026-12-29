#!/bin/bash
# 兼容入口，只剩转发：逻辑已搬到 scripts/adopt_smoke.py（纯 Python，tempfile/pathlib，跨平台）。
# 新代码别往这个文件里加——要改就去改 .py。
set -u
exec python3 "$(cd "$(dirname "$0")" && pwd)/adopt_smoke.py" "$@"
