#!/bin/bash
# 模拟「别人拿到仓」的最短路径：只拷最小子集到空目录跑一次；再退化一次。
# 正常：RC=0；退化（把 04 用例期望 UNKNOWN 改成 PASS）：必须非 0。
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d /tmp/adopt_smoke.XXXXXX)
cp -a "$SRC/quickstart" "$T/quickstart"; cp -a "$SRC/ADOPT.md" "$T/ADOPT.md"
echo "== 正常路径：空目录里跑最小子集 =="
( cd "$T/quickstart" && bash check.sh ); rc=$?
echo "SMOKE_RC=$rc"
[ $rc -eq 0 ] || { echo "FAIL 最小子集跑不通"; rm -rf "$T"; exit 1; }
echo "== 退化路径：把 UNKNOWN 用例的期望改成 PASS（必须红） =="
python3 - "$T/quickstart/cases/04_screenshot_only.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d["expected"]="PASS"; json.dump(d,open(p,"w"),ensure_ascii=False,indent=1)
PY
( cd "$T/quickstart" && bash check.sh ) >/tmp/adopt_smoke_degrade.log 2>&1; rc2=$?
echo "DEGRADE_RC=$rc2（期望非 0）"
rm -rf "$T"
[ $rc2 -ne 0 ] || { echo "FAIL 退化用例没被抓到（UNKNOWN 被当 PASS 也没红）"; exit 1; }
echo "SUMMARY adopt_smoke ok normal=0 degrade=$rc2"
