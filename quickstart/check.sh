#!/bin/bash
# 一条命令跑全部用例。判绿要三份独立对齐，任何一份对不上 ⇒ 非 0：
#   ① golden.tsv 里的基线结论（人写的，改动要显式 diff）
#   ② 用例 JSON 里的 expected（判据跟着用例走）
#   ③ run.py 实际打印的「结论：X」行（程序自述）
# run.py 的退出码只是第 ④ 份旁证——它被改成恒 0 时，①②③ 仍然会红。
cd "$(dirname "$0")" || exit 2
GOLDEN=golden.tsv
[ -f "$GOLDEN" ] || { echo "FAIL 缺 $GOLDEN —— 没有独立基线，绿无意义"; exit 2; }

# ------------------------------------------------- 文档↔用例计数闸（ADOPT_EXPECTED_CASES）
# 文档说 4 个用例、仓里却有 5/6 个，就是「诚实分」上的假信号。这条闸把三处钉在一起：
#   ADOPT_EXPECTED_CASES（这里的常量）/ ADOPT.md 里写的 pass=N / cases/*.json 的实际个数。
# 任一处对不上 ⇒ 非 0。改用例就三处一起改，忘改一处当场红。
ADOPT_EXPECTED_CASES=6
ADOPT_MD=../ADOPT.md
n_cases=$(ls cases/*.json 2>/dev/null | wc -l | tr -d ' ')
if [ ! -f "$ADOPT_MD" ]; then
  echo "FAIL 文档↔用例计数闸：找不到 $ADOPT_MD —— 无法核对，按红处理（不许当通过）"; exit 2
fi
doc_cases=$(sed -n 's/.*SUMMARY pass=\([0-9][0-9]*\) fail=0 total=\([0-9][0-9]*\)`.*/\1/p' "$ADOPT_MD" | head -1)
if [ "$n_cases" -ne "$ADOPT_EXPECTED_CASES" ]; then
  echo "FAIL 文档↔用例计数闸：ADOPT_EXPECTED_CASES=$ADOPT_EXPECTED_CASES，实际 cases=$n_cases"; exit 2
fi
if [ "$doc_cases" != "$ADOPT_EXPECTED_CASES" ]; then
  echo "FAIL 文档↔用例计数闸：ADOPT.md 写 pass=${doc_cases:-（没找到）} ≠ 实现 $ADOPT_EXPECTED_CASES"; exit 2
fi
echo "GATE ADOPT 用例计数对齐：ADOPT.md pass=$doc_cases / cases=$n_cases / 常量=$ADOPT_EXPECTED_CASES"

pass=0; fail=0
for f in cases/*.json; do
  name=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('name','?'))" "$f")
  want=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('expected',''))" "$f")
  base=$(basename "$f")
  gold=$(awk -v k="$base" -F'\t' '$1==k{print $2}' "$GOLDEN")
  out=$(python3 run.py "$f" 2>&1); rc=$?
  got=$(printf '%s\n' "$out" | sed -n 's/^结论：//p' | head -1)
  why=""
  [ -n "$want" ] || why="$why 缺 expected 字段;"
  [ -n "$gold" ] || why="$why golden.tsv 无此用例;"
  [ -n "$got" ]  || why="$why run.py 没打印结论行;"
  if [ -n "$want" ] && [ -n "$gold" ] && [ "$want" != "$gold" ]; then
    why="$why 用例 expected=$want ≠ golden=$gold;"
  fi
  if [ -n "$want" ] && [ -n "$got" ] && [ "$got" != "$want" ]; then
    why="$why 结论=$got ≠ expected=$want;"
  fi
  [ "$rc" -eq 0 ] || why="$why run.py RC=$rc;"
  if [ -z "$why" ]; then
    pass=$((pass+1)); echo "PASS  $name（$got）"
  else
    fail=$((fail+1)); echo "FAIL  $name（$why）"
    printf '%s\n' "$out" | sed 's/^/      /'
  fi
done
echo "SUMMARY pass=$pass fail=$fail total=$((pass+fail))"

# ---------------------------------------------------------------- 负向对照
# 上面 ①②③ 三份对齐只能证明「用例与 golden 与结论一致」。如果有人把 run.py 里
# `ok = verdict == expected` 改成 `ok = True`，四份证据全都一致，仍然绿——因为所有
# 用例本来就匹配。所以再跑一次探针：把某个用例的 expected 故意改错，
# run.py 必须拒绝（RC≠0 且打印「不一致」）。探针不红 ⇒ run.py 的期望比对已失效。
# 探针目录用 Python 的 tempfile（跨平台、尊重 TMPDIR）；mktemp 在 Windows 侧不存在。
probe_dir=$(python3 -c 'import tempfile;print(tempfile.mkdtemp(prefix="qsprobe-"))') || exit 2
python3 - "$probe_dir" <<'PY'
import json, pathlib, sys
src = pathlib.Path("cases/03_same_values_new_batch.json")
d = json.loads(src.read_text(encoding="utf-8"))
d["expected"] = "BLOCK"          # 真实结论是 PASS，这里故意写错
pathlib.Path(sys.argv[1], "flipped.json").write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
PY
probe_out=$(python3 run.py "$probe_dir/flipped.json" 2>&1); probe_rc=$?
probe_claim=$(printf '%s\n' "$probe_out" | sed -n 's/^期望：//p' | head -1)
rm -rf "$probe_dir"
if [ "$probe_rc" -ne 0 ] && printf '%s' "$probe_claim" | grep -q '不一致'; then
  echo "PROBE 期望比对有效（expected 改错 ⇒ RC=$probe_rc，$probe_claim）"
else
  echo "FAIL  负向对照失效：expected 被改错，run.py 仍判通过（RC=$probe_rc，$probe_claim）"
  exit 1
fi

[ "$fail" -eq 0 ] || exit 1
