#!/bin/bash
# 退化自测：守卫必须会红（正对照绿 + 三种退化各红）。任何一条「本该红却绿」= RC≠0。
set -u
cd "$(dirname "$0")" || exit 2
T=$(python3 -c 'import tempfile;print(tempfile.mkdtemp(prefix="kit-"))') || exit 2
trap 'rm -rf "$T"' EXIT
DOC=AGENTS.template.md
fail=0

echo "== 1 正对照：$DOC 必须绿（这步红，后面全没意义）=="
if python3 guard.py "$DOC" > "$T/1.log" 2>&1; then cat "$T/1.log"; else cat "$T/1.log"; echo "FAIL 正对照就红了"; fail=1; fi

echo "== 2 文档里删掉一条约束：必须红 =="
if grep -v "不 push 到远端" "$DOC" > "$T/doc2.md" && ! python3 guard.py "$T/doc2.md" > "$T/2.log" 2>&1; then
  cat "$T/2.log"
else
  echo "FAIL 文档少一条约束居然还绿（守卫是纸糊的）"; fail=1
fi

echo "== 3 空文档：必须红 =="
if : > "$T/empty.md" && ! python3 guard.py "$T/empty.md" > "$T/3.log" 2>&1; then
  cat "$T/3.log"
else
  echo "FAIL 空文档居然还绿"; fail=1
fi

echo "== 4 约束清单里删掉一条（少要求一条 = 放宽）：必须红 =="
if grep -v "只收紧不放宽" constraints.txt > "$T/min.txt" && ! python3 guard.py "$DOC" "$T/min.txt" > "$T/4.log" 2>&1; then
  cat "$T/4.log"
else
  echo "FAIL 清单删一条居然还绿（下限没生效）"; fail=1
fi

if [ "$fail" -ne 0 ]; then echo "SUMMARY selftest FAIL"; exit 1; fi
echo "SUMMARY selftest pass=4 fail=0"
exit 0
