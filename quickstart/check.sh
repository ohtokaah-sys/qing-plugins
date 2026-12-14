#!/bin/bash
# 一条命令跑 4 个用例并给 SUMMARY；任一与期望不符 ⇒ 非 0。
cd "$(dirname "$0")" || exit 2
pass=0; fail=0
for f in cases/*.json; do
  out=$(python3 run.py "$f" 2>&1); rc=$?
  name=$(python3 -c "import json,sys;print(json.load(open('$f')).get('name','?'))")
  if [ $rc -eq 0 ]; then pass=$((pass+1)); echo "PASS  $name"
  else fail=$((fail+1)); echo "FAIL  $name"; printf '%s\n' "$out" | sed 's/^/      /'; fi
done
echo "SUMMARY pass=$pass fail=$fail total=$((pass+fail))"
[ $fail -eq 0 ] || exit 1
