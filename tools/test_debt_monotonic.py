#!/usr/bin/env python3
"""--assert-debt 自测：总量调大必须红，保持/下降必须绿。"""
import json, subprocess, sys, tempfile, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def run(totals):
    bl = json.load(open(os.path.join(ROOT, "tools", "quality_baseline.json"), encoding="utf-8"))
    bl["debt_totals"] = {"violations": totals}
    p = tempfile.mktemp(suffix=".json")
    json.dump(bl, open(p, "w", encoding="utf-8"), ensure_ascii=False)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "quality_checks.py"),
                        "--root", ROOT, "--baseline", p, "--assert-debt"], capture_output=True, text=True)
    return r.returncode, r.stdout
rc_big, out_big = run(1)
rc_ok, out_ok = run(999)
assert rc_big != 0 and "debt-increased" in out_big, "总量调大必须红"
assert rc_ok == 0, "总量充足必须绿"
print("SELFTEST-OK debt-monotonic (big rc=%d, ok rc=%d)" % (rc_big, rc_ok))
