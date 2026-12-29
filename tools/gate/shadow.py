"""shadow.py — 迭代11 T1 shadow 入口（只报告、不阻断；不改旧 ci_entry 判词）。

用法（repo 根目录）：
    python3 -m tools.gate.shadow --policy gate-policy.json

输出 JSON：shadow=true / policy_digest / control_tree_digest / schema_digest / results / rc
rc: 0 = 影子检查全过；2 = policy 校验失败（UNVERIFIED）；3 = 系统或 schema 损坏；1 = 控制面自查红
"""
import argparse
import json
import os
import sys

from . import GATE_VERSION
from . import policy as policy_mod
from . import selfcheck
from .verdict import Result, PASS, FAIL, UNVERIFIED, ERROR, aggregate

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.shadow")
    ap.add_argument("--policy", default="gate-policy.json", help="path to gate-policy.json")
    ap.add_argument("--gate-dir", default=HERE, help="gate control tree dir (digest scope)")
    ap.add_argument("--out", default=None, help="write report json to this path (optional)")
    args = ap.parse_args(argv)

    results = []
    pol, rc, errs = policy_mod.load_status(args.policy)
    if rc == 0:
        results.append(Result("policy.schema", PASS, "policy-1.0 valid; digest=%s" % pol.policy_digest[:12]))
    elif rc == 2:
        results.append(Result("policy.schema", UNVERIFIED, "; ".join(errs)[:400]))
    else:
        results.append(Result("policy.schema", ERROR, "; ".join(errs)[:400]))

    third = selfcheck.scan_third_party(args.gate_dir)
    if third:
        results.append(Result("gate.no_third_party", FAIL, "; ".join(third)[:400]))
    else:
        results.append(Result("gate.no_third_party", PASS, "tools/gate imports stdlib only"))

    agg = aggregate([r.status for r in results])
    report = {
        "shadow": True,
        "mode": "shadow",
        "sunset": "T4 enforce / T5 remove",
        "gate_version": GATE_VERSION,
        "policy_path": os.path.abspath(args.policy),
        "policy_digest": pol.policy_digest if pol else None,
        "schema_digest": pol.schema_digest if pol else None,
        "control_tree_digest": selfcheck.tree_digest(args.gate_dir),
        "results": [
            {"id": r.check_id, "status": r.status, "detail": r.detail} for r in results
        ],
        "rc": agg,
    }
    text = json.dumps(report, ensure_ascii=False, indent=1)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return agg


if __name__ == "__main__":
    sys.exit(main())
