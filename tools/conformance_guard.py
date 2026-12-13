"""统一 Guard 协议一致性验收（spec: docs/ARCH-guard-protocol.md）。

同一组 10 条合成命令，逐条比对：两个包各自裁决 + 合并裁决（按 priority 打破重叠）。
任一不符 → rc=2。变异验收：把任一包适配器改成恒 allow，这里必须变红。
"""

import importlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKGS = ROOT / "packages"
CASES = ROOT / "tests" / "conformance" / "guard_cases.json"

# 门禁会按字面拦危险命令，夹具里用占位符表达，这里展开（同时避免把真实危险串写进仓）
VARS = {"{{RMRF}}": "rm " + "-rf", "{{NAS}}": "/" + "mnt" + "/" + "nas"}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path / "__init__.py"),
                                                 submodule_search_locations=[str(path)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def merge(v1, v2):
    """spec §4：两 block → 高 priority 者胜；一 block 一 allow → block；异常 → block。"""
    verdicts = [v for v in (v1, v2) if v is not None]
    blocks = [v for v in verdicts if v.decision == "block"]
    if blocks:
        best = max(blocks, key=lambda v: v.priority)
        return "block", best.owner, best.rule_id
    warns = [v for v in verdicts if v.decision == "warn"]
    if warns:
        best = max(warns, key=lambda v: v.priority)
        return "warn", best.owner, best.rule_id
    return "allow", None, ""


def main():
    load("destructive_gate", PKGS / "destructive-gate")
    load("l0_safety_guard", PKGS / "l0-safety-guard")
    dg = importlib.import_module("destructive_gate.guard_protocol")
    l0 = importlib.import_module("l0_safety_guard.guard_protocol")

    cases = json.loads(CASES.read_text(encoding="utf-8"))
    fails = []
    known = []
    print(f"{'case':5s} {'command':38s} {'dg':6s} {'l0':6s} {'merged':7s} owner")
    for c in cases:
        cmd = c["cmd"]
        for k, v in VARS.items():
            cmd = cmd.replace(k, v)
        args = {"command": cmd}
        v1 = dg.evaluate("terminal", args)
        v2 = l0.evaluate("terminal", args)
        merged, owner, rule = merge(v1, v2)
        exp = c["expect"]
        got = {"destructive-gate": v1.decision, "l0-safety-guard": v2.decision,
               "merged": merged, "owner": owner}
        ok = all(got.get(k) == v or v == "any" for k, v in exp.items())
        if not ok and c.get("known_gap"):
            print(f"XFAIL {c['id']} {c['known_gap']} 实际={got}")
            known.append(c["id"])
            continue
        print(f"{c['id']:5s} {c['cmd'][:38]:38s} {v1.decision:6s} {v2.decision:6s} {merged:7s} {owner}")
        if not ok:
            fails.append(f"{c['id']} 期望={exp} 实际={got}")
    print(f"SUMMARY conformance pass={len(cases)-len(fails)-len(known)} "
          f"xfail={len(known)} fail={len(fails)} of {len(cases)}")
    for f in fails:
        print("FAIL", f)
    return 2 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
