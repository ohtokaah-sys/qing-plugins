#!/usr/bin/env python3
"""t12fix_shadow_selftest.py — T12-2 Batch1 B：shadow 结果契约校验 + F10 早退 JSON 同 schema 夹具。

校验函数 = tools.gate.selfcheck.validate_shadow_result（gate.yml shadow 步骤调用同一函数）。
"""
import json
import os
import re
import sys

from . import selfcheck as SC

HERE = os.path.dirname(os.path.abspath(__file__))
GATE_YML = os.path.join(HERE, "..", "..", ".github", "workflows", "gate.yml")


def _ok_obj(**kw):
    d = {"schema": "gate-result-1", "mode": "push-main", "shadow": False, "rc": 2,
         "items": [], "counts": {"pass": 0, "fail": 0, "unverified": 1, "error": 0, "skip": 0, "advisory": 0}}
    d.update(kw)
    return d


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    V = getattr(SC, "validate_shadow_result", None)
    if V is None:
        print("FAIL validate_shadow_result missing")
        print("T12FIX_SHADOW_SELFTEST total=1 pass=0 fail=1")
        return 1
    ok, why = V(_ok_obj(), 2)
    rec("valid_normal_rc2", ok, why)
    ok, why = V(_ok_obj(rc=0, counts=None) | {"counts": None}, 0)
    rec("counts_none_rejected", not ok, why)
    ok, why = V({k: v for k, v in _ok_obj().items() if k != "counts"}, 2)
    rec("counts_absent_allowed", ok, why)
    ok, why = V(_ok_obj(rc=True), 1)
    rec("bool_rc_true_rejected", not ok, why)
    ok, why = V(_ok_obj(rc=False), 0)
    rec("bool_rc_false_rejected", not ok, why)
    ok, why = V(_ok_obj(rc="2"), 2)
    rec("str_rc_rejected", not ok, why)
    ok, why = V(_ok_obj(rc=3), 3)
    rec("rc_out_of_range_rejected", not ok, why)
    ok, why = V(_ok_obj(), 1)
    rec("rc_mismatch_proc_rejected", not ok, why)
    ok, why = V(_ok_obj(schema="other"), 2)
    rec("schema_mismatch_rejected", not ok, why)
    ok, why = V(_ok_obj(mode=1), 2)
    rec("mode_non_str_rejected", not ok, why)
    ok, why = V(_ok_obj(shadow=0), 2)
    rec("shadow_non_bool_rejected", not ok, why)
    ok, why = V(_ok_obj(items={}), 2)
    rec("items_non_list_rejected", not ok, why)
    ok, why = V(_ok_obj(counts=[]), 2)
    rec("counts_non_dict_rejected", not ok, why)
    ok, why = V([], 2)
    rec("non_object_rejected", not ok, why)

    # gate.yml：shadow 步骤调用同一校验函数 + 不再用 isinstance(r,int)
    yml = open(GATE_YML, encoding="utf-8").read()
    m = re.search(r'name: "?Run shadow gate.*?(?=\n      - name:)', yml, flags=re.S)
    step = m.group(0) if m else ""
    rec("gate_yml_calls_validator", "validate_shadow_result" in step, "")
    rec("gate_yml_no_isinstance_bool_hole", "isinstance(r,int)" not in step and "json.load" in step, "")

    # F10 早退 JSON（push before=000...）必须是同一 schema 全字段
    m2 = re.search(r"printf '%s\\n' '(\{.*?\})' > /tmp/gate_result\.json", yml, flags=re.S)
    if not m2:
        rec("f10_json_found", False, "pattern not found")
    else:
        try:
            f10 = json.loads(m2.group(1))
            rec("f10_json_found", True, sorted(f10))
            ok, why = V(f10, 2)
            rec("f10_json_passes_contract_rc2", ok, why)
            rec("f10_json_has_full_fields",
                f10.get("schema") == "gate-result-1" and f10.get("mode") == "push-main"
                and f10.get("shadow") is False and f10.get("rc") == 2
                and isinstance(f10.get("items"), list) and isinstance(f10.get("counts"), dict)
                and isinstance(f10.get("verdict"), str) and isinstance(f10.get("reasons"), list), "")
        except Exception as e:  # noqa: BLE001  # reason: 夹具直接暴露坏 JSON
            rec("f10_json_found", False, repr(e))

    failed = [c for c in cases if not c[1]]
    for name, ok2, detail in cases:
        print("CASE %-40s %s %s" % (name, "PASS" if ok2 else "FAIL", detail))
    print("T12FIX_SHADOW_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
