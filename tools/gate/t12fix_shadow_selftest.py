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
         "items": [{"id": "anchor", "kind": "meta", "status": "unverified", "rc": 2, "detail": "base missing"}],
         "counts": {"pass": 0, "fail": 0, "unverified": 1, "error": 0, "skip": 0, "advisory": 0}}
    d.update(kw)
    return d


def _validator_cases(V, rec):
    ok, why = V(_ok_obj(), 2)
    rec("valid_normal_rc2", ok, why)
    # R14-B4（2-F-04）：空 items 一律拒，rc0 假 OK 尤其拒。
    ok, why = V(_ok_obj(items=[], rc=0, counts={"pass": 0, "fail": 0, "unverified": 0,
                                                "error": 0, "skip": 0, "advisory": 0}), 0)
    rec("empty_items_rc0_fake_ok_rejected", (not ok) and "items-empty" in why, why)
    ok, why = V(_ok_obj(items=[], rc=2, counts={"pass": 0, "fail": 0, "unverified": 1,
                                                "error": 0, "skip": 0, "advisory": 0}), 2)
    rec("empty_items_rc2_rejected", (not ok) and "items-empty" in why, why)
    # 全 SKIP 不得 rc0（rc0 与 items 状态不自洽）。
    ok, why = V(_ok_obj(items=[{"id": "x", "status": "skip", "rc": 0}], rc=0,
                        counts={"pass": 0, "fail": 0, "unverified": 0, "error": 0,
                                "skip": 1, "advisory": 0}), 0)
    rec("all_skip_rc0_rejected", (not ok) and "rc-items-mismatch" in why, why)
    # 真实 PASS 仍绿。
    ok, why = V(_ok_obj(items=[{"id": "x", "status": "pass", "rc": 0}], rc=0,
                        counts={"pass": 1, "fail": 0, "unverified": 0, "error": 0,
                                "skip": 0, "advisory": 0}), 0)
    rec("real_pass_rc0_accepted", ok, why)
    # counts / items / rc 互不自洽 → 拒。
    ok, why = V(_ok_obj(counts={"pass": 0, "fail": 0, "unverified": 2, "error": 0,
                                "skip": 0, "advisory": 0}), 2)
    rec("counts_mismatch_rejected", not ok, why)
    ok, why = V(_ok_obj(items=[{"id": "x", "status": "fail", "rc": 1}], rc=2,
                        counts={"pass": 0, "fail": 1, "unverified": 0, "error": 0,
                                "skip": 0, "advisory": 0}), 2)
    rec("rc_items_mismatch_rejected", not ok, why)
    ok, why = V(_ok_obj(items=[{"status": "pass"}], rc=0,
                        counts={"pass": 1, "fail": 0, "unverified": 0, "error": 0,
                                "skip": 0, "advisory": 0}), 0)
    rec("item_missing_id_rejected", not ok, why)
    ok, why = V(_ok_obj(items=[{"id": "x", "status": "pass"}, {"id": "x", "status": "pass"}], rc=0,
                        counts={"pass": 2, "fail": 0, "unverified": 0, "error": 0,
                                "skip": 0, "advisory": 0}), 0)
    rec("duplicate_item_id_rejected", not ok, why)
    ok, why = V(_ok_obj(items=[{"id": "x", "status": "ok"}], rc=0,
                        counts={"pass": 0, "fail": 0, "unverified": 0, "error": 0,
                                "skip": 0, "advisory": 0}), 0)
    rec("item_bad_status_rejected", not ok, why)
    ok, why = V(_ok_obj(counts=None), 0)
    rec("counts_none_rejected", not ok, why)
    ok, why = V({k: v for k, v in _ok_obj().items() if k != "counts"}, 2)
    rec("counts_absent_allowed", ok, why)
    for name, obj, prc in [("bool_rc_true", _ok_obj(rc=True), 1), ("bool_rc_false", _ok_obj(rc=False), 0),
                           ("str_rc", _ok_obj(rc="2"), 2), ("rc_range", _ok_obj(rc=3), 3),
                           ("rc_mismatch", _ok_obj(), 1), ("schema", _ok_obj(schema="other"), 2),
                           ("mode", _ok_obj(mode=1), 2), ("shadow", _ok_obj(shadow=0), 2),
                           ("items", _ok_obj(items={}), 2), ("counts", _ok_obj(counts=[]), 2)]:
        ok, why = V(obj, prc)
        rec(name + "_rejected", not ok, why)
    ok, why = V([], 2)
    rec("non_object_rejected", not ok, why)
    ok, why = V(_ok_obj(shadow=True, context={"anchor_sha": "a" * 40, "target_sha": "b" * 40}), 2)
    rec("shadow_true_with_context_accepted", ok, why)


def _workflow_cases(yml, V, rec):
    m = re.search(r'name: "?Run shadow gate.*?(?=\n      - name:)', yml, flags=re.S)
    step = m.group(0) if m else ""
    rec("gate_yml_calls_validator", "validate_shadow_result" in step, "")
    rec("gate_yml_no_isinstance_bool_hole", "isinstance(r,int)" not in step and "json.load" in step, "")
    # R12-P1-08：workflow 必须用锚定模式 pr/push-main + --shadow（不是无外锚的 --mode shadow）
    rec("gate_yml_uses_context_mode", "MODE=pr" in yml and "MODE=push-main" in yml
        and '"$MODE"' in step and "--mode" in step, "")
    rec("gate_yml_passes_shadow_flag", '"--shadow"' in step, "")
    m2 = re.search(r"printf '%s\\n' '(\{.*?\})' > /tmp/gate_result\.json", yml, flags=re.S)
    if not m2:
        rec("f10_json_found", False, "pattern not found")
        return
    try:
        f10 = json.loads(m2.group(1))
    except Exception as e:  # noqa: BLE001  # reason: 夹具直接暴露坏 JSON
        rec("f10_json_found", False, repr(e))
        return
    rec("f10_json_found", True, sorted(f10))
    ok, why = V(f10, 2)
    rec("f10_json_passes_contract_rc2", ok, why)
    rec("f10_json_has_full_fields",
        f10.get("schema") == "gate-result-1" and f10.get("mode") == "push-main"
        and f10.get("shadow") is True and f10.get("rc") == 2
        and isinstance(f10.get("items"), list) and isinstance(f10.get("counts"), dict)
        and isinstance(f10.get("verdict"), str) and isinstance(f10.get("reasons"), list), "")


def main():
    # R15-B11：工作流文件是接入方仓库自带的，第三方仓库没有 .github → 结构化 unverified
    if not os.path.isfile(GATE_YML):
        print("UNVERIFIED(fixture-missing): .github/workflows/gate.yml 不存在（第三方仓库无此工作流）")
        return 2
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    V = getattr(SC, "validate_shadow_result", None)
    if V is None:
        print("FAIL validate_shadow_result missing")
        print("T12FIX_SHADOW_SELFTEST total=1 pass=0 fail=1")
        return 1
    _validator_cases(V, rec)
    _workflow_cases(open(GATE_YML, encoding="utf-8").read(), V, rec)
    failed = [c for c in cases if not c[1]]
    for name, ok2, detail in cases:
        print("CASE %-40s %s %s" % (name, "PASS" if ok2 else "FAIL", detail))
    print("T12FIX_SHADOW_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
