"""selftest.py — 迭代11 T1 正/负/变异夹具（stdlib only）。

用法（repo 根目录）：
    python3 -m tools.gate.selftest --policy gate-policy.json

覆盖：
  - 合法 policy 通过（rc=0）并给出 digest
  - 未知键 / 缺必填 / 死字段（signed_commits、allowed_signing_keys、trusted_roots）/ 类型错 / 枚举错 → rc=2
  - verdict：rc 映射、聚合优先级；对 verdict.py 做源码变异 → 夹具必须变红
  - selfcheck：三方 import 扫描（正/负样本）；控制树摘要有序稳定
  - schema 真实文件里不出现校验器未支持的关键字
"""
import argparse
import copy
import importlib.util
import json
import os
import sys
import tempfile
import types

from . import policy as policy_mod
from . import schema as schema_mod
from . import selfcheck
from . import verdict as verdict_mod
from .verdict import PASS, FAIL, UNVERIFIED, ERROR, SKIP

HERE = os.path.dirname(os.path.abspath(__file__))


def check_verdict_module(mod):
    errs = []
    want = {PASS: 0, FAIL: 1, UNVERIFIED: 2, ERROR: 3, SKIP: 0}
    for st, rc in want.items():
        try:
            got = mod.rc_for(st)
        except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            errs.append("rc_for(%r) raised %s" % (st, e))
            continue
        if got != rc:
            errs.append("rc_for(%r)=%r want %r" % (st, got, rc))
    cases = [
        ([PASS], 0), ([PASS, FAIL], 1), ([UNVERIFIED], 2), ([ERROR], 3),
        ([FAIL, ERROR], 3), ([UNVERIFIED, FAIL], 1), ([PASS, UNVERIFIED], 2),
        ([], 2), ([SKIP], 2), ([PASS, SKIP], 0), ([SKIP, SKIP], 2),
    ]
    for sts, rc in cases:
        try:
            got = mod.aggregate(sts)
        except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            errs.append("aggregate(%r) raised %s" % (sts, e))
            continue
        if got != rc:
            errs.append("aggregate(%r)=%r want %r" % (sts, got, rc))
    try:
        mod.rc_for("not-a-status")
        errs.append("rc_for(unknown) should raise")
    except ValueError:
        pass
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        errs.append("rc_for(unknown) raised wrong type: %s" % (e,))
    return errs


def mutated_verdict_module():
    """把 verdict.py 的 RC 表里 \"fail\": 1 改成 \"fail\": 0，写入临时模块 import → 应被夹具抓到。"""
    p = os.path.join(HERE, "verdict.py")
    with open(p, "r", encoding="utf-8") as f:
        src = f.read()
    anchor = '"fail": 1'
    if anchor not in src:
        return None, "mutation anchor missing: " + anchor
    mutated = src.replace(anchor, '"fail": 0', 1)
    td = tempfile.mkdtemp(prefix="gate_mut_")
    mp = os.path.join(td, "mutated_verdict.py")
    with open(mp, "w", encoding="utf-8") as f:
        f.write(mutated)
    # R14-B1 2-F-05：变异体保留包限定名（tools.gate.*），否则其相对导入
    # （from .timeouts import TOP_RC）在无父包上下文时 ImportError → 聚合 selftest 误红。
    _pkg = __package__ or "tools.gate"
    _mod_name = _pkg + "._mutated_verdict_selftest"
    spec = importlib.util.spec_from_file_location(_mod_name, mp)
    if spec is None or spec.loader is None:
        return None, "cannot build module spec for mutation"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(_mod_name, None)
    return mod, None


def check_policy_cases(base_path):
    out = []

    def rec(name, got_rc, want_rc, detail=""):
        out.append({"case": name, "want_rc": want_rc, "got_rc": got_rc,
                    "ok": got_rc == want_rc, "detail": detail[:160]})

    pol, rc, errs = policy_mod.load_status(base_path)
    rec("valid_policy", rc, 0, ";".join(errs))

    if pol is None:
        rec("base_policy_missing_or_invalid", 0, 0, "cannot run mutation cases")
        return out
    base = pol.raw

    def with_mut(fn):
        obj = copy.deepcopy(base)
        fn(obj)
        e, _w = policy_mod.validate_obj(obj)
        return 2 if e else 0, "; ".join(e)

    r, d = with_mut(lambda o: o.update({"shadow_flag": True}))
    rec("unknown_top_key", r, 2, d)
    r, d = with_mut(lambda o: o.pop("anchor"))
    rec("missing_required_top_key", r, 2, d)
    r, d = with_mut(lambda o: o["identity"].update({"signed_commits": "off"}))
    rec("dead_field_signed_commits", r, 2, d)
    r, d = with_mut(lambda o: o["identity"].update({"allowed_signing_keys": ["FAKEFP0000000000000000000000000000000000"]}))
    rec("allowed_signing_keys_valid", r, 0, d)   # T12-4c：该字段已实现（release 签名 tag 白名单）
    r, d = with_mut(lambda o: o["identity"].update({"allowed_signing_keys": "not-a-list"}))
    rec("allowed_signing_keys_wrong_type", r, 2, d)
    r, d = with_mut(lambda o: o.update({"trusted_roots": {"source": "policy-explicit"}}))
    rec("dead_field_trusted_roots_removed_unknown_key", r, 2, d)   # T5a2c：已从 schema 删除→未知键 rc=2
    # T5a2d：MF-12 删 auto_discover / default（死字段）→ 加回即未知键 rc=2；去掉后仍 rc=0 由基线用例覆盖
    r, d = with_mut(lambda o: o["scope"].update({"auto_discover": True}))
    rec("dead_field_auto_discover_removed_unknown_key", r, 2, d)
    r, d = with_mut(lambda o: o["identity"].update({"default": "deny"}))
    rec("dead_field_identity_default_removed_unknown_key", r, 2, d)
    r, d = with_mut(lambda o: o["anchor"].update({"provider": 123}))
    rec("wrong_type", r, 2, d)
    r, d = with_mut(lambda o: o["anchor"].update({"provider": "local-self"}))
    rec("bad_enum", r, 2, d)
    r, d = with_mut(lambda o: o["scope"]["exclude"].append({"glob": "**"}))
    rec("exclude_missing_reason_owner", r, 2, d)
    r, d = with_mut(lambda o: o["identity"]["allowed_sha_exceptions"].append(
        {"sha": "xyz", "reason": "r", "expires": "2027-01-01"}))
    rec("sha_exception_bad_sha", r, 2, d)
    return out


def _verdict_cases():
    out = []
    verrs = check_verdict_module(verdict_mod)
    out.append({"case": "verdict_invariants", "ok": not verrs, "detail": "; ".join(verrs)[:160]})
    mmod, merr = mutated_verdict_module()
    if merr:
        out.append({"case": "verdict_mutation_caught", "ok": False, "detail": merr})
    else:
        mverrs = check_verdict_module(mmod)
        out.append({"case": "verdict_mutation_caught", "ok": bool(mverrs),
                    "detail": "caught: " + (mverrs[0][:120] if mverrs else "NOT CAUGHT (gate would be blind)")})
    return out


def _walk_unsupported(node, unsupported):
    """只沿 schema 结构位置走（properties/$defs 的子项、items、additionalProperties），
    不把 required/enum 等字面量当关键字检查。"""
    if isinstance(node, dict):
        for kk, vv in node.items():
            if kk not in schema_mod.SUPPORTED:
                unsupported.append(kk)
            if kk in ("properties", "$defs") and isinstance(vv, dict):
                for sv in vv.values():
                    _walk_unsupported(sv, unsupported)
            elif kk in ("items", "additionalProperties"):
                _walk_unsupported(vv, unsupported)
    elif isinstance(node, list):
        for it in node:
            _walk_unsupported(it, unsupported)


def _schema_case():
    sch, _sd = policy_mod.load_schema()
    unsupported = []
    _walk_unsupported(sch, unsupported)
    return {"case": "schema_keywords_supported", "ok": not unsupported,
            "detail": "unsupported=%r" % (sorted(set(unsupported)),)}


def _third_party_cases():
    out = []
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "clean.py"), "w", encoding="utf-8") as f:
            f.write("import json, os\nfrom . import x\n")
        with open(os.path.join(td, "dirty.py"), "w", encoding="utf-8") as f:
            f.write("import yaml\n")
        got = selfcheck.scan_third_party(td)
    out.append({"case": "third_party_scanner_synthetic",
                "ok": len(got) == 1 and "dirty.py" in got[0], "detail": ",".join(got)})
    real_bad = selfcheck.scan_third_party(HERE)
    out.append({"case": "gate_no_third_party", "ok": not real_bad, "detail": ",".join(real_bad)[:160]})
    d1 = selfcheck.tree_digest(HERE)
    d2 = selfcheck.tree_digest(HERE)
    out.append({"case": "tree_digest_stable", "ok": (d1 == d2 and len(d1) == 64), "detail": d1[:16]})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.selftest")
    ap.add_argument("--policy", default="gate-policy.json")
    args = ap.parse_args(argv)
    cases = [{"case": c["case"], "ok": c["ok"], "detail": c["detail"]} for c in check_policy_cases(args.policy)]
    cases += _verdict_cases() + [_schema_case()] + _third_party_cases()
    failed = [c for c in cases if not c["ok"]]
    for c in cases:
        print("CASE %-32s %s  %s" % (c["case"], "PASS" if c["ok"] else "FAIL", c["detail"]))
    print("SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
