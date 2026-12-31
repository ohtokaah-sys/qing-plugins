#!/usr/bin/env python3
"""t12fix6a_selftest.py — T12-6a 夹具：contract policy 化 / profile 参数化(--profile DIR) / provider 矩阵 / stranger 仓。"""
import json
import os
import subprocess
import sys
import tempfile

from . import blackbox as BB
from . import manifest as MF
from . import profile as PR

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _g(d, *a):
    return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True, check=True).stdout.strip()


def _mk_repo(policy_obj):
    d = tempfile.mkdtemp(prefix="t12fix6a-")
    _g(d, "init", "-q", "-b", "main")
    open(os.path.join(d, "release-gate.policy.yaml"), "w", encoding="utf-8").write(json.dumps(policy_obj, ensure_ascii=False))
    open(os.path.join(d, "README.md"), "w", encoding="utf-8").write("stranger repo\n")
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    return d


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["profile/qing/policy_overlay.json"], "T12FIX6A 需要 qing 仓级 profile 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:180]))

    # A：contract 缺省空 = 不强制；有 contract → 缺 job/target 报错；schema 接受 contract/profile
    d_empty = tempfile.mkdtemp(prefix="t12fix6a-empty-")
    c0 = MF.load_contract(d_empty)
    rec("contract_default_empty", c0 == {"required_ci_jobs": [], "required_make_targets": [], "production_assets": [], "ci_packages": ""}, c0)
    rec("_ci_errors_contract_empty_noop", MF._ci_errors({"error": None, "jobs": {}}, c0) == [], "")
    rec("_ci_errors_contract_required", bool(MF._ci_errors({"error": None, "jobs": {}}, {"required_ci_jobs": ["ci"], "required_make_targets": []})), "")
    prod = json.loads(open(os.path.join(ROOT, "gate-policy.json"), encoding="utf-8").read())
    rec("qing_policy_has_contract", isinstance(prod.get("contract"), dict) and "required_ci_jobs" in prod["contract"], "")
    rec("qing_policy_has_profile", prod.get("profile") == "qing", prod.get("profile"))

    # B：profile 参数化 + --profile DIR
    rec("resolve_profile_dir", PR.resolve_overlay_file(ROOT, os.path.join(ROOT, "profile", "qing")).endswith("policy_overlay.json"))
    rec("load_merged_profile_dir", isinstance(PR.load_merged_policy(ROOT, profile=os.path.join(ROOT, "profile", "qing")), dict))
    rec("load_merged_profile_name", isinstance(PR.load_merged_policy(ROOT, profile="qing"), dict))

    # B+C：stranger 仓（只含 release-gate.policy.yaml，无 qing profile/tools）
    merged = PR.load_merged_policy(ROOT)
    st_pol = {k: v for k, v in merged.items() if k not in ("profile", "contract")}
    st_pol["repo"] = dict(st_pol.get("repo") or {}, provider="local", slug="stranger/widget", remote_url=None)
    strd = _mk_repo(st_pol)
    out = BB.run(strd)
    rec("stranger_policy_readable", not any("policy-unreadable" in p for p in out.get("problems", [])), out.get("problems"))
    rec("stranger_no_qing_profile_needed", not os.path.isdir(os.path.join(strd, "profile")), "")
    rec("stranger_rc_not_crash", out.get("rc") in (0, 1, 2), out.get("rc"))
    # provider 矩阵：gitlab 未实现 → 明确 provider-unsupported
    gl = dict(st_pol, repo=dict(st_pol["repo"], provider="gitlab"))
    out2 = BB.run(_mk_repo(gl))
    rec("provider_unsupported_explicit", any("provider-unsupported" in p and "gitlab" in p for p in out2.get("problems", [])), out2.get("problems"))

    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-38s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX6A_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
