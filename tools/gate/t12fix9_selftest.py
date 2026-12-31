#!/usr/bin/env python3
"""t12fix9_selftest.py — T12-9 夹具：单编译入口等价 / kernel 根级扫描 / ci_checks contract / stranger。"""
import json
import os
import subprocess
import sys
import tempfile

from tools import yaml_mini
from . import compiled_policy as CP
from .checks import kernel_shape_neutral as K
from .checks import deployment_literals as DL

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _g(d, *a):
    return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True, check=True).stdout.strip()


def _mk_repo(pol, files=None):
    d = tempfile.mkdtemp(prefix="t12fix9-")
    _g(d, "init", "-q", "-b", "main")
    open(os.path.join(d, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(pol, ensure_ascii=False))
    for rel, txt in (files or {}).items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(txt)
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    return d


def _base_policy(slug="acme/widget", jobs=None, assets=None, ci_packages=""):
    base = CP.compile_policy(repo_root=ROOT).to_dict()
    pol = dict(base)
    pol["repo"] = dict(base.get("repo") or {}, slug=slug, provider="local", remote_url=None)
    pol["profile"] = "acme-prof"
    pol["contract"] = {"required_ci_jobs": jobs or [], "required_make_targets": [],
                       "production_assets": assets or [], "ci_packages": ci_packages}
    return pol


def _load_ci_checks():
    """T12-10：按 no_third_party 规则用 spec_from_file_location 静态加载 tools/ci_checks.py。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_checks_t129", os.path.join(ROOT, "tools", "ci_checks.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _compile_pair():
    """R15-B11：release-gate.policy.yaml 是 qing 专属文件；第三方仓库只有 gate-policy.json。"""
    yp = os.path.join(ROOT, "release-gate.policy.yaml")
    b = CP.compile_policy(repo_root=ROOT)
    if not os.path.isfile(yp):
        ok = b.fmt == "json" and CP.compile_policy(repo_root=ROOT) == b
        return b, b, ok, str(b.fmt)
    a = CP.compile_policy(yp)
    if a.fmt == "json" and CP._policy_override_applies(yp, ROOT):
        # B12：GATE_POLICY_OVERRIDE（--profile 物化）生效时，两种入口都读同一份 override（fmt=json）
        return a, b, (a == b and b.fmt == "json"), (a.fmt, b.fmt)
    return a, b, (a == b and a.fmt == "yaml" and b.fmt == "json"), (a.fmt, b.fmt)


def _profile_rel_expected():
    """R15-B11：profile 名从 policy 派生，不再字面 "qing"。"""
    pol = json.loads(open(os.path.join(ROOT, "gate-policy.json"), encoding="utf-8").read())
    return os.path.join("profile", str(pol.get("profile")), "deployment_literals.json")


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    # ① 单编译入口：两格式语义等价 + 校验通过
    a, b, _eq, _det = _compile_pair()
    rec("compiled_yaml_eq_json_merged", _eq, str(_det))
    errs, _w = a.validate()
    rec("compiled_repo_policy_schema_valid", errs == [], errs[:2])
    pol = _base_policy()
    d_sem = tempfile.mkdtemp(prefix="t12fix9-sem-")
    open(os.path.join(d_sem, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(pol, ensure_ascii=False))
    open(os.path.join(d_sem, "release-gate.policy.yaml"), "w", encoding="utf-8").write(json.dumps(pol, ensure_ascii=False))
    rec("compiled_same_semantics_two_formats", CP.compile_policy(os.path.join(d_sem, "gate-policy.json"), merge_overlay=False)
        == CP.compile_policy(os.path.join(d_sem, "release-gate.policy.yaml")), "")
    rec("compiled_defaults_fill_scope_contract",
        CP.compile_policy({"repo": {"slug": "a/b"}}).get("contract", {}).get("ci_packages") == "", "")

    # ② kernel 扫描根级 tools/*.py：上线绿 / 注入 qing 必红
    r = K.run(ROOT)
    rec("kernel_repo_pass", r.get("status") == "pass" and r.get("rc") == 0, r.get("detail"))
    d_root = _mk_repo(pol, {"tools/evil_root.py": "PROF = 'acme-prof'\n"})
    r2 = K.run(d_root)
    rec("kernel_root_tools_hit_fail", r2.get("rc") == 1 and any("namespace:acme-prof" in h for h in r2.get("fields", [])) or "namespace:acme-prof" in str(r2.get("detail")), r2.get("detail"))

    # ③ ci_checks：contract.ci_packages 未配置 → SkipCheck（不假定 qing）；配置后读表
    CC = _load_ci_checks()   # T12-10：静态加载（spec_from_file_location），避免动态 import 触发 no_third_party
    rec("ci_checks_no_hardcoded_profile_literal", not hasattr(CC, "PACKAGES_PROFILE"), "")
    skip_ok = False
    try:
        CC.load_expected(d_sem)
    except CC.SkipCheck:
        skip_ok = True
    except Exception as e:  # noqa: BLE001  # reason: 夹具期望 SkipCheck
        skip_ok = ("ci_packages" in str(e))
    rec("ci_checks_missing_ci_packages_skips", skip_ok, "")
    d_pk = tempfile.mkdtemp(prefix="t12fix9-pk-")
    pol_pk = _base_policy(ci_packages="prof/packages.json")
    _g(d_pk, "init", "-q", "-b", "main")
    open(os.path.join(d_pk, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(pol_pk, ensure_ascii=False))
    os.makedirs(os.path.join(d_pk, "prof"), exist_ok=True)
    open(os.path.join(d_pk, "prof", "packages.json"), "w", encoding="utf-8").write(json.dumps({"packages": ["p-one", "p-two"]}))
    _g(d_pk, "add", "-A")
    _g(d_pk, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    rec("ci_checks_reads_contract_ci_packages", CC.load_expected(d_pk) == ["p-one", "p-two"], CC.load_expected(d_pk))

    # ④ deployment_literals 的 profile 路径来自 policy.profile（非字面）
    rec("deployment_literals_profile_from_policy", DL._profile_rel(ROOT) == _profile_rel_expected(), str(DL._profile_rel(ROOT)))

    # ⑤ stranger：只含 release-gate.policy.yaml，ci_entry --repo 不报 policy-unreadable / gitlab unsupported
    st_pol = _base_policy(slug="stranger/widget")
    st_pol.pop("profile", None)
    st_pol["contract"]["ci_packages"] = ""
    st_pol["scope"] = {"include": ["**/*.py"], "exclude": [], "name_aliases": ["stranger-alias"]}
    st_pol["identity"] = {"default": "deny", "allowed_emails": ["t@example.com"], "allowed_email_domains": [],
                          "allowed_bot_idents": [], "allowed_sha_exceptions": [], "allowed_signing_keys": []}
    sd = tempfile.mkdtemp(prefix="t12fix9-st-")
    _g(sd, "init", "-q", "-b", "main")
    os.makedirs(os.path.join(sd, "app"), exist_ok=True)
    open(os.path.join(sd, "app", "main.py"), "w").write("x = 1\n")
    open(os.path.join(sd, "release-gate.policy.yaml"), "w", encoding="utf-8").write(json.dumps(st_pol))
    _g(sd, "add", "-A")
    _g(sd, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    rr = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "tools/ci_entry.py"), "--repo", sd, "--json"],
                        capture_output=True, text=True, timeout=120, cwd=ROOT)
    out = (rr.stdout or "") + (rr.stderr or "")
    rec("stranger_ci_entry_no_policy_unreadable", "policy-unreadable" not in out, (rr.returncode, out[:100]))
    rec("stranger_ci_entry_rc0_or_unverified2", rr.returncode in (0, 2), (rr.returncode, out[:120]))

    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-42s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX9_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
