"""t3_selftest.py — T3 覆盖真空夹具（临时 git 仓，不碰真仓）。

用法（repo 根目录）：
    python3 -m tools.gate.t3_selftest
"""
from tools.gate import policy_store as PS
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import anchor as anchor_mod
from . import coverage as cov_mod
from .verdict import PASS, UNVERIFIED

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def _git_ok(repo, *args):
    r = _git(repo, *args)
    if r.returncode != 0:
        raise RuntimeError("git %r failed: %s" % (args, r.stderr[-200:]))
    return r.stdout.strip()


def _commit(repo, msg):
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-q", "-m", msg)
    return _git_ok(repo, "rev-parse", "HEAD")


def make_repo(files, policy_patch=None):
    td = tempfile.mkdtemp(prefix="gate_t3_")
    _git_ok(td, "init", "-q", "-b", "main")
    _git_ok(td, "config", "user.name", "fixture")
    _git_ok(td, "config", "user.email", "fixture@example.invalid")
    pol = PS.load_merged(REPO_ROOT)
    if policy_patch:
        policy_patch(pol)
    with open(os.path.join(td, "gate-policy.json"), "w", encoding="utf-8") as f:
        json.dump(pol, f, ensure_ascii=True, indent=2)
    os.makedirs(os.path.join(td, "tools", "gate", "schema"), exist_ok=True)
    shutil.copy2(os.path.join(REPO_ROOT, "tools", "gate", "schema", "policy-1.0.json"),
                 os.path.join(td, "tools", "gate", "schema", "policy-1.0.json"))
    base = _commit(td, "base policy")
    for rel, content in files.items():
        p = os.path.join(td, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
    target = _commit(td, "target files")
    return td, base, target, pol


def py_only(pol):
    pol["scope"]["include"] = ["**/*.py"]
    pol["scope"]["exclude"] = []


def mutated_coverage_module():
    src_path = os.path.join(HERE, "coverage.py")
    src = open(src_path, encoding="utf-8").read()
    anchor_txt = "    if len(files) == 0:\n        reasons.append(\"empty-scope: 0 files matched policy.scope (include/exclude)\")"
    if anchor_txt not in src:
        return None, "mutation anchor (empty-scope check) missing"
    mut = src.replace(anchor_txt, "    if False:\n        reasons.append(\"empty-scope: disabled\")", 1)
    # 相对 import 改绝对（独立模块加载无父包）；不改逻辑
    mut = mut.replace("from . import ", "from tools.gate import ").replace("from .verdict import ", "from tools.gate.verdict import ").replace("from .scope import ", "from tools.gate.scope import ")
    td = tempfile.mkdtemp(prefix="gate_t3_mut_")
    mp = os.path.join(td, "mut_coverage.py")
    open(mp, "w", encoding="utf-8").write(mut)
    spec = importlib.util.spec_from_file_location("mut_coverage", mp)
    if spec is None or spec.loader is None:
        return None, "cannot load mutated coverage"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, None


def _case_valid_python(rec):
    td, base, target, pol = make_repo({"a.py": 'import os\nv = os.getenv("FOO")\n'}, py_only)
    try:
        r = cov_mod.compute(td, target, pol)
        rec("valid_py_repo_pass", r["verdict"]["rc"] == 0 and r["verdict"]["status"] == PASS
            and r["files_in_scope"] == 1 and r["files_parsed"] == 1
            and "FOO" in r["discovered"]["env"], r["verdict"])
        # anchored (policy from base blob + schema)
        ra = cov_mod.compute_anchored(td, base, target)
        rec("anchored_policy_from_base_pass", ra["verdict"]["rc"] == 0 and ra.get("policy_digest"), ra["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_js_go(rec):
    td, base, target, pol = make_repo({"app.js": "console.log(1)\n", "main.go": "package main\n"},
                                      lambda p: (py_only(p), p["scope"].update(
                                          {"include": ["**/*.py", "**/*.js", "**/*.go"]})))
    try:
        r = cov_mod.compute(td, target, pol)
        rs = " ".join(r["verdict"]["reasons"])
        rec("js_go_no_adapter_unverified", r["verdict"]["rc"] == 2 and r["verdict"]["status"] == UNVERIFIED
            and "no-adapter-for" in rs and ".go" in rs and ".js" in rs, r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_mutation(rec, td, target, pol):
    mm, merr = mutated_coverage_module()
    if merr:
        rec("mutation_empty_scope_caught", False, merr)
    else:
        rm = mm.compute(td, target, pol)
        rec("mutation_empty_scope_caught", rm["verdict"]["rc"] == 0,
            "mutated rc=%r (expected accepted when check removed)" % rm["verdict"]["rc"])


def _case_exclude_all(rec):
    td, base, target, pol = make_repo({"a.py": "x = 1\n"},
                                      lambda p: (py_only(p), p["scope"].update(
                                          {"exclude": [{"glob": "a.py", "reason": "vacuous", "owner": "x", "expiry": "2099-01-01"}]})))
    try:
        r = cov_mod.compute(td, target, pol)
        rec("exclude_all_empty_scope_unverified", r["verdict"]["rc"] == 2 and r["files_in_scope"] == 0
            and any("empty-scope" in x for x in r["verdict"]["reasons"]), r["verdict"])
        _case_mutation(rec, td, target, pol)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_empty_alias(rec):
    td, base, target, pol = make_repo({"a.py": "x = 1\n"},
                                      lambda p: (py_only(p), p["scope"].update({"name_aliases": []})))
    try:
        r = cov_mod.compute(td, target, pol)
        rec("empty_aliases_unverified", r["verdict"]["rc"] == 2
            and any("empty-name-aliases" in x for x in r["verdict"]["reasons"]), r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_shell(rec):
    td, base, target, pol = make_repo({"run.sh": "#!/bin/sh\necho hi\n"},
                                      lambda p: (py_only(p), p["scope"].update(
                                          {"include": ["**/*.py", "**/*.sh"]})))
    try:
        r = cov_mod.compute(td, target, pol)
        # T5c4 已有最小 shell adapter（.sh 可解析）；该用例的 .sh 无 env 读 → no-env-reads 类 UNVERIFIED（不再是 no-adapter）
        rec("shell_parsed_no_env_unverified", r["verdict"]["rc"] == 2
            and any("no-env-reads" in x or "no-adapter-for" in x for x in r["verdict"]["reasons"]), r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_unparsable(rec):
    td, base, target, pol = make_repo({"bad.py": "def (:\n    pass\n", "ok.py": "x = 1\n"}, py_only)
    try:
        r = cov_mod.compute(td, target, pol)
        rec("files_unparsed_unverified", r["verdict"]["rc"] == 2 and r["files_unparsed"] == 1
            and any("files-unparsed" in x for x in r["verdict"]["reasons"]), r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _dynamic_home_src():
    return ('import os\nk = "X"\nv = os.environ[k]\nh = os.path.expanduser("~")\nimport pwd\n'
            'try:\n    pwd.getpwuid(0)\nexcept Exception:\n    pass\n')


def _case_dynamic_home(rec):
    td, base, target, pol = make_repo({"dyn.py": _dynamic_home_src()}, py_only)
    try:
        r = cov_mod.compute(td, target, pol)
        d = r["discovered"]
        rec("adapter_dynamic_home_detected", r["verdict"]["rc"] == 0 and d["dynamic"] >= 1
            and d["home_sites"] >= 2, d)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return pol


def _case_battery(rec):
    batt_path = os.path.join(REPO_ROOT, "tests", "generalization", "attack_battery.py")
    try:
        spec = importlib.util.spec_from_file_location("batt_mod", batt_path)
        batt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(batt)
        ec = batt.exit_code
        ok_b = (ec(True, {"VULN_REPRODUCED": 1, "GUARDED": 5, "ERROR": 0}, gate=True) == 1
                and ec(True, {"VULN_REPRODUCED": 1, "GUARDED": 5, "ERROR": 0}, gate=False) == 1   # T12-3 D：默认阻断，gate=False 亦 1
                and ec(True, {"VULN_REPRODUCED": 0, "GUARDED": 5, "ERROR": 0}, gate=True) == 0
                and ec(True, {"VULN_REPRODUCED": 0, "GUARDED": 0, "ERROR": 1}, gate=True) == 1
                and ec(False, {"VULN_REPRODUCED": 0, "GUARDED": 0, "ERROR": 0}, gate=True) == 1)
        rec("battery_gate_rc_semantics", ok_b, "VULN>0+gate→1 / VULN>0 no-gate→1(D) / ERROR→1 / controls fail→1")
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        rec("battery_gate_rc_semantics", False, repr(e)[:160])


def _pick_cn_alias(pol):
    for a in (pol.get("scope", {}).get("name_aliases") or []):
        if a and all(ord(c) > 127 for c in a):
            return a
    return "测试丙"   # T8b-fix3：policy 别名哈希化(ASCII) → 夹具用假中文别名（非真名）


def _case_name_hygiene(rec, pol):
    nh_path = os.path.join(REPO_ROOT, "tools", "check_name_hygiene.py")
    try:
        spec = importlib.util.spec_from_file_location("nh_mod_t3", nh_path)
        nh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(nh)
        alias_cn = _pick_cn_alias(pol)
        if alias_cn is None:
            rec("name_hygiene_utf16be_cn_hit", False, "no non-ascii alias in policy")
        else:
            got = nh._decode(alias_cn.encode("utf-16-be"))
            rec("name_hygiene_utf16be_cn_hit", alias_cn in got, "decoded contains alias: %s" % (alias_cn in got))
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        rec("name_hygiene_utf16be_cn_hit", False, repr(e)[:160])


def _case_glob_parity(rec):
    spec = importlib.util.spec_from_file_location("asc_mod_t4b2", os.path.join(REPO_ROOT, "tools", "attack_surface_check.py"))
    asc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(asc)
    matrix = [("a.py", "**/*.py"), ("x/y/a.py", "**/*.py"), ("a.py", "*.py"), ("tests/a.py", "tests/**"),
              ("tests/x/y.py", "tests/**"), ("legacy/a.sh", "legacy/**"), ("a.py", "**"), ("a.py", "a?.py"),
              ("ab.py", "a[XYb].py"), ("a1.py", "a[0-9].py"), ("sub/a.py", "sub/*.py"), ("sub/x/a.py", "sub/*.py"),
              ("scripts/run.sh", "**/*.sh"), ("run.sh", "**/*.sh")]
    bad = [(r, p) for r, p in matrix if cov_mod.glob_match(r, p) != asc._glob_match(r, p)]
    rec("mf3_glob_parity_with_old", not bad, bad[:3])
    rec("mf3_qmark_class_globs", cov_mod.glob_match("a1.py", "a?.py")
        and not cov_mod.glob_match("aX.py", "a[0-9].py") and cov_mod.glob_match("ab.py", "a[XYb].py"), "")


def _case_no_env(rec):
    noenv = {"a.py": "x = 1\n"}
    td, base, target, pol = make_repo(noenv, py_only)
    try:
        r = cov_mod.compute(td, target, pol)
        rec("no_env_undeclared_unverified", r["verdict"]["rc"] == 2
            and any("no-env-reads" in x for x in r["verdict"]["reasons"]), r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td, base, target, pol = make_repo(noenv, lambda p: (py_only(p), p["env"].update(
        {"allow_no_env_reads": {"reason": "pure-config repo", "owner": "gate", "expiry": "2027-06-30"}})))
    try:
        r = cov_mod.compute(td, target, pol)
        rec("no_env_declared_pass", r["verdict"]["rc"] == 0 and r["verdict"]["status"] == PASS, r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td, base, target, pol = make_repo(noenv, lambda p: (py_only(p), p["env"].update(
        {"allow_no_env_reads": {"reason": "expired", "owner": "gate", "expiry": "2020-01-01"}})))
    try:
        r = cov_mod.compute(td, target, pol)
        rec("no_env_declared_expired_unverified", r["verdict"]["rc"] == 2
            and any("no-env-reads" in x for x in r["verdict"]["reasons"]), r["verdict"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["tests/generalization/attack_battery.py"], "T3 需要 tests/generalization/attack_battery.py 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _case_valid_python(rec)
    _case_js_go(rec)
    _case_exclude_all(rec)
    _case_empty_alias(rec)
    _case_shell(rec)
    _case_unparsable(rec)
    pol = _case_dynamic_home(rec)
    _case_battery(rec)
    _case_name_hygiene(rec, pol)
    _case_glob_parity(rec)
    _case_no_env(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-34s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T3_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
