"""t4b4c_selftest.py — T4b4c 夹具（delta N1/N2/N3/N4/N5/N6/N8/N12/N15）。"""
from tools.gate import policy_store as PS
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import coverage as cov_mod
from . import mf2_e2e
from . import policy as policy_mod
from . import run as run_mod
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4b4c_")
    shutil.copytree(os.path.join(REPO_ROOT, "tools", "gate"), os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    os.makedirs(os.path.join(td, ".github", "workflows"), exist_ok=True)
    os.makedirs(os.path.join(td, "approvals"), exist_ok=True)
    os.makedirs(os.path.join(td, "tests", "meta"), exist_ok=True)
    for rel in ("gate-policy.json", "gate-manifest.json", "gate-manifest.lock.json", "Makefile",
                ".github/workflows/ci.yml", "approvals/ledger.jsonl", "tests/meta/test_r3_invariants.py",
                "tools/yaml_mini.py"):
        shutil.copy2(os.path.join(REPO_ROOT, rel), os.path.join(td, rel))
    PS.copy_policy(REPO_ROOT, td)   # T6b2c2：policy+overlay split 布局
    with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": "W-fixture", "kind": "manifest-change", "reason": "fixture",
                            "owner": _OWNER, "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
    return td


def _git(td, *a):
    return subprocess.run(["git", "-C", td] + list(a), capture_output=True, text=True)


def _base_commit(td):
    _git(td, "init", "-q", "-b", "main")
    _git(td, "config", "user.name", "f")
    _git(td, "config", "user.email", "f@x.invalid")
    _git(td, "add", "-A")
    _git(td, "commit", "-q", "-m", "A0")
    return _git(td, "rev-parse", "HEAD").stdout.strip()


def _finalize(td, a0):
    _git(td, "add", "-A")
    _git(td, "commit", "-q", "-m", "cand")
    subprocess.run([sys.executable, "-m", "tools.gate.manifest", "--generate", "--local-dev", "--base", a0, "--waiver", "W-fixture"],
                   cwd=td, capture_output=True, text=True, timeout=120)
    subprocess.run(["git", "-C", td, "add", "-A"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "commit", "-q", "-m", "manifest regen"], capture_output=True, text=True)


def _mutate_check(td, fname, body):
    p = os.path.join(td, "tools", "gate", "checks", fname)
    src = open(p, encoding="utf-8").read()
    anchor = 'def run(repo_root="."):\n'
    assert anchor in src
    open(p, "w", encoding="utf-8").write(src.replace(anchor, anchor + body, 1))


def _run(td, extra=(), timeout=1, cwd=None):
    env = dict(os.environ)
    env["GATE_CHECK_TIMEOUT"] = str(timeout)
    p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "shadow"] + list(extra),
                       cwd=cwd or td, capture_output=True, text=True, env=env, timeout=180)
    try:
        return p.returncode, json.loads(p.stdout)
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return p.returncode, {"_raw": p.stdout[-300:], "_err": p.stderr[-300:]}


def _item(res, iid):
    for x in res.get("items", []):
        if x.get("id") == iid:
            return x
    return None


def _n1_case(rec, label, body):
    td = _copy_repo()
    try:
        a0 = _base_commit(td)
        _mutate_check(td, "policy_schema.py", body)
        _finalize(td, a0)
        rc, res = _run(td)
        it = _item(res, "check:policy.schema") or {}
        rec("n1_" + label, rc != 0 and it.get("status") == "error" and it.get("rc") == 3
            and isinstance(res.get("items"), list), (rc, it.get("status"), it.get("detail", "")[:60]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _n1_cases(rec):
    for label, body in (("sys_exit_0", "    import sys\n    sys.exit(0)\n"),
                        ("sys_exit_3", "    import sys\n    sys.exit(3)\n"),
                        ("keyboard_interrupt", "    raise KeyboardInterrupt()\n")):
        _n1_case(rec, label, body)


def _mutated_run_case(rec, name, body, pred, timeout=1):
    td = _copy_repo()
    try:
        a0 = _base_commit(td)
        _mutate_check(td, "policy_schema.py", body)
        _finalize(td, a0)
        rc, res = _run(td, timeout=timeout)
        it = _item(res, "check:policy.schema") or {}
        rec(name, pred(rc, res, it), (rc, it.get("status"), it.get("detail", "")[:60]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _n2_cases(rec):
    _mutated_run_case(rec, "n2_stdout_noise_isolated",
                      '    import sys\n    print(\'{"fake":"json"}\')\n    sys.stdout.flush()\n',
                      lambda rc, res, it: "items" in res and it.get("status") == "pass")
    _mutated_run_case(rec, "n2_timeout_error", "    import time\n    time.sleep(5)\n",
                      lambda rc, res, it: rc == 2 and it.get("status") == "error" and it.get("rc") == 3
                      and "timeout" in it.get("detail", ""))


def _n3_cases(rec):
    s1, _r1, _ = run_mod._validate({"status": "pass", "rc": 3}, None)
    s2, _r2, _ = run_mod._validate({"status": "pass", "rc": True}, None)
    s3, _r3, _ = run_mod._validate({"status": "pass", "rc": 0}, None)
    s4, _r4, _ = run_mod._validate({"status": "unverified", "rc": 7}, 7)
    rec("n3_status_rc_strict", s1 == "error" and s2 == "error" and s3 == "pass" and s4 == "unverified", (s1, s2, s3, s4))
    _rc, res = _run(REPO_ROOT, cwd=REPO_ROOT)
    cnt = res.get("counts") or {}
    _na = sum(1 for x in res.get("items", []) if x.get("status") == "na")  # T5c2：na 不进 counts（不计入 ALLOWED）
    rec("n3_counts_include_skip_sum_eq_items",
        "skip" in cnt and sum(cnt.values()) + _na == len(res.get("items", [])) and "na" not in cnt,
        (cnt, len(res.get("items", [])), _na))


def _n4_cases(rec):
    td = _copy_repo()
    try:
        a0 = _base_commit(td)
        _finalize(td, a0)
        rc, res = _run(td, extra=["--profile", "missing-policy.json"])
        it = _item(res, "check:policy.schema") or {}
        rec("n4_missing_profile_not_pass", rc != 0 and it.get("status") != "pass", (rc, it.get("status")))
        _n4_digest_case(rec, td)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _n4_digest_case(rec, td):
    a0 = _base_commit(td)
    p = os.path.join(td, "gate-policy.json")
    pol = PS.load_merged(td)   # T6b2c2：merged 读
    pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["attacker@example.invalid"]
    PS.write_policy(p, pol)    # overlay-aware 写
    _finalize(td, a0)
    h = _git(td, "rev-parse", "HEAD").stdout.strip()
    evp = td + ".event.json"
    json.dump({"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}}, open(evp, "w", encoding="utf-8"))
    p2 = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "pr",
                         "--event", evp, "--ci-trusted"], cwd=td,
                        env=dict(os.environ, GITHUB_EVENT_NAME="pull_request"),
                        capture_output=True, text=True, timeout=180)
    res2 = json.loads(p2.stdout)
    dg = res2.get("digests") or {}
    ctxinfo = res2.get("context") or {}
    rec("n4_anchor_policy_digest_separate",
        dg.get("anchor_policy_digest") and dg.get("worktree_policy_digest")
        and dg["anchor_policy_digest"] != dg["worktree_policy_digest"]
        and ctxinfo.get("control_diff") is True and p2.returncode != 0,
        (dg.get("anchor_policy_digest", "")[:8], dg.get("worktree_policy_digest", "")[:8], ctxinfo.get("control_diff")))


def _n5n6_cases(rec):
    td = tempfile.mkdtemp(prefix="gate_t4b4c_cov_")
    try:
        _git(td, "init", "-q", "-b", "main")
        _git(td, "config", "user.name", "f")
        _git(td, "config", "user.email", "f@x.invalid")
        open(os.path.join(td, "a.py"), "w", encoding="utf-8").write(
            'import os\ndef f():\n    return os.path.expanduser("~")\n')
        _git(td, "add", "-A")
        _git(td, "commit", "-q", "-m", "A0")
        t0 = _git(td, "rev-parse", "HEAD").stdout.strip()
        base_pol = PS.load_merged(REPO_ROOT)
        p1 = json.loads(json.dumps(base_pol))
        p1["scope"]["include"] = ["**/*.py"]
        p1["scope"]["exclude"] = []
        p1["env"] = {}
        r1 = cov_mod.compute(td, t0, p1)
        rec("n5_expanduser_does_not_bypass", any("no-env-reads" in x for x in r1["verdict"]["reasons"]),
            r1["verdict"]["reasons"][:1])
        p2_ = json.loads(json.dumps(p1))
        p2_["env"]["allow_no_env_reads"] = {"reason": "pure helper", "owner": "team", "expiry": "2099-01-01"}
        r2 = cov_mod.compute(td, t0, p2_)
        rec("n6_far_expiry_rejected", any("no-env-reads" in x for x in r2["verdict"]["reasons"]),
            r2["verdict"]["reasons"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _n6_unit_cases(rec):
    import datetime
    today = datetime.date(2026, 12, 27)
    rec("n6_blank_owner_rejected", not cov_mod._no_env_decl_ok({"reason": "x", "owner": "  ", "expiry": "2026-12-28"}, today))
    rec("n6_blank_reason_rejected", not cov_mod._no_env_decl_ok({"reason": "   ", "owner": "team", "expiry": "2026-12-28"}, today))
    rec("n6_valid_accepts", cov_mod._no_env_decl_ok({"reason": "x", "owner": "team", "expiry": "2026-12-28"}, today))
    rec("n6_boundary_day_utc", cov_mod._no_env_decl_ok({"reason": "x", "owner": "team", "expiry": "2026-12-27"}, today)
        and cov_mod._no_env_decl_ok({"reason": "x", "owner": "team", "expiry": "2027-12-27"}, today)
        and not cov_mod._no_env_decl_ok({"reason": "x", "owner": "team", "expiry": "2027-12-29"}, today))


def _n8_cases(rec):
    td = _copy_repo()
    try:
        a0 = _base_commit(td)
        _finalize(td, a0)
        p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", td, "--mode", "shadow"],
                           cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
        res = json.loads(p.stdout)
        rec("n8_cross_tree_rejected", p.returncode != 0 and any("cross-tree" in e for e in res.get("errors", [])),
            (p.returncode, res.get("errors", [""])[0][:60]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _n12n15_cases(rec):
    rec("n12_stderr_fake_summary_not_parsed",
        mf2_e2e.parse_summary("noise only, no summary here") is None
        and mf2_e2e.parse_summary("SUMMARY battery controls_ok=False reproduced=0 guarded=0 error=2")
        == {"controls_ok": False, "reproduced": 0, "guarded": 0, "error": 2})
    td = tempfile.mkdtemp(prefix="gate_t4b4c_inj_")
    try:
        os.makedirs(os.path.join(td, "tools"), exist_ok=True)
        open(os.path.join(td, "tools", "check_name_hygiene.py"), "w", encoding="utf-8").write(
            '# comment def _scan(root: str):\nS = "def _scan(root: str):"\n\n'
            'def _scan(root: str):\n    """doc"""\n    return 1, []\n')
        ok = mf2_e2e.inject_weakening(td)
        src2 = open(os.path.join(td, "tools", "check_name_hygiene.py"), encoding="utf-8").read()
        t = ast.parse(src2)
        fn = [n for n in t.body if isinstance(n, ast.FunctionDef) and n.name == "_scan"][0]
        rec("n15_ast_anchor_injects_real_function", ok and isinstance(fn.body[0], ast.Return), ok)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T4B4C 需要 gate-manifest.json 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _n1_cases(rec)
    _n2_cases(rec)
    _n3_cases(rec)
    _n4_cases(rec)
    _n5n6_cases(rec)
    _n6_unit_cases(rec)
    _n8_cases(rec)
    _n12n15_cases(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B4C_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())