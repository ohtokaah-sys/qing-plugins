"""t4b4c_selftest.py — T4b4c 夹具（delta N1/N2/N3/N4/N5/N6/N8/N12/N15）。"""
from tools.gate import policy_store as PS
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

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
                        ("keyboard_interrupt", "    raise KeyboardInterrupt()\n"),
                        ("os_exit_0", "    import os\n    os._exit(0)\n")):
        _n1_case(rec, label, body)


def _h1_cases(rec):
    """F53-H1：候选模块 os._exit(0) 不得造成「_check_exec rc=0 且结果文件缺失」。"""
    td = tempfile.mkdtemp(prefix="gate_t4b4c_h1_")
    try:
        cand = os.path.join(td, "probe_os_exit0.py")
        with open(cand, "w", encoding="utf-8") as f:
            f.write("import os\ndef run(repo_root='.'):\n    os._exit(0)\n")
        out = os.path.join(td, "out.json")
        env = dict(os.environ)
        env["PYTHONPATH"] = td + os.pathsep + env.get("PYTHONPATH", "")
        p = subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "gate", "_check_exec.py"),
                            "probe_os_exit0", REPO_ROOT, out],
                           capture_output=True, text=True, env=env, timeout=60)
        try:
            with open(out, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = None
        rec("h1_os_exit0_error_not_fail_open",
            p.returncode == 3 and isinstance(data, dict) and data.get("status") == "error"
            and data.get("rc") == 3, (p.returncode, data))
        with open(cand, "w", encoding="utf-8") as f:
            f.write("def run(repo_root='.'):\n    return {'status': 'pass', 'rc': 0, 'detail': 'ok'}\n")
        out2 = os.path.join(td, "out2.json")
        p2 = subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "gate", "_check_exec.py"),
                             "probe_os_exit0", REPO_ROOT, out2],
                            capture_output=True, text=True, env=env, timeout=60)
        try:
            with open(out2, "r", encoding="utf-8") as f:
                d2 = json.load(f)
        except (OSError, ValueError):
            d2 = None
        rec("h1_normal_result_roundtrip",
            p2.returncode == 0 and isinstance(d2, dict) and d2.get("status") == "pass", (p2.returncode, d2))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _read_pid(pidfile):
    """读 pidfile 里的整数 pid；读不到/非法 → None。"""
    try:
        with open(pidfile, encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):  # reason: 探针未写出/写坏 pidfile → 视为无 pid
        return None


def _proc_running(pid):
    """读 /proc/<pid>/stat 状态；读不到（已消失）或僵尸/死亡 → False。"""
    try:
        with open("/proc/%d/stat" % pid, encoding="utf-8") as f:
            st = f.read().split(") ", 1)[1].split()[0]
    except OSError:  # reason: 进程已消失（/proc 条目读不到）
        return False
    return st not in ("Z", "X")


def _wait_gone(pid, wait_s=2.0):
    deadline = time.time() + wait_s
    while time.time() < deadline and _proc_running(pid):
        time.sleep(0.1)
    return _proc_running(pid)


def _p2_01_leak_case(rec):
    """P2-01：发现期探针超时 → killpg 回收整棵进程树（孙进程不残留）。"""
    from . import registry as reg_mod
    td = tempfile.mkdtemp(prefix="gate_r19b5_leak_")
    try:
        pidfile = os.path.join(td, "grandchild.pid")
        cand = os.path.join(td, "hang_probe.py")
        with open(cand, "w", encoding="utf-8") as f:
            f.write("import subprocess, sys, time\n"
                    "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)'])\n"
                    "open(%r, 'w').write(str(p.pid))\n"
                    "time.sleep(300)\n" % (pidfile,))
        old = reg_mod.PROBE_TIMEOUT_S
        reg_mod.PROBE_TIMEOUT_S = 2
        try:
            t0 = time.time()
            got_c, err = reg_mod._probe_one(cand, "hang_probe")
            el = time.time() - t0
        finally:
            reg_mod.PROBE_TIMEOUT_S = old
        gpid = _read_pid(pidfile)
        alive = _wait_gone(gpid) if gpid else True
        rec("p2_01_probe_timeout_kills_grandchild",
            got_c is None and "timeout" in (err or "") and gpid is not None and not alive,
            (got_c, err, gpid, alive, round(el, 2)))
    finally:
        shutil.rmtree(td, ignore_errors=True)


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
    s5, _r5, _ = run_mod._validate({"status": "unverified", "rc": 2}, None)
    rec("n3_status_rc_strict", s1 == "error" and s2 == "error" and s3 == "pass"
        and s4 == "error" and s5 == "unverified", (s1, s2, s3, s4, s5))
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
    _h1_cases(rec)
    _p2_01_leak_case(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B4C_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())