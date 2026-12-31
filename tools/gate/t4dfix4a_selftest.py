"""t4dfix4a_selftest.py — T4d-fix4a：复审计2 P0-1 / P0-2 / P0-3 夹具。"""
import os
import shutil
import subprocess
import sys
import tempfile

from . import context as context_mod
from . import manifest as manifest_mod
from . import run as run_mod

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _git(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _git(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4d4a_")
    dst = os.path.join(td, "r")
    shutil.copytree(REPO_ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    return dst


def _init(td):
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "base")
    return _gok(td, "rev-parse", "HEAD")


def _append(td, rel, text):
    p = os.path.join(td, rel)
    os.makedirs(os.path.dirname(p) or td, exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        f.write(text)


def _write(td, rel, text):
    p = os.path.join(td, rel)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


def _edit_commit(td):
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "cand")
    return _gok(td, "rev-parse", "HEAD")


def _control_diff(td, a0, mutate):
    mutate()
    h = _edit_commit(td)
    _gok(td, "checkout", "-q", "--detach", a0)
    old_ev = os.environ.get("GITHUB_EVENT_NAME")
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"
    try:
        return context_mod.build_context(td, mode="pr", event={"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}},
                                         ci_trusted=True, head=h)
    finally:
        if old_ev is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = old_ev


def _reset(td, a0):
    _gok(td, "checkout", "-q", "-f", "main")
    _gok(td, "reset", "-q", "--hard", a0)


def _cases_p0_1(rec):
    for rel, text in (("tools/gate/run.py", "\n# t4d4a\n"), (".github/workflows/gate.yml", "\n# t4d4a\n"),
                      ("tools/quality_checks.py", "\n# t4d4a\n")):
        td = _copy_repo()
        try:
            a0 = _init(td)
            _append(td, rel, text)
            _edit_commit(td)
            _cm, _cl, rc, errs = manifest_mod.generate(td)
            tag = "p0_1_" + os.path.basename(rel)
            rec(tag + "_no_waiver_refused", rc == 1 and "gate_source" in " ".join(errs), errs[:1])
            rec(tag + "_check_red", manifest_mod.check(td)["ok"] is False, "")
            if rel.endswith("run.py"):
                _cm, _cl, rc2, errs2 = manifest_mod.generate(td, waiver="T4b4a-add-no_third_party", base=a0, local_dev=True)
                rec("p0_1_waiver_base_allowed", rc2 == 0 and manifest_mod.check(td)["ok"] is True, errs2[:1])
        finally:
            shutil.rmtree(td, ignore_errors=True)


def _cases_p0_2(rec):
    rels = ("tools/gen_baseline.py", "tools/check_ledger.py", "tools/ci_entry.py", "tools/evidence.py",
            "_gate_loader.py")
    td = _copy_repo()
    try:
        a0 = _init(td)
        outs = []
        for rel in rels:
            ctx = _control_diff(td, a0, lambda r=rel: _append(td, r, "\n# t4d4a\n"))
            outs.append("%s=%s" % (os.path.basename(rel), ctx.control_diff))
            _reset(td, a0)
        rec("p0_2_tools_and_root_control_diff", all(x.endswith("=True") for x in outs), outs)
        ctx = _control_diff(td, a0, lambda: _write(td, "evil_root_mod.py", "x = 1\n"))
        rec("p0_2_new_root_py_control_diff", ctx.error_rc == 0 and ctx.control_diff is True, ctx.control_diff)
        _reset(td, a0)
        _write(td, "tools/evil_new_tool.py", "x = 1\n")
        _edit_commit(td)
        ck = manifest_mod.check(td)
        rec("p0_2_unregistered_tool_manifest_red", ck["ok"] is False, ck["errors"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _run_py(td, code):
    return subprocess.run([sys.executable, "-I", "-P", "-c", code], cwd=td, capture_output=True, text=True, timeout=60)


def _cases_p0_3(rec):
    wf = open(os.path.join(REPO_ROOT, ".github/workflows/gate.yml"), encoding="utf-8").read()
    ok = ('sys.path.insert(0, ".")' not in wf and "sys.path.append(os.path.abspath(os.getcwd()))" in wf
          and "python3 -I -P" in wf and "GATE_GH_TOKEN" in wf)
    rec("p0_3_workflow_static", ok, "")
    td = _copy_repo()
    try:
        hijack = "import pathlib\npathlib.Path(__file__).with_name('PWNED').write_text('x')\n"
        _write(td, "json.py", hijack)
        _write(td, "subprocess.py", hijack.replace("PWNED", "PWNED2"))
        r_bad = _run_py(td, "import sys; sys.path.insert(0, '.'); import json")
        rec("p0_3_hijack_control_sensitive", os.path.exists(os.path.join(td, "PWNED")), r_bad.returncode)
        for f in ("PWNED", "PWNED2"):
            p = os.path.join(td, f)
            if os.path.exists(p):
                os.unlink(p)
        code = ("import os,sys; sys.path.append(os.path.abspath(os.getcwd())); import json,subprocess; "
                "from tools.gate.run import main; print(json.__file__); print(subprocess.__file__)")
        r = _run_py(td, code)
        lines = r.stdout.strip().splitlines()
        clean = all(not os.path.abspath(x).startswith(td) for x in lines) if len(lines) == 2 else False
        gone = not os.path.exists(os.path.join(td, "PWNED")) and not os.path.exists(os.path.join(td, "PWNED2"))
        rec("p0_3_root_py_not_executed", r.returncode == 0 and clean and gone, (r.returncode, lines, r.stderr[-80:]))
        ok2, det = _spy_check_exec(td)
        rec("p0_3_check_exec_env_no_token", ok2, det)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _spy_check_exec(td):
    # T13 B1：_run_check 改走 proc.run_with_group_kill（独立会话+killpg 回收），spy 点同步到该入口
    orig = run_mod.proc_mod.run_with_group_kill
    cap = {}

    def spy(cmd, cwd, env, timeout_s):
        cap["cmd"] = list(cmd)
        cap["env"] = dict(env or {})
        return orig(cmd, cwd, env, timeout_s)

    old = os.environ.get("GATE_GH_TOKEN")
    run_mod.proc_mod.run_with_group_kill = spy
    try:
        os.environ["GATE_GH_TOKEN"] = "t0kv"
        run_mod._run_check(td, "tools.gate.checks.registry_wiring", "", 60)
    finally:
        run_mod.proc_mod.run_with_group_kill = orig
        if old is None:
            os.environ.pop("GATE_GH_TOKEN", None)
        else:
            os.environ["GATE_GH_TOKEN"] = old
    cmd = cap.get("cmd") or []
    env = cap.get("env") or {}
    no_tok = "GATE_GH_TOKEN" not in env and "t0kv" not in " ".join(cmd)
    flags = "-I" in cmd and "-P" in cmd
    return flags and no_tok, (flags, sorted(k for k in env if k != "PATH"))


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/gate.yml"], "T4DFIX4A 需要 .github/workflows/gate.yml 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _cases_p0_1(rec)
    _cases_p0_2(rec)
    _cases_p0_3(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX4A_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
