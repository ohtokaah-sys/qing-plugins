"""t4dfix4c_selftest.py — T4d-fix4c：P1-3 quality base 单调 / P1-4 --base 绑锚 / P1-5 纯控制面 PR E2E。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import approval as approval_mod
from . import manifest as manifest_mod

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
PY = sys.executable


def _git(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _git(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4d4c_")
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
                    dirs_exist_ok=True)
    return td


def _init(td):
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "base")
    return _gok(td, "rev-parse", "HEAD")


def _commit(td, msg="cand"):
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", msg)
    return _gok(td, "rev-parse", "HEAD")


def _jload(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def _jdump(p, d):
    with open(p, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2, sort_keys=True)


def _qrun(td, base):
    r = subprocess.run([PY, "-B", "tools/quality_checks.py", "--root", ".", "--baseline", "tools/quality_baseline.json",
                        "--thresholds", "tools/quality_thresholds.json", "--assert-debt", "--local-dev", "--base", base],
                       cwd=td, capture_output=True, text=True)
    return r.returncode, r.stdout


def _cand(td, a0, mutate, run_fn):
    """重置到 base → 施加变更 → commit（base 恒为 HEAD~1）→ 跑检查。"""
    _gok(td, "checkout", "-q", "-f", "main")
    _gok(td, "reset", "-q", "--hard", a0)
    mutate()
    if _git(td, "status", "--porcelain").stdout.strip():
        _commit(td, "cand")
    return run_fn()


def _mut_json(td, rel, fn):
    def _m():
        p = os.path.join(td, rel)
        d = _jload(p)
        fn(d)
        _jdump(p, d)
    return _m


def _case_quality(rec):
    td = _copy_repo()

    def add_entry(d):
        d.setdefault("files", {})["tools/evil_added.py"] = {"debt": "P1-REFACTOR", "file_lines": 10, "func_max": 1,
                                                             "wide_except": 0}

    def raise_debt(d):
        d["debt_totals"]["violations"] = 100000

    def raise_lines(d):
        k0 = sorted(d["files"])[0]
        d["files"][k0]["file_lines"] = int(d["files"][k0].get("file_lines", 0)) + 500

    def loosen(d):
        d["values"]["max_file_lines"] = 99999

    def ta_run(a0):
        r = subprocess.run([PY, "-B", "tools/threshold_audit.py", "--file", "tools/quality_thresholds.json",
                            "--root", ".", "--local-dev", "--base", a0], cwd=td, capture_output=True, text=True)
        return r.returncode, r.stdout

    try:
        # T8-pre1：真仓 grandfather 已清空（files={}）；本夹具在 base commit 预置一条基线条目以测「抬 lines 必红」
        bp = os.path.join(td, "tools/quality_baseline.json")
        bd = json.load(open(bp, encoding="utf-8"))
        bd.setdefault("files", {})["tools/quality_baseline.json"] = {"debt": "P1-REFACTOR", "file_lines": 10,
                                                                     "func_max": 1, "wide_except": 0}
        json.dump(bd, open(bp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        a0 = _init(td)
        with open(os.path.join(td, "README.md"), "a", encoding="utf-8") as f:
            f.write("\n# cand0\n")
        _commit(td, "cand0")
        rc, out = _qrun(td, a0)
        rec("p1_3_normal_unchanged_rc0", rc == 0, out[-90:])
        cases = (("p1_3_added_entry_red", "tools/quality_baseline.json", add_entry, "baseline-entry-added"),
                 ("p1_3_raise_debt_red", "tools/quality_baseline.json", raise_debt, "baseline-debt-raised"),
                 ("p1_3_raise_file_lines_red", "tools/quality_baseline.json", raise_lines, "baseline-raised"),
                 ("p1_3_loosen_threshold_red", "tools/quality_thresholds.json", loosen, "threshold-loosened"))
        for name, rel, fn, needle in cases:
            rc, out = _cand(td, a0, _mut_json(td, rel, fn), lambda: _qrun(td, a0))
            rec(name, rc == 1 and needle in out, out[-90:])
        rc, out = _cand(td, a0, _mut_json(td, "tools/quality_thresholds.json", loosen), lambda: ta_run(a0))
        rec("p1_3_threshold_audit_base_red", rc == 1 and "B1" in out, out[-90:])
        def _bump():
            with open(os.path.join(td, "README.md"), "a", encoding="utf-8") as f:
                f.write("\n# ta-cand\n")
        rc, out = _cand(td, a0, _bump, lambda: ta_run(a0))
        rec("p1_3_threshold_audit_normal_rc0", rc == 0, out[-90:])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_base_binding(rec):
    td = _copy_repo()
    try:
        a0 = _init(td)
        with open(os.path.join(td, "README.md"), "a", encoding="utf-8") as f:
            f.write("\n# b1\n")
        b1 = _commit(td, "b1")
        with open(os.path.join(td, "tools/gate/run.py"), "a", encoding="utf-8") as f:
            f.write("\n# c2\n")
        _commit(td, "c2")
        ok_h2, why_h2 = manifest_mod.base_allowed(td, a0)
        ok_h1, why_h1 = manifest_mod.base_allowed(td, b1, local_dev=True)
        rec("p1_4_head_minus_2_rejected", ok_h2 is False and "base-not-allowed" in why_h2, why_h2)
        rec("p1_4_head_minus_1_local_allowed", ok_h1 is True, why_h1)
        os.environ["GATE_ANCHOR_SHA"] = a0
        try:
            ok_ev, why_ev = manifest_mod.base_allowed(td, a0)
        finally:
            os.environ.pop("GATE_ANCHOR_SHA", None)
        rec("p1_4_event_anchor_allowed", ok_ev is True and why_ev == "event-anchor", why_ev)
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="w", base=a0)
        rec("p1_4_generate_old_base_refused", rc == 1 and "base-not-allowed" in " ".join(errs), errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_control_pr(rec):
    td = _copy_repo()
    try:
        a0 = _init(td)
        with open(os.path.join(td, "Makefile"), "a", encoding="utf-8") as f:
            f.write("\n# t4d4c\n")
        h = _commit(td, "makefile-only")
        pol = _jload(os.path.join(td, "gate-policy.json"))
        owner = ((pol.get("governance") or {}).get("owners") or [])[0]
        ev = {"pull_request": {"number": 7, "user": {"login": "stranger"}, "base": {"sha": a0, "ref": "refs/heads/main"},
                               "head": {"sha": h}}}
        orig = approval_mod.urllib.request.urlopen
        approval_mod.urllib.request.urlopen = lambda req, timeout=None: _FakeResp(
            [{"state": "APPROVED", "user": {"login": owner}, "commit_id": h, "id": 1,
              "submitted_at": "2026-12-28T01:00:00Z"}])
        try:
            rv = approval_mod.decide_control_change(td, a0, h, ev, pol, token="t0k")
        finally:
            approval_mod.urllib.request.urlopen = orig
        rec("p1_5_makefile_pr_approved_not_mixed", rv.get("status") == "approved"
            and rv.get("mixed_change") is False and rv.get("state") == approval_mod.STATE_APPROVED, rv.get("reasons"))
        ev2 = {"pull_request": {"number": 8, "user": {"login": owner}, "base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}}
        rv2 = approval_mod.decide_control_change(td, a0, h, ev2, pol, token=None)
        rec("p1_5_author_is_owner_not_approved", rv2.get("status") == "unverified"
            and rv2.get("source") == "author-is-owner" and rv2.get("state") == approval_mod.STATE_NEEDS,
            (rv2.get("status"), rv2.get("state")))
    finally:
        shutil.rmtree(td, ignore_errors=True)


class _FakeResp:
    def __init__(self, payload, status=200):
        self._body = json.dumps(payload).encode()
        self.status = status
        self.headers = {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["docs/adr/ADR-0001-code-quality-thresholds.md"], "T4DFIX4C 需要 docs/adr 阈值 ADR 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _case_quality(rec)
    _case_base_binding(rec)
    _case_control_pr(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX4C_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
