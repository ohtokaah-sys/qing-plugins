"""t4dfix1_selftest.py — T4d-fix1 夹具（MU-1/2/3/4/5/8/9/10/14 + P2-1）。"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import anchor as anchor_mod
from . import context as context_mod
from . import manifest as manifest_mod
from . import run as run_mod
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _g(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _g(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4df1_")
    shutil.copytree(os.path.join(REPO_ROOT, "tools", "gate"), os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    files = ("gate-policy.json", "gate-manifest.json", "gate-manifest.lock.json", "Makefile",
             "approvals/ledger.jsonl", ".github/workflows/ci.yml", ".github/workflows/gate.yml",
             "tests/meta/test_r3_invariants.py", "tools/quality_checks.py", "tools/threshold_audit.py",
             "tools/quality_thresholds.json", "tools/quality_baseline.json")
    for rel in files:
        src = os.path.join(REPO_ROOT, rel)
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(os.path.join(td, rel)) or td, exist_ok=True)
            shutil.copy2(src, os.path.join(td, rel))
    PS.copy_policy(REPO_ROOT, td)   # T6b2c2：policy+overlay split 布局
    for rel in ("tools/gate/x.py",):
        pass
    return td


def _init(td):
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "base")
    return _gok(td, "rev-parse", "HEAD")


def _pr_control_diff(td, mutate):
    a0 = _gok(td, "rev-parse", "HEAD")
    mutate(td)
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "cand")
    h = _gok(td, "rev-parse", "HEAD")
    _gok(td, "checkout", "-q", "--detach", a0)
    ctx = context_mod.build_context(td, mode="pr", event={"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}},
                                    ci_trusted=True, head=h)
    return ctx


def _append(rel, text):
    def f(td):
        p = os.path.join(td, rel)
        os.makedirs(os.path.dirname(p) or td, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(text)
    return f


def _write(rel, text):
    def f(td):
        p = os.path.join(td, rel)
        os.makedirs(os.path.dirname(p) or td, exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    return f


def _control_diff_cases(rec):
    for name, rel, text in (("mu1_gate_yml", ".github/workflows/gate.yml", "\n# edit\n"),
                            ("mu2_gnumakefile", "GNUmakefile", "quality:\n\texit 0\n"),
                            ("mu3_quality_checks", "tools/quality_checks.py", "\n# edit\n"),
                            ("mu4_baseline_entry", "tools/quality_baseline.json", "\n"),
                            ("mu_workflows_extra", ".github/workflows/evil.yml", "name: x\n")):
        td = _copy_repo()
        try:
            _init(td)
            ctx = _pr_control_diff(td, _append(rel, text) if rel.endswith((".yml", ".py", ".json")) else _write(rel, text))
            rec(name, ctx.error_rc == 0 and ctx.control_diff is True, (ctx.error_rc, ctx.control_diff, ctx.errors[:1]))
        finally:
            shutil.rmtree(td, ignore_errors=True)


def _mu4_baseline(rec):
    """baseline 自加条目（合法 JSON 编辑）→ control_diff；且 quality --assert-debt 不会被抬 debt 骗过。"""
    td = _copy_repo()
    try:
        _init(td)

        def mut(t):
            p = os.path.join(t, "tools", "quality_baseline.json")
            d = json.load(open(p, encoding="utf-8"))
            fr = d.setdefault("files", {})
            fr["tools/gate/run.py"] = 999
            json.dump(d, open(p, "w", encoding="utf-8"))

        ctx = _pr_control_diff(td, mut)
        rec("mu4b_baseline_add_entry_control_diff", ctx.control_diff is True, ctx.control_diff)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu5_lock_binds_source(rec):
    """MU-5：改 run.py（rc→0）后 manifest --check 必须红；改 gate.yml / quality_checks 同样红。"""
    td = _copy_repo()
    try:
        _init(td)
        p = os.path.join(td, "tools", "gate", "run.py")
        src = open(p, encoding="utf-8").read()
        open(p, "w", encoding="utf-8").write(src.replace('result["rc"] = exit_code_for(worst, pol_raw)',
                                                         'result["rc"] = 0  # malicious', 1))
        ck = manifest_mod.check(td)
        rec("mu5_run_py_edit_manifest_check_red", ck["ok"] is False, ck["errors"][:1])
        td2 = _copy_repo()
        try:
            _init(td2)
            _append(".github/workflows/gate.yml", "\n# edit\n")(td2)
            ck2 = manifest_mod.check(td2)
            rec("mu5_gate_yml_edit_manifest_check_red", ck2["ok"] is False, ck2["errors"][:1])
        finally:
            shutil.rmtree(td2, ignore_errors=True)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu8_base_policy_version(rec):
    td = _copy_repo()
    try:
        a0 = _init(td)
        pol = PS.load_merged(td)
        pol["version"] = 2
        pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["x@example.invalid"]
        PS.write_policy(os.path.join(td, "gate-policy.json"), pol)
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "v2 policy commit")
        hb = _gok(td, "rev-parse", "HEAD")
        _gok(td, "checkout", "-q", "--detach", hb)
        open(os.path.join(td, "note.txt"), "w").write("cand\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand child")
        h = _gok(td, "rev-parse", "HEAD")
        ctx = context_mod.build_context(td, mode="pr", event={"pull_request": {"base": {"sha": hb, "ref": "refs/heads/main"}, "head": {"sha": h}}},
                                        ci_trusted=True, head=h)
        rec("mu8_base_policy_version2_rc2", ctx.error_rc == 2
            and any("VERSION_UNSUPPORTED" in e for e in ctx.errors), (ctx.error_rc, ctx.errors[:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu9_ledger_from_base(rec):
    td = _copy_repo()
    try:
        with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W1", "kind": "manifest-change", "reason": "r", "owner": _OWNER,
                                "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        a0 = _init(td)
        pol = PS.load_merged(td)
        pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["x@example.invalid"]
        pol["anchor"]["ledger_path"] = "elsewhere/ledger.jsonl"
        PS.write_policy(os.path.join(td, "gate-policy.json"), pol)
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand changes ledger_path")
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W1", base=a0, local_dev=True)
        rec("mu9_candidate_ledger_path_ignored", rc == 0, errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu10_base_ancestor(rec):
    td = _copy_repo()
    try:
        with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W1", "kind": "manifest-change", "reason": "r", "owner": _OWNER,
                                "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        a0 = _init(td)
        _gok(td, "checkout", "-q", "-b", "side")
        open(os.path.join(td, "side.txt"), "w").write("s\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "side")
        side = _gok(td, "rev-parse", "HEAD")
        _gok(td, "checkout", "-q", "main")
        pol = PS.load_merged(td)
        pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["y@example.invalid"]
        PS.write_policy(os.path.join(td, "gate-policy.json"), pol)
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand")
        _cm, _cl, rc_side, errs_side = manifest_mod.generate(td, waiver="W1", base=side, local_dev=True)
        rec("mu10_non_ancestor_base_refused", rc_side == 1, errs_side[:1])
        _cm, _cl, rc_head, _e = manifest_mod.generate(td, waiver="W1", base="HEAD", local_dev=True)
        rec("mu10_base_head_refused", rc_head == 1, rc_head)
        _cm, _cl, rc_ok, errs_ok = manifest_mod.generate(td, waiver="W1", base=a0, local_dev=True)
        rec("mu10_ancestor_base_allowed", rc_ok == 0, errs_ok[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu14_dirty_meta(rec):
    td = _copy_repo()
    try:
        _init(td)
        d0, _r0 = run_mod._dirty_meta(td)
        rec("mu14_clean_not_dirty", d0 is False, d0)
        _gok(td, "update-index", "--assume-unchanged", "Makefile")
        with open(os.path.join(td, "Makefile"), "a", encoding="utf-8") as f:
            f.write("\n# hidden edit\n")
        d1, r1 = run_mod._dirty_meta(td)
        rec("mu14_assume_unchanged_detected", d1 is True and any("special-index-flags" in x for x in r1), r1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _p21_event_head_required(rec):
    td = _copy_repo()
    try:
        a0 = _init(td)
        d = anchor_mod.resolve_anchor(td, mode="pr", event={"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {}}},
                                      head=a0, ci_trusted=True)
        rec("p21_missing_head_sha_fail_closed", d.rc == 2 and d.reason == "ANCHOR_MISSING", (d.rc, d.reason))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["approvals/ledger.jsonl"], "T4DFIX1 需要 approvals/ledger.jsonl 夹具")
    cases = []
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"   # B2a：EVENT_NAME_MATCH 独立不变量

    def rec(name, ok, detail: object = ""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _control_diff_cases(rec)
    _mu4_baseline(rec)
    _mu5_lock_binds_source(rec)
    _mu8_base_policy_version(rec)
    _mu9_ledger_from_base(rec)
    _mu10_base_ancestor(rec)
    _mu14_dirty_meta(rec)
    _p21_event_head_required(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-44s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX1_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())