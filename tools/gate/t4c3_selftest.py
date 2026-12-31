"""t4c3_selftest.py — T4c3 夹具：AUD-09 四字段消费 / profile 控制面 / 脏树 fail-closed。"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import anchor as anchor_mod
from . import context as context_mod
from . import coverage as cov_mod
from . import manifest as manifest_mod
from . import policy as policy_mod
from . import run as run_mod
from . import approval as ap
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


def _copy_repo(extra_files=None):
    td = tempfile.mkdtemp(prefix="gate_t4c3_")
    shutil.copytree(HERE, os.path.join(td, "tools", "gate"), ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for rel in ("gate-policy.json", "gate-manifest.json", "gate-manifest.lock.json", "Makefile",
                "approvals/ledger.jsonl", ".github/workflows/ci.yml", ".github/workflows/gate.yml",
                "tests/meta/test_r3_invariants.py", "tools/quality_checks.py", "tools/threshold_audit.py",
                "tools/quality_thresholds.json", "tools/quality_baseline.json"):
        os.makedirs(os.path.dirname(os.path.join(td, rel)) or td, exist_ok=True)
        shutil.copy2(os.path.join(REPO_ROOT, rel), os.path.join(td, rel))
    PS.copy_policy(REPO_ROOT, td)   # T6b2c2：policy+overlay split 布局
    for rel, content in (extra_files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(td, rel)) or td, exist_ok=True)
        with open(os.path.join(td, rel), "w", encoding="utf-8") as f:
            f.write(content)
    return td


def _init_commit(td, msg="A0"):
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", msg)
    return _gok(td, "rev-parse", "HEAD")


def _policy(td):
    return PS.load_merged(td)


def _write_policy(td, obj):
    with open(os.path.join(td, "gate-policy.json"), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)


def _version_cases(rec):
    td = _copy_repo()
    try:
        pol = _policy(td)
        pol["version"] = 2
        _write_policy(td, pol)
        p, rc, errs = policy_mod.load_status(os.path.join(td, "gate-policy.json"))
        rec("version_unsupported_rc2", rc == 2 and any("unsupported policy version" in e for e in errs), (rc, errs[:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _release_tag_cases(rec):
    td = _copy_repo()
    try:
        a0 = _init_commit(td)
        from ._tagtest import TestSigner
        signer = TestSigner()
        os.environ["GNUPGHOME"] = signer.home
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["GITHUB_EVENT_NAME"] = "release"
        _gok(td, "tag", "gate-bootstrap-1")
        signer.sign_tag(td, "rel-1.0.0", a0)
        open(os.path.join(td, "note.txt"), "w").write("x\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "A1")
        a1 = _gok(td, "rev-parse", "HEAD")
        signer.sign_tag(td, "rel-1.1.0", a1)
        _gok(td, "tag", "other-9.9.9")
        pol = {"anchor": {"tag_prefix": "rel-", "bootstrap_tag": "gate-bootstrap-1"},
               "identity": {"allowed_signing_keys": [signer.fingerprint]}}
        ev = {"release": {"tag_name": "rel-1.1.0"}}
        d = anchor_mod.resolve_anchor(td, mode="release", event=ev, head=a1, policy_raw=pol, ci_trusted=True)
        rec("tag_prefix_filters_stable", d.rc == 0 and d.sha == a0 and d.source == "tag:rel-1.0.0",
            (d.rc, d.reason, d.source))
        d2 = anchor_mod.resolve_anchor(td, mode="release", event={"release": {"tag_name": "gate-bootstrap-1"}},
                                       head=a0, policy_raw=pol, ci_trusted=True)
        rec("bootstrap_tag_explicit_required", d2.rc == 2 and d2.reason == "RELEASE_BOOTSTRAP_REQUIRED",
            (d2.rc, d2.reason))
        d3 = anchor_mod.resolve_anchor(td, mode="release", event={"release": {"tag_name": "rel-1.1.0"}},
                                       head=a1, policy_raw={"anchor": {"tag_prefix": "nomatch-"}}, ci_trusted=True)
        rec("tag_prefix_no_match_bootstrap", d3.rc == 2 and d3.reason == "RELEASE_BOOTSTRAP_REQUIRED",
            (d3.rc, d3.reason))
        signer.close()
    finally:
        os.environ.pop("GITHUB_EVENT_NAME", None)
        os.environ.pop("GITHUB_ACTIONS", None)
        shutil.rmtree(td, ignore_errors=True)


def _ledger_path_case(rec):
    """T4d P1-4：ledger_path 只读 base policy —— 候选改 ledger_path 不生效；base 指向别处则 waiver 查不到。"""
    td = _copy_repo()
    try:
        with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W1", "kind": "manifest-change", "reason": "r", "owner": _OWNER,
                                "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        a0 = _init_commit(td)
        pol = _policy(td)
        pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["x@example.invalid"]
        pol["anchor"]["ledger_path"] = "elsewhere/ledger.jsonl"
        _write_policy(td, pol)
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand redirects ledger_path")
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W1", base=a0, local_dev=True)
        rec("candidate_ledger_path_ignored", rc == 0, errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td2 = _copy_repo()
    try:
        with open(os.path.join(td2, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W1", "kind": "manifest-change", "reason": "r", "owner": _OWNER,
                                "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        pol = _policy(td2)
        pol["anchor"]["ledger_path"] = "elsewhere/ledger.jsonl"
        _write_policy(td2, pol)
        b0 = _init_commit(td2)
        pol2 = _policy(td2)
        pol2["identity"]["allowed_emails"] = list(pol2["identity"]["allowed_emails"]) + ["z@example.invalid"]
        _write_policy(td2, pol2)
        _gok(td2, "add", "-A")
        _gok(td2, "commit", "-q", "-m", "cand")
        _cm, _cl, rc2, errs2 = manifest_mod.generate(td2, waiver="W1", base=b0, local_dev=True)
        rec("base_ledger_path_points_elsewhere_refused", rc2 == 1, errs2[:1])
    finally:
        shutil.rmtree(td2, ignore_errors=True)


def _profile_case(rec):
    td = _copy_repo({"profile/qing/extra.json": "{}\n"})
    old_ev = os.environ.get("GITHUB_EVENT_NAME")
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"
    try:
        a0 = _init_commit(td)
        os.makedirs(os.path.join(td, "profile", "qing"), exist_ok=True)
        open(os.path.join(td, "profile", "qing", "extra.json"), "w").write('{"x": 1}\n')
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand profile")
        h = _gok(td, "rev-parse", "HEAD")
        _gok(td, "checkout", "-q", "--detach", a0)
        ctx = context_mod.build_context(td, mode="pr", event={"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}},
                                        ci_trusted=True, head=h)
        rec("profile_change_control_diff", ctx.error_rc == 0 and ctx.control_diff is True,
            (ctx.error_rc, ctx.control_diff, ctx.errors[:1]))
        rec("profile_is_control_path_for_approval", ap.is_control_path("profile/qing/extra.json") is True)
    finally:
        if old_ev is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = old_ev
        shutil.rmtree(td, ignore_errors=True)


def _run_sub(td, args):
    env = dict(os.environ)
    if "--mode" in args and args[list(args).index("--mode") + 1] == "pr":
        env["GITHUB_EVENT_NAME"] = "pull_request"
    p = subprocess.run([sys.executable, "-m", "tools.gate.run"] + list(args), cwd=td, env=env,
                       capture_output=True, text=True, timeout=180)
    return p.returncode, json.loads(p.stdout)


def _dirty_cases(rec):
    td = _copy_repo()
    try:
        a0 = _init_commit(td)
        evp = os.path.join(td, "..", "t4c3_ev.json")
        with open(evp, "w", encoding="utf-8") as f:
            json.dump({"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": a0}}}, f)
        pol = _policy(td)
        pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["dirty@example.invalid"]
        _write_policy(td, pol)
        rc, r = _run_sub(td, ["--repo", ".", "--mode", "pr", "--event", evp, "--head", a0, "--ci-trusted"])
        ids = [x.get("id") for x in r["items"]]
        rec("dirty_pr_fail_closed", rc == 2 and "worktree" in ids and r.get("dirty") is True, (rc, ids))
        rc2, r2 = _run_sub(td, ["--repo", ".", "--mode", "pr", "--event", evp, "--head", a0, "--ci-trusted",
                                "--allow-dirty"])
        rec("dirty_allow_dirty_rejected_for_pr", any("allow-dirty" in e for e in r2.get("errors", [])),
            r2.get("errors"))
        rc3, r3 = _run_sub(td, ["--repo", ".", "--mode", "local-audit", "--base", a0, "--allow-dirty"])
        rec("dirty_local_audit_allow_dirty_marked", r3.get("dirty") is True and r3.get("dirty_allowed_local") is True,
            (rc3, r3.get("dirty"), r3.get("dirty_allowed_local")))
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "clean")
        rc4, r4 = _run_sub(td, ["--repo", ".", "--mode", "shadow"])
        rec("clean_shadow_ok", r4.get("dirty") is False and "worktree" not in [x.get("id") for x in r4["items"]],
            (rc4, r4.get("dirty")))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T4C3 需要 gate-manifest.json 夹具")
    cases = []

    def rec(name, ok, detail: object = ""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _version_cases(rec)
    _release_tag_cases(rec)
    _ledger_path_case(rec)
    _profile_case(rec)
    _dirty_cases(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4C3_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())