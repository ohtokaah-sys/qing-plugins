"""t4dfix5_selftest.py — T4d-fix5：P0-A waiver 授权绑定 / P1-1 控制面补 evidence 链 / P1-2 quality base fail-closed。"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import context as context_mod
from . import manifest as manifest_mod
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
PY = sys.executable
DIG = ["gate_source", "source_digest", "contracts", "policy", "schema", "ci", "makefile"]
OWNER = _OWNER


def _g(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _g(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _copy():
    td = tempfile.mkdtemp(prefix="gate_t4d5_")
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"), dirs_exist_ok=True)
    return td


def _init(td, ledger_entries):
    with open(os.path.join(td, "approvals/ledger.jsonl"), "w", encoding="utf-8") as f:
        for e in ledger_entries:
            f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "base")
    return _gok(td, "rev-parse", "HEAD")


def _touch_gate_and_commit(td):
    with open(os.path.join(td, "tools/gate/run.py"), "a", encoding="utf-8") as f:
        f.write("\n# t4d5\n")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "cand")
    return _gok(td, "rev-parse", "HEAD")


def _waiver(wid, owner=OWNER, targets=None, expires="2030-01-01"):
    return {"id": wid, "kind": "manifest-change", "reason": "fixture", "owner": owner,
            "expires": expires, "targets": list(targets if targets is not None else DIG)}


def _case_p0a(rec):
    td = _copy()
    try:
        a0 = _init(td, [_waiver("W-ok"), _waiver("W-unrelated", targets=["check:foo"]),
                        _waiver("W-nonowner", owner="gate-maintainer")])
        _touch_gate_and_commit(td)
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver=None, base=None)
        rec("p0a_missing_base_refused", rc == 1 and "base-required" in " ".join(errs), errs[:1])
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-ok", base=a0)
        rec("p0a_head1_without_local_dev_refused", rc == 1 and "base-not-allowed" in " ".join(errs), errs[:1])
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-unrelated", base=a0, local_dev=True)
        rec("p0a_unrelated_targets_refused", rc == 1 and "waiver invalid" in " ".join(errs), errs[:1])
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-nonowner", base=a0, local_dev=True)
        rec("p0a_non_owner_refused", rc == 1 and "waiver invalid" in " ".join(errs), errs[:1])
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-ok", base=a0, local_dev=True)
        rec("p0a_valid_waiver_local_dev_allowed", rc == 0, errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td = _copy()
    try:
        a0 = _init(td, [_waiver("W-ok")])
        with open(os.path.join(td, "README.md"), "a", encoding="utf-8") as f:
            f.write("\n# b1\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "b1")
        _touch_gate_and_commit(td)
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-ok", base=a0, local_dev=True)
        rec("p0a_old_ancestor_local_dev_refused", rc == 1 and "base-not-allowed" in " ".join(errs), errs[:1])
        os.environ["GATE_ANCHOR_SHA"] = a0
        try:
            _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-ok", base=a0, local_dev=False)
        finally:
            os.environ.pop("GATE_ANCHOR_SHA", None)
        rec("p0a_valid_event_anchor_allowed", rc == 0, errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td = _copy()
    try:
        _init(td, [])
        c1 = _touch_gate_and_commit(td)
        with open(os.path.join(td, "approvals/ledger.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(_waiver("W-self"), sort_keys=True) + "\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "self-waiver-in-candidate")
        _cm, _cl, rc, errs = manifest_mod.generate(td, waiver="W-self", base=c1, local_dev=True)
        rec("p0a_self_written_waiver_refused", rc == 1 and "waiver invalid" in " ".join(errs), errs[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_control_closure(rec):
    cp = context_mod.is_control_path
    rels = ("scripts/adopt_smoke.py", "quickstart/check.sh", "demo/d.py", "examples/e.sh", "ADOPT.md")
    outs = {r: cp(r) for r in rels}
    rec("p1_1_new_control_paths", all(outs.values()), outs)
    td = _copy()
    try:
        os.makedirs(os.path.join(td, "profile/qing"), exist_ok=True)
        with open(os.path.join(td, "profile/qing/p.json"), "w", encoding="utf-8") as f:
            f.write("{}\n")
        sm = manifest_mod._source_map(td)
        rec("p2_1_profile_qing_in_source_map", any(k.startswith("profile/qing/") for k in sm), "")
        rec("p1_1_source_map_covers_new_dirs", all(r in sm for r in ("scripts/adopt_smoke.py", "ADOPT.md")), "")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_quality_base(rec):
    td = _copy()
    try:
        a0 = _init(td, [])
        with open(os.path.join(td, "README.md"), "a", encoding="utf-8") as f:
            f.write("\n# cand\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand")
        head = _gok(td, "rev-parse", "HEAD")

        def q(base, extra=()):
            r = subprocess.run([PY, "-B", "tools/quality_checks.py", "--root", ".", "--baseline",
                                "tools/quality_baseline.json", "--thresholds", "tools/quality_thresholds.json",
                                "--assert-debt", "--base", base] + list(extra), cwd=td, capture_output=True, text=True)
            return r.returncode, r.stdout

        rc, out = q("0" * 40)
        rec("p1_2_quality_bad_base_red", rc == 1 and "base-not-allowed" in out, out[-80:])
        rc, out = q(head, ("--local-dev",))
        rec("p1_2_quality_base_eq_head_red", rc == 1 and "base-not-allowed" in out, out[-80:])
        rc, out = q(a0)
        rec("p1_2_quality_head1_without_local_dev_red", rc == 1 and "base-not-allowed" in out, out[-80:])
        rc, out = q(a0, ("--local-dev",))
        rec("p1_2_quality_valid_local_dev_rc0", rc == 0, out[-80:])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _case_required_split(rec):
    cm, cl = manifest_mod.build(REPO_ROOT)
    req = (cm.get("required") or {})
    rec("p2_3_required_checks_blocking_only",
        "schema.single" not in (req.get("checks") or []) and "schema.fields_consumed" not in (req.get("checks") or [])
        and "schema.single" in (req.get("advisory_checks") or []), (req.get("checks"), req.get("advisory_checks")))


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["approvals/ledger.jsonl"], "T4DFIX5 需要 approvals/ledger.jsonl 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _case_p0a(rec)
    _case_control_closure(rec)
    _case_quality_base(rec)
    _case_required_split(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-46s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX5_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())