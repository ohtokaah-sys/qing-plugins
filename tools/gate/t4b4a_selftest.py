"""t4b4a_selftest.py — T4b4a 框架 P0 夹具（AUD-01/04/05/06：manifest 基线单调 + digests + 稳健解析 + unverified 语义 + 执行面闭合）。"""
from tools.gate import policy_store as PS
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types

from . import context as context_mod
from . import manifest as manifest_mod
from . import policy as policy_mod
from . import registry as registry_mod
from . import run as run_mod
from . import verdict as verdict_mod
from .checks import no_third_party as chk_ntp
from .verdict import UNVERIFIED
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4b4a_")
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
                    dirs_exist_ok=True)
    return td


def _write_waiver(td, entries):
    p = os.path.join(td, "approvals", "ledger.jsonl")
    with open(p, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def _rename_ci_job(td):
    p = os.path.join(td, ".github/workflows/ci.yml")
    t = open(p, encoding="utf-8").read().replace("\n  evidence:\n", "\n  evidencex:\n", 1)
    open(p, "w", encoding="utf-8").write(t)


def _rename_make_target(td):
    p = os.path.join(td, "Makefile")
    t = open(p, encoding="utf-8").read().replace("\nquality:", "\nqualityx:", 1)
    open(p, "w", encoding="utf-8").write(t)


def _edit_check_source(td):
    p = os.path.join(td, "tools/gate/checks/policy_schema.py")
    with open(p, "a", encoding="utf-8") as f:
        f.write("\n# changed\n")


def _aud01_baseline(rec):
    td = copy_repo()
    try:
        m = manifest_mod.build(td)[0]
        dg = m["digests"]
        rec("lock_binds_digests", all(k in dg for k in ("policy", "schema", "ci", "makefile", "contracts",
                                                        "gate_source", "source_digest"))
            and dg["policy"] == hashlib.sha256(open(os.path.join(td, "gate-policy.json"), "rb").read() + b"\n" + (open(os.path.join(td, "profile", "qing", "policy_overlay.json"), "rb").read() if os.path.isfile(os.path.join(td, "profile", "qing", "policy_overlay.json")) else b"")).hexdigest()   # T6b2c2：含 overlay
            and manifest_mod.check(td)["ok"] is True, list(dg.keys()))
        # 改 policy 不重生成 → check 红
        with open(os.path.join(td, "gate-policy.json"), "a", encoding="utf-8") as f:
            f.write(" ")
        rec("policy_edit_without_regen_red", manifest_mod.check(td)["ok"] is False, "")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _gen_case(rec, name, mutate, need_in_err):
    td = copy_repo()
    try:
        mutate(td)
        cm, cl, rc, errs = manifest_mod.generate(td)
        ok = rc == 1 and any(need_in_err in e for e in errs)
        rec(name, ok, errs[:1] or rc)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud01_gen_refusals(rec):
    _gen_case(rec, "gen_refuses_removed_ci_job", _rename_ci_job, "removed items")
    _gen_case(rec, "gen_refuses_removed_make_target", _rename_make_target, "removed items")
    _gen_case(rec, "gen_refuses_changed_check_source", _edit_check_source, "digest changed: contracts")


def _aud01_ci_removed_check_red(rec):
    td = copy_repo()
    try:
        _rename_ci_job(td)
        r = manifest_mod.check(td)
        rec("ci_job_removed_check_red", r["ok"] is False and any("required ci job missing: evidence" in e for e in r["errors"]),
            r["errors"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mk_waiver_repo(td_, entries, rename):
    _write_waiver(td_, entries)
    for c in (("init", "-q", "-b", "main"), ("config", "user.name", "f"), ("config", "user.email", "f@x.invalid"),
              ("add", "-A"), ("commit", "-q", "-m", "base")):
        subprocess.run(["git", "-C", td_] + list(c), capture_output=True, text=True)
    a0 = subprocess.run(["git", "-C", td_, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if rename:
        _rename_ci_job(td_)
        for c in (("add", "-A"), ("commit", "-q", "-m", "cand")):
            subprocess.run(["git", "-C", td_] + list(c), capture_output=True, text=True)
    return a0


def _aud01_waiver_cases(rec):
    td = copy_repo()
    try:
        a0 = _mk_waiver_repo(td, [{"id": "W1", "kind": "manifest-change", "reason": "test", "owner": _OWNER,
                                   "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}], True)
        cm, cl, rc, errs = manifest_mod.generate(td, waiver="W1", base=a0, local_dev=True)
        rec("waiver_valid_allows_regen", rc == 0, errs[:1])
        td2 = copy_repo()
        try:
            a2 = _mk_waiver_repo(td2, [{"id": "W2", "kind": "manifest-change", "reason": "x", "owner": _OWNER,
                                        "expires": "2020-01-01"}], True)
            cm2, cl2, rc2, errs2 = manifest_mod.generate(td2, waiver="W2", base=a2, local_dev=True)
            rec("waiver_expired_refused", rc2 == 1, errs2[:1])
        finally:
            shutil.rmtree(td2, ignore_errors=True)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud01_missing_lock(rec):
    td = copy_repo()
    try:
        os.remove(os.path.join(td, "gate-manifest.lock.json"))
        rec("missing_lock_check_red", manifest_mod.check(td)["ok"] is False, "")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud06_parse_ci_cases(rec):
    c1 = manifest_mod.parse_ci_text("jobs: # comment\n  portable:\n    runs-on: x\n    strategy:\n      matrix:\n"
                                    "        python-version: ['3.10', \"3.11\"]\n  \"full\":\n    runs-on: x\n")
    rec("parse_jobs_comment_and_quotes", c1["error"] is None and set(c1["jobs"]) == {"portable", "full"}
        and c1["pythons"] == ["3.10", "3.11"], c1)
    c2 = manifest_mod.parse_ci_text("jobs:\n    portable:\n        runs-on: x\n        strategy:\n            matrix:\n"
                                    "                python-version: [\"3.12\"]\n")
    rec("parse_four_space_indent", c2["error"] is None and c2["jobs"] == ["portable"] and c2["pythons"] == ["3.12"], c2)
    c3 = manifest_mod.parse_ci_text("jobs:\n  portable:\n    strategy:\n      matrix:\n"
                                    "        python-version: [\"3.10\"]\n        include:\n          - python-version: \"3.13\"\n")
    rec("parse_matrix_include", c3["error"] is None and "3.13" in c3["pythons"], c3)
    c4 = manifest_mod.parse_ci_text("name: nothing\n")
    rec("parse_empty_jobs_is_error", c4["error"] is not None and c4["jobs"] == [], c4)
    c5 = manifest_mod.parse_ci_text("jobs:\n  full:\n    steps:\n      - run: |\n          make ci\n          echo ok\n")
    rec("parse_block_scalar_run", c5["error"] is None and c5["jobs"] == ["full"], c5)


def _aud06_make_ci_cases(rec):
    td = copy_repo()
    try:
        _rename_make_target(td)
        m = manifest_mod.build(td)[0]
        rec("missing_required_make_target_is_error", any("required make target missing: quality" in e for e in m["errors"]),
            m["errors"][:2])
        os.remove(os.path.join(td, ".github", "workflows", "ci.yml"))
        m2 = manifest_mod.build(td)[0]
        rec("missing_ci_is_error", any("ci_error" in e for e in m2["errors"]) and any("required ci job missing" in e for e in m2["errors"]),
            m2["errors"][:2])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud04_unverified_code(rec):
    import json as _json
    raw = PS.load_merged(REPO_ROOT)
    raw7 = copy.deepcopy(raw)
    raw7["verdicts"]["unverified_exit_code"] = 7
    errs7, _w = policy_mod.validate_obj(raw7)
    rec("schema_rejects_unverified_code_7", bool(errs7), errs7[:1])   # F18-04：schema const:2
    with open(os.path.join(REPO_ROOT, "tools", "gate", "schema", "policy-1.0.json"), encoding="utf-8") as _f:
        prop = _json.load(_f)["properties"]["verdicts"]["properties"]["unverified_exit_code"]
    rec("unverified_code_single_source_const_2",
        prop.get("const") == 2 == verdict_mod.UNVERIFIED_EXIT_CODE == verdict_mod.rc_for(UNVERIFIED), prop)
    rec("verdict_top_rc_clamped_to_012", verdict_mod.exit_code_for(UNVERIFIED, raw7) == 2
        and verdict_mod.exit_code_for(UNVERIFIED, raw) == 2, "")
    pol7 = policy_mod.Policy(raw7, "<fixture>", "0" * 64, "0" * 64, "fixture")
    fake_ctx = types.SimpleNamespace(base_policy=pol7, error_rc=0, local_only=True, control_diff=False)
    ev = context_mod.evaluate(fake_ctx)
    rec("context_evaluate_unverified_code_fixed_2", ev["rc"] == 2 and ev["status"] == "local-only", ev)


def _aud05_ntp_negative(rec):
    td = tempfile.mkdtemp(prefix="gate_t4b4a_ntp_")
    try:
        os.makedirs(os.path.join(td, "tools", "gate"), exist_ok=True)
        with open(os.path.join(td, "tools", "gate", "bad.py"), "w", encoding="utf-8") as f:
            f.write("import yaml\n")
        r = chk_ntp.run(td)
        rec("no_third_party_check_negative_red", r["status"] == "fail" and r["rc"] == 1, r["detail"][:80])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud05_closure(rec):
    reg_ids = sorted(registry_mod.check_ids())
    src = open(os.path.join(REPO_ROOT, "tools/gate/shadow.py"), encoding="utf-8").read()
    shadow_ids = sorted(set(re.findall(r'Result\(\s*"([^"]+)"', src)))
    shadow_ids += sorted(set(re.findall(r'"id":\s*"([^"]+)"', src)))
    shadow_ids = sorted(set(shadow_ids))
    rec("shadow_ids_subset_registry", bool(shadow_ids) and set(shadow_ids) <= set(reg_ids), (shadow_ids, reg_ids))
    res = run_mod.execute(REPO_ROOT, mode="shadow")
    executed = sorted(x["id"][len("check:"):] for x in res.get("items", []) if x.get("kind") == "check")
    rec("runner_executes_all_registry", executed == reg_ids and not any(
        x["id"] == "registry.closure" for x in res.get("items", [])), (executed, reg_ids))
    _aud05_ntp_negative(rec)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/ci.yml"], "T4B4A 需要 .github/workflows/ci.yml 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _aud01_baseline(rec)
    _aud01_gen_refusals(rec)
    _aud01_ci_removed_check_red(rec)
    _aud01_waiver_cases(rec)
    _aud01_missing_lock(rec)
    _aud06_parse_ci_cases(rec)
    _aud06_make_ci_cases(rec)
    _aud04_unverified_code(rec)
    _aud05_closure(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-40s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B4A_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())