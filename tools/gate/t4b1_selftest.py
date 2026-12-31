"""t4b1_selftest.py — T4b1 元门禁夹具（registry/manifest/schema_single/fields_consumed/MF-1）。

用法（repo 根目录）：
    python3 -m tools.gate.t4b1_selftest
"""
import copy
import importlib.util
import json
import os
import shutil
import sys
import tempfile

from . import manifest as manifest_mod
from . import registry as registry_mod
from .checks import policy_schema as chk_policy
from .checks import schema_single as chk_single
from .checks import schema_fields_consumed as chk_fields
from .checks import registry_wiring as chk_wiring

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
WANT_IDS = ["gate.data_subject", "gate.deployment_literals", "gate.env_policy", "gate.no_third_party",
            "gate.trustroot_gate", "kernel.shape_neutral", "policy.schema", "registry.wiring",
            "schema.fields_consumed", "schema.single"]   # T12-6b +kernel.shape_neutral; T12-8 +trustroot_gate


def _load_r3_module():
    p = os.path.join(REPO_ROOT, "tests", "meta", "test_r3_invariants.py")
    spec = importlib.util.spec_from_file_location("r3_mod_t4b1", p)
    if spec is None or spec.loader is None:
        return None, "cannot load r3 module"
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except SystemExit as e:
        return None, "r3 module raised SystemExit(%r) on import" % (e.code,)
    return mod, None


def _check_registry(rec):
    disc = registry_mod.discover()
    ids = sorted(e["contract"]["id"] for e in disc["checks"])
    rec("registry_discovered", not disc["errors"] and ids == WANT_IDS, (ids, disc["errors"][:2]))
    rec("registry_contracts_have_probe", all(e["contract"].get("selftest") and e["contract"].get("alive_probe")
                                              for e in disc["checks"]), "")


def _check_manifest(rec):
    mchk = manifest_mod.check(REPO_ROOT)
    rec("manifest_check_ok", mchk["ok"], mchk["errors"][:3])
    cm, cl = manifest_mod.build(REPO_ROOT)
    rec("manifest_items_include_ci_matrix", all(("ci:portable:%s" % v) in cl["item_ids"] for v in ("3.10", "3.11", "3.12"))
        and "ci:full" in cl["item_ids"] and "ci:evidence" in cl["item_ids"] and "ci:secrets" in cl["item_ids"],
        [i for i in cl["item_ids"] if i.startswith("ci:")])
    rec("manifest_items_include_make", all(("make:%s" % t) in cl["item_ids"] for t in ("quality", "ledger", "baseline-check", "ci", "evidence"))
        and all(("check:%s" % i) in cl["item_ids"] for i in WANT_IDS),
        [i for i in cl["item_ids"] if i.startswith("make:")])
    rec("manifest_kinds_na_explicit", all(("kind:%s" % k) in cl["item_ids"] for k in ("review", "s2d", "doc"))
        and all(x.get("status") == "N/A-UNVERIFIED" for x in cm["items"] if x["id"].startswith("kind:")), "")
    return cm, cl


def _check_verify(rec, cm, cl):
    rec("verify_clean_ok", manifest_mod.verify(cm, cl, cm, cl) == [], manifest_mod.verify(cm, cl, cm, cl))
    tm = copy.deepcopy(cm)
    tm["items"][0]["expected"] = "tampered"
    rec("verify_manifest_tamper_red", bool(manifest_mod.verify(tm, cl, cm, cl)),
        manifest_mod.verify(tm, cl, cm, cl)[:1])
    tl = copy.deepcopy(cl)
    tl["manifest_sha256"] = "0" * 64
    rec("verify_lock_tamper_red", bool(manifest_mod.verify(cm, tl, cm, cl)),
        manifest_mod.verify(cm, tl, cm, cl)[:1])
    cd = copy.deepcopy(cm)
    cd["duplicate_ids"] = ["check:dup"]
    rec("verify_duplicate_id_red", any("duplicates" in e for e in manifest_mod.verify(cm, cl, cd, cl)),
        manifest_mod.verify(cm, cl, cd, cl)[:1])


def _check_schema_single_negative(rec):
    td = tempfile.mkdtemp(prefix="gate_t4b1_")
    try:
        os.makedirs(os.path.join(td, "tools", "gate"), exist_ok=True)
        with open(os.path.join(td, "tools", "gate", "x.py"), "w", encoding="utf-8") as f:
            f.write('import json\np = json.load(open("gate-policy.json"))\n')
        r = chk_single.run(td)
        rec("schema_single_negative_red", r["rc"] == 1 and "tools/gate/x.py:2" in r["detail"], r["detail"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _check_checks_run(rec):
    rec("policy_schema_pass", chk_policy.run(REPO_ROOT)["status"] == "pass", chk_policy.run(REPO_ROOT)["detail"])
    rec("schema_single_pass", chk_single.run(REPO_ROOT)["rc"] == 0, chk_single.run(REPO_ROOT)["detail"])
    _check_schema_single_negative(rec)
    fc = chk_fields.run(REPO_ROOT)
    # T6a：MF-12 全字段已被真实消费 → fields=[] 且 status=pass（不再 unverified）
    rec("fields_consumed_all_honest", fc["status"] == "pass" and (fc["fields"] or []) == [],
        fc["detail"][:160])
    w = chk_wiring.run(REPO_ROOT)
    rec("wiring_ok", w["rc"] == 0, w["detail"])


def _check_mf1_r3(rec, r3):
    td = tempfile.mkdtemp(prefix="gate_t4b1_r3_")
    try:
        os.makedirs(os.path.join(td, "tests"), exist_ok=True)
        with open(os.path.join(td, "tests", "x.py"), "w", encoding="utf-8") as f:
            f.write("INPUT_BOUNDARY = 1\n")
        found_no_pol, _u = r3._discover_guards(td)
        rec("mf1_tests_scanned_when_not_excluded", "tests/x.py" in found_no_pol, list(found_no_pol)[:3])
        with open(os.path.join(td, "gate-policy.json"), "w", encoding="utf-8") as f:
            json.dump({"scope": {"exclude": [{"glob": "tests/**", "reason": "fixtures", "owner": "x", "expiry": "2099-01-01"}]}}, f)
        found_with_pol, _u = r3._discover_guards(td)
        rec("mf1_tests_pruned_by_policy_explicitly", "tests/x.py" not in found_with_pol, list(found_with_pol)[:3])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _check_mf1(rec):
    r3, err = _load_r3_module()
    if err:
        rec("mf1_no_hardcoded_tests", False, err)
        return
    src = open(os.path.join(REPO_ROOT, "tests", "meta", "test_r3_invariants.py"), encoding="utf-8").read()
    prune_lines = [ln for ln in src.splitlines() if "dn[:] =" in ln]
    rec("mf1_no_hardcoded_tests", bool(prune_lines) and all('"tests"' not in ln and "'tests'" not in ln for ln in prune_lines),
        prune_lines[:1])
    _check_mf1_r3(rec, r3)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["tests/meta/test_r3_invariants.py"], "T4B1 需要 tests/meta/test_r3_invariants.py 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _check_registry(rec)
    cm, cl = _check_manifest(rec)
    _check_verify(rec, cm, cl)
    _check_checks_run(rec)
    _check_mf1(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-36s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B1_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
