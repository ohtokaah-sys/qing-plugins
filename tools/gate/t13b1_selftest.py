#!/usr/bin/env python3
"""t13b1_selftest.py — T13 B1：预算单源 + 顶层 rc 0/1/2 契约（timeout/error 折 UNVERIFIED rc=2）+ 子进程组回收。"""
import json
import os
import subprocess
import sys
import tempfile
import time

from . import t4b4c_selftest as B4
from . import timeouts as TO
from . import verdict as V
from .checks import data_subject as DS
from .verdict import ERROR, FAIL, PASS, UNVERIFIED

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = [sys.executable, "-B"]


def _tmp_git():
    d = tempfile.mkdtemp(prefix="t13b1-git-")
    subprocess.run(["git", "-C", d, "init", "-q", "-b", "main"], capture_output=True, text=True)
    return d


def _budget_cases(rec):
    g = _tmp_git()
    actual = len(DS._probes(g, g, "a" * 40))
    rec("budget_probe_count_matches_declared", actual == TO.DATA_SUBJECT_PROBES == 7 and not TO.budget_errors({"gate.data_subject": actual}),
        (actual, TO.DATA_SUBJECT_PROBES))
    need = int(TO.DATA_SUBJECT_PROBES * TO.PROBE_TIMEOUT_S * TO.SAFETY_FACTOR + 0.999)
    rec("budget_outer_derived_from_probes", TO.default_check_timeout_s() >= need and TO.check_budget_s("gate.data_subject") >= need,
        (TO.default_check_timeout_s(), need))
    spec = TO.CHECK_PROBE_BUDGETS["gate.data_subject"]
    old = spec["probes"]
    try:
        spec["probes"] = 9   # 模拟探针增长但外层仍停在旧推导值 1260
        errs = TO.budget_errors(outer_default_s=1260)
        grow_outer = TO.default_check_timeout_s()
    finally:
        spec["probes"] = old
    rec("budget_growth_without_outer_sync_red", bool(errs) and any("outer default" in e for e in errs) and grow_outer > 1260, (errs[:1], grow_outer))
    rec("budget_growth_actual_count_mismatch_red", bool(TO.budget_errors({"gate.data_subject": 8})), "")
    rec("probe_default_from_timeouts", DS._probe.__defaults__ is not None and TO.PROBE_TIMEOUT_S in DS._probe.__defaults__,
        str(DS._probe.__defaults__))


def _override_cases(rec):
    ok = [TO.resolve_override(x) for x in (None, "", "30")]
    bad = [TO.resolve_override(x) for x in ("abc", "0", "-1", "1.5", "999999")]
    rec("override_contract_valid", ok == [(None, None), (None, None), (30, None)], ok)
    rec("override_contract_invalid_fail_closed", all(v[0] is None and v[1] for v in bad), bad)
    rec("effective_timeout_override_priority", TO.effective_timeout_s("gate.data_subject", 7) == 7
        and TO.effective_timeout_s("gate.data_subject", None) >= 1260, "")


def _rc_contract_cases(rec):
    rec("rc_top_level_set", V.TOP_RC == (0, 1, 2), V.TOP_RC)
    rec("rc_error_folded_to_2", V.exit_code_for(ERROR) == 2, V.exit_code_for(ERROR))
    rec("rc_pass_fail_unchanged", V.exit_code_for(PASS) == 0 and V.exit_code_for(FAIL) == 1, "")
    rec("rc_unverified_policy_override", V.exit_code_for(UNVERIFIED, {"verdicts": {"unverified_exit_code": 1}}) == 1
        and V.exit_code_for(UNVERIFIED, {"verdicts": {"unverified_exit_code": 7}}) == 2, "")


def _evidence_cases(rec):
    import importlib.util
    spec = importlib.util.spec_from_file_location("evidence_t13", os.path.join(ROOT, "tools", "evidence.py"))
    assert spec is not None and spec.loader is not None
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    rec("evidence_budget_from_timeouts", ev._TO.EVIDENCE_CMD_TIMEOUT_S == 900 == TO.EVIDENCE_CMD_TIMEOUT_S, "")
    marker = "t13b1_marker_%d" % os.getpid()
    timed_out = False
    try:
        ev.run(["sh", "-c", 'sleep 60 & wait # %s' % marker], timeout=1)
    except subprocess.TimeoutExpired:
        timed_out = True
    time.sleep(0.3)
    pg = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True)
    rec("evidence_timeout_raises", timed_out, "")
    rec("evidence_timeout_no_child_left", pg.returncode != 0 or not pg.stdout.strip(), pg.stdout.strip())


def _runner_integration_cases(rec):
    env = dict(os.environ)
    env["GATE_CHECK_TIMEOUT"] = "abc"
    p = subprocess.run(PY + ["-m", "tools.gate.run", "--repo", ".", "--mode", "shadow"], cwd=ROOT,
                       capture_output=True, text=True, env=env, timeout=120)
    try:
        j = json.loads(p.stdout)
    except Exception:  # noqa: BLE001  # reason: 夹具期望 JSON
        j = {}
    rec("invalid_override_top_rc2_structured", p.returncode == 2 and j.get("rc") == 2
        and any("GATE_CHECK_TIMEOUT" in str(e) for e in j.get("errors", [])), (p.returncode, str(j.get("errors"))[:80]))
    td = B4._copy_repo()
    try:
        a0 = B4._base_commit(td)
        B4._mutate_check(td, "policy_schema.py", "    import time\n    time.sleep(30)\n")
        B4._mutate_check(td, "schema_fields_consumed.py", "    import time\n    time.sleep(30)\n")
        B4._finalize(td, a0)
        runs = [B4._run(td, timeout=1) for _ in range(3)]
    finally:
        import shutil
        shutil.rmtree(td, ignore_errors=True)
    rcs = [r[0] for r in runs]
    dets = []
    for _rc, res in runs:
        rd = res if isinstance(res, dict) else {}
        it = B4._item(rd, "check:policy.schema") or {}
        errs = rd.get("errors")
        dets.append((it.get("status"), it.get("rc"), "timeout" in str(it.get("detail", "")),
                     isinstance(errs, list) and "timeout" in " ".join(str(e) for e in errs)))
    rec("slow_checker_top_rc2_timeout_reason_stable_3x",
        rcs == [2, 2, 2] and all(d == ("error", 3, True, True) for d in dets), (rcs, dets))
    # 迭代14-B4（1-F1）：同一夹具下非阻断 checker（schema.single）超时也不得折成 advisory rc=0。
    nb = []
    for _rc, res in runs:
        rd = res if isinstance(res, dict) else {}
        it = B4._item(rd, "check:schema.fields_consumed") or {}
        nb.append((it.get("status"), it.get("rc")))
    rec("slow_nonblocking_checker_timeout_not_advisory_green",
        rcs == [2, 2, 2] and all(s in ("unverified", "error") and isinstance(r, int) and r != 0 for s, r in nb),
        nb)


def _head_gate_cases(rec):
    """T13 B1 补充（8-F-05）：_head_gate 只认真实模式集合 pr/push-main/release，不含不存在的 push。"""
    from . import run as R

    def probe(mode, head=None, event=None):
        res = {"errors": [], "items": [], "rc": 0}
        blocked = R._head_gate(res, mode, head, event)
        return blocked, res.get("rc"), res.get("errors")

    pm = [probe(m) for m in ("pr", "push-main", "release")]
    ok_req = all(b and rc == 2 for b, rc, _e in pm)
    sh = probe("shadow")
    la = probe("local-audit")
    bogus = probe("push")   # 旧拼写不是真实模式：不得被当作锚定模式拦截
    rec("head_gate_modes_pr_pushmain_release_require_head", ok_req, pm)
    rec("head_gate_shadow_localaudit_no_head_ok", sh[0] is False and la[0] is False, (sh, la))
    rec("head_gate_bogus_push_mode_not_special", bogus[0] is False, bogus)


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _budget_cases(rec)
    _override_cases(rec)
    _rc_contract_cases(rec)
    _evidence_cases(rec)
    _runner_integration_cases(rec)
    _head_gate_cases(rec)
    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-44s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T13B1_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
