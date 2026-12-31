#!/usr/bin/env python3
"""t12fix8_selftest — T12-8：P1-08 shadow 契约 / P1-10 trustroot 接线 / P1-17 checker 掏空自证。

全部变异只发生在临时副本；真实仓库源码不被改写（结尾断言）。
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

from tools.gate import manifest as manifest_mod
from tools.gate.checks import trustroot_gate as chk_trg

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
POLICY_REL = os.path.join("tools", "trustroot_env_policy.yaml")
COPY_IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "*.bak.*")


def _read_policy_obj():
    from tools import yaml_mini as YM  # 惰性：partial 夹具树只需 registry 可解析 selftest 指针
    with open(os.path.join(REPO_ROOT, POLICY_REL), encoding="utf-8") as fh:
        return YM.load(fh.read())


def _load_variant(obj):
    from tools import trustroot_gate as trg
    fd, path = tempfile.mkstemp(prefix="t12_8_pol_", suffix=".json")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        return trg.load_policy(path)
    finally:
        os.unlink(path)


def _add_expanduser_extra(obj):
    """给 expanduser_policy 首条加未知字段（避免在含该字面量的表达式上直接调方法，防 attack_surface 误判）。"""
    entry = obj["expanduser_policy"][0]
    entry["t12_8_extra"] = "x"


def _trustroot_policy_cases(rec):
    from tools import trustroot_gate as trg
    base = _read_policy_obj()
    reg, dyn, errs, rc = trg.load_policy(os.path.join(REPO_ROOT, POLICY_REL))
    rec("trustroot_clean_policy_rc0", rc == 0 and len(reg) > 0 and not errs and "expanduser_policy" in base,
        (rc, errs[:1]))
    for name, mutate, needle in (
        ("unknown_top_key_rc2", lambda o: o.update({"t12_8_unknown_knob": True}), "未知键"),
        ("missing_top_key_rc2", lambda o: o.pop("expanduser_policy", None), "缺少顶层键"),
        ("unknown_expanduser_field_rc2", _add_expanduser_extra, "未知键"),
    ):
        obj = copy.deepcopy(base)
        mutate(obj)
        _r, _d, es, vrc = _load_variant(obj)
        rec(name, vrc == 2 and any(needle in e for e in es), (vrc, es[:1]))
    cmd = [sys.executable, "-B", os.path.join(REPO_ROOT, "tools", "trustroot_gate.py")]
    p = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
    rec("trustroot_cli_clean_rc0", p.returncode == 0 and "ENV-READ-OK" in p.stdout,
        (p.returncode, (p.stdout or p.stderr)[-120:]))
    rec("trustroot_checker_clean_pass", chk_trg.run(REPO_ROOT).get("status") == "pass",
        chk_trg.run(REPO_ROOT).get("detail"))


def _trustroot_negative_case(rec):
    td = tempfile.mkdtemp(prefix="t12_8_trneg_")
    try:
        os.makedirs(os.path.join(td, "tools"))
        for rel in ("tools/trustroot_gate.py", "tools/yaml_mini.py", "tools/trustroot_env_policy.yaml"):
            shutil.copy2(os.path.join(REPO_ROOT, rel), os.path.join(td, rel))
        with open(os.path.join(td, "tools", "_t12_8_bad_env.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ["T12_8_UNREGISTERED_ENV"]\n')
        r = chk_trg.run(td)
        rec("trustroot_unregistered_env_rc1", r.get("status") == "fail" and r.get("rc") == 1
            and "T12_8_UNREGISTERED_ENV" in r.get("detail", ""), r.get("detail", "")[:120])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _wiring_cases(rec):
    from tools import ci_entry as CE
    names = [s[0] for s in CE.STEPS]
    rec("ci_entry_has_trustroot_and_selftests",
        "trustroot_gate" in names and "gate_selftests" in names, names[-6:])
    m = manifest_mod.check(REPO_ROOT)
    rec("manifest_has_trustroot_check_item", "check:gate.trustroot_gate" in (m.get("item_ids") or []),
        (m.get("ok"), [x for x in (m.get("item_ids") or []) if "trustroot" in x]))


def _git(repo, *args):
    r = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("git %r failed: %s" % (args, (r.stderr or "")[-160:]))
    return r.stdout.strip()


def _prepare_git_copy():
    td = tempfile.mkdtemp(prefix="t12_8_repo_")
    shutil.copytree(REPO_ROOT, td, ignore=COPY_IGNORE, dirs_exist_ok=True)
    _git(td, "init", "-q", "-b", "main")
    _git(td, "config", "user.name", "t12fix8")
    _git(td, "config", "user.email", "t12fix8@example.invalid")
    _git(td, "add", "-A")
    _git(td, "commit", "-q", "-m", "base")
    a0 = _git(td, "rev-parse", "HEAD")
    with open(os.path.join(td, "_t12_8_probe.txt"), "w", encoding="utf-8") as fh:
        fh.write("candidate\n")
    _git(td, "add", "-A")
    _git(td, "commit", "-q", "-m", "candidate")
    return td, a0, _git(td, "rev-parse", "HEAD")


def _run_runner(repo, mode, head, extra):
    wrap = ("import os,sys; sys.path.append(os.path.abspath(os.getcwd())); "
            "from tools.gate.run import main; raise SystemExit(main(sys.argv[1:]))")
    argv = [sys.executable, "-I", "-P", "-B", "-c", wrap, "--repo", ".", "--mode", mode,
            "--head", head, "--ci-trusted", "--shadow"] + list(extra)
    env = dict(os.environ)
    if mode == "pr":
        env["GITHUB_EVENT_NAME"] = "pull_request"
    elif mode == "push-main":
        env["GITHUB_EVENT_NAME"] = "push"
    elif mode == "release":
        env["GITHUB_EVENT_NAME"] = "release"
    p = subprocess.run(argv, cwd=repo, env=env, capture_output=True, text=True, timeout=240)
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError as e:  # noqa: BLE001  # reason: 夹具输出坏 JSON 时直接暴露真实 stdout/stderr
        return p.returncode, {"_parse_error": repr(e), "_stdout": (p.stdout or "")[-200:]}


def _check_shadow_result(rec, name, res, want_mode, want_anchor, want_target):
    ctx = res.get("context") if isinstance(res, dict) else None
    ctx = ctx if isinstance(ctx, dict) else {}
    rec(name, res.get("shadow") is True and res.get("mode") == want_mode
        and ctx.get("anchor_sha") == want_anchor and ctx.get("target_sha") == want_target
        and ctx.get("anchor_ok") is True, (res.get("shadow"), res.get("mode"), ctx))


def _shadow_contract_cases(rec):
    td, a0, h = _prepare_git_copy()
    evp = td + ".pr_event.json"
    try:
        ev = {"pull_request": {"number": 1, "user": {"login": "fixture"},
                               "base": {"sha": a0, "ref": "refs/heads/main"},
                               "head": {"sha": h}}}
        with open(evp, "w", encoding="utf-8") as fh:
            json.dump(ev, fh)
        _rc, res = _run_runner(td, "pr", h, ["--event", evp])
        _check_shadow_result(rec, "workflow_pr_shadow_contract", res, "pr", a0, h)
        push_ev = td + ".push_event.json"
        with open(push_ev, "w", encoding="utf-8") as fh:
            json.dump({"before": a0, "after": h, "ref": "refs/heads/main"}, fh)
        _rc2, res2 = _run_runner(td, "push-main", h, ["--event", push_ev])
        _check_shadow_result(rec, "workflow_push_shadow_contract", res2, "push-main", a0, h)
        _rc3, res3 = _run_runner(td, "shadow", h, [])
        ctx3 = res3.get("context") if isinstance(res3, dict) else None
        ctx3 = ctx3 if isinstance(ctx3, dict) else {}
        rec("shadow_mode_establishes_local_context",
            res3.get("shadow") is True and res3.get("mode") == "shadow"
            and ctx3.get("target_sha") == h and ctx3.get("local_only") is True
            and bool(ctx3.get("anchor_sha")), ctx3)
    finally:
        shutil.rmtree(td, ignore_errors=True)
        for p in (evp, td + ".push_event.json"):
            if os.path.exists(p):
                os.unlink(p)


def _hollow_case(rec):
    real_src_path = os.path.join(REPO_ROOT, "tools", "gate", "checks", "no_third_party.py")
    before = open(real_src_path, "rb").read()
    td = tempfile.mkdtemp(prefix="t12_8_hollow_")
    try:
        shutil.copytree(REPO_ROOT, td, ignore=COPY_IGNORE, dirs_exist_ok=True)
        cmd = [sys.executable, "-B", "tools/run_gate_selftests.py", "--only", "t4b4a_selftest"]
        p0 = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=240)
        rec("hollow_control_t4b4a_green", p0.returncode == 0 and "fail=0" in p0.stdout,
            (p0.returncode, (p0.stdout or p0.stderr)[-160:]))
        target = os.path.join(td, "tools", "gate", "checks", "no_third_party.py")
        src = open(target, encoding="utf-8").read()
        anchor = 'def run(repo_root="."):\n'
        injected = ('    return {"id": "gate.no_third_party", "status": "pass", '
                    '"rc": 0, "detail": "hollowed", "fields": []}\n')
        if anchor not in src:
            rec("hollow_mutation_applied", False, "run() anchor missing")
            return
        open(target, "w", encoding="utf-8").write(src.replace(anchor, anchor + injected, 1))
        p1 = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=240)
        rec("hollowed_no_third_party_makes_selftest_ci_red",
            p1.returncode == 1 and "t4b4a_selftest" in p1.stdout and "fail=1" in p1.stdout,
            (p1.returncode, (p1.stdout or p1.stderr)[-200:]))
        rec("real_tree_not_mutated_by_hollow_fixture", open(real_src_path, "rb").read() == before, "")
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/ci.yml", "gate-manifest.json"], "T12FIX8 需要 CI 工作流 + manifest 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _trustroot_policy_cases(rec)
    _trustroot_negative_case(rec)
    _wiring_cases(rec)
    _shadow_contract_cases(rec)
    _hollow_case(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-46s %s %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T12FIX8_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
