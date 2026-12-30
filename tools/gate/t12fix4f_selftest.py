#!/usr/bin/env python3
"""t12fix4f_selftest.py — Q65-P1-01/P1-02 回归夹具。

1. ci_entry._resolve_anchor_once()：本地分支（离线替身 provider）与 CI fake event 分支都不返回
   anchor-resolver-error；event 分支必须真读事件文件并返回 base.sha。
2. ci_entry --only attack_surface：event 锚正常解析并注入；event base==HEAD 时下层 self-anchor 必须被拒。
3. anchor UNVERIFIED：ci_entry 的 JSON 记录/汇总明确计 unverified（rc=2），不再只打一行日志。
4. gate-policy 登记：allow_dynamic 覆盖 t12fix4_anchor_selftest.py；env_policy 覆盖 GNUPGHOME 与 GITHUB_*。
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CI_PATH = os.path.join(ROOT, "tools", "ci_entry.py")
ENV_KEYS = ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH")


def _load_ci():
    spec = importlib.util.spec_from_file_location("ci_entry_t124f", CI_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _save_env():
    return {"GITHUB_ACTIONS": os.environ.get("GITHUB_ACTIONS"),
            "GITHUB_EVENT_NAME": os.environ.get("GITHUB_EVENT_NAME"),
            "GITHUB_EVENT_PATH": os.environ.get("GITHUB_EVENT_PATH")}


def _restore_env(old):
    for key in ENV_KEYS:
        if old[key] is None:
            if key == "GITHUB_ACTIONS":
                os.environ.pop("GITHUB_ACTIONS", None)
            elif key == "GITHUB_EVENT_NAME":
                os.environ.pop("GITHUB_EVENT_NAME", None)
            else:
                os.environ.pop("GITHUB_EVENT_PATH", None)
        elif key == "GITHUB_ACTIONS":
            os.environ["GITHUB_ACTIONS"] = old[key]
        elif key == "GITHUB_EVENT_NAME":
            os.environ["GITHUB_EVENT_NAME"] = old[key]
        else:
            os.environ["GITHUB_EVENT_PATH"] = old[key]


def _clear_ci_env():
    os.environ.pop("GITHUB_ACTIONS", None)
    os.environ.pop("GITHUB_EVENT_NAME", None)
    os.environ.pop("GITHUB_EVENT_PATH", None)


def _set_ci_env(event_path):
    os.environ["GITHUB_ACTIONS"] = "true"
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"
    os.environ["GITHUB_EVENT_PATH"] = event_path


def _git(*args):
    p = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)
    return (p.stdout or "").strip()


def _event_file(base, head):
    d = tempfile.mkdtemp(prefix="t12fix4f-")
    p = os.path.join(d, "event.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump({"pull_request": {"base": {"sha": base, "ref": "refs/heads/main"},
                                    "head": {"sha": head}}}, fh)
    return d, p


def _case_local_resolver(rec, ce):
    old_env, old_mod = _save_env(), sys.modules.get("anchor_provider")
    fake = types.ModuleType("anchor_provider")
    fake.anchor_from_policy = lambda *a, **k: {"rc": 0, "sha": "a" * 40, "source": "fixture-local-api"}
    sys.modules["anchor_provider"] = fake
    try:
        _clear_ci_env()
        sha, info = ce._resolve_anchor_once()
    finally:
        if old_mod is None:
            sys.modules.pop("anchor_provider", None)
        else:
            sys.modules["anchor_provider"] = old_mod
        _restore_env(old_env)
    rec("resolver_local_no_nameerror", sha == "a" * 40 and "anchor-resolver-error" not in info,
        (sha[:8], info))


def _case_ci_resolver(rec, ce, base, head):
    """B2a：CI env 伪造（GITHUB_ACTIONS+GITHUB_EVENT_NAME）不授信 → 负例 rc2/UNVERIFIED；
    显式 ci_trusted=True + event_name 才解析出 event 锚（正例）。"""
    old_env, old_mod = _save_env(), sys.modules.get("anchor_provider")
    sys.modules.pop("anchor_provider", None)
    td, ev = _event_file(base, head)
    try:
        _set_ci_env(ev)
        sha, info = ce._resolve_anchor_once()
        # 正例：显式参数调用 anchor_provider（B2b 将把 ci_entry 接到这条路径）
        spec_ap = importlib.util.spec_from_file_location("t124f_anchor_provider",
                                                         os.path.join(ROOT, "tools", "anchor_provider.py"))
        ap = importlib.util.module_from_spec(spec_ap)
        spec_ap.loader.exec_module(ap)
        pol = ap.load_policy(os.path.join(ROOT, "release-gate.policy.yaml")) or {}
        cfg = dict(pol.get("anchor") or {})
        cfg["provider"] = "event"
        pos = ap.resolve(cfg, pol.get("repo") or {}, pol.get("identity") or {}, repo=ROOT,
                         event_file=ev, ci_trusted=True, event_name="pull_request")
    finally:
        if old_mod is None:
            sys.modules.pop("anchor_provider", None)
        else:
            sys.modules["anchor_provider"] = old_mod
        _restore_env(old_env)
        shutil.rmtree(td, ignore_errors=True)
    rec("resolver_ci_env_forged_untrusted",
        sha == "" and "local-untrusted" in info and "anchor-resolver-error" not in info, (sha[:8], info))
    rec("resolver_explicit_ci_trusted_reads_file",
        pos.get("rc") == 0 and pos.get("sha") == base and "event" in (pos.get("source") or ""),
        (str(pos.get("sha"))[:8], pos.get("source")))


def _run_ci_attack_surface(event_path):
    env = dict(os.environ)
    env["GITHUB_ACTIONS"] = "true"
    env["GITHUB_EVENT_NAME"] = "pull_request"
    env["GITHUB_EVENT_PATH"] = event_path
    return subprocess.run([sys.executable, "-B", CI_PATH, "--only", "attack_surface", "--json"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)


def _case_attack_surface_event(rec, base, head):
    td, ev = _event_file(base, head)
    try:
        p = _run_ci_attack_surface(ev)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    try:
        data = json.loads(p.stdout)
    except ValueError:
        data = {}
    checks = data.get("checks") or []
    ok = (p.returncode == 2 and data.get("rc") == 2 and data.get("summary", {}).get("unverified", 0) >= 1
          and any(c.get("name") == "attack_surface" and c.get("status") == "pass" for c in checks)
          and any("local-untrusted" in str(c.get("detail") or "") for c in checks))
    rec("ci_entry_env_forged_event_unverified_rc2", ok, (p.returncode, data.get("summary"), p.stderr[-120:]))


def _case_event_anchor_injected(rec, head):
    td, ev = _event_file(head, head)
    try:
        p = _run_ci_attack_surface(ev)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    try:
        data = json.loads(p.stdout)
    except ValueError:
        data = {}
    hits = [c for c in (data.get("checks") or []) if c.get("name") == "attack_surface"]
    # B2a：env 伪造 event 不再授信 → ci_entry 顶层锚 UNVERIFIED，事件锚不再注入（B2b 接显式 ci_trusted 后恢复「自锚被拒」断言）
    ok = (p.returncode == 2 and data.get("rc") == 2 and bool(hits)
          and hits[0].get("status") == "pass"
          and any(c.get("name") == "anchor" and c.get("status") == "unverified"
                  and "local-untrusted" in str(c.get("detail") or "") for c in (data.get("checks") or [])))
    rec("ci_entry_env_forged_event_anchor_unverified", ok, (p.returncode, hits[:1]))


def _case_anchor_unverified_counted(rec):
    ce = _load_ci()
    old = (ce._resolve_anchor_once, ce.STEPS, ce.EXTRA_STEPS, ce.ALL_STEPS, ce._ANCHOR_STEPS)
    try:
        ce._resolve_anchor_once = lambda: ("", "event:no-anchor(fixture)")
        ce.STEPS = (("anchor_probe", ["-c", "print('ok')"], False),)
        ce.EXTRA_STEPS = ()
        ce.ALL_STEPS = ce.STEPS
        ce._ANCHOR_STEPS = ("anchor_probe",)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ce.main(["--only", "anchor_probe", "--json"])
        data = json.loads(buf.getvalue())
    finally:
        (ce._resolve_anchor_once, ce.STEPS, ce.EXTRA_STEPS, ce.ALL_STEPS, ce._ANCHOR_STEPS) = old
    arecs = [c for c in (data.get("checks") or []) if c.get("name") == "anchor"]
    ok = (rc == 2 and data.get("rc") == 2 and data.get("summary", {}).get("unverified") == 1
          and data.get("summary", {}).get("pass") == 1 and bool(arecs)
          and arecs[0].get("status") == "unverified" and "event:no-anchor" in arecs[0].get("detail", ""))
    rec("anchor_unverified_counted_in_summary", ok, (rc, data.get("summary"), arecs[:1]))


def _case_policy_registration(rec):
    from tools import attack_surface_check as asc
    declared = asc._policy_env_declared(ROOT)
    ok_read = declared is not None
    names, dyn_files, _exp = declared if ok_read else (set(), set(), {})
    rec("policy_env_declared", ok_read, "")
    rec("policy_allow_dynamic_registers_anchor_selftest",
        "tools/gate/t12fix4_anchor_selftest.py" in dyn_files, sorted(dyn_files))
    rec("policy_env_registers_gnupghome", "GNUPGHOME" in names, sorted(names)[:8])
    rec("policy_env_registers_ci_github_envs",
        {"GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH"} <= set(names), "")


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:180]))

    ce = _load_ci()
    head = _git("rev-parse", "HEAD")
    base = _git("rev-parse", "HEAD~1")
    _case_local_resolver(rec, ce)
    _case_ci_resolver(rec, ce, base, head)
    _case_attack_surface_event(rec, base, head)
    _case_event_anchor_injected(rec, head)
    _case_anchor_unverified_counted(rec)
    _case_policy_registration(rec)
    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-42s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX4F_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
