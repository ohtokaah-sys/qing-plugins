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
ENV_KEYS = ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GATE_CI_TRUSTED")


def _load_ci():
    spec = importlib.util.spec_from_file_location("ci_entry_t124f", CI_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _save_env():
    return {"GITHUB_ACTIONS": os.environ.get("GITHUB_ACTIONS"),
            "GITHUB_EVENT_NAME": os.environ.get("GITHUB_EVENT_NAME"),
            "GITHUB_EVENT_PATH": os.environ.get("GITHUB_EVENT_PATH"),
            "GATE_CI_TRUSTED": os.environ.get("GATE_CI_TRUSTED")}


def _restore_env(old):
    if old.get("GITHUB_ACTIONS") is None:
        os.environ.pop("GITHUB_ACTIONS", None)
    else:
        os.environ["GITHUB_ACTIONS"] = old["GITHUB_ACTIONS"]
    if old.get("GITHUB_EVENT_NAME") is None:
        os.environ.pop("GITHUB_EVENT_NAME", None)
    else:
        os.environ["GITHUB_EVENT_NAME"] = old["GITHUB_EVENT_NAME"]
    if old.get("GITHUB_EVENT_PATH") is None:
        os.environ.pop("GITHUB_EVENT_PATH", None)
    else:
        os.environ["GITHUB_EVENT_PATH"] = old["GITHUB_EVENT_PATH"]
    if old.get("GATE_CI_TRUSTED") is None:
        os.environ.pop("GATE_CI_TRUSTED", None)
    else:
        os.environ["GATE_CI_TRUSTED"] = old["GATE_CI_TRUSTED"]


def _clear_ci_env():
    os.environ.pop("GITHUB_ACTIONS", None)
    os.environ.pop("GITHUB_EVENT_NAME", None)
    os.environ.pop("GITHUB_EVENT_PATH", None)
    os.environ.pop("GATE_CI_TRUSTED", None)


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
    """B2a/B2b：CI env 伪造（GITHUB_ACTIONS/GITHUB_EVENT_NAME）不授信 → 负例 rc2/UNVERIFIED；
    ci_entry 显式入口 _resolve_anchor_once(ci_trusted=True, event_name=...) 才解析出 event 锚（正例）；
    GATE_CI_TRUSTED 仅精确 '1' 授信，其它值不授信。"""
    old_env = _save_env()
    td, ev = _event_file(base, head)
    try:
        _set_ci_env(ev)
        os.environ.pop("GATE_CI_TRUSTED", None)    # 仅 env 伪造、无显式信任
        sha, info = ce._resolve_anchor_once()
        # 正例：显式 ci_trusted=True + event_name（B2b 已把 ci_entry 接到这条路径）
        psha, pinfo = ce._resolve_anchor_once(ci_trusted=True, event_name="pull_request")
        # env 开关：GATE_CI_TRUSTED=1 等价 --ci-trusted；其它值不授信
        os.environ["GATE_CI_TRUSTED"] = "yes"
        esha, einfo = ce._resolve_anchor_once()
        os.environ["GATE_CI_TRUSTED"] = "1"
        gsha, ginfo = ce._resolve_anchor_once()
    finally:
        _restore_env(old_env)
        shutil.rmtree(td, ignore_errors=True)
    rec("resolver_ci_env_forged_untrusted",
        sha == "" and "local-untrusted" in info and "anchor-resolver-error" not in info, (sha[:8], info))
    rec("resolver_explicit_ci_trusted_reads_file",
        psha == base and "event" in pinfo and "local-untrusted" not in pinfo, (psha[:8], pinfo))
    rec("resolver_trust_env_non1_rejected",
        esha == "" and "local-untrusted" in einfo, (esha[:8], einfo))
    rec("resolver_trust_env_1_equals_flag",
        gsha == base and "event" in ginfo, (gsha[:8], ginfo))


def _run_ci_attack_surface(event_path, extra_args=()):
    env = dict(os.environ)
    env.pop("GATE_CI_TRUSTED", None)   # 本地默认不授信；可信路径只用显式 --ci-trusted / GATE_CI_TRUSTED=1 注入
    env["GITHUB_ACTIONS"] = "true"
    env["GITHUB_EVENT_NAME"] = "pull_request"
    env["GITHUB_EVENT_PATH"] = event_path
    return subprocess.run([sys.executable, "-B", CI_PATH, "--only", "attack_surface", "--json"] + list(extra_args),
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)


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
          and any(c.get("name") == "attack_surface" and c.get("status") in ("pass", "unverified") for c in checks)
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
    # B2a/B2b 负例：env 伪造 event（无显式 flag/env 开关）→ 不授信，顶层锚 UNVERIFIED（local-untrusted）
    ok = (p.returncode == 2 and data.get("rc") == 2 and bool(hits)
          and hits[0].get("status") in ("pass", "unverified")
          and any(c.get("name") == "anchor" and c.get("status") == "unverified"
                  and "local-untrusted" in str(c.get("detail") or "") for c in (data.get("checks") or [])))
    rec("ci_entry_env_forged_event_anchor_unverified", ok, (p.returncode, hits[:1]))


def _case_trusted_self_anchor_rejected(rec, head):
    """B2b 正例+T12-4 C/B3/B4：--ci-trusted --event-name + 可信 event（base==HEAD）→ 顶层 ANCHOR_SELF 拒绝（rc2，
    anchor-unverified 记录，attack_surface 不得 fail；不 local-untrusted）。"""
    td, ev = _event_file(head, head)
    try:
        p = _run_ci_attack_surface(ev, ["--ci-trusted", "--event-name", "pull_request"])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    try:
        data = json.loads(p.stdout)
    except ValueError:
        data = {}
    checks = data.get("checks") or []
    hits = [c for c in checks if c.get("name") == "attack_surface"]
    arecs = [c for c in checks if c.get("name") == "anchor"]
    # 迭代14 B3/B4 合并：B3 让 anchor_provider 在顶层即 ANCHOR_SELF 拒绝（锚不注入，attack_surface 可 pass），
    # B4 让顶层 anchor-unverified 对任意 --only 可见；两者均 rc2、不 local-untrusted。故断言顶层 ANCHOR_SELF +
    # attack_surface 不得 fail（pass 或 unverified 均可）。
    ok = (p.returncode == 2 and data.get("rc") == 2
          and any(c.get("name") == "anchor" and c.get("status") == "unverified"
                  and "ANCHOR_SELF" in str(c.get("detail") or "") for c in arecs)
          and bool(hits) and hits[0].get("status") in ("pass", "unverified")
          and "local-untrusted" not in json.dumps(data, ensure_ascii=False))
    rec("ci_entry_trusted_flag_self_anchor_rejected", ok, (p.returncode, data.get("summary"), hits[:1]))


def _case_trusted_event_anchor_injected(rec, base, head):
    """B2b 正例：--ci-trusted --event-name + base!=HEAD → event 锚注入 attack_surface（无 anchor 未核实记录）。"""
    td, ev = _event_file(base, head)
    try:
        p = _run_ci_attack_surface(ev, ["--ci-trusted", "--event-name", "pull_request"])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    try:
        data = json.loads(p.stdout)
    except ValueError:
        data = {}
    checks = data.get("checks") or []
    hits = [c for c in checks if c.get("name") == "attack_surface"]
    detail = str(hits[0].get("detail") or "") if hits else ""
    ok = (bool(hits)
          and not any(c.get("name") == "anchor" for c in checks)
          and "local-untrusted" not in json.dumps(data, ensure_ascii=False)
          and (base[:8] in detail or hits[0].get("status") == "pass"))
    rec("ci_entry_trusted_event_anchor_injected", ok, (p.returncode, hits[:1]))


def _case_only_manifest_check_self_anchor(rec):
    """迭代14-B4/B3残余：--only manifest_check 自锚（anchor==HEAD）必须记 anchor-unverified 并 rc=2。"""
    ce = _load_ci()
    head = _git("rev-parse", "HEAD")
    old = (ce._resolve_anchor_once,)
    try:
        ce._resolve_anchor_once = lambda *a, **k: (head, "api:github-http:self-anchor")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ce.main(["--only", "manifest_check", "--json"])
        data = json.loads(buf.getvalue())
    finally:
        (ce._resolve_anchor_once,) = old
    checks = data.get("checks") or []
    arecs = [c for c in checks if c.get("name") == "anchor"]
    ok = (rc == 2 and data.get("rc") == 2 and data.get("partial") is True
          and bool(arecs) and arecs[0].get("status") == "unverified"
          and data.get("summary", {}).get("unverified", 0) >= 1
          and not data.get("summary", {}).get("fail"))
    rec("only_manifest_check_self_anchor_rc2", ok, (rc, data.get("summary"), arecs[:1]))


def _case_anchor_unverified_counted(rec):
    ce = _load_ci()
    old = (ce._resolve_anchor_once, ce.STEPS, ce.EXTRA_STEPS, ce.ALL_STEPS, ce._ANCHOR_STEPS)
    try:
        ce._resolve_anchor_once = lambda *a, **k: ("", "event:no-anchor(fixture)")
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
    rec("policy_env_registers_gate_ci_trusted", "GATE_CI_TRUSTED" in names, "")


def _b8_tamper_e2e(rec, cc, td):
    """B8 端到端：临时仓内 无锚篡改→UNVERIFIED 标注；锚定未改→绿；锚定篡改→红。"""
    tmp = os.path.join(td, "repo")
    shutil.copytree(os.path.join(ROOT, "tools"), os.path.join(tmp, "tools"))
    snap = json.load(open(os.path.join(tmp, "tools", "gate", "expected_ci_snapshot.json"), encoding="utf-8"))
    for st in snap.get("ci_plan", []):
        for rel in st.get("files", {}):
            srcp = os.path.join(ROOT, rel)
            dstp = os.path.join(tmp, rel)
            if os.path.isfile(srcp):
                os.makedirs(os.path.dirname(dstp), exist_ok=True)
                shutil.copy2(srcp, dstp)
    entry = cc._load_repo_tool("ci_entry")

    def _stub(names, where):
        checks = [{"name": n, "status": "pass", "detail": "ok"} for n in names]
        doc = {"checks": checks, "rc": 0, "partial": False,
               "summary": {"pass": len(checks), "fail": 0, "skip": 0,
                           "unverified": 0, "total": len(checks)}}
        stub = ("import json, sys\nSTEPS = %r\nif __name__ == '__main__':\n"
                "    print(json.dumps(%r))\n    sys.exit(0)\n" % (entry.STEPS, doc))
        with open(os.path.join(where, "tools", "ci_entry.py"), "w", encoding="utf-8") as fh:
            fh.write(stub)

    env = {"PATH": os.environ.get("PATH", ""), "HOME": td, "PYTHONDONTWRITEBYTECODE": "1"}
    for a in (("init", "-q"), ("config", "user.email", "fixture@example.com"),
              ("config", "user.name", "fixture"), ("add", "-A"), ("commit", "-qm", "base")):
        subprocess.run(["git", "-C", tmp] + list(a), check=True)
    _stub(snap["ci_names"], tmp)
    subprocess.run(["git", "-C", tmp, "add", "-A"], check=True)
    subprocess.run(["git", "-C", tmp, "commit", "-qm", "base2"], check=True)
    tmp_base = subprocess.check_output(["git", "-C", tmp, "rev-parse", "HEAD"], text=True).strip()

    def _run(anchor=None):
        e = dict(env)
        if anchor:
            e["GATE_ANCHOR_SHA"] = anchor
        return subprocess.run([sys.executable, os.path.join(tmp, "tools", "ci_contract.py"), "ci"],
                              cwd=tmp, env=e, capture_output=True, text=True, timeout=120)

    p_ok = _run(anchor=tmp_base)
    rec("b8_anchored_unchanged_green",
        p_ok.returncode == 0 and "CI-CONTRACT OK" in p_ok.stdout
        and "UNVERIFIED" not in p_ok.stdout, (p_ok.returncode, p_ok.stdout.strip()[-120:]))
    tam = json.loads(json.dumps(snap))
    tam["ci_names"] = tam["ci_names"][:-1]
    tam["sha256"] = cc._snapshot_payload_digest(tam)
    with open(os.path.join(tmp, "tools", "gate", "expected_ci_snapshot.json"), "w", encoding="utf-8") as fh:
        json.dump(tam, fh)
    _stub(tam["ci_names"], tmp)
    p_un = _run()
    rec("b8_no_anchor_tamper_marked_unverified",
        "base-anchor=UNVERIFIED" in p_un.stdout and "BASE-UNVERIFIED" in p_un.stdout,
        (p_un.returncode, p_un.stdout.strip()[-140:]))
    p_an = _run(anchor=tmp_base)
    rec("b8_anchored_tamper_rejected",
        p_an.returncode == 1 and "候选自改控制面快照被拒" in p_an.stdout,
        (p_an.returncode, p_an.stdout.strip()[-140:]))


def _case_b8_base_snapshot_no_anchor(rec, base):
    """迭代15-B8：无 base 锚（本地/push 无 before）不得静默当作已验证。

    a) GITHUB_EVENT_PATH push event.before 被当作 base 锚；
    b) 无锚 → base_snapshot_problem 返回 UNVERIFIED 标注（不返回 base-anchor-absent 静默跳过）；
       GATE_ALLOW_NO_BASE_SNAPSHOT=1 → local-dev-skip（显式自担）；
    c) 端到端：无锚候选自改 expected_ci_snapshot+重算摘要 → 输出必带 base-anchor=UNVERIFIED；
       有锚（base=HEAD 未改）→ 正常绿且无 UNVERIFIED 标注。
    """
    spec = importlib.util.spec_from_file_location("ci_contract_b8", os.path.join(ROOT, "tools", "ci_contract.py"))
    cc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cc)
    keys = ("GATE_ANCHOR_SHA", "GITHUB_EVENT_PATH", "GATE_ALLOW_NO_BASE_SNAPSHOT")
    old = {k: os.environ.get(k) for k in keys}
    td = tempfile.mkdtemp(prefix="t12fix4f-b8-")
    try:
        for k in keys:
            os.environ.pop(k, None)
        # a) push before
        ev = os.path.join(td, "push_event.json")
        with open(ev, "w", encoding="utf-8") as fh:
            json.dump({"before": base, "after": "0" * 40}, fh)
        os.environ["GITHUB_EVENT_PATH"] = ev
        sha, src = cc._base_anchor()
        rec("b8_push_event_before_is_base_anchor", sha == base and "before" in src, (sha[:8], src))
        # b) no anchor → UNVERIFIED / explicit local-dev skip
        os.environ.pop("GITHUB_EVENT_PATH", None)
        snap_dig = cc.load_snapshot()[1]
        prob, note = cc.base_snapshot_problem(root=ROOT, cand_digest=snap_dig)
        rec("b8_no_anchor_is_unverified_not_silent_skip",
            prob == "" and note == "base-anchor-absent-UNVERIFIED", (prob[:40], note))
        os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
        prob2, note2 = cc.base_snapshot_problem(root=ROOT, cand_digest=snap_dig)
        rec("b8_explicit_local_dev_opt_out_skip",
            prob2 == "" and note2.startswith("base-anchor-absent(local-dev"), note2)
        os.environ.pop("GATE_ALLOW_NO_BASE_SNAPSHOT", None)
        _b8_tamper_e2e(rec, cc, td)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(td, ignore_errors=True)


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
    _case_trusted_self_anchor_rejected(rec, head)
    _case_trusted_event_anchor_injected(rec, base, head)
    _case_anchor_unverified_counted(rec)
    _case_only_manifest_check_self_anchor(rec)
    _case_policy_registration(rec)
    _case_b8_base_snapshot_no_anchor(rec, base)
    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-42s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX4F_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
