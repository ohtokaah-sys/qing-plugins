"""t4b2_selftest.py — shadow runner 夹具（临时仓/临时 manifest 副本；子进程 cwd=tmp 保证 import 用副本）。"""
from tools.gate import policy_store as PS
import json
import os
from tools.gate import meta as meta_mod
import shutil
import subprocess
import sys
import tempfile
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4b2_")
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
                    dirs_exist_ok=True)
    return td


def regen_with_waiver(td, wid="W-fixture"):
    """T4b4b：waiver 只能来自 base 账本（base != HEAD）。
    步骤：写 ledger → commit A0（含当前树）→ 给 check 追加注释 commit A1 → generate(base=A0, waiver=wid)。"""
    os.makedirs(os.path.join(td, "approvals"), exist_ok=True)
    with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": wid, "kind": "manifest-change", "reason": "fixture", "owner": _OWNER,
                            "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
    subprocess.run(["git", "-C", td, "init", "-q", "-b", "main"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "config", "user.name", "fixture"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "config", "user.email", "fixture@example.invalid"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "add", "-A"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "commit", "-q", "-m", "A0"], capture_output=True, text=True)
    a0 = subprocess.run(["git", "-C", td, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    with open(os.path.join(td, "tools/gate/checks/policy_schema.py"), "a", encoding="utf-8") as f:
        f.write("\n# fixture base gap\n")
    subprocess.run(["git", "-C", td, "add", "-A"], capture_output=True, text=True)
    subprocess.run(["git", "-C", td, "commit", "-q", "-m", "A1"], capture_output=True, text=True)
    subprocess.run([sys.executable, "-m", "tools.gate.manifest", "--generate", "--local-dev", "--base", a0, "--waiver", wid],
                   cwd=td, capture_output=True, text=True, timeout=120)


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def git_ok(repo, *args):
    r = git(repo, *args)
    if r.returncode != 0:
        raise RuntimeError("git %r failed: %s" % (args, r.stderr[-200:]))
    return r.stdout.strip()


def run_cli(repo, *args):
    env = dict(os.environ)
    if "--mode" in args:
        _m = args[list(args).index("--mode") + 1]
        if _m == "pr":
            env["GITHUB_EVENT_NAME"] = "pull_request"
        elif _m == "push-main":
            env["GITHUB_EVENT_NAME"] = "push"
        elif _m == "release":
            env["GITHUB_EVENT_NAME"] = "release"
    r = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", "."] + list(args),
                       cwd=repo, env=env, capture_output=True, text=True, timeout=120)
    try:
        out = json.loads(r.stdout)
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        out = None
    return r.returncode, out, (r.stdout + r.stderr)[-300:]


def _check_meta_items(out, rec):
        # T5c2：23 meta 分类裁决（runner 11 / external 9 / na 3）——不再一律 not_executed/unverified
        non_checks = [x for x in (out or {}).get("items", []) if x["kind"] != "check"]
        by_cls = {"runner": [], "external": [], "na": []}
        for x in non_checks:
            by_cls[meta_mod.classify(x["id"], x["kind"])].append(x)
        rec("meta_classification_23",
            len(non_checks) == 23 and len(by_cls["runner"]) == 11 and len(by_cls["external"]) == 9 and len(by_cls["na"]) == 3,
            {k: len(v) for k, v in by_cls.items()})
        rec("meta_runner_policy_and_make_semantics",
            all(x["status"] in ("pass", "fail", "unverified") for x in by_cls["runner"])
            and sum(1 for x in by_cls["runner"] if x["id"].startswith("policy:") and x["status"] == "pass") == 9
            and all(x["status"] == "unverified" for x in by_cls["runner"] if x["id"].startswith("make:")),
            [(x["id"], x["status"]) for x in by_cls["runner"] if x["id"].startswith("make:")])
        rec("meta_external_unverified_without_results",
            all(x["status"] == "unverified" for x in by_cls["external"]), len(by_cls["external"]))
        rec("meta_na_excluded_from_allowed_and_counts",
            all(x["status"] == "na" for x in by_cls["na"]) and out["counts"].get("na") is None
            and out["not_executed"] == 0, out["counts"])


def _shadow_real_repo(rec):
    rc, out, raw = run_cli(REPO_ROOT, "--mode", "shadow", "--shadow")
    items = {x["id"]: x for x in (out or {}).get("items", [])}
    rec("shadow_not_pass", rc == 2 and out and out["shadow"] is True, (rc, raw[:100]))
    # T4d-fix4b：schema.single / schema.fields_consumed 降级 advisory（非阻断，status=advisory + advisory_status）
    rec("shadow_checks_executed", out is not None
        and items.get("check:policy.schema", {}).get("status") == "pass"
        and items.get("check:schema.single", {}).get("status") == "advisory"
        and items.get("check:registry.wiring", {}).get("status") == "pass", list(items)[:6])
    rec("fields_consumed_advisory_now_pass",   # T6a：真实消费全字段 → advisory_status=pass（非阻断 advisory 不变）
        items.get("check:schema.fields_consumed", {}).get("status") == "advisory"
        and items.get("check:schema.fields_consumed", {}).get("advisory_status") == "pass",
        items.get("check:schema.fields_consumed", {}).get("detail", "")[:80])
    _check_meta_items(out, rec)
    rec("shadow_digests_present", bool(out) and out["digests"]["manifest_sha256"] and out["digests"]["control_tree_digest"])


def _tamper_manifest(rec):
    td = copy_repo()
    try:
        tp = os.path.join(td, "gate-manifest.json")
        m = json.load(open(tp, encoding="utf-8"))
        m["items"][0]["expected"] = "tampered"
        json.dump(m, open(tp, "w", encoding="utf-8"))
        rc, out, raw = run_cli(td)
        rec("manifest_tamper_red", rc == 1 and out and any(x["id"] == "manifest" and x["status"] == "fail" for x in out["items"]),
            (rc, out["errors"][:1] if out else raw[:80]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _tamper_lock(rec):
    td = copy_repo()
    try:
        lp = os.path.join(td, "gate-manifest.lock.json")
        lk = json.load(open(lp, encoding="utf-8"))
        lk["manifest_sha256"] = "0" * 64
        json.dump(lk, open(lp, "w", encoding="utf-8"))
        rc, out, raw = run_cli(td)
        rec("lock_tamper_red", rc == 1 and out and out["rc"] == 1, (rc, (out or {}).get("errors", [])[:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _missing_runner(rec):
    td = copy_repo()
    try:
        os.remove(os.path.join(td, "tools", "gate", "checks", "schema_single.py"))
        rc, out, raw = run_cli(td)
        rec("missing_runner_red", rc != 0 and out and out["rc"] != 0, (rc, (out or {}).get("errors", [])[:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _empty_registry(rec):
    td = copy_repo()
    try:
        shutil.rmtree(os.path.join(td, "tools", "gate", "checks"))
        rc, out, raw = run_cli(td)
        rec("empty_registry_not_pass", rc != 0, (rc, raw[:120]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _checker_fail_propagates(rec):
    td = copy_repo()
    try:
        cp = os.path.join(td, "tools", "gate", "checks", "policy_schema.py")
        src = open(cp, encoding="utf-8").read()
        anchor = 'def run(repo_root="."):\n'
        src = src.replace(anchor, anchor + '    return {"id": "policy.schema", "status": "fail", "rc": 1, "detail": "injected-fail", "fields": []}\n', 1)
        open(cp, "w", encoding="utf-8").write(src)
        regen_with_waiver(td)
        rc, out, raw = run_cli(td)
        it = {x["id"]: x for x in (out or {}).get("items", [])}.get("check:policy.schema", {})
        rec("checker_fail_propagates", rc == 1 and it.get("status") == "fail", (rc, it.get("status")))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _init_git_fixture():
    td = copy_repo()
    git_ok(td, "init", "-q", "-b", "main")
    git_ok(td, "config", "user.name", "fixture")
    git_ok(td, "config", "user.email", "fixture@example.invalid")
    git_ok(td, "add", "-A")
    git_ok(td, "commit", "-q", "-m", "A0")
    a0 = git_ok(td, "rev-parse", "HEAD")
    git_ok(td, "checkout", "-q", "-b", "cand")
    with open(os.path.join(td, "notes.txt"), "w", encoding="utf-8") as f:
        f.write("harmless\n")
    git_ok(td, "add", "-A")
    git_ok(td, "commit", "-q", "-m", "B")
    b = git_ok(td, "rev-parse", "HEAD")
    return td, a0, b


def _context_local_and_pr(rec, td, a0, b):
    rc, out, raw = run_cli(td, "--mode", "local-audit", "--base", a0)
    ctx = (out or {}).get("context") or {}
    ci = {x["id"]: x for x in (out or {}).get("items", [])}.get("context", {})
    rec("local_audit_rc2_local_only", rc == 2 and ctx.get("local_only") is True
        and "local-only" in (ci.get("detail") or ""), (rc, ci.get("detail", "")[:80]))

    ev = td + ".ev_pr.json"
    with open(ev, "w", encoding="utf-8") as f:
        json.dump({"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": b}}}, f)
    rc, out, raw = run_cli(td, "--mode", "pr", "--event", ev, "--ci-trusted")
    ctx = (out or {}).get("context") or {}
    rec("pr_anchor_context_ok", rc == 2 and ctx.get("anchor_sha") == a0 and ctx.get("control_diff") is False
        and ctx.get("anchor_ok") is True, (rc, ctx))


def _context_control_change(rec, td, a0):
    git_ok(td, "checkout", "-q", "-b", "cand-control", a0)
    pj = os.path.join(td, "gate-policy.json")
    pol = PS.load_merged(td)   # T6b2c2：merged 读 + overlay-aware 写
    pol["identity"]["allowed_emails"].append("attacker@example.invalid")
    PS.write_policy(pj, pol)
    regen_with_waiver(td)
    git_ok(td, "add", "-A")
    git_ok(td, "commit", "-q", "-m", "C: control change")
    c = git_ok(td, "rev-parse", "HEAD")
    ev = td + ".ev_pr.json"
    with open(ev, "w", encoding="utf-8") as f:
        json.dump({"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": c}}}, f)
    rc, out, raw = run_cli(td, "--mode", "pr", "--event", ev, "--ci-trusted")
    ctx = (out or {}).get("context") or {}
    ci = {x["id"]: x for x in (out or {}).get("items", [])}.get("context", {})
    rec("pr_control_diff_unverified", rc == 2 and ctx.get("control_diff") is True
        and ci.get("status") == "unverified" and "control-plane-change" in (ci.get("detail") or ""),
        (rc, ctx.get("control_diff"), ci.get("detail", "")[:60]))


def _context_modes(rec):
    td, a0, b = _init_git_fixture()
    try:
        _context_local_and_pr(rec, td, a0, b)
        _context_control_change(rec, td, a0)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T4B2 需要 gate-manifest.json 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _shadow_real_repo(rec)
    _tamper_manifest(rec)
    _tamper_lock(rec)
    _missing_runner(rec)
    _empty_registry(rec)
    _checker_fail_propagates(rec)
    _context_modes(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-38s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B2_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())