"""t4c1_selftest.py — A1 workflow 控制面闭合夹具（静态 workflow 审计 + 本地 PR/push 模拟）。

静态：audit_workflow(text) 必须发现「head 进 checkout / 有 secrets / 写权限 / 缺 fetch-depth 0 / 无 python -I」。
动态：临时 git 仓，BASE 检出 + --head 候选（候选对象在对象库、不检出）：
  - 候选改 gate-policy.json → control_diff=true、anchor=base、rc=2
  - 候选只加普通文件 → control_diff=false、anchor=base
  - 候选塞 tools/gate/checks/evil.py（import 即 sys.exit(0)）→ 不执行、不出现在 items、rc=2
  - push-main：before=base after=head(ref refs/heads/main) → anchor=base、control_diff=false
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
WF = os.path.join(REPO_ROOT, ".github", "workflows", "gate.yml")


def _wf_perm_issues(text):
    bad = []
    if not re.search(r"^permissions:\s*\n\s+contents:\s*read\s*\n\s+pull-requests:\s*read\s*$", text, re.M):
        bad.append("permissions must be exactly contents: read + pull-requests: read")
    if "GATE_GH_TOKEN" not in text or "pull_request.number" not in text or "user.login" not in text:
        bad.append("approval reachability missing (GATE_GH_TOKEN / PR number / user.login)")
    if re.search(r"^\s+[\w-]+:\s*write\b", text, re.M):
        bad.append("write permission present")
    if re.search(r"secrets\.(?!GATE_NAME_ALIAS_KEY\b)", text):
        bad.append("secrets referenced")
    return bad


def _wf_run_issues(text):
    bad = []
    if "pull_request_target:" not in text:
        bad.append("missing pull_request_target trigger")
    if "fetch-depth: 0" not in text:
        bad.append("fetch-depth: 0 missing")
    if "python3 -I" not in text:
        bad.append("python3 -I isolation missing")
    if "--head" not in text or "--event" not in text or "--ci-trusted" not in text:
        bad.append("runner invocation incomplete (--head/--event/--ci-trusted)")
    if "git fetch" not in text or "refs/pull/" not in text or "github.event.after" not in text:
        bad.append("head/after object fetch step missing (git fetch refs/pull/... / event.after)")
    if re.search(r"git\s+checkout[^\n]*(head|HEAD|PR_HEAD|PUSH_AFTER|refs/pull/)", text):
        bad.append("git checkout of candidate head present")
    return bad


def _checkout_block(text):
    """取 actions/checkout 步骤的 with: 块文本（到缩进回到步骤级为止）；找不到返回 None。"""
    m = re.search(r"uses:\s*actions/checkout@[^\n]*\n(\s*)with:\s*\n", text)
    if not m:
        return None
    ind = len(m.group(1))
    blk = ""
    for line in text[m.end():].splitlines():
        if line.strip() and (len(line) - len(line.lstrip())) <= ind:
            break
        blk += line + "\n"
    return blk


def audit_workflow(text):
    """返回违规列表（空 = OK）。只做结构/关键字符串检查（stdlib，不引 PyYAML）。"""
    bad = _wf_perm_issues(text) + _wf_run_issues(text)
    blk = _checkout_block(text)
    if blk is None:
        bad.append("checkout step with: block not found")
        return bad
    if "pull_request.head" in blk or "github.head_ref" in blk or "refs/pull/" in blk:
        bad.append("checkout must not reference PR head")
    # T12-11/T12-12：PR checkout 必须 base.sha；push 用 event.after（主分支 post-merge 自检）；
    # 明确禁止 event.before（首推升级时 before 是旧 commit，缺新工具导致 bootstrap 失败）。
    if "pull_request.base.sha" not in blk:
        bad.append("checkout ref missing PR base.sha")
    if "event.after" not in blk:
        bad.append("push checkout ref must be event.after")
    if "event.before" in blk:
        bad.append("checkout ref must not use event.before")
    return bad


def _git_ok(repo, *a):
    r = subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _mk_repo():
    td = tempfile.mkdtemp(prefix="gate_t4c1_")
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
                    dirs_exist_ok=True)
    _git_ok(td, "init", "-q", "-b", "main")
    _git_ok(td, "config", "user.name", "fixture")
    _git_ok(td, "config", "user.email", "fixture@example.invalid")
    _git_ok(td, "add", "-A")
    _git_ok(td, "commit", "-q", "-m", "A0 base")
    return td, _git_ok(td, "rev-parse", "HEAD")


def _run_pr(td, base, head, ev):
    evp = os.path.join(td, "..", "t4c1_event.json")
    with open(evp, "w", encoding="utf-8") as f:
        json.dump(ev, f)
    p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "pr",
                        "--event", evp, "--head", head, "--ci-trusted"],
                       cwd=td, env=dict(os.environ, GITHUB_EVENT_NAME="pull_request"),
                       capture_output=True, text=True, timeout=180)
    return p.returncode, json.loads(p.stdout)


def _commit_candidate(td, mutate):
    mutate(td)
    _git_ok(td, "add", "-A")
    _git_ok(td, "commit", "-q", "-m", "cand")
    return _git_ok(td, "rev-parse", "HEAD")


def _base_checkout(td, sha):
    """模拟 A1：控制面 job 检出 base（候选留在对象库）。"""
    _git_ok(td, "checkout", "-q", "--detach", sha)


def _static_cases(rec):
    wf_text = open(WF, encoding="utf-8").read()
    bad = audit_workflow(wf_text)
    rec("workflow_static_audit_ok", not bad, bad)
    negs = {
        "checkout_head": wf_text.replace("github.event.pull_request.base.sha || github.event.after", "github.event.pull_request.head.sha"),
        "checkout_before": wf_text.replace("github.event.after", "github.event.before"),
        "write_perm": wf_text.replace("contents: read", "contents: write"),
        "secrets": wf_text.replace("name: gate-shadow", "name: gate-shadow\n# ${{ secrets.TOKEN }}"),
        "shallow": wf_text.replace("fetch-depth: 0", "fetch-depth: 1"),
        "no_isolated_py": wf_text.replace("python3 -I", "python3"),
        "no_head_fetch": wf_text.replace("git fetch --no-tags origin \"+refs/pull/${PR_NUMBER}/head:refs/gate/head\"", "true"),
    }
    for k, mutated in negs.items():
        rec("workflow_mutation_%s_red" % k, bool(audit_workflow(mutated)), audit_workflow(mutated)[:2])


def _mut_policy(t):
    p = os.path.join(t, "gate-policy.json")
    from tools.gate import policy_store as PS
    pol = PS.load_merged(t)
    pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["attacker@example.invalid"]
    PS.write_policy(p, pol)


def _mut_evil(t):
    p = os.path.join(t, "tools", "gate", "checks", "evil.py")
    open(p, "w", encoding="utf-8").write("import sys\nsys.exit(0)\n")


def _mut_docs(name):
    def f(t):
        os.makedirs(os.path.join(t, "docs"), exist_ok=True)
        open(os.path.join(t, "docs", name), "w").write("hi\n")
    return f


def _pr_control_cases(rec):
    td, a0 = _mk_repo()
    try:
        h1 = _commit_candidate(td, _mut_policy)
        _base_checkout(td, a0)
        rc, res = _run_pr(td, a0, h1, {"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h1}}})
        ci = res.get("context") or {}
        rec("pr_control_diff_from_base_control",
            rc == 2 and ci.get("control_diff") is True and ci.get("anchor_sha") == a0 and ci.get("target_sha") == h1,
            (rc, ci.get("control_diff"), (ci.get("anchor_sha") or "")[:8], (ci.get("target_sha") or "")[:8]))
        h2 = _commit_candidate(td, _mut_evil)
        _base_checkout(td, a0)
        rc2, res2 = _run_pr(td, a0, h2, {"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h2}}})
        ids = [x.get("id") for x in res2.get("items", [])]
        rec("pr_candidate_evil_check_not_executed",
            rc2 == 2 and (res2.get("context") or {}).get("control_diff") is True
            and not any("evil" in str(i) for i in ids) and not res2.get("errors"),
            (rc2, [i for i in ids if "evil" in str(i)]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _pr_data_case(rec):
    td, a0 = _mk_repo()
    try:
        h1 = _commit_candidate(td, _mut_docs("notes.md"))
        _base_checkout(td, a0)
        rc, res = _run_pr(td, a0, h1, {"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h1}}})
        ci = res.get("context") or {}
        rec("pr_data_only_control_diff_false",
            ci.get("control_diff") is False and ci.get("anchor_sha") == a0 and ci.get("anchor_ok") is True,
            (rc, ci.get("control_diff"), ci.get("anchor_ok")))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _push_case(rec):
    td, a0 = _mk_repo()
    try:
        h1 = _commit_candidate(td, _mut_docs("notes2.md"))
        _base_checkout(td, a0)
        evp = os.path.join(td, "..", "t4c1_push_event.json")
        with open(evp, "w", encoding="utf-8") as f:
            json.dump({"before": a0, "after": h1, "ref": "refs/heads/main"}, f)
        p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "push-main",
                            "--event", evp, "--head", h1, "--ci-trusted"],
                           cwd=td, env=dict(os.environ, GITHUB_EVENT_NAME="push"),
                           capture_output=True, text=True, timeout=180)
        res = json.loads(p.stdout)
        ci = res.get("context") or {}
        rec("push_mode_anchor_from_before",
            ci.get("anchor_sha") == a0 and ci.get("control_diff") is False and ci.get("anchor_ok") is True,
            (p.returncode, ci.get("anchor_sha", "")[:8], ci.get("control_diff")))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/gate.yml"], "T4C1 需要 .github/workflows/gate.yml 夹具")
    cases = []

    def rec(name, ok, detail: object = ""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _static_cases(rec)
    _pr_control_cases(rec)
    _pr_data_case(rec)
    _push_case(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4C1_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
