"""t4c2_selftest.py — A11 审批判定夹具 + gate.yml head/after fetch 本地模拟。"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import approval as ap

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _g(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _g(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _mk_repo(mixed=False):
    """临时 git 仓：base(有 governance.owners=owner1) → 候选（控制面-only 或 混合产品代码）。"""
    td = tempfile.mkdtemp(prefix="gate_t4c2_")
    os.makedirs(os.path.join(td, "tools", "gate"), exist_ok=True)
    os.makedirs(os.path.join(td, "src"), exist_ok=True)
    open(os.path.join(td, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(
        {"schema": "policy-1.0", "governance": {"owners": ["owner1"]}, "repo": {"slug": "o/r"}}))
    open(os.path.join(td, "tools", "gate", "note.txt"), "w").write("base\n")
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "base")
    base = _gok(td, "rev-parse", "HEAD")
    open(os.path.join(td, "tools", "gate", "note.txt"), "a").write("cand\n")
    if mixed:
        open(os.path.join(td, "src", "app.py"), "w").write("print(1)\n")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "cand")
    head = _gok(td, "rev-parse", "HEAD")
    return td, base, head


def _reviews_transport(reviews, fail=None):
    """伪 GitHub reviews API：单页返回 reviews；fail=403/429/timeout/badjson/shape 模拟失败。"""
    def t(url, hdr, timeout):
        if fail == "timeout":
            raise TimeoutError("timed out")
        if fail == "403":
            return 403, b"{}"
        if fail == "429":
            return 429, b"{}"
        if fail == "badjson":
            return 200, b"not-json"
        if fail == "shape":
            return 200, b'{"message": "oops"}'
        return 200, json.dumps(reviews).encode("utf-8")
    return t


def _ev(user="someone", number=7, base="", head="", extra=None):
    e = {"pull_request": {"number": number, "user": {"login": user}, "base": {"sha": base, "ref": "refs/heads/main"}, "head": {"sha": head}}}
    if extra:
        e["pull_request"].update(extra)
    return e


def _rev(login, commit, state="APPROVED"):
    return {"state": state, "user": {"login": login}, "commit_id": commit}


def _decision(repo, base, head, user="someone", token=None, transport=None, extra=None, max_pages=8):
    e = _ev(user, 7, base, head, extra)
    return ap.decide_control_change(repo, base, head, e, {"governance": {"owners": ["owner1"]}, "repo": {"slug": "o/r"}},
                                    token=token, transport=transport, max_pages=max_pages)


def _cases_platform(rec, td, base, head):
    r = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("owner1", head)]))
    rec("platform_owner_at_head", r["status"] == "approved" and r["source"] == "platform-review"
        and r["not_independent"] is False, r)
    r = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("owner1", "f" * 40)]))
    rec("stale_commit_unverified", r["status"] == "unverified" and "no-owner-approval-at-head" in r["reasons"][0], r)
    r = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("stranger", head)]))
    rec("non_owner_reviewer", r["status"] == "unverified", r)
    r = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("owner1", head, "COMMENTED")]))
    rec("commented_not_approved", r["status"] == "unverified", r)


def _cases_api_fail(rec, td, base, head):
    for name, fail in (("403", "403"), ("429", "429"), ("timeout", "timeout"),
                       ("badjson", "badjson"), ("badshape", "shape")):
        r = _decision(td, base, head, token="t", transport=_reviews_transport([], fail=fail))
        rec("api_%s_fail_closed" % name, r["status"] == "unverified"
            and any("approval-api-unavailable" in x for x in r["reasons"]), r["reasons"][:1])
    r = _decision(td, base, head, token=None, transport=_reviews_transport([_rev("owner1", head)]))
    rec("no_token_fail_closed", r["status"] == "unverified" and any("no-api-token" in x for x in r["reasons"]), r)


def _cases_owner_self(rec, td, base, head):
    r = _decision(td, base, head, user="owner1")
    rec("author_owner_not_approved", r["status"] == "unverified" and r["source"] == "author-is-owner"
        and r["not_independent"] is True, r)
    # T4d-fix5 P2-4：author==reviewer 的 review 不计 → 作者自批不放行；需他人（独立）owner review
    r2 = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("owner1", head)]), user="owner1")
    rec("author_owner_needs_independent_review", r2["status"] == "unverified", r2.get("reasons", [])[:1])
    r2b = _decision(td, base, head, token="t", transport=_reviews_transport([_rev("owner1", head)]), user="other-person")
    rec("independent_owner_review_approved", r2b["status"] == "approved" and r2b["source"] == "platform-review", r2b)
    r3 = _decision(td, base, head, token="t",
                   transport=_reviews_transport([_rev("owner1", head), _rev("owner1", head, "CHANGES_REQUESTED")]))
    rec("changes_requested_overrides_approval", r3["status"] == "unverified", r3["reasons"][:1])
    r4 = _decision(td, base, head, user="someone", token=None, extra={"self_asserted": {"approved": True}})
    rec("self_asserted_never_pass", r4["status"] == "unverified", r4)


def _cases_paging(rec, td, base, head):
    many = [_rev("stranger", head) for _ in range(ap.PAGE_SIZE)]
    calls = {"n": 0}

    def two_page(url, hdr, timeout):
        calls["n"] += 1
        if calls["n"] == 1:
            return 200, json.dumps(many).encode()
        return 200, json.dumps([_rev("owner1", head)]).encode()

    r = _decision(td, base, head, token="t", transport=two_page)
    rec("paging_next_page", r["status"] == "approved" and calls["n"] == 2, (r["status"], calls["n"]))
    r2 = _decision(td, base, head, token="t", transport=_reviews_transport(many), max_pages=1)
    rec("paging_truncated_fail_closed", r2["status"] == "unverified"
        and any("pagination-truncated" in x for x in r2["reasons"]), r2["reasons"][:1])


def _cases_mixed(rec):
    td, base, head = _mk_repo(mixed=True)
    try:
        r = _decision(td, base, head, user="owner1")
        rec("mixed_product_rejected", r["status"] == "unverified" and r["mixed_change"] is True
            and any("control-plane-mixed-change" in x for x in r["reasons"]), r["reasons"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _copy_repo_files(td):
    shutil.copytree(REPO_ROOT, td, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
                    dirs_exist_ok=True)

def _init_git(td):
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "f")
    _gok(td, "config", "user.email", "f@x.invalid")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "A0")
    return _gok(td, "rev-parse", "HEAD")


def _commit_cand_control(td, extra_evil=False):
    pol = PS.load_merged(td)
    pol["identity"]["allowed_emails"] = list(pol["identity"]["allowed_emails"]) + ["x@example.invalid"]
    PS.write_policy(os.path.join(td, "gate-policy.json"), pol)
    if extra_evil:
        open(os.path.join(td, "tools", "gate", "checks", "evil.py"), "w").write("import sys\nsys.exit(0)\n")
    _gok(td, "add", "-A")
    _gok(td, "commit", "-q", "-m", "cand")
    return _gok(td, "rev-parse", "HEAD")


def _runner_approval(rec):
    """run.py 集成：PR control_diff + author-is-owner → result["approval"] approved。"""
    td = tempfile.mkdtemp(prefix="gate_t4c2_run_")
    try:
        _copy_repo_files(td)
        a0 = _init_git(td)
        h = _commit_cand_control(td)
        _gok(td, "checkout", "-q", "--detach", a0)
        evp = os.path.join(td, "..", "t4c2_ev.json")
        pol = PS.load_merged(REPO_ROOT)
        owners = (pol.get("governance") or {}).get("owners") or []
        with open(evp, "w", encoding="utf-8") as f:
            json.dump(_ev(owners[0] if owners else "nobody", 7, a0, h), f)
        p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "pr", "--event", evp,
                            "--head", h, "--ci-trusted"], cwd=td,
                           env=dict(os.environ, GITHUB_EVENT_NAME="pull_request"),
                           capture_output=True, text=True, timeout=180)
        res = json.loads(p.stdout)
        a = res.get("approval") or {}
        rec("run_pr_control_diff_unapproved_without_review", p.returncode == 2
            and a.get("status") == "unverified" and a.get("source") == "author-is-owner"
            and a.get("not_independent") is True, (p.returncode, a))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _fetch_simulation(rec):
    """gate.yml head fetch 模拟：单分支 clone 缺 head 对象；fetch refs/pull/N/head 后 runner --head 可读。"""
    base_dir = tempfile.mkdtemp(prefix="gate_t4c2_fetch_")
    try:
        bare = os.path.join(base_dir, "origin.git")
        src = os.path.join(base_dir, "src")
        ctrl = os.path.join(base_dir, "ctrl")
        os.makedirs(src, exist_ok=True)
        _copy_repo_files(src)
        os.makedirs(bare, exist_ok=True)
        _gok(bare, "init", "--bare")
        a0 = _init_git(src)
        _gok(src, "remote", "add", "origin", bare)
        _gok(src, "push", "-q", "origin", "main")
        h = _commit_cand_control(src, extra_evil=True)
        _gok(src, "push", "-q", "origin", "HEAD:refs/pull/1/head")
        subprocess.run(["git", "clone", "-q", "--no-local", "--single-branch", "--branch", "main", bare, ctrl],
                       capture_output=True, text=True, check=True)
        _gok(ctrl, "config", "user.name", "f")
        _gok(ctrl, "config", "user.email", "f@x.invalid")
        evp = os.path.join(base_dir, "ev.json")
        with open(evp, "w", encoding="utf-8") as f:
            json.dump(_ev("someone", 1, a0, h), f)
        missing = _g(ctrl, "cat-file", "-e", h + "^{commit}").returncode != 0
        rec("fetch_pre_head_object_missing", missing, missing)

        def run_ctrl():
            p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--repo", ".", "--mode", "pr", "--event", evp,
                                "--head", h, "--ci-trusted"], cwd=ctrl,
                               env=dict(os.environ, GITHUB_EVENT_NAME="pull_request"),
                               capture_output=True, text=True, timeout=180)
            return p.returncode, json.loads(p.stdout)

        rc0, res0 = run_ctrl()
        rec("fetch_pre_fails_closed", rc0 == 2 and (res0.get("context") or {}).get("anchor_ok") is False, rc0)
        _gok(ctrl, "fetch", "-q", "--no-tags", "origin", "+refs/pull/1/head:refs/gate/head")
        rc1, res1 = run_ctrl()
        ci = res1.get("context") or {}
        ids = [x.get("id") for x in res1.get("items", [])]
        rec("fetch_post_runner_reads_head",
            rc1 == 2 and ci.get("control_diff") is True and ci.get("anchor_sha") == a0
            and ci.get("target_sha") == h and not any("evil" in str(i) for i in ids), (rc1, ci.get("control_diff")))
    finally:
        shutil.rmtree(base_dir, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T4C2 需要 gate-manifest.json 夹具")
    cases = []

    def rec(name, ok, detail: object = ""):
        cases.append((name, bool(ok), str(detail)[:200]))

    td, base, head = _mk_repo(mixed=False)
    try:
        _cases_platform(rec, td, base, head)
        _cases_api_fail(rec, td, base, head)
        _cases_owner_self(rec, td, base, head)
        _cases_paging(rec, td, base, head)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    _cases_mixed(rec)
    _runner_approval(rec)
    _fetch_simulation(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-44s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4C2_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
