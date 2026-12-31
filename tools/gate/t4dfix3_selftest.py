"""t4dfix3_selftest.py — T4d-fix3：MU-13 E2E（workflow 形状事件 + platform-review 注入 → runner 批准/拒绝）。"""
import json
import os
import subprocess
import sys

from . import approval as approval_mod
from . import run as run_mod

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _git(*a):
    r = subprocess.run(["git", "-C", REPO_ROOT] + list(a), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-200:]))
    return r.stdout.strip()


class _Resp:
    def __init__(self, payload, status=200):
        self._body = json.dumps(payload).encode()
        self.status = status
        self.headers = {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _pick_base():
    """T12-3 C：不假设 HEAD~1 恰为 control-plane 提交；回看最近 8 个祖先，选首个「含 control 文件且无 mixed」的 base。

    纯 docs/纯 manifest 提交也可作为 base：docs 为 neutral、manifest 属 control-plane；
    纯 product 提交无 control 文件→继续回看（diff 到 HEAD 会带入之前的 control 变更）。
    """
    from . import context as ctx
    head = _git("rev-parse", "HEAD")
    for k in range(1, 9):
        try:
            b = _git("rev-parse", "HEAD~%d" % k)
        except RuntimeError:
            break
        files = [x for x in _git("diff", "--name-only", b, head).splitlines() if x]
        ctrl = [f for f in files if ctx.is_control_path(f)]
        ctrl_eff = [f for f in ctrl if f not in ("gate-manifest.json", "gate-manifest.lock.json")]
        mixed = [f for f in files if not ctx.is_control_path(f) and not approval_mod.is_neutral_doc(f) ]
        if ctrl_eff and not mixed:
            return b
    return _git("rev-parse", "HEAD~1")


def _run_pr(reviews, token):
    """按 gate.yml 事件 payload 形状构造 event，跑 runner `--mode pr`（in-process，注入 transport）。"""
    base = _pick_base()
    head = _git("rev-parse", "HEAD")
    ev = {"pull_request": {"number": 42, "user": {"login": "stranger"},
                           "base": {"sha": base, "ref": "refs/heads/main"}, "head": {"sha": head}}}
    orig = approval_mod.urllib.request.urlopen

    def fake_urlopen(req, timeout=None):  # noqa: ARG001  # reason: 注入 fake transport
        return _Resp(reviews)

    approval_mod.urllib.request.urlopen = fake_urlopen
    old_tok = os.environ.get("GATE_GH_TOKEN")
    old_ev = os.environ.get("GITHUB_EVENT_NAME")
    try:
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        if token is None:
            os.environ.pop("GATE_GH_TOKEN", None)
        else:
            os.environ["GATE_GH_TOKEN"] = token
        res = run_mod.execute(repo_root=REPO_ROOT, profile="gate-policy.json", mode="pr",
                              event=ev, ci_trusted=True, head=head, shadow=False)
    finally:
        approval_mod.urllib.request.urlopen = orig
        if old_tok is None:
            os.environ.pop("GATE_GH_TOKEN", None)
        else:
            os.environ["GATE_GH_TOKEN"] = old_tok
        if old_ev is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = old_ev
    return res, base, head


def _owner():
    with open(os.path.join(REPO_ROOT, "gate-policy.json"), encoding="utf-8") as f:
        pol = json.load(f)
    return ((pol.get("governance") or {}).get("owners") or [])[0]


def _ctx_detail(res):
    for it in (res.get("items") or []):
        if it.get("id") == "context":
            return it.get("detail") or ""
    return ""


def _approved_reason(owner, head):
    return "approved by owner %s at head %s" % (owner, head[:12])


def _case_approved(cases, owner, head):
    res, base, _h = _run_pr([{"state": "APPROVED", "user": {"login": owner}, "commit_id": head}], token="t0k")
    a = res.get("approval") or {}
    ok = (a.get("status") == "approved" and a.get("source") == "platform-review"
          and not a.get("not_independent")
          and _approved_reason(owner, head) in " ".join(a.get("reasons", [])))
    cases.append(("mu13_e2e_platform_review_approved", ok, str(a)[:220]))
    detail = _ctx_detail(res)
    cases.append(("mu13_e2e_approval_in_result_context",
                  "control-plane-change approved:platform-review" in detail, detail[-160:]))
    cases.append(("mu13_e2e_no_fake_pass_when_unverified", res.get("rc") == 2, res.get("rc")))
    cases.append(("mu13_e2e_event_shape_sha",
                  bool(base) and base != head and _approved_reason(owner, head) in " ".join(a.get("reasons", [])),
                  (base[:8], head[:8], owner)))


def _case_rejected(cases, owner, head):
    revs = [{"state": "APPROVED", "user": {"login": owner}, "commit_id": head},
            {"state": "CHANGES_REQUESTED", "user": {"login": owner}, "commit_id": head}]
    res, _b, _h = _run_pr(revs, token="t0k")
    a = res.get("approval") or {}
    ok = a.get("status") == "unverified" and "no-owner-approval-at-head" in a.get("reasons", [])
    cases.append(("mu13_e2e_changes_requested_rejected", ok, a.get("reasons", [])[:1]))


def _case_no_token(cases):
    res, _b, _h = _run_pr([], token=None)
    a = res.get("approval") or {}
    ok = a.get("status") == "unverified" and "no-api-token (fail-closed)" in a.get("reasons", [])
    cases.append(("mu13_e2e_no_token_fail_closed", ok, a.get("reasons", [])[:1]))


def _case_docs_neutral(cases):
    """T12-3 C 夹具：control+docs 不判 mixed；control+product 仍 mixed（temp 仓，不依赖真实 HEAD~1..HEAD）。"""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="t4dfix3-docs-")
    try:
        def g(*a):
            return subprocess.run(["git", "-C", tmp] + list(a), capture_output=True, text=True, check=True).stdout.strip()
        g("init", "-q", "-b", "main")
        for rel, c in (("tools/gate/context.py", "x=1\n"), ("docs/ADOPTION_GUIDE.md", "old\n"), ("README.en.md", "old\n"),
                       ("KNOWN_LIMITS.en.md", "old\n"), ("KNOWN_LIMITS.md", "old\n"),
                       ("packages/x.py", "p=1\n")):
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(c)
        g("add", "-A"); g("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base")
        base = g("rev-parse", "HEAD")

        def commit(files, msg):
            for rel, c in files:
                p = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                open(p, "w", encoding="utf-8").write(c)
            g("add", "-A"); g("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", msg)
            return g("rev-parse", "HEAD")

        ev = {"pull_request": {"user": {"login": "stranger"}, "base": {"sha": base, "ref": "refs/heads/main"}}}
        raw = json.loads(open(os.path.join(REPO_ROOT, "gate-policy.json"), encoding="utf-8").read())
        h_docs = commit((("tools/gate/context.py", "x=2\n"), ("docs/ADOPTION_GUIDE.md", "new\n"),
                         ("README.en.md", "new\n"), ("KNOWN_LIMITS.en.md", "new\n"),
                         ("KNOWN_LIMITS.md", "new\n")), "control+docs")
        r1 = approval_mod.decide_control_change(tmp, base, h_docs, ev, raw, token=None)
        ok1 = (not r1.get("mixed_change")) and not any("control-plane-mixed-change" in x for x in r1.get("reasons", []))
        cases.append(("t9b_control_plus_docs_not_mixed", ok1, (r1.get("mixed_change"), r1.get("reasons", [])[:1])))
        neutral_ok = (approval_mod.is_neutral_doc("KNOWN_LIMITS.md")
                      and approval_mod.is_neutral_doc("KNOWN_LIMITS.en.md")
                      and not approval_mod.is_neutral_doc("packages/x.py")
                      and not approval_mod.is_neutral_doc("tools/gate/context.py")
                      and not approval_mod.is_neutral_doc("NOTES.md"))
        cases.append(("b7fix_known_limits_neutral_whitelist", neutral_ok, "explicit enum, no tools/policy/unknown md"))
        h_prod = commit((("tools/gate/context.py", "x=3\n"), ("packages/x.py", "p=2\n")), "control+product")
        r2 = approval_mod.decide_control_change(tmp, base, h_prod, ev, raw, token=None)
        ok2 = bool(r2.get("mixed_change")) and any("control-plane-mixed-change" in x for x in r2.get("reasons", []))
        cases.append(("control_plus_product_still_mixed", ok2, (r2.get("mixed_change"), r2.get("reasons", [])[:1])))
        h_unk = commit((("tools/gate/context.py", "x=4\n"), ("NOTES.md", "new\n")), "control+unknown-md")
        r3 = approval_mod.decide_control_change(tmp, base, h_unk, ev, raw, token=None)
        ok3 = bool(r3.get("mixed_change")) and any("control-plane-mixed-change: NOTES.md" in x
                                                   for x in r3.get("reasons", []))
        cases.append(("control_plus_unknown_root_md_still_mixed", ok3,
                      (r3.get("mixed_change"), r3.get("reasons", [])[:1])))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require_git_head_prev(why="T4DFIX3 需要 git 历史 HEAD~1")
    cases = []
    head = _git("rev-parse", "HEAD")
    owner = _owner()
    _case_approved(cases, owner, head)
    _case_rejected(cases, owner, head)
    _case_no_token(cases)
    _case_docs_neutral(cases)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-44s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX3_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
