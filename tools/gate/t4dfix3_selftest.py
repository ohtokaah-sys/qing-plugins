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


def _run_pr(reviews, token):
    """按 gate.yml 事件 payload 形状构造 event，跑 runner `--mode pr`（in-process，注入 transport）。"""
    base = _git("rev-parse", "HEAD~1")
    head = _git("rev-parse", "HEAD")
    ev = {"pull_request": {"number": 42, "user": {"login": "stranger"},
                           "base": {"sha": base}, "head": {"sha": head}}}
    orig = approval_mod.urllib.request.urlopen

    def fake_urlopen(req, timeout=None):  # noqa: ARG001  # reason: 注入 fake transport
        return _Resp(reviews)

    approval_mod.urllib.request.urlopen = fake_urlopen
    old_tok = os.environ.get("GATE_GH_TOKEN")
    try:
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


def main():
    cases = []
    head = _git("rev-parse", "HEAD")
    owner = _owner()
    _case_approved(cases, owner, head)
    _case_rejected(cases, owner, head)
    _case_no_token(cases)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-44s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX3_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
