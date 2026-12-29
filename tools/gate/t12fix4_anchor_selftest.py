#!/usr/bin/env python3
"""t12fix4_anchor_selftest.py — T12-4 夹具：锚不变量矩阵/唯一可信锚来源/下层自锚拒绝。"""
import os
import subprocess
import sys
import tempfile

from . import anchor as A


def _g(d, *a):
    return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True, check=True).stdout.strip()


def _repo(files):
    d = tempfile.mkdtemp(prefix="t12fix4-")
    _g(d, "init", "-q", "-b", "main")
    for rel, c in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p) or d, exist_ok=True)
        open(p, "w", encoding="utf-8").write(c)
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "c0")
    return d


def _commit(d, name, content):
    p = os.path.join(d, name)
    os.makedirs(os.path.dirname(p) or d, exist_ok=True)
    open(p, "w", encoding="utf-8").write(content)
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", name)
    return _g(d, "rev-parse", "HEAD")


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:160]))

    # A：矩阵声明完整性 + 未知 mode/未知不变量 fail-closed
    rec("matrix_all_modes_declared",
        set(A.MODE_INVARIANTS) >= {"pr", "push-main", "release", "local-audit"}
        and all(v and set(v) <= set(A.INVARIANTS) for v in A.MODE_INVARIANTS.values()))
    d = _repo({"a.txt": "0\n"})
    a0 = _g(d, "rev-parse", "HEAD")
    a1 = _commit(d, "a.txt", "1\n")
    a2 = _commit(d, "b.txt", "2\n")
    r = A.resolve_anchor(d, mode="weird", event={}, head=a2)
    rec("unknown_mode_failclosed", r.rc == 2 and r.reason == "ANCHOR_UNKNOWN_MODE", r.reason)

    # PR 全不变量
    ok_ev = {"pull_request": {"base": {"sha": a1, "ref": "refs/heads/main"}, "head": {"sha": a2}}}
    r = A.resolve_anchor(d, mode="pr", event=ok_ev, head=a2, ci_trusted=True)
    rec("pr_valid_rc0", r.rc == 0 and r.sha == a1, (r.rc, r.reason))
    ev_self = {"pull_request": {"base": {"sha": a2, "ref": "refs/heads/main"}, "head": {"sha": a2}}}
    r = A.resolve_anchor(d, mode="pr", event=ev_self, head=a2, ci_trusted=True)
    rec("pr_self_rejected", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    ev_noref = {"pull_request": {"base": {"sha": a1, "ref": "refs/heads/feature-x"}, "head": {"sha": a2}}}
    r = A.resolve_anchor(d, mode="pr", event=ev_noref, head=a2, ci_trusted=True)
    rec("pr_nonprotected_ref_rejected", r.rc == 2 and r.reason == "ANCHOR_REF_NOT_PROTECTED", r.reason)
    ev_bind = {"pull_request": {"base": {"sha": a1, "ref": "main"}, "head": {"sha": a1}}}
    r = A.resolve_anchor(d, mode="pr", event=ev_bind, head=a2, ci_trusted=True)
    rec("pr_head_binding_mismatch_rejected", r.rc == 2 and r.reason == "ANCHOR_HEAD_MISMATCH", r.reason)
    r = A.resolve_anchor(d, mode="pr", event=ok_ev, head=a2, ci_trusted=False)
    rec("pr_untrusted_event_rejected", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", r.reason)
    # 非祖先（base 是另一条分支上的提交：用 a0 的父不可得 → 造 orphan commit）
    _g(d, "checkout", "-q", "--orphan", "side")
    _g(d, "rm", "-rf", ".")
    open(os.path.join(d, "s.txt"), "w").write("s\n")
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "side")
    side = _g(d, "rev-parse", "HEAD")
    _g(d, "checkout", "-q", "main")
    ev_side = {"pull_request": {"base": {"sha": side, "ref": "main"}, "head": {"sha": a2}}}
    r = A.resolve_anchor(d, mode="pr", event=ev_side, head=a2, ci_trusted=True)
    rec("pr_non_ancestor_rejected", r.rc == 2 and r.reason == "ANCHOR_NOT_ANCESTOR", r.reason)

    # push-main
    ev_push = {"before": a1, "after": a2, "ref": "refs/heads/main"}
    r = A.resolve_anchor(d, mode="push-main", event=ev_push, head=a2, ci_trusted=True)
    rec("push_valid_rc0", r.rc == 0 and r.sha == a1, (r.rc, r.reason))
    r = A.resolve_anchor(d, mode="push-main", event={"before": a2, "after": a2, "ref": "refs/heads/main"},
                         head=a2, ci_trusted=True)
    rec("push_before_eq_after_self", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    r = A.resolve_anchor(d, mode="push-main", event={"before": "0" * 40, "after": a2, "ref": "refs/heads/main"},
                         head=a2, ci_trusted=True)
    rec("push_zero_before_rejected", r.rc == 2 and r.reason == "ANCHOR_ZERO", r.reason)
    r = A.resolve_anchor(d, mode="push-main", event={"before": a1, "after": a2, "ref": "refs/heads/feature"},
                         head=a2, ci_trusted=True)
    rec("push_nonprotected_ref_rejected", r.rc == 2 and r.reason == "ANCHOR_REF_NOT_PROTECTED", r.reason)
    r = A.resolve_anchor(d, mode="push-main", event=ev_push, head=a2, ci_trusted=False)
    rec("push_untrusted_event_rejected", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", r.reason)

    # release：未签名 tag 一律拒
    _g(d, "tag", "gate-0.0.1", a1)
    r = A.resolve_anchor(d, mode="release", event={"release": {"tag_name": "gate-0.0.1"}}, head=a2,
                         ci_trusted=True, policy_raw={"anchor": {"tag_prefix": "gate-"}, "identity": {"allowed_signing_keys": ["FAKEKEY"]}})
    rec("release_unsigned_tag_rejected", r.rc == 2 and r.reason == "ANCHOR_TAG_UNTRUSTED", r.reason)

    # local-audit：自锚拒；合法 base → rc0 local_only
    r = A.resolve_anchor(d, mode="local-audit", base=a2, head=a2)
    rec("local_self_anchor_rejected", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    r = A.resolve_anchor(d, mode="local-audit", base=a1, head=a2)
    rec("local_valid_rc0_local_only", r.rc == 0 and r.local_only, (r.rc, r.reason))

    # B：provider event 本地伪造拒；可信环境放行
    sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "tools"))
    import anchor_provider as ap  # noqa: E402
    ef = os.path.join(d, "ev.json")
    import json
    open(ef, "w").write(json.dumps(ok_ev))
    old = {k: os.environ.get(k) for k in ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME")}
    try:
        os.environ.pop("GITHUB_ACTIONS", None)
        os.environ.pop("GITHUB_EVENT_NAME", None)
        sha, src = ap._resolve_event({}, event_file=ef)
        rec("provider_event_local_untrusted", sha == "" and "local-untrusted" in src, src)
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        sha, src = ap._resolve_event({}, event_file=ef)
        rec("provider_event_ci_trusted", sha == a1, (sha[:8], src))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    # ledger：无 remote 时不得回退本地 ref
    d2 = _repo({"approvals/ledger.jsonl": '{"sha":"' + a1 + '","prev":"' + "0" * 40 + '"}\n'})
    _g(d2, "tag", "anchor-ref", _g(d2, "rev-parse", "HEAD"))
    _g(d2, "update-ref", "refs/heads/main", _g(d2, "rev-parse", "HEAD"))
    sha, src = ap._resolve_ledger({"ref": "refs/heads/main", "ledger_path": "approvals/ledger.jsonl", "_repo_cfg": {}}, d2)
    rec("provider_ledger_no_local_fallback", sha == "" and ("remote" in src), src)

    # C：下层工具自锚拒绝
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    rr = subprocess.run([sys.executable, "-B", os.path.join(root, "tools", "attack_surface_check.py"),
                         "--check", "--root", root, "--anchor-sha", _g(root, "rev-parse", "HEAD")],
                        capture_output=True, text=True, cwd=root)
    rec("attack_surface_self_anchor_rc2", rr.returncode == 2 and "自锚" in (rr.stdout + rr.stderr), rr.returncode)
    import importlib.util
    spec = importlib.util.spec_from_file_location("cdc_t12", os.path.join(root, "tools", "check_declaration_consistency.py"))
    cdc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cdc)
    head = _g(root, "rev-parse", "HEAD")
    rec("check_decl_self_anchor_rejected", cdc._valid_anchor_hint(head) == "" and cdc._valid_anchor_hint(head + "0") == "")
    rec("check_decl_ancestor_ok", cdc._valid_anchor_hint(_g(root, "rev-parse", "HEAD~1")) != "")

    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-38s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX4_ANCHOR_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
