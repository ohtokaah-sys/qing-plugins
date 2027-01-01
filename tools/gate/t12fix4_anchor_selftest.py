#!/usr/bin/env python3
"""t12fix4_anchor_selftest.py — T12-4 夹具：锚不变量矩阵/唯一可信锚来源/下层自锚拒绝。"""
import importlib.util
import json
import os
import re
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


def _pr_ev(base, ref, head):
    return {"pull_request": {"base": {"sha": base, "ref": ref}, "head": {"sha": head}}}


def _shared_impl_cases(rec, ap):
    """B2b 7-N04：旧 anchor_provider 的信任/事件名/tag 解析/事件锚提取委托 tools/gate/anchor.py（无第二套实现）。"""
    A = ap._gate_anchor()
    rec("provider_delegates_to_gate_anchor",
        A is not None and A.EVENT_NAMES_OK == ("pull_request", "pull_request_target", "push", "release")
        and not hasattr(ap, "_validsig_fps") and not hasattr(ap, "_FP_FULL")
        and hasattr(A, "signed_tag_anchor") and hasattr(A, "event_anchor_sha")
        and hasattr(A, "_verify_tag_sig"), repr(getattr(A, "EVENT_NAMES_OK", None)))
    ap._shared_impl_checked = True


def _pr_cases(rec, d, a1, a2, side):
    ok_ev = _pr_ev(a1, "refs/heads/main", a2)
    r = A.resolve_anchor(d, mode="pr", event=ok_ev, head=a2, ci_trusted=True, event_name="pull_request")
    rec("pr_valid_rc0", r.rc == 0 and r.sha == a1, (r.rc, r.reason))
    r = A.resolve_anchor(d, mode="pr", event=_pr_ev(a2, "refs/heads/main", a2), head=a2, ci_trusted=True,
                         event_name="pull_request")
    rec("pr_self_rejected", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    r = A.resolve_anchor(d, mode="pr", event=_pr_ev(a1, "refs/heads/feature-x", a2), head=a2, ci_trusted=True,
                         event_name="pull_request")
    rec("pr_nonprotected_ref_rejected", r.rc == 2 and r.reason == "ANCHOR_REF_NOT_PROTECTED", r.reason)
    r = A.resolve_anchor(d, mode="pr", event=_pr_ev(a1, "main", a1), head=a2, ci_trusted=True,
                         event_name="pull_request")
    rec("pr_head_binding_mismatch_rejected", r.rc == 2 and r.reason == "ANCHOR_HEAD_MISMATCH", r.reason)
    r = A.resolve_anchor(d, mode="pr", event=ok_ev, head=a2, ci_trusted=False, event_name="pull_request")
    rec("pr_untrusted_event_rejected", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", r.reason)
    r = A.resolve_anchor(d, mode="pr", event=_pr_ev(side, "main", a2), head=a2, ci_trusted=True,
                         event_name="pull_request")
    rec("pr_non_ancestor_rejected", r.rc == 2 and r.reason == "ANCHOR_NOT_ANCESTOR", r.reason)


def _push_cases(rec, d, a1, a2):
    ev_push = {"before": a1, "after": a2, "ref": "refs/heads/main"}
    r = A.resolve_anchor(d, mode="push-main", event=ev_push, head=a2, ci_trusted=True, event_name="push")
    rec("push_valid_rc0", r.rc == 0 and r.sha == a1, (r.rc, r.reason))
    ev_self = {"before": a2, "after": a2, "ref": "refs/heads/main"}
    r = A.resolve_anchor(d, mode="push-main", event=ev_self, head=a2, ci_trusted=True, event_name="push")
    rec("push_before_eq_after_self", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    ev_zero = {"before": "0" * 40, "after": a2, "ref": "refs/heads/main"}
    r = A.resolve_anchor(d, mode="push-main", event=ev_zero, head=a2, ci_trusted=True, event_name="push")
    rec("push_zero_before_rejected", r.rc == 2 and r.reason == "ANCHOR_ZERO", r.reason)
    ev_feat = {"before": a1, "after": a2, "ref": "refs/heads/feature"}
    r = A.resolve_anchor(d, mode="push-main", event=ev_feat, head=a2, ci_trusted=True, event_name="push")
    rec("push_nonprotected_ref_rejected", r.rc == 2 and r.reason == "ANCHOR_REF_NOT_PROTECTED", r.reason)
    r = A.resolve_anchor(d, mode="push-main", event=ev_push, head=a2, ci_trusted=False, event_name="push")
    rec("push_untrusted_event_rejected", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", r.reason)


def _release_local_cases(rec, d, a1, a2):
    _g(d, "tag", "gate-0.0.1", a1)
    pol = {"anchor": {"tag_prefix": "gate-"}, "identity": {"allowed_signing_keys": ["FAKEKEY"]}}
    r = A.resolve_anchor(d, mode="release", event={"release": {"tag_name": "gate-0.0.1"}}, head=a2,
                         ci_trusted=True, policy_raw=pol, event_name="release")
    rec("release_unsigned_tag_rejected", r.rc == 2 and r.reason == "ANCHOR_TAG_UNTRUSTED", r.reason)
    r = A.resolve_anchor(d, mode="local-audit", base=a2, head=a2)
    rec("local_self_anchor_rejected", r.rc == 2 and r.reason == "ANCHOR_SELF", r.reason)
    r = A.resolve_anchor(d, mode="local-audit", base=a1, head=a2)
    rec("local_valid_rc0_local_only", r.rc == 0 and r.local_only, (r.rc, r.reason))


def _provider_cases(rec, d, a1, a2):
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    spec_ap = importlib.util.spec_from_file_location("t124_anchor_provider", os.path.join(root, "tools", "anchor_provider.py"))
    ap = importlib.util.module_from_spec(spec_ap)
    spec_ap.loader.exec_module(ap)   # T12-4d：按文件路径加载（no_third_party 白名单规则：spec_from_file_location）
    ef = os.path.join(d, "ev.json")
    open(ef, "w").write(json.dumps(_pr_ev(a1, "main", a2)))
    old_actions = os.environ.get("GITHUB_ACTIONS")
    old_name = os.environ.get("GITHUB_EVENT_NAME")
    try:
        os.environ.pop("GITHUB_ACTIONS", None)
        os.environ.pop("GITHUB_EVENT_NAME", None)
        sha, src = ap._resolve_event({}, event_file=ef)
        rec("provider_event_local_untrusted", sha == "" and "local-untrusted" in src, src)
        # B2a：伪造 GITHUB_ACTIONS=true + GITHUB_EVENT_NAME 不再授信（负例）
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        sha, src = ap._resolve_event({}, event_file=ef)
        rec("provider_event_env_forged_untrusted", sha == "" and "local-untrusted" in src, src)
        # 显式 ci_trusted=True 才解析 event 锚（正例）
        sha, src = ap._resolve_event({}, event_file=ef, ci_trusted=True)
        rec("provider_event_explicit_ci_trusted", sha == a1, (sha[:8], src))
        sha, src = ap._resolve_event({}, event_file=ef, ci_trusted=True, event_name="workflow_dispatch")
        rec("provider_event_trusted_bad_event_name", sha == "" and "event-name-untrusted" in src, src)
    finally:
        if old_actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = old_actions
        if old_name is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = old_name
    d2 = _repo({"approvals/ledger.jsonl": '{"sha":"' + a1 + '","prev":"' + "0" * 40 + '"}\n'})
    head2 = _g(d2, "rev-parse", "HEAD")
    _g(d2, "tag", "anchor-ref", head2)
    _g(d2, "update-ref", "refs/heads/main", head2)
    sha, src = ap._resolve_ledger({"ref": "refs/heads/main", "ledger_path": "approvals/ledger.jsonl", "_repo_cfg": {}}, d2)
    rec("provider_ledger_no_local_fallback", sha == "" and ("remote" in src), src)
    _shared_impl_cases(rec, ap)


def _lower_tool_cases(rec):
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    head = _g(root, "rev-parse", "HEAD")
    rr = subprocess.run([sys.executable, "-B", os.path.join(root, "tools", "attack_surface_check.py"),
                         "--check", "--root", root, "--anchor-sha", head], capture_output=True, text=True,
                        cwd=root, env=dict(os.environ, PYTHONPATH=root))
    rec("attack_surface_self_anchor_rc2", rr.returncode == 2 and "自锚" in (rr.stdout + rr.stderr), rr.returncode)
    spec = importlib.util.spec_from_file_location("cdc_t12", os.path.join(root, "tools", "check_declaration_consistency.py"))
    cdc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cdc)
    rec("check_decl_self_anchor_rejected", cdc._valid_anchor_hint(head) == "" and cdc._valid_anchor_hint(head + "0") == "")
    rec("check_decl_ancestor_ok", cdc._valid_anchor_hint(_g(root, "rev-parse", "HEAD~1")) != "")


def _r16b5_anchor_context_cases(rec):
    """迭代16-B5：attack_surface 显式 --anchor-sha 的不变量锚定「被审根」（--root），不再拿模块 ROOT.HEAD 比。
    judge view（.git/GATE_JUDGE_VIEW）走 anchor_provider provider-view：控制面 control HEAD 作锚不再误判锚自锚；
    普通仓自锚/非祖先/伪造 sha、judge view 自锚 仍必须拒。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    head = _g(root, "rev-parse", "HEAD")
    par = _g(root, "rev-parse", "HEAD~1")
    env = dict(os.environ, PYTHONPATH=root)
    tool = os.path.join(root, "tools", "attack_surface_check.py")

    def _run(args):
        rr = subprocess.run([sys.executable, "-B", tool, "--check"] + args, capture_output=True,
                            text=True, cwd=root, env=env)
        return rr.returncode, (rr.stdout + rr.stderr).strip()

    sib = subprocess.run(["git", "-C", root, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                          "commit-tree", head + "^{tree}", "-p", par, "-m", "r16b5-sib"],
                         capture_output=True, text=True, check=True).stdout.strip()
    rc, out = _run(["--root", root, "--anchor-sha", sib])
    rec("attack_surface_non_ancestor_rc2", rc == 2 and "非祖先" in out, rc)
    rc, out = _run(["--root", root, "--anchor-sha", "f" * 40])
    rec("attack_surface_forged_anchor_rc2", rc == 2 and "UNVERIFIED" in out, rc)

    from tools.gate import subject as _subject
    subj = tempfile.mkdtemp(prefix="r16b5-subj-")
    try:
        arc = subprocess.run(["git", "-C", root, "archive", "HEAD"], capture_output=True)
        subprocess.run(["tar", "-x", "-C", subj], input=arc.stdout)
        judge = _subject.materialize(root, subj, head_sha=head)
        jh = _g(judge, "rev-parse", "HEAD")
        rc, out = _run(["--root", judge, "--anchor-sha", head])
        rec("attack_surface_judge_view_control_anchor_not_self", rc == 0, (rc, out[:80]))
        rc, out = _run(["--root", judge, "--anchor-sha", jh])
        rec("attack_surface_judge_view_self_anchor_rc2", rc == 2 and "自锚" in out, rc)
    finally:
        import shutil
        shutil.rmtree(subj, ignore_errors=True)


def _r17b4_third_party_root_cases(rec):
    """迭代17-B4（eval2 F16-01）：attack_surface --root <第三方> 时 policy/HEAD/table/git show
    全部取被审根，不再读控制面模块 ROOT。夹具：从控制面 clone 出第三方仓，main 上两提交
    A=第三方棘轮表(untested_max=1，控制面=0)+md 同步，B=改 policy slug（policy 也不同）。
    第三方 HEAD/policy/attack_surface 表均与控制面不同 → 旧实现跨仓 git show 失败 rc2，新实现 rc0。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    tool = os.path.join(root, "tools", "attack_surface_check.py")
    env = dict(os.environ, PYTHONPATH=root)
    env.pop("GATE_POLICY_OVERRIDE", None)
    head0 = _g(root, "rev-parse", "HEAD")
    tmp = tempfile.mkdtemp(prefix="r17b4-third-")
    try:
        third = os.path.join(tmp, "third")
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", root, third], capture_output=True, text=True, check=True)
        _g(third, "checkout", "-q", "-B", "main", head0)
        tj = os.path.join(third, "tools", "attack_surface.json")
        table = json.load(open(tj, encoding="utf-8"))
        table["ratchet"]["untested_max"] = 1
        with open(tj, "w", encoding="utf-8") as fh:
            json.dump(table, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        spec = importlib.util.spec_from_file_location("asc_r17b4", tool)
        asc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(asc)
        with open(os.path.join(third, "docs", "ATTACK_SURFACE.md"), "w", encoding="utf-8") as fh:
            fh.write(asc.render_md(table))
        _g(third, "add", "-A")
        _g(third, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "r17b4 anchor table")
        anchor = _g(third, "rev-parse", "HEAD")
        tp = os.path.join(third, "release-gate.policy.yaml")
        yml = open(tp, encoding="utf-8").read()
        _slug_m = re.search(r'"slug":\s*"([^"]+)"', yml)
        assert _slug_m, "fixture: slug token not found"
        _slug_tok = '"slug": "%s"' % _slug_m.group(1)
        open(tp, "w", encoding="utf-8").write(
            yml.replace(_slug_tok, '"slug": "third-party/r17b4-synth"', 1))
        _g(third, "add", "-A")
        _g(third, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "r17b4 policy")
        thead = _g(third, "rev-parse", "HEAD")
        rec("r17b4_third_fixture_distinct",
            thead != head0 and _g(third, "rev-parse", "HEAD~1") == anchor
            and open(tp, encoding="utf-8").read() != open(os.path.join(root, "release-gate.policy.yaml"), encoding="utf-8").read()
            and open(tj, encoding="utf-8").read() != open(os.path.join(root, "tools", "attack_surface.json"), encoding="utf-8").read())

        def _run(args):
            rr = subprocess.run([sys.executable, "-B", tool, "--check"] + args, capture_output=True,
                                text=True, cwd=root, env=env)
            return rr.returncode, (rr.stdout + rr.stderr).strip()

        rc, out = _run(["--root", third, "--anchor-sha", anchor])
        rec("r17b4_third_root_own_ratchet_rc0", rc == 0, (rc, out[:120]))
        rc, out = _run(["--root", third, "--anchor-sha", thead])
        rec("r17b4_third_root_self_anchor_rc2", rc == 2 and "自锚" in out, (rc, out[:80]))
        sib = subprocess.run(["git", "-C", third, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                              "commit-tree", anchor + "^{tree}", "-m", "r17b4-sib"],
                             capture_output=True, text=True, check=True).stdout.strip()
        rc, out = _run(["--root", third, "--anchor-sha", sib])
        rec("r17b4_third_root_non_ancestor_rc2", rc == 2 and "非祖先" in out, (rc, out[:80]))
        rc, out = _run(["--root", third, "--anchor-sha", "f" * 40])
        rec("r17b4_third_root_forged_anchor_rc2", rc == 2 and "UNVERIFIED" in out, (rc, out[:80]))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require_git_head_prev(why="T12FIX4 需要 git 历史 HEAD~1")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:160]))

    rec("matrix_all_modes_declared",
        set(A.MODE_INVARIANTS) >= {"pr", "push-main", "release", "local-audit"}
        and all(v and set(v) <= set(A.INVARIANTS) for v in A.MODE_INVARIANTS.values()))
    d = _repo({"a.txt": "0\n"})
    a1 = _commit(d, "a.txt", "1\n")
    a2 = _commit(d, "b.txt", "2\n")
    r = A.resolve_anchor(d, mode="weird", event={}, head=a2)
    rec("unknown_mode_failclosed", r.rc == 2 and r.reason == "ANCHOR_UNKNOWN_MODE", r.reason)
    _g(d, "checkout", "-q", "--orphan", "side")
    _g(d, "rm", "-rf", ".")
    open(os.path.join(d, "s.txt"), "w").write("s\n")
    _g(d, "add", "-A")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "side")
    side = _g(d, "rev-parse", "HEAD")
    _g(d, "checkout", "-q", "main")
    _pr_cases(rec, d, a1, a2, side)
    _push_cases(rec, d, a1, a2)
    _release_local_cases(rec, d, a1, a2)
    _provider_cases(rec, d, a1, a2)
    _lower_tool_cases(rec)
    _r16b5_anchor_context_cases(rec)
    _r17b4_third_party_root_cases(rec)
    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-38s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX4_ANCHOR_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
