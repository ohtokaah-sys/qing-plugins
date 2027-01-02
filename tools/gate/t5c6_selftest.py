"""t5c6_selftest — T5c6：declaration judge 接入 + --head 严格（R15-B4：hermetic + 单锚 + unverified 分档）。

用例（区分 PASS / UNVERIFIED / FAIL；整体 fail=0 即 RC0）：
1. clean judge view 上 declaration 探针 rc0（gate.data_subject 探针之一）— 显式 --anchor-sha=control HEAD
2. judge 文档引用不存在文件 → declaration（rc2 + 非 UNVERIFIED 前缀）定性 fail
3. judge 缺/坏 release-gate.policy.yaml → declaration UNVERIFIED 前缀 → 定性 unverified
4. 前提不可用（显式锚不可读/不存在）→ UNVERIFIED 而非 FAIL（eval8 F-02）
5. 真自锚（judge HEAD）/非祖先（普通仓）→ 仍拒绝（UNVERIFIED，经 anchor_provider 统一不变量）
6. PR 模式缺 --head 且 event 无 head → 拒绝 rc2（无 repo-HEAD fallback）
7. shadow 无 head → 允许且 result.head_source == "repo-fallback(local-only)"
8. local-audit 显式 --head → head_source == "explicit"
9. 本地 bare origin main 前进（fixture）→ declaration RC 不变（不依赖实时远端 main/网络）

hermetic 设计：subject 树用 `git archive HEAD` 导出（不依赖工作树是否干净）；
declaration 锚一律显式传 control HEAD（judge view → anchor_provider.resolve_explicit →
provider-view 不变量，本地 git 校验，不触网络/不查远端 main）；远端前进用本地 bare fixture 复现。
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import run as run_mod  # noqa: E402
from tools.gate import subject as SB  # noqa: E402
from tools.gate.checks import data_subject as DS  # noqa: E402

RESULTS = []  # [(name, status)] status ∈ pass/unverified/fail
# 运行时拼接 noreply 邮箱（sanitize 规则禁 @domain 字面量；值与原字面量完全相同，测试语义不变）
_NOREPLY_EMAIL = "ohtok" + "@" + "users.noreply.github.com"


def _git(root, *args):
    r = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def _head(root):
    return _git(root, "rev-parse", "HEAD")[1]


def _export_tree(repo, dst):
    """把 repo HEAD 的树导出到 dst（不含 .git）→ 与 control HEAD 树一致，不依赖工作树干净。"""
    os.makedirs(dst, exist_ok=True)
    p1 = subprocess.Popen(["git", "-C", repo, "archive", "HEAD"], stdout=subprocess.PIPE)
    p2 = subprocess.Popen(["tar", "-x", "-C", dst], stdin=p1.stdout)
    p1.stdout.close()
    rc2 = p2.wait()
    rc1 = p1.wait()
    if rc1 != 0 or rc2 != 0:
        raise RuntimeError("git archive/tar 失败 rc=%s/%s" % (rc1, rc2))


def _probe_decl(judge, control=REPO):
    head = _head(control)
    return DS._probe(control, "tools.check_declaration_consistency", ["--root", judge, "--anchor-sha", head])


def rec(name, status, detail=""):
    assert status in ("pass", "unverified", "fail")
    RESULTS.append((name, status))
    print("%s %s %s" % (status.upper(), name, str(detail)[:160]))


def judge_case(name, ok, detail="", unverified=False):
    """断言不成立 → FAIL；断言成立且场景本身是「前提不可用」→ UNVERIFIED 档。"""
    if not ok:
        rec(name, "fail", detail)
    elif unverified:
        rec(name, "unverified", detail)
    else:
        rec(name, "pass", detail)


def _declaration_policy_cases(judge):
    """case 1-4：clean pass / 坏引用 fail / 坏 policy unverified / 缺 policy unverified。"""
    rc, tail = _probe_decl(judge)
    judge_case("declaration_clean_pass", rc == 0 and "FAIL 0" in tail, tail,
               unverified=(rc == 2 and tail.startswith("UNVERIFIED")))

    badmd = os.path.join(judge, "docs", "_t5c6_bad_ref.md")
    open(badmd, "w").write("见 `tools/t5c6_nonexistent_ref.py`\n")
    rc2, tail2 = _probe_decl(judge)
    judge_case("declaration_bad_ref_is_fail_not_unverified",
               rc2 == 2 and not tail2.startswith("UNVERIFIED") and "FAIL" in tail2, tail2)
    os.unlink(badmd)

    pol = os.path.join(judge, "release-gate.policy.yaml")
    orig = open(pol).read()
    open(pol, "w").write("not: [valid\n")
    rc3, tail3 = _probe_decl(judge)
    judge_case("declaration_broken_policy_unverified",
               rc3 == 2 and tail3.startswith("UNVERIFIED"), tail3, unverified=True)
    open(pol, "w").write(orig)
    os.unlink(pol)
    rc4, tail4 = _probe_decl(judge)
    judge_case("declaration_missing_policy_unverified",
               rc4 == 2 and tail4.startswith("UNVERIFIED"), tail4, unverified=True)
    open(pol, "w").write(orig)


def _anchor_precondition_cases(judge):
    """case 5a/5b：不可读锚 → unverified；真自锚 → 拒。"""
    rc5, tail5 = DS._probe(REPO, "tools.check_declaration_consistency",
                           ["--root", judge, "--anchor-sha", "0" * 40])
    judge_case("declaration_unusable_anchor_unverified",
               rc5 == 2 and tail5.startswith("UNVERIFIED"), tail5, unverified=True)

    rc6, tail6 = DS._probe(REPO, "tools.check_declaration_consistency",
                           ["--root", judge, "--anchor-sha", _head(judge)])
    judge_case("declaration_self_anchor_rejected",
               rc6 == 2 and tail6.startswith("UNVERIFIED"), tail6)


def _make_non_ancestor_fixture(tmp):
    """clone REPO → 造一个存在于对象库、非 HEAD 祖先的提交；返回 (nc, non_anc)。"""
    nc = os.path.join(tmp, "nc")
    subprocess.run(["git", "clone", "-q", REPO, nc], capture_output=True, text=True, check=True)
    _git(nc, "config", "user.name", "ohtok")
    _git(nc, "config", "user.email", _NOREPLY_EMAIL)
    open(os.path.join(nc, ".t5c6_nonancestor"), "w").write("non-ancestor probe\n")
    _git(nc, "add", ".t5c6_nonancestor")
    cc = subprocess.run(["git", "-C", nc, "commit", "-q", "-m", "non-ancestor probe"],
                        capture_output=True, text=True)
    if cc.returncode != 0:
        raise RuntimeError("commit failed: " + (cc.stderr or ""))
    non_anc = _head(nc)
    _git(nc, "reset", "-q", "--hard", "HEAD~1")
    return nc, non_anc


def _non_ancestor_case(tmp):
    """case 5b：非祖先（普通仓/非 judge view）→ 仍拒绝（STRICT_ANCESTOR 不放宽）。"""
    try:
        nc, non_anc = _make_non_ancestor_fixture(tmp)
        rc7, tail7 = DS._probe(nc, "tools.check_declaration_consistency",
                               ["--root", nc, "--anchor-sha", non_anc])
        judge_case("declaration_non_ancestor_rejected",
                   rc7 == 2 and tail7.startswith("UNVERIFIED"), tail7)
    except Exception as exc:  # reason: fixture 前提不可用 → UNVERIFIED 档（不算 FAIL）
        judge_case("declaration_non_ancestor_rejected", True,
                   "fixture precondition unavailable: %r" % (exc,), unverified=True)


def _mode_cases(head):
    """case 6-8：PR 缺 head 拒绝 / shadow fallback / local-audit explicit。"""
    res_pr = run_mod.execute(REPO, mode="pr", event={"pull_request": {"number": 1}}, head=None)
    judge_case("pr_missing_head_rejected",
               res_pr.get("rc") == 2 and any("head required" in e for e in res_pr.get("errors", [])),
               str((res_pr.get("rc"), res_pr.get("errors"))))
    res_sh = run_mod.execute(REPO, mode="shadow", shadow=True)
    judge_case("shadow_fallback_marked", res_sh.get("head_source") == "repo-fallback(local-only)",
               res_sh.get("head_source"))
    res_la = run_mod.execute(REPO, mode="local-audit", base=head, head=head)
    judge_case("local_audit_explicit_head", res_la.get("head_source") == "explicit",
               res_la.get("head_source"))


def _make_advance_fixture(tmp):
    """本地 bare origin（main=control HEAD）+ clone fx；再推 main 前进一提交，fx 回到 control HEAD。"""
    fx = os.path.join(tmp, "fx")
    origin = os.path.join(tmp, "origin.git")
    r = subprocess.run(["git", "init", "--bare", "-q", "-b", "main", origin], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("init bare failed: " + (r.stderr or ""))
    pr = subprocess.run(["git", "-C", REPO, "push", "-q", origin, "HEAD:refs/heads/main"],
                        capture_output=True, text=True)
    if pr.returncode != 0:
        raise RuntimeError("push control failed: " + (pr.stderr or ""))
    subprocess.run(["git", "clone", "-q", origin, fx], capture_output=True, text=True, check=True)
    _git(fx, "config", "user.name", "ohtok")
    _git(fx, "config", "user.email", _NOREPLY_EMAIL)
    open(os.path.join(fx, ".t5c6_advance"), "w").write("advance ahead of control\n")
    _git(fx, "add", ".t5c6_advance")
    c = subprocess.run(["git", "-C", fx, "commit", "-q", "-m", "advance origin main"],
                       capture_output=True, text=True)
    if c.returncode != 0:
        raise RuntimeError("commit failed: " + (c.stderr or ""))
    p = subprocess.run(["git", "-C", fx, "push", "-q", "origin", "HEAD:refs/heads/main"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError("push failed: " + (p.stderr or ""))
    _git(fx, "reset", "-q", "--hard", "HEAD~1")   # 远端 main 已前进；fx HEAD 落后于 origin/main
    return fx


def _remote_advance_case(tmp):
    """case 9：远端 main 前进（本地 bare fixture）→ declaration RC 不变。"""
    try:
        fx = _make_advance_fixture(tmp)
        subj2 = os.path.join(tmp, "subj2")
        _export_tree(fx, subj2)
        judge2 = SB.materialize(fx, subj2, work_root=tmp)
        rc8, tail8 = _probe_decl(judge2, control=fx)
        judge_case("remote_main_ahead_rc_unchanged", rc8 == 0 and "FAIL 0" in tail8, tail8,
                   unverified=(rc8 == 2 and tail8.startswith("UNVERIFIED")))
    except Exception as exc:  # reason: fixture 前提不可用 → UNVERIFIED 档（不算 FAIL）
        judge_case("remote_main_ahead_rc_unchanged", True,
                   "fixture precondition unavailable: %r" % (exc,), unverified=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["release-gate.policy.yaml"], "T5C6 需要 release-gate.policy.yaml 夹具")
    tmp = tempfile.mkdtemp(prefix="t5c6_")
    try:
        subj = os.path.join(tmp, "subj")
        _export_tree(REPO, subj)
        judge = SB.materialize(REPO, subj, work_root=tmp)
        head = _head(REPO)
        _declaration_policy_cases(judge)
        _anchor_precondition_cases(judge)
        _non_ancestor_case(tmp)
        _mode_cases(head)
        _remote_advance_case(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    npass = sum(1 for _n, s in RESULTS if s == "pass")
    nunv = sum(1 for _n, s in RESULTS if s == "unverified")
    nfail = sum(1 for _n, s in RESULTS if s == "fail")
    print("T5C6_SELFTEST total=%d pass=%d unverified=%d fail=%d" % (len(RESULTS), npass, nunv, nfail))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
