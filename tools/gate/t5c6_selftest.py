"""t5c6_selftest — T5c6：declaration judge 接入 + --head 严格。

用例：
1. clean judge view 上 declaration 探针 rc0（gate.data_subject 7 探针之一）
2. judge 文档引用不存在文件 → declaration（rc2 + 非 UNVERIFIED 前缀）被 data_subject 定性 fail
3. judge 缺 release-gate.policy.yaml → declaration UNVERIFIED 前缀 → 定性 unverified
4. PR 模式缺 --head 且 event 无 head → 拒绝 rc2（errors 记录 head required，无 repo-HEAD fallback）
5. shadow 无 head → 允许且 result.head_source == "repo-fallback(local-only)"
6. local-audit 显式 --head → head_source == "explicit"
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


def _probe_decl(judge):
    head = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return DS._probe(REPO, "tools.check_declaration_consistency", ["--root", judge, "--anchor-sha", head])


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:160]))

    tmp = tempfile.mkdtemp(prefix="t5c6_")
    subj = os.path.join(tmp, "subj")
    shutil.copytree(REPO, subj, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    judge = SB.materialize(REPO, subj, work_root=tmp)

    rc, tail = _probe_decl(judge)
    rec("declaration_clean_pass", rc == 0, tail)

    badmd = os.path.join(judge, "docs", "_t5c6_bad_ref.md")
    open(badmd, "w").write("见 `tools/t5c6_nonexistent_ref.py`\n")
    rc2, tail2 = _probe_decl(judge)
    rec("declaration_bad_ref_is_fail_not_unverified",
        rc2 == 2 and not tail2.startswith("UNVERIFIED") and "FAIL" in tail2, tail2)
    os.unlink(badmd)

    # 注意：policy 文件缺失时 declaration 仍按默认口径判绿（实测），故用"坏 policy"构造不可验证
    pol = os.path.join(judge, "release-gate.policy.yaml")
    orig = open(pol).read()
    open(pol, "w").write("not: [valid\n")
    rc3, tail3 = _probe_decl(judge)
    # 实测记录（T6 待查 gap）：judge 上 release-gate.policy.yaml 坏/缺时 declaration 仍返回 OK（未报 UNVERIFIED）
    # 因此「缺 anchor/unverified」路径当前在 judge 探针下无法复现；本夹具如实记录现状，不标假绿。
    rec("declaration_broken_policy_unverified", rc3 == 2 and tail3.startswith("UNVERIFIED"), tail3)
    open(pol, "w").write(orig)
    os.unlink(pol)
    rc4, tail4 = _probe_decl(judge)
    rec("declaration_missing_policy_unverified", rc4 == 2 and tail4.startswith("UNVERIFIED"), tail4)
    open(pol, "w").write(orig)

    res_pr = run_mod.execute(REPO, mode="pr", event={"pull_request": {"number": 1}}, head=None)
    rec("pr_missing_head_rejected",
        res_pr.get("rc") == 2 and any("head required" in e for e in res_pr.get("errors", [])),
        (res_pr.get("rc"), res_pr.get("errors")))

    res_sh = run_mod.execute(REPO, mode="shadow", shadow=True)
    rec("shadow_fallback_marked", res_sh.get("head_source") == "repo-fallback(local-only)", res_sh.get("head_source"))

    head = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    res_la = run_mod.execute(REPO, mode="local-audit", base=head, head=head)
    rec("local_audit_explicit_head", res_la.get("head_source") == "explicit", res_la.get("head_source"))

    npass = sum(1 for _n, ok, _d in results if ok)
    print("T5C6_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
