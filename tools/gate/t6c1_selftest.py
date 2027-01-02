"""t6c1_selftest — T6c1：ci_checks packages 数据化 + scope/name 对账。

用例：
1. 真仓 reconcile rc0（scope eff>0、no_adapter=0、name hits=0）
2. ci_checks.load_expected(REPO) 返回 profile/qing/packages.json 的包清单（9 个）且与真实 packages 目录一致
3. load_expected(临时根) 改 packages → 返回随之变；缺文件/坏 JSON/空表 → RuntimeError（fail-closed）
4. 合成 git 仓 reconcile：clean → 0；exclude 缺 reason → 1；别名命中 → 1；name_aliases 空 → 1；无 git → 2；无 policy → 2
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools import ci_checks  # noqa: E402
from tools.gate import reconcile as RC  # noqa: E402


def _mini_repo(tmp, name, scope_overrides=None, extra=None):
    root = os.path.join(tmp, name)
    os.makedirs(os.path.join(root, "profile", "qing"), exist_ok=True)
    scope = {"include": ["**/*.py"], "exclude": [{"glob": "tests/**", "reason": "r", "owner": "o", "expiry": "2099-01-01"}],
             "name_aliases": ["ZZ_ALIAS"]}
    if scope_overrides:
        scope.update(scope_overrides)
    ov = {"profile": "qing", "identity": {"allowed_emails": ["a@b.invalid"]}, "scope": scope}
    json.dump({"version": 1}, open(os.path.join(root, "gate-policy.json"), "w"))
    json.dump(ov, open(os.path.join(root, "profile", "qing", "policy_overlay.json"), "w"))
    os.makedirs(os.path.join(root, "pkg"), exist_ok=True)
    open(os.path.join(root, "pkg", "a.py"), "w").write("print(1)\n")
    for rel, content in (extra or {}).items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(content)
    subprocess.run(["git", "-C", root, "init", "-q"], check=True)
    subprocess.run(["git", "-C", root, "add", "-A", "-f", "."], check=True)
    subprocess.run(["git", "-C", root, "-c", "user.name=g", "-c", "user.email=g@invalid", "commit", "-qm", "c"],
                   check=True)
    return root


def _neg_cases(tmp, rec):
    r_bad = RC.run(_mini_repo(tmp, "no_reason", {"exclude": [{"glob": "tests/**", "owner": "o", "expiry": "x"}]}))
    rec("exclude_missing_reason_rc1", r_bad["rc"] == 1 and any("reason" in p for p in r_bad["problems"]), r_bad["problems"])
    r_hit = RC.run(_mini_repo(tmp, "hit", extra={"pkg/b.py": "X = 'ZZ_ALIAS'\n"}))
    rec("alias_hit_rc1", r_hit["rc"] == 1 and any("alias hits" in p for p in r_hit["problems"]), r_hit["problems"])
    r_noalias = RC.run(_mini_repo(tmp, "noalias", {"name_aliases": []}))
    rec("empty_aliases_rc1", r_noalias["rc"] == 1 and any("name_aliases" in p for p in r_noalias["problems"]),
        r_noalias["problems"])
    # 迭代19-B5 F18-03：同名非策略文件不得豁免；合法定义文件（精确路径）仍豁免
    r_decoy = RC.run(_mini_repo(tmp, "decoypolicy", extra={
        "docs/release-gate.policy.yaml": "X = 'ZZ_ALIAS'\n",
        "deep/policy_overlay.json": "X = 'ZZ_ALIAS'\n",
        "deep/deployment_literals.json": "ZZ_ALIAS\n",
    }))
    rec("decoy_basename_not_exempt_rc1",
        r_decoy["rc"] == 1 and any("alias hits" in p for p in r_decoy["problems"]), r_decoy["problems"])
    r_legit = RC.run(_mini_repo(tmp, "legitdefs", extra={
        "profile/qing/deployment_literals.json": "ZZ_ALIAS\n"}))
    rec("legit_profile_defs_exempt_rc0", r_legit["rc"] == 0, r_legit["problems"])

    nogit = _mini_repo(tmp, "nogit")
    shutil.rmtree(os.path.join(nogit, ".git"))
    rec("nogit_rc2", RC.run(nogit)["rc"] == 2, "")
    nopol = _mini_repo(tmp, "nopol")
    os.unlink(os.path.join(nopol, "gate-policy.json"))
    rec("nopolicy_rc2", RC.run(nopol)["rc"] == 2, "")


def main():
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        print("UNVERIFIED(name-key)：本套需 GATE_NAME_ALIAS_KEY 才能判定 pass/红（不装绿）")
        return 2
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:180]))

    r = RC.run(REPO)
    rec("repo_reconcile_clean", r["rc"] == 0 and r["ok"] and r["scope"]["effective"] > 0
        and r["scope"]["no_adapter"] == [] and r["name"]["hits"] == [], r.get("problems"))

    pk = ci_checks.load_expected(REPO)
    dirs = sorted(d for d in os.listdir(os.path.join(REPO, "packages"))
                  if os.path.isdir(os.path.join(REPO, "packages", d)))
    rec("ci_checks_packages_from_profile", len(pk) == 9 and sorted(pk) == dirs, (len(pk), len(dirs)))

    tmp = tempfile.mkdtemp(prefix="t6c1_")
    prof_root = os.path.join(tmp, "profroot")
    os.makedirs(os.path.join(prof_root, "profile", "qing"), exist_ok=True)
    ppj = os.path.join(prof_root, "profile", "qing", "packages.json")
    json.dump({"packages": ["only-one"]}, open(ppj, "w"))
    rec("load_expected_changed_by_profile", ci_checks.load_expected(prof_root) == ["only-one"], "")
    for nm, content in (("bad", "{bad json"), ("empty", json.dumps({"packages": []}))):
        open(ppj, "w").write(content)
        try:
            ci_checks.load_expected(prof_root)
            ok, det = False, "no error"
        except RuntimeError as e:
            ok, det = True, str(e)
        rec("load_expected_%s_fail_closed" % nm, ok, det)
    os.unlink(ppj)
    try:
        ci_checks.load_expected(prof_root)
        ok, det = False, "no error"
    except RuntimeError as e:
        ok, det = True, str(e)
    rec("load_expected_missing_fail_closed", ok, det)

    rec("mini_clean_rc0", RC.run(_mini_repo(tmp, "clean"))["rc"] == 0, "")
    _neg_cases(tmp, rec)
    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T6C1_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
