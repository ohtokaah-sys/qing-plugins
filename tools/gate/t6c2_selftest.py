"""t6c2_selftest — T6c2：registry/identity/attack_surface 对账夹具。

1. 真仓 reconcile --full（scope/name/registry/identity/attack_surface）rc0
2. registry：临时 checks 目录缺 GATE_CONTRACT → discover errors；manifest 少 check → mismatch
3. identity：临时 git 仓批准邮箱 → 0 unapproved；未批准 → unapproved>0；缺 identity → 问题
4. attack_surface：真仓 rows=25 envs=40 md=一致 且 json_rows==reported_rows；缺 json → problems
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

from tools.gate import reconcile as RC  # noqa: E402
from tools.gate import reconcile2 as R2  # noqa: E402
from tools.gate import registry as REG  # noqa: E402


def _mini_repo(tmp, name, author_ok=True):
    root = os.path.join(tmp, name)
    os.makedirs(os.path.join(root, "profile", "qing"), exist_ok=True)
    json.dump({"version": 1}, open(os.path.join(root, "gate-policy.json"), "w"))
    ov = {"profile": "qing",
          "identity": {"allowed_emails": ["a@b.invalid"], "allowed_email_domains": [],
                       "allowed_bot_idents": ["GitHub <noreply@github.com>"],
                       "allowed_sha_exceptions": []},
          "scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ_ALIAS"]}}
    json.dump(ov, open(os.path.join(root, "profile", "qing", "policy_overlay.json"), "w"))
    os.makedirs(os.path.join(root, "pkg"), exist_ok=True)
    open(os.path.join(root, "pkg", "a.py"), "w").write("print(1)\n")
    subprocess.run(["git", "-C", root, "init", "-q"], check=True)
    subprocess.run(["git", "-C", root, "add", "-A", "-f", "."], check=True)
    em = "a@b.invalid" if author_ok else "bad@evil.invalid"
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=" + em, "commit", "-qm", "c"],
                   check=True)
    return root


def main():
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        print("UNVERIFIED(name-key)：本套需 GATE_NAME_ALIAS_KEY 才能判定 pass/红（不装绿）")
        return 2
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:160]))

    tmp = tempfile.mkdtemp(prefix="t6c2_")

    full = RC.run(REPO, full=True)
    rec("repo_full_reconcile_clean",
        full["rc"] == 0 and full["ok"] and not full["registry"]["problems"]
        and not full["identity"]["problems"] and not full["attack_surface"]["problems"]
        and full["identity"]["unapproved"] == [],
        (full.get("problems"), full["identity"].get("commits")))

    bad_dir = os.path.join(tmp, "badchecks")
    os.makedirs(bad_dir)
    open(os.path.join(bad_dir, "bad_check.py"), "w").write("X = 1\n")
    d = REG.discover(bad_dir)
    rec("registry_missing_contract_red", bool(d.get("errors")), d.get("errors", [])[:1])

    mroot = os.path.join(tmp, "manroot")
    os.makedirs(os.path.join(mroot, "profile", "qing"), exist_ok=True)
    shutil.copy2(os.path.join(REPO, "profile", "qing", "policy_overlay.json"),
                 os.path.join(mroot, "profile", "qing", "policy_overlay.json"))
    json.dump({"items": []}, open(os.path.join(mroot, "gate-manifest.json"), "w"))
    r_mis = R2.check_registry(mroot)
    rec("registry_manifest_mismatch_red", any("not in manifest" in p for p in r_mis["problems"]),
        r_mis["problems"][:1])

    ok_repo = _mini_repo(tmp, "idok", author_ok=True)
    r_id = R2.check_identity(ok_repo)
    rec("identity_approved_green", not r_id["problems"] and r_id.get("unapproved") == [], r_id)

    bad_repo = _mini_repo(tmp, "idbad", author_ok=False)
    r_bad = R2.check_identity(bad_repo)
    rec("identity_unapproved_red", any("unapproved" in p for p in r_bad["problems"]) and bool(r_bad["unapproved"]),
        r_bad.get("unapproved", [])[:1])

    os.unlink(os.path.join(ok_repo, "profile", "qing", "policy_overlay.json"))
    r_noid = R2.check_identity(ok_repo)
    rec("identity_missing_fail", bool(r_noid["problems"]), r_noid["problems"][:1])

    r_as = R2.check_attack_surface(REPO)
    rec("attack_surface_real_clean",
        not r_as["problems"] and r_as["reported_rows"] == r_as["json_rows"] == 25
        and r_as["reported_envs"] == 42,   # T8b-fix6：+GATE_NAME_ALIAS_KEY 登记（41→42）
        (r_as["reported_rows"], r_as["json_rows"], r_as["reported_envs"]))

    nas = os.path.join(tmp, "noas")
    os.makedirs(os.path.join(nas, "tools"), exist_ok=True)
    shutil.copy2(os.path.join(REPO, "tools", "attack_surface_check.py"),
                 os.path.join(nas, "tools", "attack_surface_check.py"))
    r_nas = R2.check_attack_surface(nas)
    rec("attack_surface_missing_json_red", bool(r_nas["problems"]), r_nas["problems"][:1])

    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T6C2_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
