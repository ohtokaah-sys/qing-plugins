"""t7a_selftest — T7a：shell adapter 细化 + 无 adapter 语言契约 + identity expires 边界。

1. scan_shell 词法用例（引号/注释/默认值/赋值/位置参数/$(...)/eval/backtick/.bash）
2. 合成 JS/Go 仓 → coverage UNVERIFIED rc2（no-adapter-for，绝不以 0 findings PASS）
3. 当前 qing（py+sh：211 文件）clean rc0；.sh 在 scope 被解析（parsed==in_scope）
4. scope 空 / exclude:** → rc2 empty-scope
5. 非 UTF-8 源文件 → rc2 files-unparsed
6. identity allowed_sha_exceptions.expires：当天有效、昨天失效、明天有效（UTC 日期）
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import coverage as C  # noqa: E402
from tools.gate import profile as P  # noqa: E402
from tools.gate import reconcile2 as R2  # noqa: E402
from tools.gate.coverage import scan_shell  # noqa: E402


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, check=True)


def _repo_with(tmp, name, files):
    root = os.path.join(tmp, name)
    os.makedirs(root, exist_ok=True)
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data if isinstance(data, bytes) else data.encode())
    _git(root, "init", "-q")
    _git(root, "add", "-A", "-f", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "c")
    return root, _git(root, "rev-parse", "HEAD").stdout.strip()


def _pol(include, exclude=None, aliases=None):
    return {"scope": {"include": include, "exclude": exclude or [], "name_aliases": aliases or ["ZZ"]},
            "env": {"allow_no_env_reads": {"reason": "fixture", "owner": "t", "expiry": "2099-01-01"}}}


def _shell_cases(rec):
    cases = [
        ("dq_var", 'echo "$VAR"', ["VAR"], 0, 0),
        ("sq_var", "echo '$VAR'", [], 0, 0),
        ("comment", "# $COMMENT\necho ok", [], 0, 0),
        ("mixed", 'X="$A ${B:-d} $C"', ["A", "B", "C"], 0, 0),
        ("assign_lhs", "export FOO=bar; local x=1", [], 0, 0),
        ("positional", "echo $? $$ $1 $@ $# $*", [], 0, 0),
        ("dollar_paren", "echo $(cat $X)", [], 1, 0),
        ("eval", "eval $CMD", [], 1, 0),
        ("backtick", "echo `date $Z`", [], 1, 0),
        ("brace_assign", "D=${VAR:=x}", ["VAR"], 0, 0),
        ("brace_nested", 'echo "${A:-$B}"', ["A", "B"], 0, 0),
        ("home_outside", "cd ~/x; ls /home/user/y", [], 0, 2),
        ("home_inside_sq", "echo '~/x /home/user/y /root'", [], 0, 0),
        ("double_nested", 'echo "a \\" $V"', ["V"], 0, 0),
    ]
    for nm, src, env, dyn, home in cases:
        r = scan_shell(src)
        ok = r["parsed"] and sorted(r["env"]) == sorted(env) and r["dynamic"] == dyn and r["home"] == home
        rec("shell_" + nm, ok, r)


def _contract_cases(tmp, rec):
    r_js, sha_js = _repo_with(tmp, "jsrepo", {"src/a.js": "const x = process.env.SECRET;\n"})
    o = C.compute(r_js, sha_js, _pol(["**/*.js"]))
    rec("js_no_adapter_unverified",
        o["verdict"]["rc"] == 2 and any("no-adapter-for" in x for x in o["verdict"]["reasons"]),
        o["verdict"])
    r_go, sha_go = _repo_with(tmp, "gorepo", {"cmd/main.go": 'package main\nimport "os"\nfunc main(){ os.Getenv("X") }\n'})
    o = C.compute(r_go, sha_go, _pol(["**/*.go"]))
    rec("go_no_adapter_unverified",
        o["verdict"]["rc"] == 2 and any("no-adapter-for" in x for x in o["verdict"]["reasons"]),
        o["verdict"])
    r_bash, sha_bash = _repo_with(tmp, "bashrepo", {"x.bash": 'echo "$BVAR"\n', "y.zsh": "echo $ZVAR\n"})
    o = C.compute(r_bash, sha_bash, _pol(["**/*.bash", "**/*.zsh"]))
    rec("bash_zsh_supported", o["verdict"]["rc"] == 0 and set(o["discovered"]["env"]) == {"BVAR", "ZVAR"},
        (o["verdict"], o["discovered"]["env"]))
    r_empty, sha_empty = _repo_with(tmp, "emptyrepo", {"a.py": "print(1)\n"})
    o = C.compute(r_empty, sha_empty, _pol(["**/*.rs"]))
    rec("scope_empty_unverified",
        o["verdict"]["rc"] == 2 and any("empty-scope" in x for x in o["verdict"]["reasons"]), o["verdict"])
    o = C.compute(r_empty, sha_empty, _pol(["**/*.py"], exclude=[{"glob": "**", "reason": "x", "owner": "t", "expiry": "2099-01-01"}]))
    rec("exclude_all_unverified",
        o["verdict"]["rc"] == 2 and any("empty-scope" in x for x in o["verdict"]["reasons"]), o["verdict"])
    r_bin, sha_bin = _repo_with(tmp, "binrepo", {"bad.py": b"\xff\xfe\x00bad"})
    o = C.compute(r_bin, sha_bin, _pol(["**/*.py"]))
    rec("non_utf8_unparsed_unverified",
        o["verdict"]["rc"] == 2 and o["files_unparsed"] == 1
        and any("files-unparsed" in x for x in o["verdict"]["reasons"]), o["verdict"])


def _qing_case(rec):
    pol = P.load_merged_policy(REPO)
    if not (pol.get("scope") or {}).get("name_aliases"):
        pol = json.loads(json.dumps(pol))
        pol["scope"]["name_aliases"] = ["ZZ_FIXTURE"]
    head = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    r = C.compute(REPO, head, pol)
    shs = [f for f in C.list_all_files(REPO, head) if f.endswith((".sh", ".bash", ".zsh"))]
    rec("qing_clean_py_sh",
        r["verdict"]["rc"] == 0 and r["files_in_scope"] > 0 and r["files_parsed"] == r["files_in_scope"]
        and r["files_unparsed"] == 0 and not r["unsupported"], (r["files_in_scope"], r["files_parsed"], len(shs)))


def _identity_expiry(tmp, rec):
    root = os.path.join(tmp, "idrepo")
    os.makedirs(os.path.join(root, "profile", "qing"), exist_ok=True)
    json.dump({"version": 1}, open(os.path.join(root, "gate-policy.json"), "w"))
    open(os.path.join(root, "a.py"), "w").write("print(1)\n")
    _git(root, "init", "-q")
    _git(root, "add", "-A", "-f", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=bad@evil.invalid", "commit", "-qm", "c")
    sha = _git(root, "rev-parse", "HEAD").stdout.strip()
    today = datetime.now(timezone.utc).date()
    ov_path = os.path.join(root, "profile", "qing", "policy_overlay.json")
    for label, delta in (("today", 0), ("yesterday", -1), ("tomorrow", 1)):
        exp = (today + timedelta(days=delta)).isoformat()
        ov = {"profile": "qing", "identity": {"allowed_emails": [], "allowed_email_domains": [],
                                              "allowed_bot_idents": [], "allowed_sha_exceptions": [
                                                  {"sha": sha, "expires": exp, "reason": "r"}]},
              "scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ"]}}
        json.dump(ov, open(ov_path, "w"))
        r = R2.check_identity(root)
        want_ok = delta >= 0
        got_ok = not r.get("problems")
        rec("identity_expiry_" + label, got_ok == want_ok, (exp, r.get("problems")))


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:160]))

    tmp = tempfile.mkdtemp(prefix="t7a_")
    _shell_cases(rec)
    _contract_cases(tmp, rec)
    _qing_case(rec)
    _identity_expiry(tmp, rec)
    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T7A_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
