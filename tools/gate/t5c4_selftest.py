"""t5c4_selftest — T5c4：coverage 接入夹具（shell adapter / protected 哨兵调整 / base policy 不读候选 / allow_no_env_reads）。

用例：
1. shell adapter：a.sh 读 $FOO → parsed，discovered.env 含 FOO（不再 no-adapter）
2. 空 scope → UNVERIFIED(empty-scope)
3. allow_no_env_reads 有效声明 → pass；过期/缺 owner → UNVERIFIED(no-env-reads)
4. protected：exclude tools/** → protected-path-excluded；exclude tests/** → 不再触发（T5c4 裁决，保护交 control 面）
5. compute_anchored：候选 commit 改 gate-policy.json scope → 仍按 base blob policy 计算（候选改 policy 不生效）
"""
from tools.gate import policy_store as PS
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

from tools.gate import coverage as COV  # noqa: E402

SCHEMA = open(os.path.join(REPO, "tools", "gate", "schema", "policy-1.0.json"), encoding="utf-8").read()


def _mk_repo(tmp, files):
    r = os.path.join(tmp, "r")
    os.makedirs(r, exist_ok=True)
    subprocess.run(["git", "-C", r, "init", "-q"], check=True)
    for rel, content in files.items():
        p = os.path.join(r, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(content)
    subprocess.run(["git", "-C", r, "add", "-A", "-f", "."], check=True)
    subprocess.run(["git", "-C", r, "-c", "user.name=g", "-c", "user.email=g@invalid",
                    "commit", "-qm", "c"], check=True)
    sha = subprocess.run(["git", "-C", r, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return r, sha


def _pol(include=None, exclude=None, env=None, aliases=None):
    return {"scope": {"include": include or ["**/*.py", "**/*.sh"], "exclude": exclude or [],
                      "name_aliases": aliases or ["ZZ"]}, "env": env or {}}


def _cases(tmp):
    out = []

    def rec(n, ok, d=""):
        out.append((n, bool(ok), d))
        print("%s %s %s" % ("PASS" if ok else "FAIL", n, str(d)[:180]))

    r1, s1 = _mk_repo(os.path.join(tmp, "c1"), {"a.sh": "#!/bin/sh\necho $FOO ${BAR_2}\n"})
    v = COV.compute(r1, s1, _pol())
    rec("shell_adapter_parses", v["verdict"]["status"] == "pass" and v["discovered"]["env"] == ["BAR_2", "FOO"]
        and not v["unsupported"], (v["verdict"], v["discovered"]))

    r2, s2 = _mk_repo(os.path.join(tmp, "c2"), {"a.py": "print(1)\n"})
    v = COV.compute(r2, s2, _pol(include=["nothing/**"]))
    rec("empty_scope_unverified", v["verdict"]["status"] == "unverified"
        and any("empty-scope" in x for x in v["verdict"]["reasons"]), v["verdict"])

    import datetime
    soon = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=30)).isoformat()
    good = {"reason": "pure util", "owner": "owner-x", "expiry": soon}  # 策略：UTC 日期且 ≤366 天
    v = COV.compute(r2, s2, _pol(env={"allow_no_env_reads": good}))
    rec("allow_no_env_reads_valid_pass", v["verdict"]["status"] == "pass", v["verdict"])
    bad = {"reason": "pure util", "owner": "", "expiry": "2000-01-01"}
    v = COV.compute(r2, s2, _pol(env={"allow_no_env_reads": bad}))
    rec("allow_no_env_reads_invalid_unverified", v["verdict"]["status"] == "unverified"
        and any("no-env-reads" in x for x in v["verdict"]["reasons"]), v["verdict"])

    r3, s3 = _mk_repo(os.path.join(tmp, "c3"), {"tools/a.py": "import os\nX = os.environ['A']\n"})
    v = COV.compute(r3, s3, _pol(exclude=[{"glob": "tools/**", "owner": "o", "reason": "r", "expiry": "2099-01-01"}]))
    rec("protected_tools_excluded_unverified", v["verdict"]["status"] == "unverified"
        and any("protected-path-excluded" in x for x in v["verdict"]["reasons"]), v["verdict"]["reasons"])
    v = COV.compute(r3, s3, _pol(exclude=[{"glob": "tests/**", "owner": "o", "reason": "r", "expiry": "2099-01-01"}]))
    rec("tests_exclude_no_longer_protected_reason", v["verdict"]["status"] == "pass", v["verdict"])

    real_pol = PS.load_merged(REPO)
    if isinstance(real_pol.get("scope"), dict) and not real_pol["scope"].get("name_aliases"):
        real_pol["scope"]["name_aliases"] = ["ZZ_FIXTURE"]
    real_pol["scope"]["include"] = ["**/*.py"]
    real_pol["scope"]["exclude"] = []
    base_pol = json.dumps(real_pol)
    r4 = os.path.join(tmp, "c4")
    os.makedirs(r4, exist_ok=True)
    subprocess.run(["git", "-C", r4, "init", "-q"], check=True)
    open(os.path.join(r4, "gate-policy.json"), "w").write(base_pol)
    os.makedirs(os.path.join(r4, "tools", "gate", "schema"), exist_ok=True)
    open(os.path.join(r4, "tools", "gate", "schema", "policy-1.0.json"), "w").write(SCHEMA)
    open(os.path.join(r4, "a.py"), "w").write("import os\nX = os.environ['A']\n")
    _git_commit(r4)
    base = _git_head(r4)
    cand_pol = json.loads(base_pol)
    cand_pol["scope"]["include"] = ["**/*.sh"]
    open(os.path.join(r4, "gate-policy.json"), "w").write(json.dumps(cand_pol))
    open(os.path.join(r4, "b.sh"), "w").write("echo $B\n")
    _git_commit(r4)
    cand = _git_head(r4)
    v = COV.compute_anchored(r4, base, cand)
    rec("candidate_policy_change_ignored",
        v.get("verdict", {}).get("status") == "pass" and v.get("files_in_scope") == 1
        and "B" not in (v.get("discovered") or {}).get("env", []), (v.get("verdict"), v.get("files_in_scope")))
    return out


def _git_commit(r):
    subprocess.run(["git", "-C", r, "add", "-A", "-f", "."], check=True)
    subprocess.run(["git", "-C", r, "-c", "user.name=g", "-c", "user.email=g@invalid",
                    "commit", "-qm", "c"], check=True)


def _git_head(r):
    return subprocess.run(["git", "-C", r, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def main():
    from tools.gate import _fixture_guard as FG
    from tools.gate import policy_store as _PSG
    FG.require_policy_field(_PSG.load_merged(REPO), "scope.name_aliases", "T5C4 需要 policy.scope.name_aliases 非空（qing 策略夹具）")
    tmp = tempfile.mkdtemp(prefix="t5c4_")
    try:
        res = _cases(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in res if ok)
    print("T5C4_SELFTEST total=%d pass=%d fail=%d" % (len(res), npass, len(res) - npass))
    return 0 if npass == len(res) else 1


if __name__ == "__main__":
    raise SystemExit(main())
