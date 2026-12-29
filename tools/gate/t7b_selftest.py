"""t7b_selftest — T7b：provider 覆盖 + clone 形态 + 编码/文件名 + portability matrix 棘轮。

1. provider：github/api pass；gitlab → UNVERIFIED rc2(provider-not-implemented)；gitea/generic-git → UNVERIFIED rc2(schema)；
   local/event pass；local/api fail rc1（非法组合）。
2. clone 形态：full/shallow/empty/bare/worktree/non-ancestor/not-a-repo —— 探测不崩、标志正确、base_reachable/is_ancestor 正确。
3. 编码/文件名：GBK .py → rc2 files-unparsed；非 ASCII/emoji/全角文件名在 coverage/reconcile/name 扫描中正确。
4. matrix 棘轮：当前 rc0；false→true 未更新 baseline → rc1；true→false 允许(rc0 lowered)；tested 无 evidence → rc1；
   baseline 缺失 → rc2；重复 id / 空 cells → rc1。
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

from tools.gate import clone_shape as CS  # noqa: E402
from tools.gate import coverage as C  # noqa: E402
from tools.gate import matrix_check as MX  # noqa: E402
from tools.gate import reconcile as RC  # noqa: E402
from tools.gate.checks import env_policy as EP  # noqa: E402


def _g(root, *a):
    return subprocess.run(["git", "-C", root] + list(a), capture_output=True, text=True)


def _init_commit(root, files=None, msg="c"):
    os.makedirs(root, exist_ok=True)
    for rel, data in (files or {"a.py": b"print(1)\n"}).items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data if isinstance(data, bytes) else data.encode())
    _g(root, "init", "-q")
    _g(root, "add", "-A", "-f", ".")
    _g(root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", msg)
    return _g(root, "rev-parse", "HEAD").stdout.strip()


def _policy_repo(tmp, name, provider=None, anchor=None):
    root = os.path.join(tmp, name)
    os.makedirs(root, exist_ok=True)
    pol = json.load(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8"))
    pol.setdefault("identity", {"allowed_emails": ["a@b.invalid"], "allowed_email_domains": [],
                                "allowed_bot_idents": [], "allowed_sha_exceptions": []})
    pol.setdefault("scope", {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ"]})
    if provider:
        pol["repo"]["provider"] = provider
    if anchor:
        pol["anchor"]["provider"] = anchor
    env = pol["env"]
    files = list((env.get("allow_dynamic") or {}).get("files") or [])
    for key in ("allow_passwd_files", "expanduser_policy"):
        for e in env.get(key) or []:
            if isinstance(e, dict) and e.get("file"):
                files.append(e["file"])
    for f in files:
        p = os.path.join(root, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write("x=1\n")
    json.dump(pol, open(os.path.join(root, "gate-policy.json"), "w"))
    return root


def _provider_cases(tmp, rec):
    r = EP.run(_policy_repo(tmp, "p_gh", "github", "api"))
    rec("provider_github_api_pass", r["status"] == "pass" and r["rc"] == 0, r.get("detail"))
    r = EP.run(_policy_repo(tmp, "p_gl", "gitlab", "api"))
    rec("provider_gitlab_unverified",
        r["status"] == "unverified" and r["rc"] == 2 and "provider-not-implemented" in r.get("detail", ""), r.get("detail"))
    for nm in ("gitea", "generic-git"):
        r = EP.run(_policy_repo(tmp, "p_" + nm, nm, "api"))
        rec("provider_%s_unverified" % nm.replace("-", "_"),
            r["status"] == "unverified" and r["rc"] == 2, r.get("detail"))
    r = EP.run(_policy_repo(tmp, "p_local_ev", "local", "event"))
    rec("provider_local_event_pass", r["status"] == "pass" and r["rc"] == 0, r.get("detail"))
    r = EP.run(_policy_repo(tmp, "p_local_api", "local", "api"))
    rec("provider_local_api_fail", r["status"] == "fail" and r["rc"] == 1, r.get("detail"))


def _clone_cases(tmp, rec):
    src = os.path.join(tmp, "full")
    _init_commit(src, {"a.py": "1\n"}, "c1")
    open(os.path.join(src, "b.py"), "w").write("2\n")
    _g(src, "add", "-A")
    _g(src, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "c2")
    _g(src, "checkout", "-q", "-b", "side", "HEAD~1")
    open(os.path.join(src, "side.py"), "w").write("3\n")
    _g(src, "add", "-A")
    _g(src, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-qm", "side")
    side_sha = _g(src, "rev-parse", "HEAD").stdout.strip()
    _g(src, "checkout", "-q", "-")
    p = CS.probe(src)
    rec("clone_full_probe",
        p["shallow"] is False and p["bare"] is False and p["worktree"] is False and p["commits"] == 2
        and CS.base_reachable(src, "HEAD~1") and CS.is_ancestor(src, "HEAD~1", "HEAD") is True, p)
    sh = os.path.join(tmp, "shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + src, sh], check=True)
    ps = CS.probe(sh)
    rec("clone_shallow_probe",
        ps["shallow"] is True and ps["commits"] == 1 and CS.base_reachable(sh, "HEAD~1") is False, ps)
    em = os.path.join(tmp, "empty")
    os.makedirs(em)
    _g(em, "init", "-q")
    pe = CS.probe(em)
    rec("clone_empty_probe", pe["commits"] == 0 and pe["head"] is None and "no-commits" in pe["problems"], pe)
    bare = os.path.join(tmp, "bare.git")
    subprocess.run(["git", "clone", "-q", "--bare", src, bare], check=True)
    pb = CS.probe(bare)
    rec("clone_bare_probe", pb["bare"] is True and pb["head"] is not None, pb)
    wt = os.path.join(tmp, "wt2")
    _g(src, "worktree", "add", "-q", wt, "HEAD")
    pw = CS.probe(wt)
    rec("clone_worktree_probe", pw["worktree"] is True, pw)
    rec("base_non_ancestor_false", CS.is_ancestor(src, side_sha, "HEAD") is False, "")
    plain = os.path.join(tmp, "plain")
    os.makedirs(plain)
    rec("not_a_git_repo_safe", "not-a-git-repo" in CS.probe(plain)["problems"], "")


def _encoding_cases(tmp, rec):
    r_gbk = os.path.join(tmp, "gbkrepo")
    sha = _init_commit(r_gbk, {"gbk.py": "x='中文'\n".encode("gbk")})
    pol = {"scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ"]},
           "env": {"allow_no_env_reads": {"reason": "fixture", "owner": "tester", "expiry": (__import__("datetime").datetime.now(__import__("datetime").timezone.utc).date() + __import__("datetime").timedelta(days=30)).isoformat()}}}
    o = C.compute(r_gbk, sha, pol)
    rec("gbk_unparsed_unverified",
        o["verdict"]["rc"] == 2 and o["files_unparsed"] == 1
        and any("files-unparsed" in x for x in o["verdict"]["reasons"]), o["verdict"])
    names = ["测试 文件.py", "🚀_a.py", "ｆｕｌｌ.py"]
    root = os.path.join(tmp, "unirepo")
    os.makedirs(os.path.join(root, "profile", "qing"), exist_ok=True)
    files = {"pkg/" + n: "print(1)\n" for n in names}
    sha2 = _init_commit(root, files)
    json.dump({"version": 1}, open(os.path.join(root, "gate-policy.json"), "w"))
    ov = {"profile": "qing", "identity": {"allowed_emails": ["a@b.invalid"], "allowed_email_domains": [],
                                          "allowed_bot_idents": [], "allowed_sha_exceptions": []},
          "scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ_ALIAS"]}}
    json.dump(ov, open(os.path.join(root, "profile", "qing", "policy_overlay.json"), "w"))
    _g(root, "add", "-A", "-f", ".")
    _g(root, "-c", "user.name=t", "-c", "user.email=a@b.invalid", "commit", "-qm", "c")
    sha2 = _g(root, "rev-parse", "HEAD").stdout.strip()
    o2 = C.compute(root, sha2, {"scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": ["ZZ_ALIAS"]},
                                "env": {"allow_no_env_reads": {"reason": "fixture", "owner": "tester", "expiry": (__import__("datetime").datetime.now(__import__("datetime").timezone.utc).date() + __import__("datetime").timedelta(days=30)).isoformat()}}})
    rec("unicode_filenames_coverage",
        o2["verdict"]["rc"] == 0 and o2["files_in_scope"] == 3 and o2["files_parsed"] == 3,
        (o2["verdict"], o2["files_in_scope"]))
    rr = RC.run(root)
    rec("unicode_filenames_reconcile", rr["rc"] == 0 and rr["scope"]["effective"] == 3 and rr["name"]["hits"] == [],
        (rr.get("problems"), rr.get("scope")))


def _matrix_cases(tmp, rec, root_dir):
    r = MX.check(REPO)
    rec("matrix_current_clean", r["rc"] == 0 and r.get("ok") and r.get("cells", 0) > 0, r.get("problems"))
    cur = json.load(open(os.path.join(REPO, MX.MATRIX), encoding="utf-8"))
    base = os.path.join(REPO, MX.BASELINE)
    d = os.path.join(tmp, "mx")
    os.makedirs(d)
    # false -> true without baseline
    a = json.loads(json.dumps(cur))
    for c in a["cells"]:
        if c["tested"] is False:
            c["tested"] = True
            c["evidence"] = "x"
            break
    p1 = os.path.join(d, "raise.json")
    json.dump(a, open(p1, "w"))
    r1 = MX.check(REPO, current=p1, baseline=base)
    rec("matrix_ratchet_raise_fail", r1["rc"] == 1 and any("ratchet" in x for x in r1["problems"]), r1["problems"][:1])
    # true -> false allowed
    b = json.loads(json.dumps(cur))
    for c in b["cells"]:
        if c["tested"] is True:
            c["tested"] = False
            break
    p2 = os.path.join(d, "lower.json")
    json.dump(b, open(p2, "w"))
    r2 = MX.check(REPO, current=p2, baseline=base)
    rec("matrix_lower_allowed", r2["rc"] == 0 and len(r2.get("lowered", [])) == 1, r2.get("lowered"))
    # tested true without evidence
    e = json.loads(json.dumps(cur))
    for c in e["cells"]:
        if c["tested"] is True:
            c["evidence"] = ""
            break
    p3 = os.path.join(d, "noev.json")
    json.dump(e, open(p3, "w"))
    r3 = MX.check(REPO, current=p3, baseline=base)
    rec("matrix_tested_without_evidence_fail", r3["rc"] == 1 and any("without evidence" in x for x in r3["problems"]),
        r3["problems"][:1])
    r4 = MX.check(REPO, current=os.path.join(REPO, MX.MATRIX), baseline=os.path.join(d, "nope.json"))
    rec("matrix_no_baseline_rc2", r4["rc"] == 2 and any("no-baseline" in x for x in r4["problems"]), r4["problems"][:1])
    dup = json.loads(json.dumps(cur))
    dup["cells"].append(dict(dup["cells"][0]))
    p5 = os.path.join(d, "dup.json")
    json.dump(dup, open(p5, "w"))
    r5 = MX.check(REPO, current=p5, baseline=base)
    rec("matrix_duplicate_id_fail", r5["rc"] == 1, r5["problems"][:1])
    p6 = os.path.join(d, "empty.json")
    json.dump({"cells": []}, open(p6, "w"))
    r6 = MX.check(REPO, current=p6, baseline=base)
    rec("matrix_empty_fail", r6["rc"] == 1, r6["problems"][:1])


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:160]))

    tmp = tempfile.mkdtemp(prefix="t7b_")
    _provider_cases(tmp, rec)
    _clone_cases(tmp, rec)
    _encoding_cases(tmp, rec)
    _matrix_cases(tmp, rec, tmp)
    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T7B_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
