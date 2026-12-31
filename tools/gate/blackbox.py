"""blackbox.py — T7c2：合成/外来仓黑盒入口（ci_entry --repo <path> [--profile <dir>]）。

对任意 git 仓跑新 gate 的本地子集（不需要 gate 代码与该仓同树）：
- clone_shape：no-commits / bare → UNVERIFIED；shallow → UNVERIFIED ANCHOR_SHALLOW_DETECTED（即使其余全过也不假 PASS）
- policy：profile.load_merged_policy(repo, overlay)（缺/坏/schema 拒绝 → UNVERIFIED）
- provider：repo.provider ∈ {github, local}；否则 UNVERIFIED provider-not-implemented
- coverage.compute（adapter/no-adapter/unparsed/empty-scope 契约；env 发现 vs 声明：发现 env ⊄ 声明 env_policy 名 → FAIL env-undeclared）
- reconcile.check_scope / check_names（scope include/exclude reason·owner·expiry；别名命中 → FAIL）
- identity：reconcile2.check_identity（未批准邮箱/提交者 → FAIL）
- secret-literal 扫描：tracked 文件内 token/私钥模式（模式串由片段拼接，源码不出现完整字面）→ FAIL
rc：有 fail → 1；否则有 unverified → 2；全 pass → 0。--json 输出 {"schema":"gate-blackbox-1",...}。
"""
import json
import os
import re
import subprocess

from . import clone_shape as CS
from . import coverage as COV
from . import profile as profile_mod
from . import reconcile as RC
from . import reconcile2 as R2

_PAT = "|".join([
    "".join(["gh", "p", "_"]) + r"[A-Za-z0-9]{30,}",
    "".join(["AK", "IA"]) + r"[0-9A-Z]{16}",
    "".join(["---", "--BEGIN "]) + r"[A-Z ]*PRIVATE KEY-----",
    "".join(["xo", "x"]) + r"[baprs]-[A-Za-z0-9-]{10,}",
])
_SECRET_RE = re.compile(_PAT)


def _tracked(root):
    r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("git ls-files failed")
    return [x for x in r.stdout.split("\0") if x]


def _secret_scan(root):
    hits = []
    for f in _tracked(root):
        p = os.path.join(root, f)
        if not os.path.isfile(p):
            continue
        try:
            txt = open(p, "rb").read().decode("utf-8", errors="ignore")
        except OSError:
            continue
        if _SECRET_RE.search(txt):
            hits.append(f)
    return hits


def _env_undeclared(policy, cov):
    declared = set()
    for e in ((policy.get("env") or {}).get("env_policy") or []):
        if isinstance(e, dict) and isinstance(e.get("name"), str):
            declared.add(e["name"])
    disc = set((cov.get("discovered") or {}).get("env") or [])
    return sorted(disc - declared)


def _checks(root, cov, pol):
    res = []

    def add(cid, status, detail=""):
        res.append({"id": cid, "status": status, "detail": str(detail)[:200]})

    v = cov.get("verdict") or {}
    add("coverage", "pass" if v.get("rc") == 0 else ("fail" if v.get("rc") == 1 else "unverified"), v.get("reasons"))
    und = _env_undeclared(pol, cov)
    add("env-declared", "fail" if und else "pass", ("undeclared=%s" % und) if und else "")
    sc = RC.check_scope(root)
    add("scope", "fail" if sc["problems"] else "pass", sc["problems"])
    nm = RC.check_names(root)
    if nm["problems"]:
        add("name", "fail", nm["problems"])
    elif nm.get("unverified"):
        # T16-s3 R16-s3：name 别名需要 GATE_NAME_ALIAS_KEY 但缺失/不符 → unverified（rc=2），
        # 与主门禁 check_name_hygiene 三态一致（fail-closed，不放行）
        add("name", "unverified", nm.get("unverified") or [])
    else:
        add("name", "pass", "")
    idn = R2.check_identity(root)
    add("identity", "fail" if idn.get("problems") else "pass", idn.get("unapproved") or idn.get("problems"))
    sec = _secret_scan(root)
    add("secret-literal", "fail" if sec else "pass", sec)
    return res


def run(repo, profile=None):
    root = os.path.abspath(repo)
    out = {"schema": "gate-blackbox-1", "repo": root, "rc": 2, "status": "unverified", "checks": [], "problems": []}
    shape = CS.probe(root)
    if "not-a-git-repo" in shape["problems"] or "no-commits" in shape["problems"] or shape.get("bare"):
        out["problems"].append("clone-shape: %s" % (shape.get("problems") or ["bare"]))
        out["shape"] = shape
        return out
    if shape.get("shallow"):
        out["problems"].append("ANCHOR_SHALLOW_DETECTED: shallow repo (need full-depth clone)")
    try:
        pol = profile_mod.load_merged_policy(root, profile=profile) if profile else profile_mod.load_merged_policy(root)
    except Exception as e:  # noqa: BLE001  # reason: policy/profile 缺失/坏 → fail-closed
        out["problems"].append("policy-unverified: %s: %s" % (type(e).__name__, str(e)[:160]))
        out["shape"] = shape
        return out
    prov = ((pol.get("repo") or {}) if isinstance(pol.get("repo"), dict) else {}).get("provider")
    if prov not in ("github", "local"):
        out["problems"].append("provider-unsupported: repo.provider=%r (supported: github, local; gitlab/gitea/local-git 未实现)" % (prov,))
        out["shape"] = shape
        return out
    cov = COV.compute(root, shape["head"], pol)
    out["checks"] = _checks(root, cov, pol)
    out["shape"] = {k: shape.get(k) for k in ("bare", "shallow", "worktree", "commits", "head")}
    statuses = [c["status"] for c in out["checks"]]
    if "fail" in statuses:
        rc, st = 1, "fail"
    elif "unverified" in statuses or out["problems"]:
        rc, st = 2, "unverified"
    else:
        rc, st = 0, "pass"
    out["rc"], out["status"] = rc, st
    return out


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="T7c2 blackbox gate for arbitrary repo")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = run(a.repo, a.profile)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, sort_keys=True))
    else:
        print("BLACKBOX rc=%d status=%s repo=%s" % (res["rc"], res["status"], res["repo"]))
        for c in res["checks"]:
            print("  %-14s %s %s" % (c["id"], c["status"], c["detail"]))
        for p in res["problems"]:
            print("  problem: " + p)
    return res["rc"]


if __name__ == "__main__":
    raise SystemExit(main())
