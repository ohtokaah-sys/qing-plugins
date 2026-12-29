"""reconcile2.py — T6c2：registry / identity / attack_surface 对账（只读，供 reconcile 汇总）。

- registry：tools/gate/checks/*.py（registry.discover）↔ GateManifest check:* → 差集/空壳/重复 id/缺 contract。
- identity：merged policy identity（allowed_emails/domains/bot_idents/sha_exceptions）↔ `git log` 全部提交的作者/提交者身份。
- attack_surface：tools/attack_surface_check.py --check --anchor-sha HEAD 实测 ↔ attack_surface.json rows / md 一致。
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

from . import profile as profile_mod
from . import registry as registry_mod


def _git(root, args):
    return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=120)


def check_registry(root, checks_dir=None):
    root = os.path.abspath(root)
    res = registry_mod.discover(checks_dir)
    problems = list(res.get("errors") or [])
    reg_ids = [e["contract"]["id"] for e in res.get("checks") or []]
    dups = sorted({i for i in reg_ids if reg_ids.count(i) > 1})
    if dups:
        problems.append("duplicate check ids: %s" % dups)
    import glob as _glob
    prof_checks = []
    for prof_dir in sorted(_glob.glob(os.path.join(root, "profile", "*", "checks"))):
        if os.path.isdir(prof_dir):
            found = [f for f in os.listdir(prof_dir) if f.endswith(".py") and not f.startswith("_")]
            prof_checks.extend("profile/%s/checks/%s" % (os.path.basename(os.path.dirname(prof_dir)), f) for f in found)
    if prof_checks:
        problems.append("profile/*/checks present but not wired: %s" % prof_checks)
    try:
        man = json.load(open(os.path.join(root, "gate-manifest.json"), encoding="utf-8"))
        man_ids = sorted(it["id"][len("check:"):] for it in man.get("items", [])
                         if it.get("kind") == "check" and it.get("id", "").startswith("check:"))
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: manifest 不可读 → fail-closed
        return {"problems": ["manifest unreadable: %r" % (e,)], "registered": sorted(reg_ids), "manifest": []}
    missing_in_manifest = sorted(set(reg_ids) - set(man_ids))
    extra_in_manifest = sorted(set(man_ids) - set(reg_ids))
    if missing_in_manifest:
        problems.append("registered but not in manifest: %s" % missing_in_manifest)
    if extra_in_manifest:
        problems.append("manifest check not registered: %s" % extra_in_manifest)
    return {"registered": sorted(reg_ids), "manifest": man_ids, "count": len(reg_ids),
            "profile_checks": prof_checks, "problems": problems}


def _sha_exc_ok(ident, sha, today):
    for e in (ident.get("allowed_sha_exceptions") or []):
        if isinstance(e, dict) and e.get("sha") == sha:
            exp = str(e.get("expires") or "")
            if exp and exp >= today:
                return True
    return False


def _domain_ok(ident, email):
    for d in (ident.get("allowed_email_domains") or []):
        if isinstance(d, str) and d and email.endswith("@" + d.lstrip("@")):
            return True
    return False


def _ident_ok(ident, email, name, sha, today):
    if not isinstance(ident, dict):
        return False
    if _sha_exc_ok(ident, sha, today):
        return True
    em = (email or "").strip().lower()
    if em in [str(x).strip().lower() for x in (ident.get("allowed_emails") or [])]:
        return True
    if _domain_ok(ident, em):
        return True
    bots = ident.get("allowed_bot_idents") or []
    return isinstance(bots, list) and (("%s <%s>" % (name, email)) in bots)


def check_identity(root):
    root = os.path.abspath(root)
    today = datetime.now(timezone.utc).date().isoformat()
    try:
        pol = profile_mod.load_merged_policy(root)
    except Exception as e:  # noqa: BLE001  # reason: policy/profile 不可读 → fail-closed
        return {"problems": ["policy/overlay unreadable: %s" % (e,)]}
    ident = pol.get("identity")
    problems = []
    if not isinstance(ident, dict):
        problems.append("identity missing/invalid")
        return {"problems": problems}
    r = _git(root, ["log", "--format=%H|%ae|%ce|%an|%cn"])
    if r.returncode != 0:
        return {"problems": ["git log failed"]}
    total, bad = 0, []
    for ln in r.stdout.splitlines():
        parts = ln.split("|")
        if len(parts) != 5:
            continue
        sha, ae, ce, an, cn = parts
        total += 1
        if not _ident_ok(ident, ae, an, sha, today):
            bad.append("%s author %s <%s>" % (sha[:12], an, ae))
        if not _ident_ok(ident, ce, cn, sha, today):
            bad.append("%s committer %s <%s>" % (sha[:12], cn, ce))
    if bad:
        problems.append("unapproved identities=%d" % len(bad))
    return {"commits": total, "unapproved": bad[:10], "problems": problems}


def _as_json_rows(root):
    try:
        aj = json.load(open(os.path.join(root, "tools", "attack_surface.json"), encoding="utf-8"))
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: 对账数据不可读 → fail-closed
        return None, "attack_surface.json unreadable: %r" % (e,)
    return len((aj.get("rows") or aj.get("envs") or []) if isinstance(aj, dict) else aj), ""


def _as_declared(root):
    try:
        pol = profile_mod.load_merged_policy(root)
    except Exception as e:  # noqa: BLE001  # reason: policy 不可读 → fail-closed
        return None, "policy unreadable: %s" % (e,)
    env = pol.get("env") or {}
    return {"env_policy": len(env.get("env_policy") or []),
            "allow_dynamic_files": len((env.get("allow_dynamic") or {}).get("files") or []),
            "expanduser_policy": len(env.get("expanduser_policy") or [])}, ""


def check_attack_surface(root):
    root = os.path.abspath(root)
    head = (_git(root, ["rev-parse", "HEAD"]).stdout or "").strip()
    if not head:
        return {"problems": ["git HEAD unknown"]}
    p = subprocess.run([sys.executable, "-B", os.path.join(root, "tools", "attack_surface_check.py"),
                        "--check", "--anchor-sha", head], capture_output=True, text=True, timeout=180, cwd=root)
    out = (p.stdout or "") + (p.stderr or "")
    ok_line = out.strip().splitlines()[-1] if out.strip() else ""
    problems = []
    if p.returncode != 0:
        problems.append("attack_surface --check rc=%d: %s" % (p.returncode, ok_line[:120]))
    m_rows = re.search(r"rows=(\d+)", ok_line)
    m_envs = re.search(r"envs=(\d+)", ok_line)
    rows_json, e1 = _as_json_rows(root)
    declared, e2 = _as_declared(root)
    problems += [x for x in (e1, e2) if x]
    reported_rows = int(m_rows.group(1)) if m_rows else None
    if rows_json is not None and reported_rows != rows_json:
        problems.append("rows mismatch: tool=%s json=%s" % (reported_rows, rows_json))
    if "md=一致" not in ok_line:
        problems.append("md not consistent")
    return {"tool_line": ok_line[:200], "reported_rows": reported_rows,
            "reported_envs": int(m_envs.group(1)) if m_envs else None,
            "json_rows": rows_json, "declared": declared, "problems": problems}
