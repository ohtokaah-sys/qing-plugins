"""reconcile.py — T6c1：scope / name 全量对账（只读；JSON 输出 + rc）。

对账项：
- scope：merged policy 的 `scope.include`/`scope.exclude` vs `git ls-files` 全集：
  include 命中集、exclude 命中集、有效集（effective）、无 adapter 文件（非 .py/.sh）；
  exclude 每条必须含 glob/reason/owner/expiry；空 include/空有效集/非法 exclude → problems（fail）。
- name：merged policy 的 `scope.name_aliases` vs tracked 文件（UTF-8/UTF-16/UTF-32 尝试解码），
  别名定义文件按**精确仓内路径**豁免（根 gate-policy.json / release-gate.policy.yaml；
  profile/<name>/deployment_literals.json / policy_overlay.json）且只剔除 plain 别名本身，其余照扫；
  与 check_name_hygiene.is_exempt_policy_file 同口径（迭代19-B5 F18-03：不再按 basename）。命中 → problems。
返回 rc：0 干净 / 1 有问题 / 2 不可判（policy 或 git 不可用，fail-closed）。
"""
import fnmatch
import json
import os
import subprocess

from . import profile as profile_mod

ADAPTER_EXTS = (".py", ".sh")


def _tracked(root):
    r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("git ls-files failed")
    return [x for x in r.stdout.split("\0") if x]


def _read_text(path):
    raw = open(path, "rb").read()
    for enc in ("utf-8", "utf-16", "utf-32"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return raw.decode("utf-8", errors="ignore")


def _scope_problems(scope):
    problems = []
    includes = scope.get("include")
    excludes = scope.get("exclude")
    if not isinstance(includes, list) or not includes or any(not isinstance(x, str) or not x for x in includes):
        problems.append("scope.include empty/invalid")
    if not isinstance(excludes, list):
        problems.append("scope.exclude not list")
        excludes = []
    for e in excludes:
        problems += _exclude_entry_errs(e)
    return problems, includes or [], excludes


def _exclude_entry_errs(e):
    if not isinstance(e, dict):
        return ["exclude entry not object: %r" % (e,)]
    errs = []
    if not isinstance(e.get("expiry"), str) or not (e.get("expiry") or "").strip():
        errs.append("exclude entry missing expiry: %r" % (e.get("glob"),))   # T6c1：字面消费 expiry
    for k in ("glob", "reason", "owner"):
        if not isinstance(e.get(k), str) or not (e.get(k) or "").strip():
            errs.append("exclude entry missing %s: %r" % (k, e.get("glob")))
    return errs


def check_scope(root):
    pol = profile_mod.load_merged_policy(root)
    scope = pol.get("scope") or {}
    problems, includes, excludes = _scope_problems(scope)
    tracked = _tracked(root)
    inc = [f for f in tracked if any(fnmatch.fnmatch(f, p) for p in includes)]
    exc = [f for f in inc if any(isinstance(e, dict) and e.get("glob") and fnmatch.fnmatch(f, e["glob"]) for e in excludes)]
    eff = [f for f in inc if f not in set(exc)]
    no_adapter = [f for f in eff if os.path.splitext(f)[1] not in ADAPTER_EXTS]
    if not eff:
        problems.append("scope effective set empty")
    return {"tracked": len(tracked), "included": len(inc), "excluded": len(exc), "effective": len(eff),
            "no_adapter": no_adapter, "problems": problems}


def _alias_key_problem(hashes):
    from tools.check_name_hygiene import _canary_ok
    if not any(alg == "hmac-sha256" for _k, _hx, alg in hashes):
        return None
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        return "name-alias-key missing"
    if not _canary_ok(hashes):
        return "name-alias-key-mismatch"
    return None


def check_names(root):
    pol = profile_mod.load_merged_policy(root)
    aliases = (pol.get("scope") or {}).get("name_aliases")
    problems = []
    if not isinstance(aliases, list) or not aliases or any(not isinstance(a, str) or not a for a in aliases):
        problems.append("scope.name_aliases empty/invalid")
        aliases = []
    # 别名支持两种形态：plain 与 hmac-sha256:<len>:<hex>（规范化行滑动窗口哈希；关键 fail-closed）
    from tools.check_name_hygiene import _line_hit, _norm, _split_aliases, is_exempt_policy_file
    plain, hashes = _split_aliases(aliases)
    unverified = []
    _kp = _alias_key_problem(hashes)
    if _kp:
        # T16-s3 R16-s3：无 key / key 不对齐 → 三态 unverified（rc=2，fail-closed 不放行），
        # 与主门禁 check_name_hygiene（UNVERIFIED(name-key)）一致，不当成 fail。
        unverified.append(_kp)
        hashes = []
    cache = {}
    hits = []
    scanned = 0
    for f in _tracked(root):
        p = os.path.join(root, f)
        if not os.path.isfile(p):
            continue
        scanned += 1
        try:
            text = _read_text(p)
        except OSError:
            continue
        if is_exempt_policy_file(f):
            # 与 check_name_hygiene 同口径：只剔除 plain 别名本身，剩余内容照常扫（不再整文件跳过）
            for a in plain:
                text = text.replace(a, "")
        for i, line in enumerate(text.splitlines(), 1):
            if _line_hit(_norm(line), plain, hashes, cache):
                hits.append("%s:%d" % (f, i))
    if hits:
        problems.append("alias hits=%d" % len(hits))
    return {"aliases": len(aliases), "scanned": scanned, "hits": hits[:20],
            "problems": problems, "unverified": unverified}


def run(root=".", full=False):
    root = os.path.abspath(root)
    try:
        sc = check_scope(root)
        nm = check_names(root)
    except Exception as e:  # noqa: BLE001  # reason: 对账不可判 → rc2 fail-closed
        return {"ok": False, "rc": 2, "error": "%s: %s" % (type(e).__name__, e)}
    problems = ["scope: %s" % x for x in sc["problems"]] + ["name: %s" % x for x in nm["problems"]]
    unverified = ["name: %s" % x for x in nm.get("unverified", [])]
    res = {"ok": True, "rc": 0, "scope": sc, "name": nm, "problems": problems, "unverified": unverified}
    if full:
        from . import reconcile2 as R2
        reg = R2.check_registry(root)
        idn = R2.check_identity(root)
        att = R2.check_attack_surface(root)
        problems += ["registry: %s" % x for x in reg.get("problems", [])]
        problems += ["identity: %s" % x for x in idn.get("problems", [])]
        problems += ["attack_surface: %s" % x for x in att.get("problems", [])]
        res.update({"registry": reg, "identity": idn, "attack_surface": att})
    res["problems"] = problems
    res["ok"] = not problems
    res["rc"] = 1 if problems else (2 if unverified else 0)
    return res


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="T6c1 scope/name reconciliation")
    ap.add_argument("--root", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--full", action="store_true", help="T6c2: include registry/identity/attack_surface")
    args = ap.parse_args(argv)
    res = run(args.root, full=args.full)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, sort_keys=True))
    else:
        print("RECONCILE rc=%d ok=%s scope(eff=%d no_adapter=%d) name(scanned=%d hits=%d)" % (
            res["rc"], res.get("ok"), (res.get("scope") or {}).get("effective", -1),
            len((res.get("scope") or {}).get("no_adapter") or []), (res.get("name") or {}).get("scanned", -1),
            len((res.get("name") or {}).get("hits") or [])))
        for p in res.get("problems") or []:
            print("  - " + p)
        if res.get("error"):
            print("  error: " + res["error"])
    return res["rc"]


if __name__ == "__main__":
    raise SystemExit(main())
