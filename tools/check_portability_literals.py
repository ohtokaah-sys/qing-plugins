#!/usr/bin/env python3
"""迭代10-T6：可移植性静态扫描 —— 门禁代码/默认配置里不得出现本部署的字面身份。

被禁字面不写死在代码：从 `<root>/release-gate.policy.yaml` 推导
  - repo.slug 的 owner（GitHub 组织/用户名）
  - identity.allowed_emails 的本地部分
  - scope.name_aliases（姓名/别名表）
扫描范围：tools/ packages/ scripts/ examples/ demo/ 下的 .py/.yaml/.yml/.sh/.json/.toml，
排除 tests*/ docs/ __pycache__/ 与 policy 文件自身（部署差异允许只在 policy 里）。
无 policy / 空推导 → UNVERIFIED rc=2（不静默放行）。
输出 HIT <file>:<line>；结尾 SUMMARY；rc 0=零命中 / 1=有命中 / 2=UNVERIFIED。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 迭代17-B6：consumer 自声明——经 policy_override_obj 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "policy_override_obj"
DIRS = ("tools", "packages", "scripts", "examples", "demo")
EXTS = (".py", ".yaml", ".yml", ".sh", ".json", ".toml")
SKIP_DIR = ("tests", "__pycache__", ".git", "docs", "fixtures", "test")
SKIP_FILES = ("release-gate.policy.yaml", "tools/check_portability_literals.py")


def _rgp_mod():
    import importlib.util as _iu
    n = "_pl_rgp"
    mod = sys.modules.get(n)
    if mod is None:
        sp = _iu.spec_from_file_location(
            n, os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_gate_policy.py"))
        if sp is None or sp.loader is None:
            return None
        mod = _iu.module_from_spec(sp)
        sys.modules[n] = mod
        sp.loader.exec_module(mod)
    return mod


def _deploy_literals(root):
    """从 policy 推导本部署字面 → (list|None, err)。"""
    p = os.path.join(root, "release-gate.policy.yaml")
    try:
        try:
            from tools.gate.policy_override import policy_override_obj
        except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
            import importlib.util as _iu0
            _sp0 = _iu0.spec_from_file_location("_b12_po", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate", "policy_override.py"))
            _m0 = _iu0.module_from_spec(_sp0)
            _sp0.loader.exec_module(_m0)
            policy_override_obj = _m0.policy_override_obj
        d = policy_override_obj(p, root)
        if d is None:
            if not os.path.isfile(p):
                return None, "no-policy"
            mod = _rgp_mod()
            if mod is None:
                return None, "policy-loader-missing"
            chk = mod.check_file(p, repo_root=root)
            if chk.get("rc") != 0:
                return None, "policy-invalid:%s" % "; ".join(chk.get("errors") or [])[:150]
            d, _c, _m = mod._load_yaml(p)
        out = set()
        slug = str((d.get("repo") or {}).get("slug") or "")
        if "/" in slug:
            owner = slug.split("/", 1)[0].strip()
            if owner:
                out.add(owner)
        for e in ((d.get("identity") or {}).get("allowed_emails") or []):
            e = str(e).strip()
            if "@" not in e:
                continue
            local, _, domain = e.partition("@")
            if domain == "users.noreply.github.com":
                continue  # GitHub noreply 身份，非部署机密
            if domain == "local":
                # 仅针对 policy 里该条 @local 身份本身：整串邮箱做精确 token 字面
                # （不再后缀整类放宽 *@local；也不派生裸本地部分——profile 名等正常词会误伤）
                if len(e) >= 2:
                    out.add(e)
                continue
            if len(local) >= 2:
                out.add(local)
        for a in (((d.get("scope") or {}).get("name_aliases")) or []):
            a = str(a).strip()
            if len(a) >= 2:
                out.add(a)
        out = {x for x in out if x and len(x) >= 2}
        if not out:
            return None, "empty-deploy-literals"
        return sorted(out, key=len, reverse=True), ""
    except Exception as exc:  # noqa: BLE001 - 加载失败 → UNVERIFIED
        return None, "policy-error:%r" % (exc,)


def scan(root=None):
    root = root or ROOT
    lits, err = _deploy_literals(root)
    if lits is None:
        return 2, ["UNVERIFIED(portability-policy)：%s" % err]
    # 含 "@" 的字面（如 policy 的 @local 身份）按精确 token 匹配，不命中子串
    def _lit_rx(x):
        if "@" in x:
            return r"(?<![\w.+-])" + re.escape(x) + r"(?![\w.+-])"
        return re.escape(x)

    rx = re.compile("|".join(_lit_rx(x) for x in lits))
    hits = []
    scanned = 0
    for base in DIRS:
        base_p = os.path.join(root, base)
        if not os.path.isdir(base_p):
            continue
        for dp, dn, fn in os.walk(base_p):
            dn[:] = [d for d in dn if d not in SKIP_DIR and not d.startswith("test_")]
            for f in fn:
                if not f.endswith(EXTS):
                    continue
                rel = os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/")
                if rel in SKIP_FILES:
                    continue
                p = os.path.join(dp, f)
                try:
                    text = open(p, encoding="utf-8", errors="replace").read()
                except OSError:
                    hits.append((rel, 0, "<unreadable>"))
                    continue
                scanned += 1
                for i, ln in enumerate(text.splitlines(), 1):
                    m = rx.search(ln)
                    if m:
                        hits.append((rel, i, m.group(0)))
    lines = ["HIT %s:%d (%s)" % (f, i, tok) for f, i, tok in hits]
    if hits:
        lines.append("FAIL portability-literals hits=%d scanned=%d literals=%d source=policy-derived"
                     % (len(hits), scanned, len(lits)))
        return 1, lines
    lines.append("OK portability-literals scanned=%d literals=%d hits=0 (deployment literals only in policy)"
                 % (scanned, len(lits)))
    return 0, lines


def selftest():
    import json
    import shutil
    import subprocess
    import tempfile
    tmp = tempfile.mkdtemp(prefix="pl-selftest-")
    ok = True

    def mk(name, owner, files, pol=True, emails=None):
        d = os.path.join(tmp, name)
        os.makedirs(os.path.join(d, "tools"), exist_ok=True)
        if pol:
            p = {"version": 1,
                 "repo": {"provider": "local-git", "slug": owner + "/widget",
                          "protected_refs": ["refs/heads/main"], "remote_url": None},
                 "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                            "ledger_path": None, "bootstrap_tag": "v0"},
                 "identity": {"default": "deny",
                              "allowed_emails": (["bot@" + owner + ".example"] if emails is None else emails),
                              "allowed_email_domains": [], "allowed_bot_idents": [],
                              "allowed_sha_exceptions": [], "signed_commits": "off",
                              "allowed_signing_keys": []},
                 "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [],
                           "name_aliases": ["zzq"]},
                 "ratchet": {"source": "anchor"}, "verdicts": {"unverified_exit_code": 2}}
            with open(os.path.join(d, "release-gate.policy.yaml"), "w", encoding="utf-8") as fh:
                json.dump(p, fh, ensure_ascii=True)
        for rel, txt in files.items():
            fp = os.path.join(d, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(txt)
        return d

    def chk(name, cond, detail=None):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + ((" " + str(detail)) if detail is not None else ""))
        ok = ok and cond

    try:
        d1 = mk("clean", "acme-a", {"tools/a.py": "x = 1\n", "tests/t.py": "owner = 'acme-a'\n"})
        rc1, _ = scan(d1)
        chk("clean code + tests excluded → rc=0", rc1 == 0, rc1)
        d2 = mk("hit", "acme-a", {"tools/a.py": "USER = 'acme-a'\n"})
        rc2, l2 = scan(d2)
        chk("deployment owner literal in code → rc=1", rc2 == 1 and any("tools/a.py" in x for x in l2), rc2)
        d3 = mk("policy_only", "acme-a", {"tools/a.py": "x = 1\n"})
        rc3, _ = scan(d3)
        chk("literal only inside policy → rc=0", rc3 == 0, rc3)
        d4 = mk("nopolicy", "acme-a", {"tools/a.py": "x = 1\n"}, pol=False)
        rc4, _ = scan(d4)
        chk("no policy → rc=2", rc4 == 2, rc4)
        # alias literal from name_aliases detected too
        d5 = mk("alias", "acme-a", {"tools/b.py": "N = '" + "zzq" + "'\n"})
        rc5, l5 = scan(d5)
        chk("name alias literal in code → rc=1", rc5 == 1 and any("tools/b.py" in x for x in l5), rc5)
        # @local 身份：仅 policy 该条邮箱整串被扫（token 级），不再 *@local 整类豁免
        d6 = mk("local_hit", "acme-a", {"tools/c.py": "E = 'bot@local'\n"}, emails=["bot@local"])
        rc6, l6 = scan(d6)
        chk("@local 身份硬编码进代码 → rc=1", rc6 == 1 and any("tools/c.py" in x for x in l6), rc6)
        d7 = mk("local_bare", "acme-a", {"tools/d.py": "P = 'bot'\n"}, emails=["bot@local"])
        rc7, _ = scan(d7)
        chk("@local 不派生裸本地部分（profile 名等不误伤）→ rc=0", rc7 == 0, rc7)
        d8 = mk("local_substr", "acme-a", {"tools/e.py": "E = 'xbot@local'\n"}, emails=["bot@local"])
        rc8, _ = scan(d8)
        chk("@local 子串不算命中（token 级）→ rc=0", rc8 == 0, rc8)
        d9 = mk("local_other", "acme-a", {"tools/f.py": "E = 'other@local'\n"}, emails=["bot@local"])
        rc9, _ = scan(d9)
        chk("另一条 @local 身份不误报 → rc=0", rc9 == 0, rc9)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST portability-literals " + ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    if "--selftest" in sys.argv[1:]:
        sys.exit(emit_step_from_rc("portability_literals", selftest(), total=1))
    rc, lines = scan()
    for ln in lines:
        print(ln)
    sys.exit(emit_step_from_rc("portability_literals", rc, total=max(1, len(lines))))
