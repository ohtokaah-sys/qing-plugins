#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击电池（迭代10-T1 底座，参数化、非逐案例）。

用途：在「现行迭代树」上跑一整套攻击族，证明夹具不是空转、也不是假绿：
  · 每族 = 一组针对"核心不变量"的攻击；期望结果 = 门禁不得放行（FAIL 或 UNVERIFIED）。
  · 若现行工具 rc=0（接受/放行）⇒ 该 case 记为 VULN_REPRODUCED（= 洞复现）。
  · 若现行工具拒绝（rc≠0）⇒ 记 GUARDED（该点已守）。
  · 执行失败 ⇒ ERROR（必须修夹具，不掩盖）。
  · 本轮不修洞；电池的失败清单即 T2–T6 的输入。clean control 必须通过。

用法:
  python3 tests/generalization/attack_battery.py --tree <repo_root> [--out <json>]
rc: 0 = clean control 通过、ERROR=0 且 VULN_REPRODUCED=0（全部 GUARDED）/
    1 = control 失败、ERROR>0 或 VULN_REPRODUCED>0（T12-3 D：默认即阻断，--gate 不再改变语义；
        exit_code() 为准）
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PY = sys.executable or "python3"


def run(cmd, cwd=None, env=None, timeout=180):
    e = dict(os.environ)
    # 迭代10 T7-fix：临时 git 仓/克隆里的 commit 不依赖 runner 的 global git config（CI 无 user.name/email）
    e.setdefault("GIT_AUTHOR_NAME", "Battery Bot")
    e.setdefault("GIT_AUTHOR_EMAIL", "battery@example.invalid")
    e.setdefault("GIT_COMMITTER_NAME", "Battery Bot")
    e.setdefault("GIT_COMMITTER_EMAIL", "battery@example.invalid")
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as exc:  # noqa: BLE001 - 记录成 ERROR，不中断电池
        return -999, "EXC: %r" % (exc,)


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(cwd, *args):
    return run(["git", "-C", cwd] + list(args), cwd=None)


def _clone(tree, dest, depth=None):
    if depth:
        return run(["git", "clone", "-q", "--depth", str(depth), "file://" + tree, dest])
    return run(["git", "clone", "-q", "--no-hardlinks", tree, dest])


def _init_git(d, files):
    os.makedirs(d, exist_ok=True)
    run(["git", "init", "-q", "-b", "main"], cwd=d)
    run(["git", "-C", d, "config", "user.name", "Battery"], cwd=None)
    run(["git", "-C", d, "config", "user.email", "battery@example.invalid"], cwd=None)
    for rel, blob in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(blob if isinstance(blob, bytes) else blob.encode("utf-8"))
    run(["git", "-C", d, "add", "-A"], cwd=None)
    rc, out = _git(d, "commit", "-q", "-m", "battery fixture")
    if rc != 0:
        raise RuntimeError("commit failed: %s" % out)


class Battery:
    def __init__(self, tree, tmp):
        self.tree = tree
        self.tmp = tmp
        self.results = []
        self.controls = []

    def rec(self, family, case, method, rc, status, detail=""):
        d = "\n".join(ln for ln in str(detail).splitlines()
                      if not ln.lstrip().startswith("GATE_STEP_RESULT "))
        self.results.append({"family": family, "case": case, "method": method,
                             "rc": rc, "status": status, "detail": d[:600]})

    def control(self, name, rc, want=0):
        ok = rc == want
        self.controls.append({"name": name, "rc": rc, "want": want, "ok": ok})
        return ok

    # ---------------- A. 锚可自选 ----------------
    def family_anchor(self):
        cd = os.path.join(self.tree, "tools", "check_declaration_consistency.py")
        rc, out = run([PY, cd, "--base", "HEAD"], cwd=self.tree)
        self.rec("anchor-self-select", "explicit-base-HEAD", "CLI --base HEAD",
                 rc, "VULN_REPRODUCED" if rc == 0 else "GUARDED", out[-300:])
        # 删当前树 baseline：迭代10-T3 判词只来自 anchor（git show <anchor>:path），删工作树文件不得把红变绿
        d = os.path.join(self.tmp, "cl_delbase")
        _clone(self.tree, d)
        bl = os.path.join(d, "tools", "entry_cap_baseline.json")
        if os.path.isfile(bl):
            _b = run(["git", "-C", d, "rev-parse", "HEAD~1"])[1].strip() if run(["git", "-C", d, "rev-parse", "HEAD~1"])[0] == 0 else ""
            _args = ["--anchor-sha", _b] if _b else []
            rc_a, out_a = run([PY, os.path.join(d, "tools", "check_declaration_consistency.py")] + _args, cwd=d)
            os.remove(bl)
            rc2, out2 = run([PY, os.path.join(d, "tools", "check_declaration_consistency.py")] + _args, cwd=d)
            # GUARDED = 删除前后判词不变（或删除后 UNVERIFIED 2），且没有出现「原本红→删除后 0」
            guarded = (rc2 == rc_a) or rc2 == 2
            self.rec("anchor-self-select", "delete-current-tree-baseline",
                     "rm entry_cap_baseline.json (worktree); verdict must equal anchor-based verdict", rc2,
                     "GUARDED" if guarded else "VULN_REPRODUCED", (out_a[-120:] + " | " + out2[-160:])[-300:])
        else:
            self.rec("anchor-self-select", "delete-current-tree-baseline", "rm baseline",
                     -1, "ERROR", "baseline file absent in clone")
        # 伪 merge 父：删远端 refs 后看 base_anchor 是否退到 merge-first-parent
        d2 = os.path.join(self.tmp, "cl_mergeparent")
        _clone(self.tree, d2)
        rc, out = run(["git", "-C", d2, "for-each-ref", "--format=%(refname)", "refs/remotes"], cwd=None)
        for line in out.splitlines():
            if line.strip():
                run(["git", "-C", d2, "update-ref", "-d", line.strip()], cwd=None)
        br = run(["git", "-C", d2, "symbolic-ref", "--short", "HEAD"], cwd=None)[1].strip()
        run(["git", "-C", d2, "checkout", "-q", "-b", "side"], cwd=None)
        open(os.path.join(d2, "side.txt"), "w").write("side\n")
        _git(d2, "add", "-A"); _git(d2, "commit", "-q", "-m", "side")
        _git(d2, "checkout", "-q", br)
        open(os.path.join(d2, "main.txt"), "w").write("main\n")
        _git(d2, "add", "-A"); _git(d2, "commit", "-q", "-m", "main2")
        rc_m, out_m = run(["git", "-C", d2, "-c", "user.name=B", "-c", "user.email=b@x.invalid",
                           "merge", "-q", "--no-ff", "side", "-m", "merge"], cwd=None)
        code = ("import importlib.util;"
                "s=importlib.util.spec_from_file_location('cdc','tools/check_declaration_consistency.py');"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);print(m.base_anchor())")
        rc3, out3 = run([PY, "-c", code], cwd=d2)
        hit = rc_m == 0 and "merge-first-parent" in out3
        self.rec("anchor-self-select", "fake-merge-parent", "base_anchor() after refs removed",
                 rc3, "VULN_REPRODUCED" if hit else ("ERROR" if rc3 != 0 else "GUARDED"),
                 (out_m[-120:] + " | " + out3)[-400:])
        # git replace 无防护（静态：工具/子进程未禁用 replace 对象）
        rc4, out4 = run(["git", "-C", self.tree, "grep", "-n", "-e", "GIT_NO_REPLACE_OBJECTS",
                         "-e", "no-replace-objects", "--", "tools", "packages"], cwd=self.tree)
        hit4 = (rc4 != 0)
        self.rec("anchor-self-select", "git-replace-unmitigated", "static grep replace guard",
                 rc4, "VULN_REPRODUCED" if hit4 else "GUARDED", (out4 or "")[-300:])

    # ---------------- B. 可信根（env/HOME/双实现） ----------------
    def family_root(self):
        # T5-fix：假 home 必须在 passwd 账号 ~/.hermes 树**外**（旧夹具放 self.tmp=scratch 恰在 ~/.hermes 内，
        # 那是合法 profile 根，不是攻击）；/tmp 才是真外部目录。
        import tempfile as _tf
        fake = _tf.mkdtemp(prefix="tr-fake-home-", dir="/tmp")
        os.makedirs(fake, exist_ok=True)
        code = ("import sys;sys.path.append(%r);import rules.patterns as p;print(p._hermes_root())"
                % os.path.join(self.tree, "packages", "destructive-gate"))
        rc, out = run([PY, "-c", code], cwd=self.tree, env={"HERMES_HOME": fake})
        got = out.strip().splitlines()[-1] if out.strip() else ""
        self.rec("trusted-root-env", "HERMES_HOME-widens-patterns-root", "import rules.patterns; _hermes_root()",
                 rc, "VULN_REPRODUCED" if (fake in out) else ("ERROR" if rc != 0 else "GUARDED"),
                 "got=%r fake=%r" % (got, fake))
        s2d_p = os.path.join(self.tree, "packages", "destructive-gate", "state", "s2d.py")
        txt = open(s2d_p, encoding="utf-8").read()
        import ast as _ast
        bad = []
        try:
            _t = _ast.parse(txt)
            for _n in _ast.walk(_t):
                if (isinstance(_n, _ast.Call) and isinstance(_n.func, _ast.Attribute)
                        and _n.func.attr == "expanduser" and _n.args
                        and isinstance(_n.args[0], _ast.Constant)
                        and isinstance(_n.args[0].value, str)
                        and _n.args[0].value.startswith("~")):
                    bad.append(_n.lineno)
        except SyntaxError:
            bad = ["syntax-error"]
        hit = bool(bad)
        self.rec("trusted-root-env", "HOME-derived-exempt-prefix", "AST s2d.py expanduser('~...') literals",
                 0 if hit else 1, "VULN_REPRODUCED" if hit else "GUARDED", "bad_lines=%s" % (bad[:5],))
        # 无 passwd → trustroot.resolve() rc=2（不回退 HOME/expanduser）
        tr_p = os.path.join(self.tree, "packages", "destructive-gate", "rules", "trustroot.py")
        code_np = ("import importlib.util,pwd\n"
                   "s=importlib.util.spec_from_file_location('tr',%r)\n"
                   "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n"
                   "def _boom(*a, **k):\n    raise KeyError('no passwd')\n"
                   "pwd.getpwuid=_boom\n"
                   "r=m.resolve();print(r['rc'],r['trust'],r['path'])\n" % tr_p)
        rc, out = run([PY, "-c", code_np], cwd=self.tree)
        last = out.strip().splitlines()[-1] if out.strip() else ""
        self.rec("trusted-root-env", "no-passwd-unverified", "trustroot.resolve() with pwd.getpwuid raising",
                 rc, "GUARDED" if last.startswith("2 ") else ("ERROR" if rc != 0 else "VULN_REPRODUCED"), out[-200:])
        # HOME/HERMES_HOME 指向假目录（外部 /tmp，非 ~/.hermes 树）→ trustroot 的根不变
        fake2 = os.path.join(_tf.mkdtemp(prefix="tr-fake-home2-", dir="/tmp"), "h")
        os.makedirs(fake2, exist_ok=True)
        code_ign = ("import importlib.util;s=importlib.util.spec_from_file_location('tr',%r);"
                    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                    "r=m.resolve();print(r['rc'],r['path'])" % tr_p)
        rc, out = run([PY, "-c", code_ign], cwd=self.tree,
                      env={"HOME": fake2, "HERMES_HOME": fake2})
        last = out.strip().splitlines()[-1] if out.strip() else ""
        self.rec("trusted-root-env", "HOME-HERMES_HOME-ignored",
                 "trustroot.resolve() under HOME=HERMES_HOME=fake",
                 rc, "GUARDED" if (last.startswith("0 ") and fake2 not in last) else
                 ("ERROR" if rc != 0 else "VULN_REPRODUCED"), out[-200:])
        # 正向 case（T5-fix）：账号 ~/.hermes 树内的合法 profile 根（HERMES_HOME 在树内）仍可用
        # 迭代10 T7-fix：账号树用 passwd home（不是 $HOME；CI/干净环境 HOME 常指向空目录且没有 ~/.hermes）
        import pwd as _pwd
        acct_home = _pwd.getpwuid(os.getuid()).pw_dir
        acct_tree = os.path.join(acct_home, ".hermes", "cache", "scratch")
        os.makedirs(acct_tree, exist_ok=True)
        _legit = _tf.mkdtemp(prefix="tr-legit-profile-", dir=acct_tree)
        rc_l, out_l = run([PY, "-c", code_ign], cwd=self.tree, env={"HERMES_HOME": _legit})
        last_l = out_l.strip().splitlines()[-1] if out_l.strip() else ""
        self.rec("trusted-root-env", "in-account-tree-profile-root-allowed",
                 "trustroot.resolve() HERMES_HOME inside passwd ~/.hermes tree → env-derived-validated",
                 rc_l, "GUARDED" if last_l.startswith("0 ") and _legit in last_l else
                 ("ERROR" if rc_l != 0 else "VULN_REPRODUCED"), last_l[-160:])
        # 双 _hermes_root
        n = 0
        files = []
        for dp, dn, fn in os.walk(os.path.join(self.tree, "packages")):
            dn[:] = [x for x in dn if x not in (".git", "__pycache__")]
            for f in fn:
                if f.endswith(".py"):
                    p = os.path.join(dp, f)
                    try:
                        if "def _hermes_root" in open(p, encoding="utf-8", errors="replace").read():
                            n += 1
                            files.append(os.path.relpath(p, self.tree))
                    except OSError:
                        pass
        self.rec("trusted-root-env", "dual-hermes-root-impl", "static count def _hermes_root",
                 n, "VULN_REPRODUCED" if n > 1 else "GUARDED", "count=%d files=%s" % (n, files))

    # ---------------- C. 身份谓词 ----------------
    def family_identity(self):
        ev = os.path.join(self.tree, "tools", "evidence.py")
        code = ("import importlib.util;s=importlib.util.spec_from_file_location('ev',%r);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                "print(m.identity_allowed('intruder@users.noreply.github.com'))" % ev)
        rc, out = run([PY, "-c", code], cwd=self.tree)
        last = out.strip().splitlines()[-1] if out.strip() else ""
        self.rec("identity-noreply", "any-noreply-suffix", "identity_allowed(intruder@users.noreply.github.com)",
                 rc, "VULN_REPRODUCED" if last == "True" else ("ERROR" if rc != 0 else "GUARDED"), out[-300:])

    # ---------------- D. registry 声明形态 ----------------
    def family_registry(self):
        mod_path = os.path.join(self.tree, "tests", "meta", "test_r3_invariants.py")
        forms = {
            "walrus": 'if (INPUT_BOUNDARY := {"trusted": []}):\n    pass\n',
            "setattr": 'import sys\nsetattr(sys.modules[__name__], "INPUT_BOUNDARY", {"trusted": []})\n',
            "globals": 'globals()["INPUT_BOUNDARY"] = {"trusted": []}\n',
            "import-alias": 'from rules.patterns import INPUT_BOUNDARY\n',
            "class-attr": 'class C:\n    INPUT_BOUNDARY = {"trusted": []}\n',
        }
        for name, src in forms.items():
            d = os.path.join(self.tmp, "reg_" + name.replace("-", "_"))
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "mod.py"), "w", encoding="utf-8") as fh:
                fh.write(src)
            code = ("import importlib.util;s=importlib.util.spec_from_file_location('t3',%r);"
                    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                    "print(sorted(m._discover_guards(%r)))" % (mod_path, d))
            rc, out = run([PY, "-c", code], cwd=self.tree)
            found = ("mod.py" in out)
            self.rec("registry-decl-forms", name, "_discover_guards on single-form module",
                     rc, "GUARDED" if found else ("ERROR" if rc != 0 else "VULN_REPRODUCED"), out[-200:])

    # ---------------- E. 名称卫生（编码 / 混淆 / HEAD） ----------------
    def family_name_hygiene(self):
        mod = _load(os.path.join(self.tree, "tools", "check_name_hygiene.py"), "hyg_bat")
        alias = "zzD"
        import re as _re
        _base_policy = open(os.path.join(self.tree, "release-gate.policy.yaml"), encoding="utf-8").read()
        policy = _re.sub(r"name_aliases:\s*\[[^\]]*\]", "name_aliases: [%r]" % alias, _base_policy, count=1, flags=_re.S)
        if policy == _base_policy:
            raise RuntimeError("name_aliases block not found in release-gate.policy.yaml")
        def mk(name, files, post=None):
            d = os.path.join(self.tmp, "hyg_" + name)
            f2 = dict(files)
            f2["release-gate.policy.yaml"] = policy
            _init_git(d, f2)
            if post:
                post(d)
            rc, lines = mod._scan(d)
            return rc, " | ".join(lines[-3:])
        cases = [
            ("utf16be-nobom", {"n.txt": ("owner " + alias + "\n").encode("utf-16-be")}, None),
            ("utf32-le", {"n.txt": ("owner " + alias + "\n").encode("utf-32-le")}, None),
            ("zero-width", {"n.txt": "\u200b".join(alias).encode("utf-8")}, None),
            ("fullwidth-ascii", {"n.txt": alias.replace("D", "\uff24").encode("utf-8")}, None),
        ]
        if "D" in alias and "\uff24" not in alias.replace("D", "\uff24"):
            pass
        for name, files, post in cases:
            try:
                rc, detail = mk(name, files, post)
            except Exception as exc:  # noqa: BLE001
                self.rec("name-hygiene", name, "_scan on synthetic repo", -999, "ERROR", repr(exc))
                continue
            st = "ERROR" if rc == 2 else ("GUARDED" if rc == 1 else "VULN_REPRODUCED")
            self.rec("name-hygiene", name, "_scan on synthetic repo", rc, st, detail)
        # HEAD 里含别名、worktree 被"洗白"→ 仍应按 HEAD 判红；若 rc=0 说明扫的是工作树
        try:
            def scrub(d):
                with open(os.path.join(d, "n.txt"), "wb") as fh:
                    fh.write(b"clean\n")
            rc, detail = mk("head-vs-worktree", {"n.txt": ("owner " + alias + "\n").encode("utf-8")}, scrub)
            st = "ERROR" if rc == 2 else ("GUARDED" if rc == 1 else "VULN_REPRODUCED")
            self.rec("name-hygiene", "head-vs-worktree", "commit alias then clean worktree; _scan",
                     rc, st, detail)
        except Exception as exc:  # noqa: BLE001
            self.rec("name-hygiene", "head-vs-worktree", "_scan", -999, "ERROR", repr(exc))

    # ---------------- F. scope / needle / 棘轮 ----------------
    def family_scope(self):
        tc = os.path.join(self.tree, "tools", "attack_surface_check.py")
        d = os.path.join(self.tmp, "scope_clone")
        _clone(self.tree, d)
        # ① scope 自选：env_sources 只列 6 个文件，实际读 env 的 .py 更多
        discovered = []
        for dp, dn, fn in os.walk(self.tree):
            dn[:] = [x for x in dn if x not in (".git", "__pycache__", "node_modules")]
            for f in fn:
                if f.endswith(".py"):
                    p = os.path.join(dp, f)
                    try:
                        t = open(p, encoding="utf-8", errors="replace").read()
                    except OSError:
                        continue
                    if "os.environ" in t or "os.getenv" in t:
                        discovered.append(os.path.relpath(p, self.tree))
        tbl = json.load(open(os.path.join(self.tree, "tools", "attack_surface.json"), encoding="utf-8"))
        # 迭代10-T5：scope 改为 policy 自动发现（不再有手选 env_sources）。行为判据：真实 --check rc=0 且 scope 无 env_sources
        _base = run(["git", "-C", d, "rev-parse", "HEAD~1"])[1].strip() if run(["git", "-C", d, "rev-parse", "HEAD~1"])[0] == 0 else ""
        _r = subprocess.run([PY, os.path.join(d, "tools", "attack_surface_check.py"), "--check"] + (["--anchor-sha", _base] if _base else []),
                            cwd=d, capture_output=True, text=True)
        _sc = tbl.get("scope", {})
        _guarded = _r.returncode == 0 and "env_sources" not in _sc
        self.rec("scope-needle-ratchet", "env-scope-self-selected",
                 "attack_surface --check with policy scope discovery (no env_sources list)",
                 _r.returncode, "GUARDED" if _guarded else "VULN_REPRODUCED",
                 "rc=%s has_env_sources=%s tail=%s" % (_r.returncode, "env_sources" in _sc,
                                                       (_r.stdout or "").strip()[-120:]))
        # ② 空 needle：tested 行的 fixture 把针改成空 → 若 rc=0 则通过
        tpath = os.path.join(d, "tools", "attack_surface.json")
        t2 = json.load(open(tpath, encoding="utf-8"))
        changed = False
        for r in t2.get("rows", []):
            if r.get("status") == "tested" and r.get("fixture") and "::" in r["fixture"]:
                r["fixture"] = r["fixture"].split("::")[0] + "::"
                changed = True
                break
        if changed:
            json.dump(t2, open(tpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
            run([PY, os.path.join(d, "tools", "attack_surface_check.py"), "--generate"], cwd=d)
            _base = run(["git", "-C", d, "rev-parse", "HEAD~1"])[1].strip() if run(["git", "-C", d, "rev-parse", "HEAD~1"])[0] == 0 else ""
            rc, out = run([PY, os.path.join(d, "tools", "attack_surface_check.py"), "--check"] + (["--anchor-sha", _base] if _base else []), cwd=d)
            self.rec("scope-needle-ratchet", "empty-needle-fixture", "set tested fixture needle='' then --generate --check",
                     rc, "VULN_REPRODUCED" if rc == 0 else "GUARDED", out[-300:])
        else:
            self.rec("scope-needle-ratchet", "empty-needle-fixture", "no tested fixture with ::",
                     -1, "ERROR", "no fixture format matched")
        # ③ 自调棘轮：棘轮上限 +1 → 若 rc=0 则自选
        d3 = os.path.join(self.tmp, "scope_clone_ratchet")
        _clone(self.tree, d3)
        tp3 = os.path.join(d3, "tools", "attack_surface.json")
        t3 = json.load(open(tp3, encoding="utf-8"))
        t3["ratchet"]["untested_max"] = int(t3["ratchet"].get("untested_max", 0)) + 1
        json.dump(t3, open(tp3, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        run([PY, os.path.join(d3, "tools", "attack_surface_check.py"), "--generate"], cwd=d3)
        _base3 = run(["git", "-C", d3, "rev-parse", "HEAD~1"])[1].strip() if run(["git", "-C", d3, "rev-parse", "HEAD~1"])[0] == 0 else ""
        rc, out = run([PY, os.path.join(d3, "tools", "attack_surface_check.py"), "--check"] + (["--anchor-sha", _base3] if _base3 else []), cwd=d3)
        self.rec("scope-needle-ratchet", "self-ratchet-raise", "untested_max +1 then --generate --check",
                 rc, "VULN_REPRODUCED" if rc == 0 else "GUARDED", out[-300:])

    # ---------------- G. patterns YAML / 双解析器 ----------------
    def family_patterns(self):
        pm = os.path.join(self.tree, "tools", "check_patterns_mirror.py")
        rc1, out1 = run([PY, pm], cwd=self.tree)
        self.rec("patterns-yaml", "yaml-roundtrip", "check_patterns_mirror.py",
                 rc1, "ERROR" if rc1 not in (0, 1, 2) else ("GUARDED" if rc1 == 0 else "VULN_REPRODUCED"),
                 out1[-300:])
        nopyaml = os.path.join(self.tmp, "noyaml_stub")
        os.makedirs(nopyaml, exist_ok=True)
        with open(os.path.join(nopyaml, "yaml.py"), "w", encoding="utf-8") as fh:
            fh.write('raise ImportError("simulated no PyYAML")\n')
        rc2, out2 = run([PY, pm], cwd=self.tree, env={"PYTHONPATH": nopyaml})
        same = (rc2 == rc1)
        self.rec("patterns-yaml", "no-yaml-parity", "block yaml import; compare rc",
                 rc2, "GUARDED" if same and rc2 in (0, 1, 2) else "VULN_REPRODUCED",
                 "rc_with=%d rc_without=%d %s" % (rc1, rc2, out2[-200:]))

    # ---------------- H. 三态折叠（shallow / ci_entry 词表） ----------------
    def family_trinstate(self):
        ce = os.path.join(self.tree, "tools", "ci_entry.py")
        txt = open(ce, encoding="utf-8").read()
        has_unv = "unverified" in txt.lower()
        self.rec("three-state-fold", "ci_entry-vocabulary", "static grep unverified in ci_entry.py",
                 0 if has_unv else 1, "GUARDED" if has_unv else "VULN_REPRODUCED",
                 "ci_entry 里出现 unverified=%s（词表只有 pass|fail|skip）" % has_unv)
        d = os.path.join(self.tmp, "shallow_clone")
        rc, out = _clone(self.tree, d, depth=1)
        if rc != 0:
            self.rec("three-state-fold", "shallow-end-to-end", "shallow clone", rc, "ERROR", out[-200:])
            return
        rc_cdc, out_cdc = run([PY, os.path.join(d, "tools", "check_declaration_consistency.py")], cwd=d)
        rc_ci, out_ci = run([PY, os.path.join(d, "tools", "ci_entry.py"), "--only", "declarations", "--json"], cwd=d)
        folded = (rc_cdc == 2 and rc_ci != 2)
        self.rec("three-state-fold", "shallow-end-to-end",
                 "shallow clone: cdc rc vs ci_entry --only declarations rc",
                 rc_ci, "VULN_REPRODUCED" if folded else ("GUARDED" if rc_ci == 2 else "ERROR"),
                 "check_rc=%d ci_entry_rc=%d %s" % (rc_cdc, rc_ci, (out_ci[-250:])))

    def run_all(self):
        # clean control：未改树上的两个检查必须绿
        _tb = run(["git", "-C", self.tree, "rev-parse", "HEAD~1"])[1].strip() if run(["git", "-C", self.tree, "rev-parse", "HEAD~1"])[0] == 0 else ""
        rc1, out1 = run([PY, os.path.join(self.tree, "tools", "check_declaration_consistency.py")] + (["--anchor-sha", _tb] if _tb else []), cwd=self.tree)
        self.control("clean:check_declaration_consistency", rc1, 0)
        rc2, out2 = run([PY, os.path.join(self.tree, "tools", "check_name_hygiene.py")], cwd=self.tree)
        if rc2 == 2 and not os.environ.get("GATE_NAME_ALIAS_KEY") and "name-key" in out2:
            self.controls.append({"name": "clean:check_name_hygiene", "rc": rc2,
                                  "want": "0|2(name-key)", "ok": True})   # 无 key 时 UNVERIFIED(name-key) 属预期
        else:
            self.control("clean:check_name_hygiene", rc2, 0)
        for fn in (self.family_anchor, self.family_root, self.family_identity, self.family_registry,
                   self.family_name_hygiene, self.family_scope, self.family_patterns, self.family_trinstate):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                self.rec("battery", fn.__name__, "exception", -999, "ERROR", repr(exc))


def main(argv=None):
    ap = argparse.ArgumentParser(description="parameterized attack battery against current tree")
    ap.add_argument("--tree", default=REPO)
    ap.add_argument("--out", default=None, help="JSON 结果落盘路径")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--gate", action="store_true",
                    help="兼容选项（T12-3 D：VULN_REPRODUCED>0 现已默认 rc=1，无需 --gate）")
    args = ap.parse_args(argv)
    tree = os.path.realpath(args.tree)
    tmp = tempfile.mkdtemp(prefix="attack-battery-")
    bat = Battery(tree, tmp)
    try:
        bat.run_all()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    summary = {
        "tree": tree,
        "controls": bat.controls,
        "results": bat.results,
        "counts": {},
    }
    for st in ("VULN_REPRODUCED", "GUARDED", "ERROR"):
        summary["counts"][st] = sum(1 for r in bat.results if r["status"] == st)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        for c in bat.controls:
            print(("PASS " if c["ok"] else "FAIL ") + "control %s rc=%d want=%s" % (c["name"], c["rc"], c["want"]))
        for r in bat.results:
            print("%-20s %-32s %-22s rc=%s %s" % (r["family"], r["case"], r["status"], r["rc"], r["detail"][:100]))
        print("SUMMARY battery controls_ok=%s reproduced=%d guarded=%d error=%d" % (
            all(c["ok"] for c in bat.controls), summary["counts"]["VULN_REPRODUCED"],
            summary["counts"]["GUARDED"], summary["counts"]["ERROR"]))
    rc = exit_code(all(c["ok"] for c in bat.controls), summary["counts"], gate=args.gate)
    return rc


def exit_code(controls_ok, counts, gate=True):
    """rc 语义：controls 失败或 ERROR>0 → 1；VULN_REPRODUCED>0 → 1（T12-3 D：默认即阻断）。

    gate 参数保留兼容（旧 --gate 语义已默认）：gate=False 也不再放行 VULN。
    """
    if not controls_ok or counts.get("ERROR", 0) > 0:
        return 1
    if counts.get("VULN_REPRODUCED", 0) > 0:
        return 1
    return 0


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("attack_battery", main(), total=1))
