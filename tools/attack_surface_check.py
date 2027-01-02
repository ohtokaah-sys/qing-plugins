#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击面枚举表完整性与棘轮检查（迭代9-R3c，根因 E8 建议的「先枚举再修」最小可执行版）。

检查四件事（`--check`，任一不过 → rc=1；缺文件/读不到 → rc=2 UNVERIFIED）：
  ① **env 覆盖**：scope.env_sources 里代码实际读的 env（os.environ/os.getenv 字面）必须全部出现在
     rows[].env（代码加了新 env 但表没列 → 红）。表里 env 不来自代码也不在 env_extra_with_reason → 红。
  ② **fixture 存在**：status=tested 的行，fixture 形如 `<path>::<needle>`：path 必须存在、needle 必须在该文件
     文本里找得到（删夹具/写错路径 → 红）。
  ③ **棘轮**：untested 行数 ≤ ratchet.untested_max（只许降）。
  ④ **人读件一致**：docs/ATTACK_SURFACE.md 必须逐字等于 render(json)（手改 md → 红；--generate 重写）。

用法：
  python3 tools/attack_surface_check.py --check       # 默认
  python3 tools/attack_surface_check.py --generate    # 重写 docs/ATTACK_SURFACE.md
  python3 tools/attack_surface_check.py --selftest    # 夹具（临时目录）
rc: 0=绿 / 1=红 / 2=UNVERIFIED
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# 迭代17-B6：consumer 自声明——经 policy_override_obj 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "policy_override_obj"
TABLE = os.path.join(HERE, "attack_surface.json")
DOC = os.path.join(ROOT, "docs", "ATTACK_SURFACE.md")
EXPECTED_STATES = ("PASS", "FAIL", "UNVERIFIED", "break")
_ENV_RX = re.compile(r"""(?:os\.environ(?:\.get)?\s*\(\s*|os\.environ\s*\[\s*|os\.getenv\s*\(\s*)["']([A-Z][A-Z0-9_]+)["']""")



def _ym_load(text):
    """T5a2b：stdlib mini-YAML（tools/yaml_mini.py）替代 PyYAML safe_load（按 __file__ 定位 tools/，子进程 cwd 无关）。"""
    import importlib
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    for _p in (root, here):
        if _p not in sys.path:
            sys.path.append(_p)
    try:
        mod = importlib.import_module("tools.yaml_mini")
    except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
        mod = importlib.import_module("yaml_mini")
    return mod.load(text)

def _load_scope_policy(root):
    """迭代10-T5：scope 来自 release-gate.policy.yaml（include/exclude 自动发现），无 policy → (None, err)。"""
    import importlib.util as _iu
    p = os.path.join(root, "release-gate.policy.yaml")
    try:
        try:
            from tools.gate.policy_override import policy_override_obj
        except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
            _sp0 = _iu.spec_from_file_location("_b12_po", os.path.join(HERE, "gate", "policy_override.py"))
            _m0 = _iu.module_from_spec(_sp0)
            _sp0.loader.exec_module(_m0)
            policy_override_obj = _m0.policy_override_obj
        od = policy_override_obj(p, root)
        if od is not None:
            scope = od.get("scope")
            if not isinstance(scope, dict) or not scope.get("include"):
                return None, "policy-no-scope-include"
            return scope, ""
    except Exception:  # noqa: BLE001  # reason: override 不可读 → 回落默认加载
        pass
    if not os.path.isfile(p):
        return None, "no-policy"
    try:
        _n = "_as_rgp"
        mod = sys.modules.get(_n)
        if mod is None:
            _sp = _iu.spec_from_file_location(_n, os.path.join(HERE, "release_gate_policy.py"))
            if _sp is None or _sp.loader is None:
                return None, "policy-loader-missing"
            mod = _iu.module_from_spec(_sp)
            sys.modules[_n] = mod
            _sp.loader.exec_module(mod)
        chk = mod.check_file(p, repo_root=root)
        if chk.get("rc") != 0:
            return None, "policy-invalid:%s" % "; ".join(chk.get("errors") or [])[:150]
        data, _c, _m = mod._load_yaml(p)
        scope = (data or {}).get("scope")
        if not isinstance(scope, dict) or not scope.get("include"):
            return None, "policy-no-scope-include"
        return scope, ""
    except Exception as exc:  # noqa: BLE001 - 加载失败 → UNVERIFIED
        return None, "policy-error:%r" % (exc,)


def _glob_match(rel, pat):
    """** 跨目录的简化 fnmatch（PurePosixPath.match 语义）。"""
    import fnmatch
    from pathlib import PurePosixPath
    if pat.startswith("**/"):
        p2 = pat[3:]
        return fnmatch.fnmatch(rel, p2) or PurePosixPath(rel).match(pat)
    return PurePosixPath(rel).match(pat) or fnmatch.fnmatch(rel, pat)


def discover_env_reads(root, scope):
    """迭代10-T5 全仓 AST 自动发现（不再手选模块清单）。

    找所有 os.environ / os.getenv / os.environ.setdefault / os.putenv / os.environ[...] 读取点：
    字面量 → {ENV: [rel:line,...]}；动态名（变量/表达式）→ {"<dynamic>": [rel:line,...]}。
    文件集按 policy.scope.include / exclude 自动 glob（排除 tests/vendor/legacy 由 policy 写）。
    """
    import ast
    out = {}
    inc = scope.get("include") or []
    exc = [e.get("glob") for e in (scope.get("exclude") or []) if isinstance(e, dict) and e.get("glob")]
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__", "node_modules")]
        for f in fn:
            if not f.endswith(".py"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if not any(_glob_match(rel, g) for g in inc):
                continue
            if any(_glob_match(rel, g) for g in exc):
                continue
            try:
                tree = ast.parse(open(p, encoding="utf-8").read())
            except (OSError, SyntaxError, UnicodeDecodeError):
                out.setdefault("<unreadable>", []).append(rel + ":0")
                continue

            def _lit(n):
                return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None

            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and node.args:
                    fn = node.func
                    attr = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                    base = ast.unparse(fn.value) if isinstance(fn, ast.Attribute) else ""
                    is_env_call = (attr in ("get", "setdefault") and base.endswith("environ")) \
                        or attr in ("getenv", "putenv")
                    if is_env_call:
                        v = _lit(node.args[0])
                        loc = "%s:%d" % (rel, node.lineno)
                        out.setdefault(v if v is not None else "<dynamic>", []).append(loc)
                elif isinstance(node, ast.Subscript):
                    tgt = ast.unparse(node.value)
                    if tgt == "os.environ" or tgt.endswith(".environ"):
                        v = _lit(node.slice)
                        out.setdefault(v if v is not None else "<dynamic>", []).append(
                            "%s:%d" % (rel, node.lineno))
    return out


def envs_in_code(root: str, scope):
    """→ {env: [loc,...]}（含 <dynamic>）；文件集由 scope 自动发现。"""
    return discover_env_reads(root, scope)


def _policy_env_declared(root=None):
    """T5a2c + R15-b9：读 policy 的 env 段（唯一真源）：env_policy 名字 / allow_dynamic.files /
    expanduser_policy file→reason+validation。经统一编译入口（checkpolicy.resolve +
    compiled_policy.compile_policy；gate-policy.json 缺失 → 回退 release-gate.policy.yaml）。
    缺文件 / 编译失败 / YAML 回退 schema 不合法 → None（调用方 UNVERIFIED rc2）。"""
    names, dyn_files, exp = set(), set(), {}
    root = root or ROOT
    try:
        _pkg_root = os.path.dirname(HERE)
        for _sp in (_pkg_root, HERE):
            if _sp not in sys.path:
                sys.path.append(_sp)
        from tools.gate import checkpolicy as _checkpolicy
        from tools.gate import compiled_policy as _compiled_policy
        from tools.gate import policy as _policy_mod
        p = _checkpolicy.resolve(root)
        if not os.path.isfile(p):
            return None
        if str(p).endswith((".yaml", ".yml")):
            # YAML 回退不降 schema/策略强度：坏 YAML / schema 不合法 → fail-closed
            _pol, _rc, _errs = _policy_mod.load_status(p)
            if _pol is None:
                return None
        d = (_compiled_policy.compile_policy(p, repo_root=root).to_dict() or {}).get("env") or {}
        for it in d.get("env_policy") or []:
            if isinstance(it, dict) and it.get("name"):
                names.add(str(it["name"]))
        ad = d.get("allow_dynamic") or {}
        if isinstance(ad, dict):
            for f in ad.get("files") or []:
                dyn_files.add(str(f))
        _triv = ("历史遗留", "暂时", "临时", "legacy", "todo", "旧代码")
        for it in d.get("expanduser_policy") or []:
            if not isinstance(it, dict):
                continue
            f = str(it.get("file") or "").strip()
            r = str(it.get("reason") or "").strip()
            v = str(it.get("validation") or "").strip()
            if not f:
                continue
            if len(r) < 8 or len(v) < 4 or any(x in r.lower() for x in _triv):
                continue      # 空话/敷衍 reason 不算登记
            exp[f] = (r, v)
        return names, dyn_files, exp
    except Exception:  # noqa: BLE001 - 读不到 → None（fail-closed 方向：多报不少报）
        return None


def discover_home_reads(root, scope):
    """迭代10-T6-fix：全仓 AST 找 expanduser("~...") / os.path.expanduser / pwd.getpwuid / Path.home()
    读取点 → {rel: [rel:line,...]}（按 policy.scope include/exclude 自动范围；不手选模块）。"""
    import ast
    out = {}
    inc = scope.get("include") or []
    exc = [e.get("glob") for e in (scope.get("exclude") or []) if isinstance(e, dict) and e.get("glob")]
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__", "node_modules")]
        for f in fn:
            if not f.endswith(".py"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if not any(_glob_match(rel, g) for g in inc):
                continue
            if any(_glob_match(rel, g) for g in exc):
                continue
            try:
                tree = ast.parse(open(p, encoding="utf-8").read())
            except (OSError, SyntaxError, UnicodeDecodeError):
                out.setdefault("<unreadable>", []).append(rel + ":0")
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fs = ast.unparse(node.func)
                if ("expanduser" in fs) or ("getpwuid" in fs) or fs.endswith(".home") or fs == "home":
                    out.setdefault(rel, []).append("%s:%d" % (rel, node.lineno))
    return out


def render_md(table: dict) -> str:
    lines = [
        "# 攻击面枚举表（GENERATED — 勿手改）",
        "",
        "> 由 `python3 tools/attack_surface_check.py --generate` 从 tools/attack_surface.json 生成；",
        "> `--check` 会逐字比对（手改本文件 → 红）。",
        "",
        "棘轮：untested ≤ **%s**（%s）" % (table["ratchet"]["untested_max"], table["ratchet"].get("note", "")),
        "",
        "| id | env | input | decision_point | shape | path_form | expected | fixture | status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in table["rows"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r.get("id", ""), r.get("env", ""), r.get("input", ""), r.get("decision_point", ""),
            r.get("shape", ""), r.get("path_form", ""), r.get("expected", ""),
            (r.get("fixture", "") or "—"), r.get("status", "")))
    lines.append("")
    lines.append("scope（自动发现）：include=%s exclude=%s" % (
        table.get("scope", {}).get("include", "(policy)"),
        [e.get("glob") for e in (table.get("scope", {}).get("exclude") or []) if isinstance(e, dict)]))
    lines.append("")
    return "\n".join(lines)


def _audited_policy_path(root):
    """R17-B4：被审根的有效 policy 路径（GATE_POLICY_OVERRIDE → gate-policy.json → release-gate.policy.yaml，
    与 tools.gate.checkpolicy.resolve 同口径）。不读控制面 ROOT 的 policy。"""
    try:
        from tools.gate.checkpolicy import resolve as _resolve_pol
    except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
        import importlib.util as _iu
        _sp = _iu.spec_from_file_location("_as_cp", os.path.join(HERE, "gate", "checkpolicy.py"))
        _m = _iu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        _resolve_pol = _m.resolve
    return _resolve_pol(root)


def _load_audited_policy(root, ap=None):
    """→ (pol, pol_path)：读被审根的有效 policy（json/yaml 皆可）。坏/缺 → (None, path)。"""
    p = _audited_policy_path(root)
    if not p or not os.path.isfile(p):
        return None, p
    if p.endswith(".json"):
        try:
            with open(p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return (data if isinstance(data, dict) else None), p
        except Exception:  # noqa: BLE001  # reason: 坏 JSON → None（fail-closed）
            return None, p
    try:
        if ap is None:
            sys.path.append(HERE)
            import anchor_provider as ap
        return ap.load_policy(p), p
    except Exception:  # noqa: BLE001  # reason: 坏 YAML/provider 缺失 → None（fail-closed）
        return None, p


def _anchor_sha(root=None):
    """迭代10-T3：anchor 只来自被审根 policy 的 anchor（禁 replace/grafts）。
    R17-B4：policy 与 repo 都取被审根（--root），不再读控制面模块 ROOT。"""
    root = root or ROOT
    sys.path.append(HERE)
    ap = None
    try:
        import anchor_provider as ap
    except Exception as exc:  # noqa: BLE001 - provider 不可用 → UNVERIFIED
        return "", "anchor-provider-unavailable:%r" % (exc,)
    pol, ppath = _load_audited_policy(root, ap=ap)
    if not isinstance(pol, dict):
        return "", "audited-policy-missing/invalid:%s" % (ppath,)
    res = ap.resolve(pol.get("anchor") or {}, pol.get("repo") or {}, pol.get("identity") or {}, repo=root)
    if res.get("rc") != 0 or not res.get("sha"):
        return "", str(res.get("error") or "no-anchor")
    return res["sha"], ""


def _explicit_anchor_ok(sha, checked_root):
    """迭代16-B5：显式 --anchor-sha 的不变量校验锚定到「被审根」（--root），不再拿模块 ROOT 的 HEAD 比。

    复用 tools.gate.anchor 唯一不变量入口（与 R15-B4 declaration 同源，见 anchor_provider.resolve_explicit）：
      - 普通仓（provider）：SELF/STRICT_ANCESTOR/REACHABLE/PROTECTED_REF 全查 —— 自锚、非祖先、伪造 sha 仍拒；
      - judge view（.git/GATE_JUDGE_VIEW，合成单提交无祖先链）→ provider-view：去 STRICT_ANCESTOR，
        自锚（anchor == 被审 HEAD）仍拒；控制面 --anchor-sha=<control HEAD> 不再被误判「锚自锚」。
    → (ok, reject_msg)
    """
    sys.path.append(HERE)
    try:
        import anchor_provider as ap
    except Exception as exc:  # noqa: BLE001 - provider 不可用 → UNVERIFIED
        return False, "锚校验 UNVERIFIED：anchor-provider-unavailable:%r" % (exc,)
    pol, pol_path = _load_audited_policy(checked_root, ap=ap)
    if not isinstance(pol, dict):
        return False, "锚校验 UNVERIFIED：被审根 policy 缺失/坏（%s）" % (pol_path,)
    res = ap.resolve_explicit(pol.get("anchor") or {}, pol.get("repo") or {}, sha, repo=checked_root)
    if res.get("rc") == 0 and res.get("sha") == sha:
        return True, ""
    reason = res.get("reason") or ""
    if reason == "ANCHOR_SELF":
        return False, "锚自锚：--anchor-sha == HEAD(%s) 被拒（T12-4 C）" % sha[:12]
    if reason == "ANCHOR_NOT_ANCESTOR":
        return False, "锚非祖先：--anchor-sha %s 不是 HEAD 祖先 被拒（T12-4 C）" % sha[:12]
    return False, "锚校验 UNVERIFIED：--anchor-sha %s 被拒（%s）" % (sha[:12], res.get("error") or reason)


def _git_show_json(sha, rel, root=None):
    """读 anchor commit 上的 JSON（GIT_NO_REPLACE_OBJECTS=1）；坏/缺 → None。
    R17-B4：git show 在「被审 root」的仓上下文里跑（不再写死控制面 ROOT）。"""
    import subprocess
    root = root or ROOT
    env = dict(os.environ)
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    out = ""
    try:
        p = subprocess.run(["git", "show", "%s:%s" % (sha, rel)], cwd=root, env=env,
                           capture_output=True, text=True, timeout=30)
        if p.returncode == 0:
            out = p.stdout
    except Exception:  # noqa: BLE001 - 读不到 → None（调用方 UNVERIFIED）
        out = ""
    if not out.strip():
        return None
    try:
        return json.loads(out)
    except Exception:  # noqa: BLE001 - 坏 JSON → None
        return None


def check(root=None, table_path=None, doc_path=None, base_table=None,
          anchor_sha_hint=None):
    """→ (rc, lines)。base_table: 仅 selftest 用；anchor_sha_hint: CI 顶层解析后显式传入的 anchor sha（40hex+存在）。"""
    root = root or ROOT
    table_path = table_path or os.path.join(root, "tools", "attack_surface.json")
    doc_path = doc_path or os.path.join(root, "docs", "ATTACK_SURFACE.md")
    try:
        with open(table_path, encoding="utf-8") as fh:
            table = json.load(fh)
    except (OSError, ValueError) as e:
        return 2, ["UNVERIFIED(table-unreadable)：%s" % e]
    probs: list[str] = []
    rows = table.get("rows") or []
    if not isinstance(rows, list) or not rows:
        return 1, ["table.rows 为空或不是列表"]
    ids = [r.get("id") for r in rows]
    if len(set(ids)) != len(ids):
        probs.append("rows[].id 重复")
    # ① env 覆盖（迭代10-T5：scope 从 policy 自动发现全仓，不再手选 env_sources）
    scope, _serr = _load_scope_policy(root)
    if scope is None:
        return 2, ["UNVERIFIED(scope-policy)：%s（需要 release-gate.policy.yaml 的 scope.include/exclude）" % _serr]
    try:
        code_envs = envs_in_code(root, scope)
    except (OSError, KeyError, TypeError) as e:
        return 2, ["UNVERIFIED(scope-unreadable)：%s" % e]
    _pd = _policy_env_declared(root)
    if _pd is None:
        return 2, ["UNVERIFIED(env-policy)：缺/坏 gate-policy.json.env（需要 env_policy/allow_dynamic/expanduser_policy）"]
    pol_envs, dyn_ok_files, exp_cfg = _pd
    if not exp_cfg:
        return 2, ["UNVERIFIED(expanduser-policy)：expanduser_policy 为空（需 file→reason/validation 登记）"]
    dyn_locs = code_envs.pop("<dynamic>", [])
    bad_dyn = sorted({loc.rsplit(":", 1)[0] for loc in dyn_locs} - dyn_ok_files)
    if bad_dyn:
        probs.append("动态 env 读取未在 policy.allow_dynamic 登记: %s" % bad_dyn[:8])
    if "<unreadable>" in code_envs:
        return 2, ["UNVERIFIED(scope-unparseable)：%s" % sorted(set(code_envs.pop("<unreadable>")))[:8]]
    table_envs = {r.get("env") for r in rows}
    extra = table.get("scope", {}).get("env_extra_with_reason") or {}
    declared = set(table_envs) | set(extra) | set(pol_envs)
    missing = sorted(set(code_envs) - declared)
    if missing:
        probs.append("代码读了但未登记（表/extra/trustroot policy 皆无）：%s" % missing)
    unknown = sorted(e for e in table_envs if e not in code_envs and e not in extra and e != "(none)")
    if unknown:
        probs.append("表里的 env 不在自动发现的结果也不在 env_extra_with_reason：%s" % unknown)
    # 迭代10-T6-fix：expanduser/pwd/Path.home 跨包读取点（除唯一可信根 accessor trustroot.py）
    home_sites = discover_home_reads(root, scope)
    if "<unreadable>" in home_sites:
        return 2, ["UNVERIFIED(home-unparseable)：%s" % sorted(set(home_sites.pop("<unreadable>")))[:8]]
    _exempt = {"packages/destructive-gate/rules/trustroot.py"}
    unreg_home = sorted(set(home_sites) - set(exp_cfg) - _exempt)
    if unreg_home:
        probs.append("expanduser/pwd/Path.home 读取点未在 expanduser_policy 登记：%s" % unreg_home[:8])
    # T5a2c：空 scope 判定后移——仅当 env 读取与 home 读取都确实为空且无其它 probs 时才 UNVERIFIED
    if not code_envs and not dyn_locs and not home_sites and not probs:
        return 2, ["UNVERIFIED(empty-scope)：scope 内未发现任何 env 读取（scope 归零 / exclude:** / 空表）——空集不算 PASS"]
    # ② fixture 存在
    for r in rows:
        st = r.get("status")
        if st not in ("tested", "untested"):
            probs.append("%s status 非法: %r" % (r.get("id"), st))
        if r.get("expected") not in EXPECTED_STATES:
            probs.append("%s expected 非法: %r" % (r.get("id"), r.get("expected")))
        if st == "tested":
            fx = r.get("fixture") or ""
            if "::" not in fx:
                probs.append("%s tested 但 fixture 不是 path::needle: %r" % (r.get("id"), fx))
                continue
            fpath, needle = fx.split("::", 1)
            if not needle.strip():
                return 2, ["UNVERIFIED(empty-needle)：%s tested 但 fixture needle 为空（空断言不算测过）" % r.get("id")]
            full = os.path.join(root, fpath)
            if not os.path.isfile(full):
                probs.append("%s fixture 文件不存在: %s" % (r.get("id"), fpath))
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    body = fh.read()
            except OSError:
                probs.append("%s fixture 文件不可读: %s" % (r.get("id"), fpath))
                continue
            if needle not in body:
                probs.append("%s fixture 断言找不到: %s :: %s" % (r.get("id"), os.path.basename(fpath), needle[:60]))
    # ③ 棘轮（迭代10-T3：上限只认 anchor commit 上的 tools/attack_surface.json；当前树自抬无效）
    untested = sum(1 for r in rows if r.get("status") == "untested")
    if base_table is not None:
        base_tbl = base_table
        a_sha = "selftest-base"
    else:
        _hint = (anchor_sha_hint or "").strip()
        a_err = ""
        _ok_hint = bool(re.match(r"^[0-9a-f]{40}$", _hint))
        if _ok_hint:
            _ok_anc, _why = _explicit_anchor_ok(_hint, root)
            if not _ok_anc:
                return 2, [_why]
            a_sha = _hint
        else:
            a_sha, a_err = _anchor_sha(root)
        if not a_sha:
            return 2, ["棘轮 UNVERIFIED：无 anchor（%s）—— 上限必须来自 policy.anchor 指定的受保护锚" % a_err]
        base_tbl = _git_show_json(a_sha, "tools/attack_surface.json", root)
    if not isinstance(base_tbl, dict) or not isinstance(base_tbl.get("ratchet"), dict):
        return 2, ["棘轮 UNVERIFIED：anchor %s 上无 tools/attack_surface.json 的 ratchet 字段" % a_sha[:12]]
    cap = int(base_tbl.get("ratchet", {}).get("untested_max", 0))
    cur_cap = int(table.get("ratchet", {}).get("untested_max", 0))
    if cur_cap > cap:
        probs.append("自抬棘轮：当前树 ratchet.untested_max=%d > anchor 上限=%d（读 %s）" % (cur_cap, cap, a_sha[:12]))
    if untested > cap:
        probs.append("棘轮超限：untested=%d > untested_max=%d（anchor %s）" % (untested, cap, a_sha[:12]))
    # ④ md 一致
    try:
        with open(doc_path, encoding="utf-8") as fh:
            md = fh.read()
    except OSError:
        probs.append("docs/ATTACK_SURFACE.md 缺失（跑 --generate）")
        md = None
    if md is not None and md != render_md(table):
        probs.append("docs/ATTACK_SURFACE.md ≠ 由 JSON 生成（手改过或没 --generate）")
    if probs:
        return 1, ["FAIL attack-surface %d 处：" % len(probs)] + ["  - " + p for p in probs]
    return 0, ["OK attack-surface rows=%d tested=%d untested=%d(≤%d) envs=%d fixtures_ok=%d md=一致"
               % (len(rows), len(rows) - untested, untested, cap, len(code_envs), len(rows) - untested)]


def generate(root: str = None) -> int:
    root = root or ROOT
    table_path = os.path.join(root, "tools", "attack_surface.json")
    doc_path = os.path.join(root, "docs", "ATTACK_SURFACE.md")
    with open(table_path, encoding="utf-8") as fh:
        table = json.load(fh)
    os.makedirs(os.path.dirname(doc_path), exist_ok=True)
    with open(doc_path, "w", encoding="utf-8") as fh:
        fh.write(render_md(table))
    print("OK attack-surface --generate：写出 docs/ATTACK_SURFACE.md（%d 行）" % len(table.get("rows") or []))
    return 0


def selftest() -> int:
    """夹具：基线绿 / 加 untested 行超棘轮→红 / 删 fixture→红 / 代码加 env→红 / 手改 md→红 / --generate 恢复→绿。"""
    ok = True
    tmp = tempfile.mkdtemp(prefix="attack-surface-selftest-")
    try:
        os.makedirs(os.path.join(tmp, "tools"))
        os.makedirs(os.path.join(tmp, "docs"))
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ.get("DEMO_ENV")\n')
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:
            fh.write('assert "DEMO 夹具标签" in "DEMO 夹具标签"\n')
        # 迭代10-T5：scope 来自 policy（自动发现），selftest 也写一份合法 policy
        _pol = {
            "version": 1,
            "repo": {"provider": "local-git", "slug": "acme-a/widget",
                     "protected_refs": ["refs/heads/main"], "remote_url": None},
            "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                       "ledger_path": None, "bootstrap_tag": "v0"},
            "identity": {"default": "deny", "allowed_emails": ["ci-bot@acme.example"],
                         "allowed_email_domains": [], "allowed_bot_idents": [],
                         "allowed_sha_exceptions": [], "signed_commits": "off", "allowed_signing_keys": []},
            "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
            "ratchet": {"source": "anchor"},
            "verdicts": {"unverified_exit_code": 2},
        }
        with open(os.path.join(tmp, "release-gate.policy.yaml"), "w", encoding="utf-8") as fh:
            json.dump(_pol, fh)
        _trpol = {"env_policy": [{"name": "DEMO_ENV", "reason": "夹具：说明用途足够长", "validation": "夹具：不设信任根/不读 HOME 根"}],
                  "allow_dynamic": {"reason": "none", "validation": "none", "files": []},
                  "expanduser_policy": []}
        _trp_path = os.path.join(tmp, "gate-policy.json")

        def _write_trpol(exp_entries):
            _trpol["expanduser_policy"] = exp_entries
            with open(_trp_path, "w", encoding="utf-8") as fh:
                json.dump({"env": _trpol}, fh, ensure_ascii=True)

        _write_trpol([{"file": "t.py", "reason": "夹具文件：说明该文件用途真实且足够长",
                       "validation": "夹具：仅示例，不设信任根"}])

        def _write_table(n_rows=None, cap=0, env="DEMO_ENV", fixture="t.py::DEMO 夹具标签"):
            rows = [{"id": "D-01", "env": env, "input": "x", "decision_point": "d", "shape": "s",
                     "path_form": "p", "expected": "FAIL", "fixture": fixture, "status": "tested"}]
            if n_rows == 2:
                rows.append({"id": "D-02", "env": "DEMO_ENV", "input": "y", "decision_point": "d",
                             "shape": "s", "path_form": "p", "expected": "PASS",
                             "fixture": "", "status": "untested"})
            t = {"version": 1, "scope": {"include": ["*.py"], "exclude": [], "env_extra_with_reason": {}},
                 "ratchet": {"untested_max": cap}, "rows": rows}
            with open(os.path.join(tmp, "tools", "attack_surface.json"), "w", encoding="utf-8") as fh:
                json.dump(t, fh, ensure_ascii=False)

        def _gen():
            generate(tmp)

        def _sub(kind, name, want):
            nonlocal ok
            # 迭代10-T3：棘轮基准来自 anchor；selftest 用「本次写入的表副本」当 anchor 基线（生产路径真读 git show）
            try:
                with open(os.path.join(tmp, "tools", "attack_surface.json"), encoding="utf-8") as fh:
                    bt = json.load(fh)
            except Exception:  # noqa: BLE001 - 表写坏 → 让 check 自己判
                bt = None
            rc, lines = check(tmp, base_table=bt)
            print(("PASS " if rc == want else "FAIL ") + name + " rc=%d" % rc)
            ok = ok and rc == want

        _write_table()
        _gen()
        _sub("base", "selftest 基线→rc=0", 0)
        _write_table(n_rows=2, cap=0)
        _gen()
        _sub("", "selftest 加 untested 行超棘轮→rc=1", 1)
        _write_table()
        _gen()
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:   # 删 fixture 断言
            fh.write("pass\n")
        _sub("", "selftest 删 fixture→rc=1", 1)
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:
            fh.write('assert "DEMO 夹具标签"\n')
        with open(os.path.join(tmp, "code.py"), "a", encoding="utf-8") as fh:  # 代码加 env 但表不列
            fh.write('Y = os.getenv("NEW_ENV")\n')
        _sub("", "selftest 代码加 env 未入表→rc=1", 1)
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ.get("DEMO_ENV")\n')
        with open(os.path.join(tmp, "docs", "ATTACK_SURFACE.md"), "a", encoding="utf-8") as fh:
            fh.write("\n手改一行\n")
        _sub("", "selftest 手改 md→rc=1", 1)
        _gen()
        _sub("", "selftest --generate 恢复→rc=0", 0)
        # 迭代10-T5 新增：空 needle → rc=2；动态 env 未登记 → rc=1；新文件自动发现未登记 → rc=1
        _write_table(fixture="t.py::")
        _gen()
        _sub("", "selftest 空 needle→rc=2(UNVERIFIED)", 2)
        _write_table()
        _gen()
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nN = "DEMO_ENV"\nX = os.environ.get(N)\n')
        _sub("", "selftest 动态 env 未登记→rc=1", 1)
        _write_table()
        _gen()
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ.get("DEMO_ENV")\n')
        os.makedirs(os.path.join(tmp, "pkg"), exist_ok=True)
        with open(os.path.join(tmp, "pkg", "x.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nY = os.getenv("NEW_ENV")\n')
        _sub("", "selftest 新文件 env 自动发现未登记→rc=1", 1)
        # 迭代10-T6-fix：expanduser/pwd/Path.home 全仓发现 + expanduser_policy 对账
        shutil.rmtree(os.path.join(tmp, "pkg"), ignore_errors=True)
        _write_table(env="(none)")
        _gen()
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nP = os.path.expanduser("~/.hermes/x")\n')
        _sub("", "selftest expanduser 未登记→rc=1", 1)
        _write_trpol([{"file": "t.py", "reason": "夹具文件：说明该文件用途真实且足够长", "validation": "夹具：仅示例，不设信任根"},
                      {"file": "code.py", "reason": "夹具：code.py 路径展开用途说明足够长", "validation": "夹具：不设信任根"}])
        _sub("", "selftest expanduser 已登记→rc=0", 0)
        os.remove(_trp_path)
        _sub("", "selftest 缺 env/path policy→rc=2", 2)
        _write_trpol([{"file": "t.py", "reason": "夹具文件：说明该文件用途真实且足够长", "validation": "夹具：仅示例，不设信任根"}])
        # R15-b9：YAML-only（无 gate-policy.json、release-gate.policy.yaml 带 env）正例；坏 YAML fail-closed
        _ypol = {
            "schema": "policy-1.0", "version": 1, "profile": "fixture",
            "repo": {"provider": "local", "slug": "fixture/repo",
                     "protected_refs": ["refs/heads/main"], "remote_url": None},
            "anchor": {"provider": "event", "ref": "refs/heads/main", "ledger_path": None,
                       "tag_prefix": None, "bootstrap_tag": None},
            "identity": {"allowed_emails": ["fixture@example.invalid"], "allowed_email_domains": [],
                         "allowed_bot_idents": [], "allowed_sha_exceptions": [], "allowed_signing_keys": []},
            "scope": {"include": ["**/*.py"], "exclude": [], "name_aliases": []},
            "ratchet": {"source": "anchor"}, "verdicts": {"unverified_exit_code": 2},
            "env": {
                "env_policy": [{"name": "DEMO_ENV", "reason": "夹具：说明用途足够长",
                                "validation": "夹具：不设信任根/不读 HOME 根"}],
                "allow_dynamic": {"reason": "fixture", "validation": "fixture", "files": []},
                "expanduser_policy": [
                    {"file": "t.py", "reason": "夹具文件：说明该文件用途真实且足够长",
                     "validation": "夹具：仅示例，不设信任根"},
                    {"file": "code.py", "reason": "夹具：code.py 路径展开用途说明足够长",
                     "validation": "夹具：不设信任根"}],
                "allow_passwd_files": []},
        }
        with open(os.path.join(tmp, "release-gate.policy.yaml"), "w", encoding="utf-8") as fh:
            json.dump(_ypol, fh, ensure_ascii=False)
        os.remove(_trp_path)
        _sub("", "selftest YAML-only(无JSON,YAML带env)→rc=0", 0)
        _rec_y = _policy_env_declared(tmp)
        print(("PASS " if isinstance(_rec_y, tuple) and "DEMO_ENV" in _rec_y[0] else "FAIL ")
              + "selftest YAML-only env_declared 读到 DEMO_ENV")
        ok = ok and isinstance(_rec_y, tuple) and "DEMO_ENV" in _rec_y[0]
        with open(os.path.join(tmp, "release-gate.policy.yaml"), "w", encoding="utf-8") as fh:
            fh.write("schema: [broken\n  env: :::\n")
        print(("PASS " if _policy_env_declared(tmp) is None else "FAIL ")
              + "selftest 无JSON+坏YAML→env_declared None")
        ok = ok and _policy_env_declared(tmp) is None
        _sub("", "selftest 无JSON+坏YAML→rc=2(fail-closed)", 2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST attack-surface " + ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--root", default=None)
    ap.add_argument("--anchor-sha", default=None, help="CI 顶层解析后的 anchor sha（仅显式传入，非本地 ref）")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.generate:
        return generate(args.root)
    rc, lines = check(args.root, anchor_sha_hint=args.anchor_sha)
    for ln in lines:
        print(ln)
    return rc


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("attack_surface", main(), total=1))
