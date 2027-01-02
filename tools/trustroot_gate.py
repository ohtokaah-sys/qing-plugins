#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AST 禁裸 env/HOME 闸（迭代10 T2 / 不变量 I3 的机械执法者）。

规则（repo-agnostic，不写死任何仓/组织/路径）：
  · 扫描目录（默认 packages/destructive-gate + tools；排除 tests/、rules/trustroot.py、本文件）。
  · `os.environ*` / `os.getenv` / `os.putenv` / `os.unsetenv` 读取点：环境变量名必须在
    env policy（--policy，缺省 tools/trustroot_env_policy.yaml）的 `env_policy` 中登记
    （name + reason + validation 全部非空）；未登记 → FAIL。
  · 间接读取（`os.environ.get(name_var)` / `setdefault` / 非常量下标）记作 `<dynamic>`：
    未在 policy 明确 allow_dynamic=true 时 → FAIL。
  · 禁区名 HOME / HERMES_HOME / USER / LOGNAME：只允许出现在 rules/trustroot.py，
    在别处出现一律 FAIL（不进 env_policy 豁免通道）。
  · `os.path.expanduser("~...")` 与 `pwd.getpwuid(...)` 只允许出现在 trustroot.py；别处 → FAIL。
  · policy 缺失 / 空 / 非法 / reason 含「临时/例外」等敷衍词 → rc=2 UNVERIFIED（fail-closed）。
  · 只有「已登记且不在禁区」才放行；rc: 0 通过 / 1 违规 / 2 UNVERIFIED。
"""
from __future__ import annotations

import argparse
import ast
import os
import sys

# 迭代17-B6：consumer 自声明——经 policy_override_obj 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "policy_override_obj"
RC_OK = 0
RC_FAIL = 1
RC_UNVERIFIED = 2

FORBIDDEN_NAMES = {"HOME", "HERMES_HOME", "USER", "LOGNAME"}
LAZY_WORDS = ("临时", "例外", "暂时", "temporarily", "users.noreply.github.com", "noreply@")
DEFAULT_POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trustroot_env_policy.yaml")
TRUSTROOT_REL = os.path.join("rules", "trustroot.py")
_ALLOWED_DYNAMIC_FILES = set()
_ALLOWED_PASSWD_FILES = set()

# R12-P1-10：policy allowlist 与字段 schema 的单一真源（load_policy / 负例夹具共用）。
# 任何新 policy 段必须先登记在 POLICY_KEYS，再在 ENTRY_FIELDS 声明条目必填字段；
# 未登记键一律 fail-closed（RC_UNVERIFIED），不再出现「policy 已加键、本闸不认」的永久红。
POLICY_KEYS = ("version", "allow_dynamic", "env_policy", "allow_passwd_files", "expanduser_policy", "scan_roots")
ALLOW_DYNAMIC_FIELDS = ("reason", "validation", "files")
ENTRY_FIELDS = {
    "env_policy": ("name", "reason", "validation"),
    "allow_passwd_files": ("file", "reason", "validation"),
    "expanduser_policy": ("file", "reason", "validation"),
}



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

def _file_allowed(relpath: str, allowed: set) -> bool:
    f_norm = relpath.replace("\\", "/").lstrip("./")
    for a in allowed:
        a_norm = a.replace("\\", "/").lstrip("./")
        if f_norm == a_norm or f_norm.endswith("/" + a_norm):
            return True
    return False


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_lazy(val: str) -> bool:
    """敷衍/危险判定：过短、以占位词开头、含 noreply 通配。不禁止正文里出现「临时」等词。"""
    s = (val or "").strip().lower()
    if len(s) < 6:
        return True
    if "users.noreply.github.com" in s or "noreply@" in s:
        return True
    for w in ("临时", "例外", "暂时", "temporarily"):
        if s.startswith(w):
            return True
    return False


def _has_environ(node) -> bool:
    try:
        return "environ" in ast.unparse(node)
    except Exception as e:  # reason: ast.unparse 失败的节点按非 environ 处理（保守：不误报）
        return False


_SKIP_DIRS = (".git", "__pycache__", "tests", "node_modules")
# R19-B1：扫描面不完整（缺根/非目录/不可读/零可扫描文件）→ rc2，不得输出权威 OK/pass
ENV_SCAN_INCOMPLETE = "ENV-SCAN-INCOMPLETE"


def scan_files(roots):
    """旧 API（保留兼容）。R19-B1 起 main()/适配器走 scan_tree_full 统计扫描面覆盖率。"""
    out = []
    for root in roots:
        if not os.path.exists(root):
            continue
        if os.path.isfile(root):
            out.append(root)
            continue
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in _SKIP_DIRS]
            for f in fn:
                if f.endswith(".py"):
                    out.append(os.path.join(dp, f))
    return sorted(set(out))


def _skip_scanned_file(p, skip_abs):
    if os.path.basename(p) == "trustroot_gate.py":
        return True
    if p.endswith(TRUSTROOT_REL) or p.endswith(os.sep + "trustroot.py"):
        return True
    if any(p == s or p.endswith(os.sep + "rules" + os.sep + "trustroot.py") for s in skip_abs):
        return True
    return False


def _scan_root_coverage(root):
    """R19-B1：单根候选文件枚举 → (candidates, problems)。problems 非空 = 该根不可信。"""
    if not os.path.exists(root):
        return [], ["scan-root-missing: %s" % root]
    if not os.path.isdir(root):
        return [], ["scan-root-not-a-directory: %s" % root]
    if not os.access(root, os.R_OK | os.X_OK):
        return [], ["scan-root-unreadable: %s" % root]
    walk_errs = []
    cands = []
    try:
        os.listdir(root)
        for dp, dn, fn in os.walk(root, onerror=lambda e: walk_errs.append(str(e))):
            dn[:] = [d for d in dn if d not in _SKIP_DIRS]
            for f in fn:
                if f.endswith(".py"):
                    cands.append(os.path.join(dp, f))
    except OSError as e:
        walk_errs.append(str(e))
    if walk_errs:
        return sorted(set(cands)), ["scan-root-unreadable: %s (%s)" % (root, "; ".join(walk_errs[:3]))]
    return sorted(set(cands)), []


def scan_tree_full(roots, skip_abs):
    """R19-B1：→ (recs, coverage)。coverage = {"scanned","readable","roots","errors"}。

    scanned = 过滤后实际尝试读取的 .py 数；readable = 成功打开读到的数。
    errors 非空 / scanned==0 / readable==0 ⇒ 扫描面不完整，调用方必须 rc2
    （ENV_SCAN_INCOMPLETE），不得输出权威 OK/pass。
    """
    recs = []
    cov = {"scanned": 0, "readable": 0, "roots": [], "errors": []}
    if not roots:
        cov["errors"].append("scan-roots-empty: 没有可扫描的根")
    seen = set()
    for root in roots:
        info = {"root": root, "status": "ok", "files": 0, "scanned": 0, "readable": 0}
        cov["roots"].append(info)
        cands, probs = _scan_root_coverage(root)
        if probs:
            info["status"] = "error"
            cov["errors"].extend(probs)
            continue
        for p in cands:
            if p in seen:
                continue
            seen.add(p)
            info["files"] += 1
            if _skip_scanned_file(p, skip_abs):
                continue
            info["scanned"] += 1
            cov["scanned"] += 1
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    src = fh.read()
            except (OSError, UnicodeDecodeError) as e:
                cov["errors"].append("scan-file-unreadable: %s (%s)" % (p, type(e).__name__))
                continue
            info["readable"] += 1
            cov["readable"] += 1
            recs.extend(_scan_src(src, p))
        if info["scanned"] == 0:
            info["status"] = "empty"
            cov["errors"].append("scan-root-empty: %s（零可扫描 .py 文件）" % root)
        elif info["readable"] == 0:
            info["status"] = "unreadable-only"
            cov["errors"].append("scan-root-unreadable-files: %s（%d 个可扫描文件全部不可读）"
                                 % (root, info["scanned"]))
        elif info["readable"] < info["scanned"]:
            info["status"] = "partial"
    return recs, cov


def _scan_src(src, p):
    """解析单个源文件 → recs 列表（原 scan_tree 的 AST 遍历体）。"""
    recs = []
    ap = os.path.relpath(p) if not os.path.isabs(p) else p
    try:
        tree = ast.parse(src, filename=p)
    except SyntaxError as e:
        recs.append({"file": ap, "line": getattr(e, "lineno", 0), "name": "<syntax-error>",
                     "kind": "syntax", "detail": str(e)})
        return recs
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            fn = n.func
            attr = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if attr == "getpwuid":
                recs.append({"file": ap, "line": n.lineno, "name": "getpwuid", "kind": "getpwuid"})
            if attr == "expanduser":
                arg0 = _const_str(n.args[0]) if n.args else None
                if arg0 is not None and arg0.startswith("~"):
                    recs.append({"file": ap, "line": n.lineno, "name": "expanduser:~", "kind": "expanduser"})
            if attr == "getenv" or (attr in ("get", "setdefault", "pop") and isinstance(fn, ast.Attribute)
                                    and _has_environ(fn.value)):
                nm = _const_str(n.args[0]) if n.args else None
                recs.append({"file": ap, "line": n.lineno, "name": nm or "<dynamic>",
                             "kind": "env"})
            elif attr in ("putenv", "unsetenv"):
                nm = _const_str(n.args[0]) if n.args else None
                recs.append({"file": ap, "line": n.lineno, "name": nm or "<dynamic>",
                             "kind": "env-write"})
        elif isinstance(n, ast.Subscript) and _has_environ(n.value):
            nm = _const_str(n.slice)
            recs.append({"file": ap, "line": n.lineno, "name": nm or "<dynamic>", "kind": "env"})
    return recs


def scan_tree(roots, skip_abs):
    """兼容旧调用（只要 recs）。新调用方应走 scan_tree_full 检查 coverage.errors。"""
    recs, _cov = scan_tree_full(roots, skip_abs)
    return recs


def _file_entries_errs(items, section, errs):
    """校验 allow_passwd_files / expanduser_policy 条目：{file, reason, validation} 必填且不得敷衍。"""
    req = ENTRY_FIELDS[section]
    if not isinstance(items, list) or len(items) == 0:
        errs.append("%s 必须是非空列表" % section)
        return
    for i, it in enumerate(items):
        where = "%s[%d]" % (section, i)
        if not isinstance(it, dict):
            errs.append(where + ": 必须是映射")
            continue
        k_extra = sorted(set(it.keys()) - set(req))
        if k_extra:
            errs.append(where + ": 未知键 " + ", ".join(map(str, k_extra)))
        for fld in req:
            v = it.get(fld)
            if not isinstance(v, str) or not v.strip():
                errs.append("%s.%s: 必填非空" % (where, fld))
            elif fld in ("reason", "validation") and _is_lazy(v):
                errs.append("%s.%s: 敷衍词/危险词不允许（%r）" % (where, fld, v))


def load_policy(path):
    """→ (registered: dict name→entry, allow_dynamic: bool, errors: list, rc)"""
    if not path or not os.path.isfile(path):
        return {}, False, ["env policy 不存在: %s" % path], RC_UNVERIFIED
    text = ""
    read_err = ""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        read_err = str(e)
    if read_err:
        return {}, False, ["env policy 读不了: %s" % read_err], RC_UNVERIFIED
    if not text.strip():
        return {}, False, ["env policy 为空文档"], RC_UNVERIFIED
    data = None
    yerr = ""
    if os.path.abspath(path) == os.path.abspath(DEFAULT_POLICY):
        _root = os.path.dirname(os.path.dirname(DEFAULT_POLICY))
        try:
            try:
                from tools.gate.policy_override import policy_override_obj
            except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按文件直载
                import importlib.util as _iu
                _sp = _iu.spec_from_file_location("_b12_po", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate", "policy_override.py"))
                _m = _iu.module_from_spec(_sp)
                _sp.loader.exec_module(_m)
                policy_override_obj = _m.policy_override_obj
            _od = policy_override_obj(os.path.join(_root, "release-gate.policy.yaml"), _root)
        except Exception:  # noqa: BLE001  # reason: override 不可读 → 回落默认 YAML
            _od = None
        if _od is not None:
            _env = _od.get("env")
            if isinstance(_env, dict):
                # B12：profile override 的 env 是 gate-policy 的 env（子集）；trustroot 的默认 env_policy
                # 还含 GATE_NAME_ALIAS_KEY 等信任根变量。合并（按 name 去重，override 覆盖同项）而不是替换，
                # 否则 shadow 传 GATE_POLICY_OVERRIDE=gate-policy.json 时 19 个信任根 env 被误报未登记。
                _base = None
                try:
                    _base = _ym_load(text)
                except Exception:  # noqa: BLE001  # reason: 坏 YAML 下面按 yerr 处理
                    _base = None
                if isinstance(_base, dict):
                    data = dict(_base)
                    by = {}
                    for _src in (_base.get("env_policy") or [], _env.get("env_policy") or []):
                        if isinstance(_src, list):
                            for _e in _src:
                                if isinstance(_e, dict) and _e.get("name"):
                                    by[_e["name"]] = _e
                    data["env_policy"] = list(by.values())
                    for _k in ("allow_dynamic", "allow_passwd_files", "expanduser_policy"):
                        _v = _env.get(_k)
                        if _k == "allow_dynamic" and isinstance(_v, dict):
                            # dict 结构（files/reason/validation）：合并 files，不能因不是 list 而丢弃 override 登记
                            _base_ad = data.get("allow_dynamic")
                            if isinstance(_base_ad, dict):
                                _files = list(_base_ad.get("files") or [])
                                for _f in (_v.get("files") or []):
                                    if _f not in _files:
                                        _files.append(_f)
                                _merged = dict(_base_ad)
                                _merged["files"] = _files
                                data["allow_dynamic"] = _merged
                        elif isinstance(_v, list) and _v:
                            data[_k] = _v
                    data.setdefault("version", 1)
                else:
                    data = dict(_env)
                    data.setdefault("version", 1)
    if data is None:
        try:
            data = _ym_load(text)   # T5a2b：stdlib mini-YAML（不再依赖 PyYAML；解析失败同走 UNVERIFIED）
        except Exception as e:  # reason: YAML 解析异常一律落成 yerr → rc=2
            yerr = str(e)
    if yerr:
        return {}, False, ["env policy YAML 解析失败: %s" % yerr], RC_UNVERIFIED
    errs = []
    if not isinstance(data, dict):
        return {}, False, ["env policy 顶层必须是映射"], RC_UNVERIFIED
    # R12-P1-10：allowlist 直接由 POLICY_KEYS 派生，避免两处名单漂移。
    allowed = set(POLICY_KEYS)
    missing = [k for k in ("version", "allow_dynamic", "env_policy", "allow_passwd_files", "expanduser_policy")
               if k not in data]
    if missing:
        errs.append("env policy 缺少顶层键: %s" % ", ".join(missing))
    extra = sorted(set(data.keys()) - allowed)
    if extra:
        errs.append("env policy 未知键: %s（已知: %s）" % (", ".join(map(str, extra)), ", ".join(POLICY_KEYS)))
    # 迭代17-B6：scan_roots = 默认扫描根（相对 repo 路径），第三方仓文档化适配入口；形状不合法 → fail-closed。
    if "scan_roots" in data:
        sr = data.get("scan_roots")
        if (not isinstance(sr, list) or not sr
                or any(not isinstance(x, str) or not x.strip() or os.path.isabs(x)
                       or ".." in x.replace("\\", "/").split("/") for x in sr)):
            errs.append("scan_roots 必须是非空列表的仓库相对路径（不可绝对/不可含 ..）")
    if data.get("version") != 1 or isinstance(data.get("version"), bool):
        errs.append("env policy version 必须为 1")
    allow_dynamic = False
    ad = data.get("allow_dynamic", False)
    if ad is True:
        errs.append("allow_dynamic=true 必须写成 {reason, validation, files} 映射（不允许裸布尔放行）")
    elif isinstance(ad, dict):
        ad_extra = sorted(set(ad.keys()) - set(ALLOW_DYNAMIC_FIELDS))
        if ad_extra:
            errs.append("allow_dynamic 未知键: " + ", ".join(map(str, ad_extra)))
        for fld in ("reason", "validation"):
            v = ad.get(fld)
            if not isinstance(v, str) or not v.strip():
                errs.append("allow_dynamic.%s: 必填非空" % fld)
            elif _is_lazy(v):
                errs.append("allow_dynamic.%s: 敷衍词/危险词不允许" % fld)
        fl = ad.get("files")
        if not isinstance(fl, list) or len(fl) == 0:
            errs.append("allow_dynamic.files: 必须是非空文件清单")
            fl = []
        allow_dynamic = True
        _ALLOWED_DYNAMIC_FILES.clear()
        _ALLOWED_DYNAMIC_FILES.update(str(x) for x in fl)
    elif ad is not False:
        errs.append("allow_dynamic 必须是 false 或 {reason, validation, files}")
    items = data.get("env_policy")
    registered = {}
    if not isinstance(items, list) or len(items) == 0:
        errs.append("env_policy 必须是非空列表")
    else:
        for i, it in enumerate(items):
            where = "env_policy[%d]" % i
            if not isinstance(it, dict):
                errs.append(where + ": 必须是映射")
                continue
            k_extra = sorted(set(it.keys()) - set(ENTRY_FIELDS["env_policy"]))
            if k_extra:
                errs.append(where + ": 未知键 " + ", ".join(map(str, k_extra)))
            nm, rs, va = it.get("name"), it.get("reason"), it.get("validation")
            if not isinstance(nm, str) or not nm.strip() or nm in ("<dynamic>",):
                errs.append(where + ".name: 必须是非空变量名")
                continue
            if nm in FORBIDDEN_NAMES:
                errs.append(where + ".name: 禁区名 %s 不允许登记豁免（只能在 trustroot.py 里读）" % nm)
            for fld, val in (("reason", rs), ("validation", va)):
                if not isinstance(val, str) or not val.strip():
                    errs.append("%s.%s: 必填非空" % (where, fld))
                elif _is_lazy(val):
                    errs.append("%s.%s: 敷衍词/危险词不允许（%r）" % (where, fld, val))
            if nm in registered:
                errs.append(where + ": 重复登记 %s" % nm)
            elif isinstance(nm, str) and nm.strip():
                registered[nm] = it
    # R12-P1-10：expanduser_policy 与 allow_passwd_files 共用同一 file/reason/validation schema。
    _file_entries_errs(data.get("allow_passwd_files"), "allow_passwd_files", errs)
    _file_entries_errs(data.get("expanduser_policy"), "expanduser_policy", errs)
    if errs:
        return {}, allow_dynamic, errs, RC_UNVERIFIED
    # allow_passwd_files：仅允许 import-free 的降级留痕文件走与 trustroot 相同的 passwd 规则
    apf = data.get("allow_passwd_files", [])
    _ALLOWED_PASSWD_FILES.clear()
    for it in apf:
        if isinstance(it, dict) and isinstance(it.get("file"), str) and it.get("file").strip():
            _ALLOWED_PASSWD_FILES.add(it["file"].replace("\\", "/").lstrip("./"))
    return registered, allow_dynamic, [], RC_OK

def evaluate(recs, registered, allow_dynamic):
    violations = []
    for r in recs:
        nm = r["name"]
        if nm == "<syntax-error>":
            violations.append((r, "源文件语法解析失败"))
            continue
        if r["kind"] == "getpwuid":
            if not _file_allowed(r["file"], _ALLOWED_PASSWD_FILES):
                violations.append((r, "getpwuid 只允许出现在 rules/trustroot.py（或 policy allow_passwd_files 登记的 import-free 降级文件）"))
            continue
        if r["kind"] == "expanduser":
            violations.append((r, "expanduser('~...') 只允许出现在 rules/trustroot.py"))
            continue
        if nm in FORBIDDEN_NAMES:
            violations.append((r, "禁区名 %s 只允许出现在 rules/trustroot.py" % nm))
            continue
        if nm == "<dynamic>":
            if not allow_dynamic:
                violations.append((r, "间接/动态 env 读取未允许（policy allow_dynamic=false）"))
            else:
                hit = False
                for a in _ALLOWED_DYNAMIC_FILES:
                    a_norm = a.replace("\\", "/").lstrip("./")
                    f_norm = r["file"].replace("\\", "/")
                    if f_norm == a_norm or f_norm.endswith("/" + a_norm):
                        hit = True
                        break
                if not hit:
                    violations.append((r, "动态 env 读取文件未在 policy allow_dynamic.files 登记: %s" % r["file"]))
            continue
        if nm not in registered:
            violations.append((r, "env %s 未在 env_policy 登记" % nm))
    return violations


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AST gate: no bare env/HOME reads outside trustroot")
    ap.add_argument("--root", action="append", default=None,
                    help="扫描根（可多次；默认取 policy 的 scan_roots，缺省为本仓 packages/destructive-gate + tools；第三方仓请用本参数或自家 policy 的 scan_roots）")
    ap.add_argument("--policy", default=DEFAULT_POLICY)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    roots = args.root or default_roots(repo, args.policy)
    registered, allow_dynamic, perrs, prc = load_policy(args.policy)
    recs, cov = scan_tree_full(roots, skip_abs=set())
    if prc != RC_OK:
        out = {"rc": RC_UNVERIFIED, "code": "ENV-POLICY-UNVERIFIED", "errors": perrs,
               "detected": len(recs), "scanned": cov["scanned"], "readable": cov["readable"]}
        print(json_dumps(out) if args.json else
              ("ENV-POLICY-UNVERIFIED rc=2 scanned=%d readable=%d\n" % (cov["scanned"], cov["readable"])
               + "\n".join("  - " + e for e in perrs)))
        return RC_UNVERIFIED
    violations = evaluate(recs, registered, allow_dynamic)
    names = sorted({r["name"] for r in recs})
    # R19-B1：扫描面不完整（缺根/非目录/不可读/零可扫描文件）→ rc2，绝不输出权威 OK/pass。
    # 顺序：先判覆盖再判违规（口径=「一律 rc2」）；违规证据仍附在输出里不隐藏。
    if cov["errors"] or cov["scanned"] == 0 or cov["readable"] == 0:
        vio_lines = ["%s:%d: %s [%s]" % (v[0]["file"], v[0]["line"], v[1], v[0]["name"])
                     for v in violations]
        out = {"rc": RC_UNVERIFIED, "code": ENV_SCAN_INCOMPLETE,
               "detected": len(recs), "scanned": cov["scanned"], "readable": cov["readable"],
               "registered": len(registered), "errors": cov["errors"][:50],
               "roots": cov["roots"], "violations": len(violations), "lines": vio_lines[:200]}
        print(json_dumps(out) if args.json else
              ("ENV-SCAN-INCOMPLETE rc=2 scanned=%d readable=%d violations=%d\n"
               % (cov["scanned"], cov["readable"], len(violations))
               + "\n".join("  - " + e for e in cov["errors"][:50])
               + "".join("\n" + l for l in vio_lines[:120])))
        return RC_UNVERIFIED
    if violations:
        lines = ["%s:%d: %s [%s]" % (v[0]["file"], v[0]["line"], v[1], v[0]["name"]) for v in violations]
        out = {"rc": RC_FAIL, "code": "ENV-READ-UNREGISTERED", "violations": len(violations),
               "detected": len(recs), "scanned": cov["scanned"], "readable": cov["readable"],
               "lines": lines[:200]}
        print(json_dumps(out) if args.json else
              ("ENV-READ-UNREGISTERED rc=1 violations=%d scanned=%d readable=%d\n"
               % (len(violations), cov["scanned"], cov["readable"]) + "\n".join(lines[:120])))
        return RC_FAIL
    out = {"rc": RC_OK, "code": "ENV-READ-OK", "detected": len(recs), "registered": len(registered),
           "scanned": cov["scanned"], "readable": cov["readable"], "names": names}
    print(json_dumps(out) if args.json else
          ("ENV-READ-OK rc=0 detected=%d registered=%d scanned=%d readable=%d names=%s"
           % (len(recs), len(registered), cov["scanned"], cov["readable"], ",".join(names))))
    return RC_OK


def _policy_scan_roots(policy_path):
    """迭代17-B6：从 policy 文件读 scan_roots（相对 repo 路径的列表）；无该键/读不了 → None。"""
    try:
        text = open(policy_path, encoding="utf-8").read()
    except Exception:
        return None
    try:
        data = _ym_load(text)
    except Exception:
        return None
    sr = data.get("scan_roots") if isinstance(data, dict) else None
    if (not isinstance(sr, list) or not sr
            or any(not isinstance(x, str) or not x.strip() or os.path.isabs(x)
                   or ".." in x.replace("\\", "/").split("/") for x in sr)):
        return None
    return [x.strip() for x in sr]


def default_roots(repo, policy_path=None):
    """默认扫描根（单源）：优先取 policy 的 scan_roots（相对 repo，第三方仓在自家
    trustroot_env_policy.yaml 写 scan_roots: [src, lib]），无该键回落本仓默认
    packages/destructive-gate + tools。第三方仓也可用 CLI --root 直接指定（可多次）。
    CLI 与 gate 适配器共用本函数，避免适配器再抄部署包名。"""
    pp = policy_path or os.path.join(repo, "tools", "trustroot_env_policy.yaml")
    sr = _policy_scan_roots(pp)
    if sr:
        return [os.path.join(repo, x) for x in sr]
    return [os.path.join(repo, "packages", "destructive-gate"), os.path.join(repo, "tools")]


def json_dumps(obj):
    import json
    return json.dumps(obj, ensure_ascii=False)


if __name__ == "__main__":
    if "--json" in sys.argv[1:]:
        sys.exit(main())
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("trustroot_gate", main(), total=1))
