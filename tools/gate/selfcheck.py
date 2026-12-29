"""selfcheck.py — 控制面静态自查（stdlib only）：三方 import 扫描 + 树摘要。"""
import ast
import hashlib
import os
import sys

STDLIB = set(getattr(sys, "stdlib_module_names", ()))
# 同仓内部包（tools.gate 之外的同仓 import 仅允许以相对/绝对 tools.* 形态出现）
INTERNAL_TOP = {"tools"}


def iter_py_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _import_roots(node):
    if isinstance(node, ast.Import):
        return [a.name.split(".")[0] for a in node.names]
    if isinstance(node, ast.ImportFrom):
        if node.level and node.level > 0:
            return []
        return [node.module.split(".")[0]] if node.module else []
    return []


DYN_ALLOW_SITES = {("_check_exec.py", "main"), ("registry.py", "_pointer_ok")}


def _imp_maps(node, mods, bmods):
    for a in node.names:
        if a.name == "importlib":
            mods.add(a.asname or "importlib")
        elif a.name == "builtins":
            bmods.add(a.asname or "builtins")


def _alias_maps(tree):
    """收集 importlib/builtins 别名与 import_module/__import__ 绑定名。"""
    mods, bmods, funcs = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _imp_maps(node, mods, bmods)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module in ("importlib", "builtins"):
            funcs.update(a.asname or a.name for a in node.names if a.name in ("import_module", "__import__"))
    return mods, bmods, funcs


def _call_alias(func, mods, bmods, funcs):
    if isinstance(func, ast.Name):
        return func.id == "__import__" or func.id in funcs
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.value.id in mods and func.attr in ("import_module", "__import__"):
            return True
        if func.value.id in bmods and func.attr == "__import__":
            return True
    return False


def _call_target(call):
    """→ (module_str|None, is_constant_str)。"""
    arg = call.args[0] if call.args else None
    for kw in call.keywords:
        if kw.arg == "name":
            arg = kw.value
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value, True
    return None, False


def _dyn_hits(tree, rel):
    """动态 import 命中：静态第三方 → 模块名；无法静态判定 → <dynamic-import>（fail-closed，除 DYN_ALLOW_SITES）。"""
    mods, bmods, funcs = _alias_maps(tree)
    hits = []

    def walk(node, fn):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = node.name
        if isinstance(node, ast.Call) and _call_alias(node.func, mods, bmods, funcs):
            tgt, is_const = _call_target(node)
            root = (tgt or "").split(".")[0]
            if is_const and root in (STDLIB | INTERNAL_TOP | {"tools"}):
                pass
            elif (not is_const) and (rel, fn) in DYN_ALLOW_SITES:
                pass
            else:
                hits.append("%s:%d:%s" % (rel, node.lineno, tgt if is_const else "<dynamic-import>"))
        for ch in ast.iter_child_nodes(node):
            walk(ch, fn)

    walk(tree, None)
    return hits


def _scan_one(path, root):
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    tree = ast.parse(src, filename=path)
    rel = os.path.relpath(path, root)
    out = []
    for node in ast.walk(tree):
        for m in _import_roots(node):
            if m in STDLIB or m in INTERNAL_TOP or m == "tools":
                continue
            out.append("%s:%d:%s" % (rel, getattr(node, "lineno", 0), m))
    out.extend(_dyn_hits(tree, rel))
    return out


def scan_third_party(root):
    """扫 root 下 .py，返回 ['relpath:line:module', ...]。空 = 全 stdlib/内部。

    动态 import 规则（T12-2 C）：
    - importlib.import_module(...) / __import__(...)（含 aliases）静态字面量 → 同静态规则判定（stdlib/tools 放行，第三方命中）
    - 无法静态判定目标（变量/表达式/关键字）→ fail-closed 命中 '<dynamic-import>'
    - 唯一显式豁免 = DYN_ALLOW_SITES：_check_exec.main（检查器执行器 argv 模块名）、
      registry._pointer_ok（契约指针 tools.gate.*）；其它任何函数/文件均命中
    - importlib.util.spec_from_file_location + exec_module 不属 import 调用，明确放行（仅仓内文件加载）
    - 限制：subprocess 字符串源码内的 import 不在 AST 扫描范围（子进程隔离另行约束）
    """
    bad = []
    for p in iter_py_files(root):
        bad.extend(_scan_one(p, root))
    return bad


def iter_control_files(root):
    """控制树全部文件（含非 .py：schema json 等）；排除 __pycache__ 与 *.pyc。"""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if fn.endswith(".pyc"):
                continue
            yield os.path.join(dirpath, fn)


def tree_digest(root):
    """控制树摘要（context._tree_digest 同算法）：tools/gate/** 全部文件（排除 __pycache__/*.pyc），
    按 relpath 排序，'relpath\\0mode\\0type\\0oid\\0sha256(blob)\\n' 串联取 sha256。
    本地文件系统：mode 取 100755/100644，type=blob，oid=git blob hash（sha1('blob <len>\\0'+data)）。"""
    h = hashlib.sha256()
    for p in iter_control_files(root):
        rel = os.path.relpath(p, root)
        with open(p, "rb") as f:
            data = f.read()
        mode = "100755" if os.access(p, os.X_OK) else "100644"
        oid = hashlib.sha1(("blob %d\0" % len(data)).encode("ascii") + data).hexdigest()
        h.update(("%s\0%s\0%s\0%s\0%s\n" % (rel, mode, "blob", oid, hashlib.sha256(data).hexdigest())).encode("utf-8"))
    return h.hexdigest()


SHADOW_SCHEMA = "gate-result-1"


def validate_shadow_result(d, proc_rc):
    """T12-2 B：shadow 结果契约校验 → (ok, why)。

    必需：schema==gate-result-1、mode 非空 str、shadow 严格 bool、rc 严格 int∈{0,1,2} 且==进程 rc、
    items 为 list；有 counts 时须 dict。（bool 是 int 子类，此处显式排除 True/False 冒充 rc。）
    """
    if not isinstance(d, dict):
        return False, "result-not-object"
    if d.get("schema") != SHADOW_SCHEMA:
        return False, "schema!=%s" % SHADOW_SCHEMA
    mode = d.get("mode")
    if not isinstance(mode, str) or not mode:
        return False, "mode-not-str"
    if type(d.get("shadow")) is not bool:
        return False, "shadow-not-bool"
    rc = d.get("rc")
    from .verdict import TOP_RC
    if type(rc) is not int or rc not in TOP_RC:
        return False, "rc-not-strict-int-0/1/2"
    if isinstance(proc_rc, bool) or not isinstance(proc_rc, int) or rc != proc_rc:
        return False, "rc!=proc_rc"
    if type(d.get("items")) is not list:
        return False, "items-not-list"
    if "counts" in d and type(d.get("counts")) is not dict:
        return False, "counts-not-dict"
    return True, "ok"
