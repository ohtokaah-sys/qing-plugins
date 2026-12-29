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


def _scan_one(path, root):
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    tree = ast.parse(src, filename=path)
    out = []
    for node in ast.walk(tree):
        for m in _import_roots(node):
            if m in STDLIB or m in INTERNAL_TOP or m == "tools":
                continue
            out.append("%s:%d:%s" % (os.path.relpath(path, root), getattr(node, "lineno", 0), m))
    return out


def scan_third_party(root):
    """扫 root 下 .py，返回 ['relpath:line:module', ...]。空 = 全 stdlib/内部。"""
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
