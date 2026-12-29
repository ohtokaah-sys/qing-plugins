"""checks/schema_single.py — 单一 loader（T4b4b AUD-02；T4d-fix2 P1-2 收紧：完整相对路径白名单 + 更多折叠/别名）。

白名单=**完整相对路径**（仅 tools/gate/policy.py）；TEST_FILES 也用完整相对路径（子目录同名 policy.py 不豁免）。
检测覆盖（AST + 常量折叠/别名）：常量、变量传播、Add 拼接、% 格式化、str.join、.format、f-string、
os.path.join/Path/joinpath、import 别名（from builtins import open as o 等）、io.open/fileinput/
importlib.resources joinpath、Path 接收者的 open/read_text/read_bytes/read、read/load/loads。
"""
import ast
import os

GATE_CONTRACT = {
    "id": "schema.single",
    "consumes": ["tools/gate/**/*.py", "gate-policy.json"],
    "requires": ["policy.schema"],
    "selftest": "tools.gate.t4b4b_selftest:main",
    "alive_probe": "tmp tools/gate module with open('gate-policy.json') (incl. variable/90 spaces/multiline) -> fail",
    "blocking": False,
    "advisory": True,  # T4d-fix4b 主控裁决：AUD-02 降级为 advisory lint，不作为阻断/安全边界
    "profile_required": False,
}

TARGET = "gate-policy.json"
WHITELIST_REL = {"tools/gate/policy.py"}
TEST_FILES_REL = {
    "tools/gate/t2_selftest.py", "tools/gate/t3_selftest.py", "tools/gate/t4b1_selftest.py",
    "tools/gate/t4b2_selftest.py", "tools/gate/t4b4a_selftest.py", "tools/gate/t4b4b_selftest.py",
    "tools/gate/t4b4c_selftest.py", "tools/gate/t4b4d_selftest.py", "tools/gate/t4c1_selftest.py",
    "tools/gate/t4c2_selftest.py", "tools/gate/t4c3_selftest.py", "tools/gate/t4dfix1_selftest.py",
    "tools/gate/t4dfix2_selftest.py", "tools/gate/t4dfix3_selftest.py", "tools/gate/t4dfix4a_selftest.py", "tools/gate/t4dfix4b_selftest.py", "tools/gate/t4dfix4c_selftest.py", "tools/gate/t4dfix5_selftest.py", "tools/gate/t5a2a_selftest.py", "tools/gate/mf2_e2e.py",
}
READ_CALLS = {"open", "read_text", "read_bytes", "read", "input", "load", "loads"}


def _const_str(node, taint):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return taint.get(node.id)
    return None


def _binop_str(node, taint):
    if not isinstance(node, ast.BinOp):
        return None
    a = _cexpr(node.left, taint)
    if a is None:
        return None
    if isinstance(node.op, ast.Add):
        b = _cexpr(node.right, taint)
        return a + b if b is not None else None
    if isinstance(node.op, ast.Mod):  # "gate-%s.json" % x
        if isinstance(node.right, ast.Tuple):
            vals = [_cexpr(e, taint) for e in node.right.elts]
            if all(v is not None for v in vals):
                try:
                    return a % tuple(vals)
                except Exception:  # noqa: BLE001  # reason: 格式化不合法 → 不可折叠（None）
                    return None
            return None
        b = _cexpr(node.right, taint)
        if b is not None:
            try:
                return a % b
            except Exception:  # noqa: BLE001  # reason: 格式化不合法 → 不可折叠（None）
                return None
    return None


def _joined_str(value, taint):
    if isinstance(value, ast.Constant):
        return value.value if isinstance(value.value, str) else None
    if isinstance(value, ast.FormattedValue):
        return _cexpr(value.value, taint)
    return None


def _fstr(node, taint):
    if not isinstance(node, ast.JoinedStr):
        return None
    parts = [_joined_str(v, taint) for v in node.values]
    if any(p is None for p in parts):
        return None
    return "".join(p for p in parts if p is not None)


def _join_str(node, taint):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"):
        return None
    sep = _cexpr(node.func.value, taint)
    if sep is None or len(node.args) != 1:
        return None
    arg = node.args[0]
    if isinstance(arg, (ast.List, ast.Tuple, ast.Set)):
        vals = [_cexpr(e, taint) for e in arg.elts]
        if all(v is not None for v in vals):
            return sep.join(str(v) for v in vals)
    return None


def _format_str(node, taint):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
        return None
    base = _cexpr(node.func.value, taint)
    vals = [_cexpr(a, taint) for a in node.args]
    if base is None or any(v is None for v in vals):
        return None
    try:
        return base.format(*vals)
    except Exception:  # noqa: BLE001  # reason: format 不合法 → 不可折叠（None）
        return None


def _callpath(node, taint):
    if not isinstance(node, ast.Call):
        return None
    f = node.func
    name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
    if name not in ("join", "joinpath", "Path"):
        return None
    args = [a for a in node.args if not (isinstance(a, ast.Name) and a.id == "self")]
    vals = [_cexpr(a, taint) for a in args]
    if vals and all(v is not None for v in vals):
        return "/".join(str(v) for v in vals)
    return None


def _cexpr(node, taint):
    """能静态折叠成字符串就返回，否则 None。"""
    for fn in (_const_str, _binop_str, _fstr, _join_str, _format_str, _callpath):
        v = fn(node, taint)
        if v is not None:
            return v
    return None


def _assign_pairs(tree, taint):
    pairs = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        v = _cexpr(node.value, taint)
        if v is None:
            continue
        for t in node.targets:
            if isinstance(t, ast.Name):
                pairs.append((t.id, v))
    return pairs


def _collect_taint(tree):
    taint = {}
    for _ in range(3):  # 多轮传播简单变量
        for k, v in _assign_pairs(tree, taint):
            taint[k] = v
    return taint


def _collect_aliases(tree):
    amap = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.asname:
                    amap[a.asname] = a.name
    return amap


def _call_reads_target(node, taint, amap):
    f = node.func
    if isinstance(f, ast.Attribute):
        name = f.attr
    elif isinstance(f, ast.Name):
        name = amap.get(f.id, f.id)
    else:
        return False
    if name not in READ_CALLS:
        return False
    vals = [_cexpr(a, taint) for a in node.args] + [_cexpr(k.value, taint) for k in node.keywords]
    if isinstance(f, ast.Attribute):
        vals.append(_cexpr(f.value, taint))
    return any(v and TARGET in v for v in vals)


def scan_source(src, rel):
    hits = []
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return ["%s: syntax error: %s" % (rel, e)]
    taint = _collect_taint(tree)
    amap = _collect_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_reads_target(node, taint, amap):
            hits.append("%s:%d" % (rel, getattr(node, "lineno", 0)))
    return hits


def scan(root):
    hits = []
    gate = os.path.join(root, "tools", "gate")
    for dp, dn, fn in os.walk(gate):
        dn[:] = [d for d in dn if d != "__pycache__"]
        for f in sorted(fn):
            if not f.endswith(".py"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if rel in WHITELIST_REL or rel in TEST_FILES_REL:
                continue
            try:
                src = open(p, encoding="utf-8").read()
            except OSError:
                continue
            hits.extend(scan_source(src, rel))
    return hits


def run(repo_root="."):
    hits = scan(repo_root)
    if hits:
        return {"id": GATE_CONTRACT["id"], "status": "fail", "rc": 1,
                "detail": "direct readers of gate-policy.json in tools/gate: %s" % hits[:6], "fields": []}
    return {"id": GATE_CONTRACT["id"], "status": "pass", "rc": 0, "detail": "0 direct readers", "fields": []}
