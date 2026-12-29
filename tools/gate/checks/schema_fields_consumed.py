"""checks/schema_fields_consumed.py — 逐 schema 字段列消费者（T4b4b AUD-03；T4d-fix2 P1-3 数据流收紧）。

只统计**从 policy 对象派生的数据**上的真实访问：.get("field")/下标字符串 key；
种子变量（policy/policy_obj/raw/policy_raw/pol/base_policy/…）与含 `.raw` 属性链的表达式、
经赋值/for 传播的 tainted 变量。普通 dict key/局部变量/字符串/注释/裸赋值一律不算。
未消费字段如实报 UNVERIFIED（不写死豁免）。
"""
import ast
import os

from .. import policy as policy_mod

GATE_CONTRACT = {
    "id": "schema.fields_consumed",
    "consumes": ["tools/gate/schema/policy-1.0.json", "tools/gate/**/*.py"],
    "requires": ["policy.schema"],
    "selftest": "tools.gate.t4b4b_selftest:main",
    "alive_probe": "注释/字符串/非 policy dict key 提到字段 -> 仍 unverified",
    "blocking": False,
    "advisory": True,  # T4d-fix4b 主控裁决：AUD-03 降级为 advisory lint，不作为阻断/安全边界
    "profile_required": False,
}

TEST_FILES_REL = {
    "tools/gate/t2_selftest.py", "tools/gate/t3_selftest.py", "tools/gate/t4b1_selftest.py",
    "tools/gate/t4b2_selftest.py", "tools/gate/t4b4a_selftest.py", "tools/gate/t4b4b_selftest.py",
    "tools/gate/t4b4c_selftest.py", "tools/gate/t4b4d_selftest.py", "tools/gate/t4c1_selftest.py",
    "tools/gate/t4c2_selftest.py", "tools/gate/t4c3_selftest.py", "tools/gate/t4dfix1_selftest.py",
    "tools/gate/t4dfix2_selftest.py", "tools/gate/t4dfix3_selftest.py", "tools/gate/t4dfix4a_selftest.py", "tools/gate/t4dfix4b_selftest.py", "tools/gate/t4dfix4c_selftest.py", "tools/gate/t4dfix5_selftest.py", "tools/gate/t5a2a_selftest.py", "tools/gate/mf2_e2e.py",
}
SEED_NAMES = {"policy", "policy_obj", "pol", "pol_raw", "raw", "policy_raw", "base_policy", "policy_dict"}
GETTERS = {"get", "pop", "setdefault"}


def _schema_field_names(schema):
    names = []

    def walk(node):
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                for k, v in props.items():
                    if k not in names:
                        names.append(k)
                    walk(v)
            if "$defs" in node:
                for v in node["$defs"].values():
                    walk(v)
            if "items" in node:
                walk(node["items"])
    walk(schema)
    return names


def _str_const(x):
    return x.value if isinstance(x, ast.Constant) and isinstance(x.value, str) else None


def _is_tainted(expr, tainted):
    """表达式是否引用 policy 派生数据（种子变量/tainted 变量/含 .raw 的属性链）。"""
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and (n.id in tainted or n.id in SEED_NAMES):
            return True
        if isinstance(n, ast.Attribute) and n.attr == "raw":
            return True
    return False


def _assign_targets(target):
    return [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]


def _local_funcs(tree):
    return {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _taint_calls(tree, tainted):
    """同文件内调用：实参 tainted → 对应形参名 tainted（轻量过程间传播）。"""
    funcs = _local_funcs(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
        fn = funcs.get(fname)
        if fn is None:
            continue
        params = [a.arg for a in fn.args.args]
        for p, arg in zip(params, node.args):
            if p != "self" and _is_tainted(arg, tainted):
                tainted.add(p)


def _scan_once(tree, tainted):
    added = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_tainted(node.value, tainted):
            for t in node.targets:
                added.update(_assign_targets(t))
        elif isinstance(node, (ast.For, ast.AsyncFor)) and _is_tainted(node.iter, tainted):
            added.update(_assign_targets(node.target))
        elif isinstance(node, ast.AnnAssign) and node.value is not None and _is_tainted(node.value, tainted):
            added.update(_assign_targets(node.target))
    return added


def _collect_tainted(tree):
    tainted = set()
    for _ in range(4):
        tainted |= _scan_once(tree, tainted)
        _taint_calls(tree, tainted)
    return tainted


def _access_tokens(tree, tainted):
    toks = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in GETTERS:
            if node.args and _is_tainted(node.func.value, tainted):
                s = _str_const(node.args[0])
                if s:
                    toks.add(s)
        elif isinstance(node, ast.Subscript) and _is_tainted(node.value, tainted):
            s = _str_const(node.slice)
            if s:
                toks.add(s)
    return toks


def collect_consumed(src):
    """返回源码里对 policy 数据的真实字段访问集合。"""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    return _access_tokens(tree, _collect_tainted(tree))


def _scan_repo(repo_root):
    toks = set()
    gate = os.path.join(repo_root, "tools", "gate")
    for dp, dn, fn in os.walk(gate):
        dn[:] = [d for d in dn if d != "__pycache__"]
        for f in fn:
            if not f.endswith(".py"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, repo_root).replace(os.sep, "/")
            if rel in TEST_FILES_REL:
                continue
            try:
                src = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            toks |= collect_consumed(src)
    return toks


def run(repo_root="."):
    try:
        schema, _sd = policy_mod.load_schema(os.path.join(repo_root, "tools/gate/schema/policy-1.0.json"))
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析失败转 error/UNVERIFIED，不崩）
        return {"id": GATE_CONTRACT["id"], "status": "error", "rc": 3,
                "detail": "schema read error: %r" % (e,), "fields": []}
    names = _schema_field_names(schema)
    toks = _scan_repo(repo_root)
    unconsumed = sorted(n for n in names if n not in toks)
    if unconsumed:
        return {"id": GATE_CONTRACT["id"], "status": "unverified", "rc": 2,
                "detail": "unconsumed schema fields (%d): %s" % (len(unconsumed), ", ".join(unconsumed[:20])),
                "fields": unconsumed}
    return {"id": GATE_CONTRACT["id"], "status": "pass", "rc": 0,
            "detail": "all %d schema fields referenced" % len(names), "fields": []}
