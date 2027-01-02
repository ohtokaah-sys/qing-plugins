"""checks/trustroot_gate.py — R12-P1-10：把 tools/trustroot_gate.py 接入 gate registry/manifest/runner。

单一策略源仍是 tools/trustroot_env_policy.yaml；allowlist/schema 由 trustroot_gate.POLICY_KEYS/ENTRY_FIELDS
定义。本检查器只做适配：在目标 repo_root 上重跑同一 AST 闸并转成 gate check JSON。

注意：底层模块按 repo_root 的 tools/trustroot_gate.py 动态文件加载，不在 import 期绑定
`tools.trustroot_gate`。runner 子进程以 `-I -P` 启动且目标树可能只含 tools/gate（夹具/候选快照），
静态顶层 import 会让 registry.discover() 整体失败，反而掩盖真实检查结果。
"""
import importlib.util
import os

GATE_CONTRACT = {
    "id": "gate.trustroot_gate",
    "consumes": ["tools/trustroot_env_policy.yaml", "tools/**/*.py", "tools/trustroot_gate.py"],
    "requires": [],
    "selftest": "tools.gate.t12fix8_selftest:main",
    "alive_probe": "unknown policy key -> rc2; deleted env registration / unregistered env read -> rc1",
    "blocking": True,
    "profile_required": False,
}


def _load_impl(repo_root):
    """按目标仓路径加载 tools/trustroot_gate.py；缺失/坏文件 → (None, reason)。"""
    path = os.path.join(os.path.abspath(repo_root), "tools", "trustroot_gate.py")
    if not os.path.isfile(path):
        return None, "tools/trustroot_gate.py missing in target repo"
    try:
        spec = importlib.util.spec_from_file_location("_gate_trustroot_impl", path)
        if spec is None or spec.loader is None:
            return None, "cannot build module spec for tools/trustroot_gate.py"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod, None
    except Exception as e:  # noqa: BLE001  # reason: 底层模块不可导入 → 调用方返回 UNVERIFIED，不崩
        return None, "trustroot_gate import error: %r" % (e,)


def _detail_lines(violations):
    return ["%s:%d: %s [%s]" % (v[0]["file"], v[0]["line"], v[1], v[0]["name"]) for v in violations]


def run(repo_root="."):
    root = os.path.abspath(repo_root)
    trg, load_err = _load_impl(root)
    if trg is None:
        return {"id": GATE_CONTRACT["id"], "status": "unverified", "rc": 2,
                "detail": "ENV-POLICY-UNVERIFIED: " + load_err, "fields": []}
    roots = trg.default_roots(root)
    policy = os.path.join(root, "tools", "trustroot_env_policy.yaml")
    registered, allow_dynamic, perrs, prc = trg.load_policy(policy)
    if prc != trg.RC_OK:
        return {"id": GATE_CONTRACT["id"], "status": "unverified", "rc": 2,
                "detail": "ENV-POLICY-UNVERIFIED: " + "; ".join(perrs)[:300], "fields": []}
    # R19-B1：扫描面完整性（缺根/非目录/不可读/零可扫描文件）→ unverified rc2，不得 pass。
    full = getattr(trg, "scan_tree_full", None)
    if full is None:
        return {"id": GATE_CONTRACT["id"], "status": "unverified", "rc": 2,
                "detail": "ENV-SCAN-INCOMPLETE: impl lacks scan_tree_full (pre-R19-B1 coverage check)",
                "fields": []}
    recs, cov = full(roots, skip_abs=set())
    violations = trg.evaluate(recs, registered, allow_dynamic)
    if cov.get("errors") or cov.get("scanned", 0) == 0 or cov.get("readable", 0) == 0:
        return {"id": GATE_CONTRACT["id"], "status": "unverified", "rc": 2,
                "detail": "ENV-SCAN-INCOMPLETE scanned=%d readable=%d violations=%d: %s"
                          % (cov.get("scanned", 0), cov.get("readable", 0), len(violations),
                             "; ".join(cov.get("errors", [])[:8])[:300]),
                "fields": (cov.get("errors", []) + _detail_lines(violations))[:20]}
    if violations:
        lines = _detail_lines(violations)
        return {"id": GATE_CONTRACT["id"], "status": "fail", "rc": 1,
                "detail": "ENV-READ-UNREGISTERED violations=%d scanned=%d readable=%d: %s"
                          % (len(violations), cov.get("scanned", 0), cov.get("readable", 0),
                             "; ".join(lines[:8])),
                "fields": lines[:20]}
    return {"id": GATE_CONTRACT["id"], "status": "pass", "rc": 0,
            "detail": "ENV-READ-OK detected=%d registered=%d scanned=%d readable=%d"
                      % (len(recs), len(registered), cov.get("scanned", 0), cov.get("readable", 0)),
            "fields": []}
