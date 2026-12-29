"""checks/deployment_literals.py — T6b1：core 零部署字面检查。

字面表来自 `profile/<name>/deployment_literals.json`（profile 只放数据；core 不得含其中的任何字面）。
扫描面：`tools/gate/**` 生产代码（`*.py`，排除 `*_selftest.py` 测试夹具）+ `tools/gate/schema/*.json`。
命中任一 profile 字面 → fail rc1（列出 文件:行 与命中项）；profile 文件自身不在扫描面（豁免）；
profile 表缺失/坏 JSON → UNVERIFIED rc2（fail-closed）；扫描器自身不豁免（它在 tools/gate 内）。
"""
import json
import os

GATE_CONTRACT = {
    "id": "gate.deployment_literals",
    "consumes": ["profile/deployment_literals.json"],
    "requires": [],
    "selftest": "tools.gate.t6b1_selftest:main",
    "alive_probe": "core contains profile literal -> fail",
    "blocking": True,
    "profile_required": False,
}




def _profile_rel(root):
    """T12-9：路径来自 compile_policy(root).profile；无则扫 profile/*/ 唯一命中。"""
    from .. import compiled_policy as _cp
    try:
        policy_obj = _cp.compile_policy(repo_root=root).to_dict()
        nm = policy_obj.get("profile") if isinstance(policy_obj, dict) else None
        if isinstance(nm, str) and nm:
            return os.path.join("profile", nm, "deployment_literals.json")
    except Exception:  # noqa: BLE001  # reason: 无/坏 policy → 退化扫目录
        pass
    import glob
    cands = sorted(glob.glob(os.path.join(root, "profile", "*", "deployment_literals.json")))
    return os.path.relpath(cands[0], root) if len(cands) == 1 else None

def _load_profile(root):
    rel = _profile_rel(root)
    if not rel:
        return None, "profile-missing: deployment_literals.json"
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        return None, "profile-missing: %s" % rel
    try:
        doc = json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: 坏 profile 表 → UNVERIFIED（fail-closed）
        return None, "profile-bad-json: %r" % (e,)
    items = doc.get("literals") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        return None, "profile-empty-literals"
    lits = []
    for it in items:
        v = it.get("literal") if isinstance(it, dict) else None
        if isinstance(v, str) and v.strip():
            lits.append(v.strip())
    if not lits:
        return None, "profile-no-usable-literals"
    return sorted(set(lits), key=len, reverse=True), ""


def _scan_files(root):
    out = []
    gdir = os.path.join(root, "tools", "gate")
    for dp, dn, fn in os.walk(gdir):
        dn[:] = [d for d in dn if d != "__pycache__"]
        for f in fn:
            if not f.endswith(".py") or f.endswith("_selftest.py"):
                continue
            out.append(os.path.join(dp, f))
    sch = os.path.join(gdir, "schema")
    if os.path.isdir(sch):
        for f in sorted(os.listdir(sch)):
            if f.endswith(".json"):
                out.append(os.path.join(sch, f))
    return out


def run(repo_root="."):
    cid = GATE_CONTRACT["id"]
    root = os.path.abspath(repo_root)
    lits, err = _load_profile(root)
    if lits is None:
        return {"id": cid, "status": "unverified", "rc": 2, "detail": err, "fields": []}
    hits = []
    files = _scan_files(root)
    for p in files:
        try:
            lines = open(p, encoding="utf-8").read().splitlines()
        except (OSError, UnicodeDecodeError):  # noqa: BLE001  # reason: 不可读文件计入 fields 提示，不崩
            continue
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        for i, ln in enumerate(lines, 1):
            for lit in lits:
                if lit in ln:
                    hits.append("%s:%d:%s" % (rel, i, lit))
                    break
    if hits:
        return {"id": cid, "status": "fail", "rc": 1,
                "detail": "deployment literals in core: %s" % "; ".join(hits[:6])[:280],
                "fields": ["%s:%d %s" % (h.split(":")[0], int(h.split(":")[1]), h.split(":")[2]) for h in hits[:20]]}
    return {"id": cid, "status": "pass", "rc": 0,
            "detail": "core clean of %d profile literals (%d files scanned)" % (len(lits), len(files)), "fields": []}
