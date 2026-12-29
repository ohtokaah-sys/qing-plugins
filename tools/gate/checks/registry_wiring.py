"""checks/registry_wiring.py — checks 目录 ↔ registry ↔ manifest ↔ (CI/入口) 对账。"""
from .. import registry as registry_mod

GATE_CONTRACT = {
    "id": "registry.wiring",
    "consumes": ["tools/gate/checks/*.py", "tools/gate/registry.py", "gate-manifest.json", "gate-manifest.lock.json"],
    "requires": [],
    "selftest": "tools.gate.t4b4b_selftest:main",
    "alive_probe": "duplicate id / contract missing / manifest 缺 check item -> fail",
    "blocking": True,
    "profile_required": False,
}


def run(repo_root="."):
    errs = []
    disc = registry_mod.discover()
    errs.extend(disc["errors"])
    reg_ids = sorted(e["contract"]["id"] for e in disc["checks"])
    # manifest 必须含每个 registry check（check:<id>），且 manifest 自身 --check 通过
    from .. import manifest as manifest_mod
    m = manifest_mod.check(repo_root)
    if not m.get("ok"):
        errs.extend(m.get("errors", [])[:8])
    else:
        item_ids = set(m.get("item_ids") or [])
        missing = [i for i in reg_ids if ("check:" + i) not in item_ids]
        if missing:
            errs.append("registry checks missing from manifest: %r" % missing)
        # manifest 里 check:* 必须都在 registry（反之亦然）
        mcheck = sorted(x[len("check:"):] for x in item_ids if x.startswith("check:"))
        if mcheck != reg_ids:
            errs.append("manifest check set != registry: manifest=%r registry=%r" % (mcheck, reg_ids))
    if errs:
        return {"id": GATE_CONTRACT["id"], "status": "fail", "rc": 1, "detail": "; ".join(errs)[:300], "fields": []}
    return {"id": GATE_CONTRACT["id"], "status": "pass", "rc": 0,
            "detail": "registry=%d checks, manifest+lock in sync" % len(reg_ids), "fields": []}
