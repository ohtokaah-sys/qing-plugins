"""checks/policy_schema.py — gate-policy.json 过单一 schema（policy.load_status）。"""
import os

from .. import policy as policy_mod

GATE_CONTRACT = {
    "id": "policy.schema",
    "consumes": ["gate-policy.json", "tools/gate/schema/policy-1.0.json"],
    "requires": [],
    "selftest": "tools.gate.t4b4b_selftest:main",
    "alive_probe": "unknown key / missing required / dead field -> rc=2",
    "blocking": True,
    "profile_required": False,
}


def run(repo_root="."):
    from .. import checkpolicy
    p = checkpolicy.resolve(repo_root)
    pol, rc, errs = policy_mod.load_status(p)
    status = "pass" if rc == 0 else ("unverified" if rc == 2 else "error")
    return {"id": GATE_CONTRACT["id"], "status": status, "rc": rc,
            "detail": ("ok digest=%s" % pol.policy_digest[:12]) if pol else "; ".join(errs)[:240],
            "fields": []}
