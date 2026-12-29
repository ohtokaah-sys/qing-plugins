"""checks/no_third_party.py — tools/gate/** 只允许 stdlib import（AUD-05：shadow 的 no_third_party 纳入 registry）。"""
import os

from .. import selfcheck

GATE_CONTRACT = {
    "id": "gate.no_third_party",
    "consumes": ["tools/gate/**/*.py"],
    "requires": [],
    "selftest": "tools.gate.t4b4a_selftest:main",
    "alive_probe": "tmp gate dir importing yaml -> fail",
    "blocking": True,
    "profile_required": False,
}


def run(repo_root="."):
    bad = selfcheck.scan_third_party(os.path.join(repo_root, "tools", "gate"))
    if bad:
        return {"id": GATE_CONTRACT["id"], "status": "fail", "rc": 1, "detail": "; ".join(bad)[:300], "fields": []}
    return {"id": GATE_CONTRACT["id"], "status": "pass", "rc": 0, "detail": "tools/gate imports stdlib only", "fields": []}
