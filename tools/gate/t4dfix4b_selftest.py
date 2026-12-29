"""t4dfix4b_selftest.py — T4d-fix4b：advisory 裁决 / 控制面单一来源 / review 排序 / 三态夹具。"""
import os
import sys

from . import approval as approval_mod
from . import context as context_mod
from .checks import schema_fields_consumed as sfc
from .checks import schema_single as ss

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    for tag, contracts in (("schema_single", ss.GATE_CONTRACT), ("fields_consumed", sfc.GATE_CONTRACT)):
        rec("advisory_contract_" + tag, contracts.get("blocking") is False and contracts.get("advisory") is True,
            contracts.get("blocking"))

    cp = context_mod.is_control_path
    rec("control_path_gnumakefile", cp("GNUmakefile") is True, cp("GNUmakefile"))
    rec("control_path_tools_script", cp("tools/gen_baseline.py") is True, "")
    rec("control_path_tests_all", cp("tests/generalization/attack_battery.py") is True, "")
    rec("control_path_root_py", cp("_gate_loader.py") is True, "")
    rec("control_path_non_control_doc", cp("README.md") is False, "")
    rec("approval_uses_same_control_source",
        approval_mod.is_control_path("GNUmakefile") is True and approval_mod.is_control_path("README.md") is False
        and approval_mod.is_control_path("tools/evidence.py") is True, "")

    rv = [{"state": "APPROVED", "user": {"login": "o"}, "commit_id": "a" * 40, "id": 2,
           "submitted_at": "2026-12-28T00:00:02Z"},
          {"state": "CHANGES_REQUESTED", "user": {"login": "o"}, "commit_id": "a" * 40, "id": 3,
           "submitted_at": "2026-12-28T00:00:03Z"}]
    latest = approval_mod._latest_reviews(list(reversed(rv)))
    rec("review_sort_by_submitted_at", latest.get("o", {}).get("state") == "CHANGES_REQUESTED",
        latest.get("o", {}).get("state"))

    a = approval_mod._approve({}, "platform-review", False, "ok")
    u = approval_mod._unapproved({"reasons": []}, "why")
    rec("approval_state_three_values",
        a.get("state") == approval_mod.STATE_APPROVED and u.get("state") == approval_mod.STATE_UNVERIFIED
        and approval_mod.STATE_NEEDS == "NEEDS_APPROVAL", (a.get("state"), u.get("state")))

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX4B_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
