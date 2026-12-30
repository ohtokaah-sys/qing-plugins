#!/usr/bin/env python3
"""tests/meta/test_t12_3_p3b.py — T12-3 夹具：exit_code 默认阻断 VULN / gen_declarations key 原因码 / docs neutral / ci_entry 新步骤。"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(REPO)

from tests.generalization import attack_battery as AB  # noqa: E402
from tools import gen_declarations as GD  # noqa: E402
from tools.gate import approval as AP  # noqa: E402
from tools import ci_entry as CE  # noqa: E402


def main():
    checks = []
    checks.append(("exit_code_vuln_gate_false_blocked",
                   AB.exit_code(True, {"VULN_REPRODUCED": 1}, gate=False) != 0))
    checks.append(("exit_code_vuln_gate_true_blocked",
                   AB.exit_code(True, {"VULN_REPRODUCED": 1}, gate=True) != 0))
    checks.append(("exit_code_vuln_default_blocked",
                   AB.exit_code(True, {"VULN_REPRODUCED": 1}) != 0))
    checks.append(("exit_code_clean_zero", AB.exit_code(True, {"VULN_REPRODUCED": 0, "ERROR": 0}) == 0))
    checks.append(("exit_code_error_blocked", AB.exit_code(True, {"ERROR": 1}) != 0))
    checks.append(("exit_code_controls_fail_blocked", AB.exit_code(False, {}) != 0))
    ha = "hmac-sha256:3:" + "ab" * 32
    old = os.environ.pop("GATE_NAME_ALIAS_KEY", None)
    try:
        checks.append(("hmac_plain_no_problem", GD._hmac_problem(["plain-alias"]) == ""))
        checks.append(("hmac_key_missing", GD._hmac_problem([ha]) == "name-key"))
        os.environ["GATE_NAME_ALIAS_KEY"] = "wrong-key-for-canary"
        checks.append(("hmac_key_mismatch", GD._hmac_problem([ha]) == "name-key-mismatch"))
    finally:
        if old is None:
            os.environ.pop("GATE_NAME_ALIAS_KEY", None)
        else:
            os.environ["GATE_NAME_ALIAS_KEY"] = old
    checks.append(("docs_neutral_true", AP.is_neutral_doc("docs/ADOPTION_GUIDE.md") and AP.is_neutral_doc("README.en.md")
                   and AP.is_neutral_doc("KNOWN_LIMITS.md") and AP.is_neutral_doc("KNOWN_LIMITS.en.md")))
    checks.append(("product_not_neutral", not AP.is_neutral_doc("packages/x.py")
                   and not AP.is_neutral_doc("tools/gate/approval.py") and not AP.is_neutral_doc("NOTES.md")))
    names = [s[0] for s in CE.STEPS]
    checks.append(("ci_entry_steps_include_new2", "manifest_check" in names and "gate_selftests" in names))
    failed = [c for c in checks if not c[1]]
    for n, ok in checks:
        print(("PASS " if ok else "FAIL ") + n)
    print("T12_3_P3B total=%d pass=%d fail=%d" % (len(checks), len(checks) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
