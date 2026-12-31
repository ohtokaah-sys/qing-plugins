"""t6b2a_selftest — T6b2a：profile loader 骨架（合成根；无 overlay 时 no-op 向后兼容）。

用例：
1. 合成根：gate-policy 去掉 identity/scope + profile/qing/policy_overlay.json 提供 → load_status rc0，merged raw 含 identity/scope
2. overlay 改 scope.name_aliases → merged policy 值随之变（行为变化）
3. overlay 坏 JSON → rc2 profile-bad-json（fail-closed）
4. overlay 缺 identity/scope 段 → rc2 profile-missing-section
5. 去掉 identity/scope 且无 overlay → rc2 profile-missing
6. 真实仓自包含 policy 无 overlay → rc0（no-op 兼容），且 gate.deployment_literals 仍 pass
"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import policy as P  # noqa: E402
from tools.gate.checks import deployment_literals as DL  # noqa: E402


def _mk(tmp, name):
    root = os.path.join(tmp, name)
    pol = PS.load_merged(REPO)
    prof = pol.get("profile") or "qing"
    os.makedirs(os.path.join(root, "profile", prof), exist_ok=True)
    ov = {"profile": prof, "identity": pol.pop("identity"), "scope": pol.pop("scope")}
    json.dump(pol, open(os.path.join(root, "gate-policy.json"), "w", encoding="utf-8"))
    return root, os.path.join(root, "profile", prof, "policy_overlay.json"), ov


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:150]))

    tmp = tempfile.mkdtemp(prefix="t6b2a_")
    root, ovp, ov = _mk(tmp, "ok")
    json.dump(ov, open(ovp, "w", encoding="utf-8"))
    p1, rc, errs = P.load_status(os.path.join(root, "gate-policy.json"))
    rec("overlay_merged_schema_ok", rc == 0 and p1 is not None
        and (p1.raw.get("scope") or {}).get("name_aliases") == ov["scope"]["name_aliases"], (rc, errs[:2]))

    ov2 = dict(ov)
    ov2["scope"] = dict(ov["scope"], name_aliases=["ZZZ_ALIAS"])
    json.dump(ov2, open(ovp, "w", encoding="utf-8"))
    p2, rc2, _ = P.load_status(os.path.join(root, "gate-policy.json"))
    rec("overlay_change_reflected", rc2 == 0 and p2 is not None
        and p2.raw["scope"]["name_aliases"] == ["ZZZ_ALIAS"], rc2)

    open(ovp, "w").write("{bad json")
    p3, rc3, errs3 = P.load_status(os.path.join(root, "gate-policy.json"))
    rec("bad_overlay_rc2", rc3 == 2 and any("profile-bad-json" in str(x) for x in errs3), errs3[:2])

    json.dump({"profile": ov.get("profile", "qing"), "scope": ov["scope"]}, open(ovp, "w", encoding="utf-8"))
    p4, rc4, errs4 = P.load_status(os.path.join(root, "gate-policy.json"))
    rec("missing_section_rc2", rc4 == 2 and any("profile-missing-section" in str(x) for x in errs4), errs4[:2])

    os.unlink(ovp)
    p5, rc5, errs5 = P.load_status(os.path.join(root, "gate-policy.json"))
    # 无 overlay 时 loader 不硬编"缺 profile"（兼容旧自包含）；缺 section 由 schema 校验拒 → rc2 fail-closed
    rec("missing_overlay_fail_closed_rc2", rc5 == 2 and any("identity" in str(x) for x in errs5), errs5[:2])

    p6, rc6, _ = P.load_status(os.path.join(REPO, "gate-policy.json"))
    rec("real_repo_self_contained_ok", rc6 == 0 and p6 is not None
        and (p6.raw.get("identity") or {}).get("allowed_emails") is not None, rc6)
    rec("deployment_literals_still_pass", DL.run(REPO)["status"] == "pass", "")

    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T6B2A_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
