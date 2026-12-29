"""t6b2c1_selftest — T6b2c1：夹具 overlay-aware 读写 helper 就绪（未迁移真仓）。

用例（全合成，不碰真仓布局）：
1. 合成根：policy 去 identity/scope + overlay 提供 → PS.load_merged(root) 返回 merged（含 identity/scope）
2. PS.write_policy(path, full_pol) → 落 split（gate-policy 无 identity/scope + profile/qing/policy_overlay.json 有）→ load_merged 还原一致
3. PS.copy_policy(REPO, tmp)：真仓 merged policy（自包含）→ tmp split；policy_mod.load_status(tmp/gate-policy.json) rc0 且 merged 与真仓一致
4. PS.copy_merged_mutate 改 identity 后再 copy：merged 反映变化（夹具改值行为可见）
5. 真仓当前未迁移：gate-policy.json 含 identity/scope 且 profile/qing/policy_overlay.json 不存在
6. 合成根缺 overlay 且 policy 缺 identity/scope → PS.load_merged 抛 ProfileError（fail-closed）
"""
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
from tools.gate import policy_store as PS  # noqa: E402
from tools.gate import profile as PR  # noqa: E402


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:150]))

    tmp = tempfile.mkdtemp(prefix="t6b2c1_")
    full = PS.load_merged(REPO)

    # 1) stripped policy + overlay → load_merged
    root = os.path.join(tmp, "stripped")
    os.makedirs(os.path.join(root, "profile", "qing"), exist_ok=True)
    rest = {k: v for k, v in full.items() if k not in PR.SECTIONS}
    json.dump(rest, open(os.path.join(root, "gate-policy.json"), "w", encoding="utf-8"))
    json.dump({"profile": "qing", "identity": full["identity"], "scope": full["scope"]},
              open(os.path.join(root, "profile", "qing", "policy_overlay.json"), "w", encoding="utf-8"))
    m1 = PS.load_merged(root)
    rec("load_merged_stripped_plus_overlay", m1.get("identity") == full["identity"]
        and m1.get("scope") == full["scope"], sorted(m1.get("identity", {}).keys()))

    # 2) write_policy → split → load_merged 还原
    root2 = os.path.join(tmp, "write")
    path2 = os.path.join(root2, "gate-policy.json")
    PS.write_policy(path2, full)
    raw2 = json.load(open(path2, encoding="utf-8"))
    ov2 = os.path.join(root2, "profile", "qing", "policy_overlay.json")
    m2 = PS.load_merged(root2)
    rec("write_policy_splits_and_roundtrips",
        "identity" not in raw2 and "scope" not in raw2 and os.path.isfile(ov2)
        and m2.get("identity") == full["identity"], (sorted(raw2)[:4], os.path.isfile(ov2)))

    # 3) copy_policy 真仓→tmp split + schema 校验通过
    root3 = os.path.join(tmp, "copy")
    PS.copy_policy(REPO, root3)
    _, rc3, errs3 = P.load_status(os.path.join(root3, "gate-policy.json"))
    m3 = PS.load_merged(root3)
    rec("copy_policy_split_valid", rc3 == 0 and m3.get("scope") == full["scope"], (rc3, errs3[:1]))

    # 4) mutate 后 copy 反映变化
    def mut(pol):
        pol["identity"]["allowed_emails"] = ["mut@example.invalid"]
    root4 = os.path.join(tmp, "mut")
    PS.copy_merged_mutate(REPO, root4, mutate=mut)
    m4 = PS.load_merged(root4)
    rec("copy_merged_mutate_reflected", m4["identity"]["allowed_emails"] == ["mut@example.invalid"],
        m4["identity"]["allowed_emails"])

    # 5) 真仓未迁移
    real_raw = json.load(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8"))
    _mer = PS.load_merged(REPO)
    rec("real_repo_migrated_to_overlay",
        "identity" not in real_raw and "scope" not in real_raw
        and os.path.exists(os.path.join(REPO, "profile", "qing", "policy_overlay.json"))
        and isinstance(_mer.get("identity"), dict),
        ("identity" in real_raw, os.path.exists(os.path.join(REPO, "profile", "qing", "policy_overlay.json"))))

    # 6) 缺 overlay 且缺段 → fail-closed
    root6 = os.path.join(tmp, "broken")
    os.makedirs(root6, exist_ok=True)
    json.dump(rest, open(os.path.join(root6, "gate-policy.json"), "w", encoding="utf-8"))
    try:
        PS.load_merged(root6)
        ok6, det6 = False, "no error raised"
    except PR.ProfileError as e:
        ok6, det6 = True, e.reason
    rec("missing_overlay_fail_closed", ok6, det6)

    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T6B2C1_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
