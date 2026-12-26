"""迭代8-R2a · 判定状态契约（单一出口，纯 stdlib）；迭代9-R2a 加固。

三态与退出码（约定；**适用范围仅 evidence.py / pr_gate_checks.py 的身份/证据路径**，不是全仓唯一出口——其它 tools/*.py 仍未接入，见 KNOWN_LIMITS）：
  PASS       = 0  全部合规
  FAIL       = 1  确凿违规（必须能被外部看到，不得被 UNVERIFIED 掩盖）
  UNVERIFIED = 2  无法判定（非 git / 空仓 / 浅克隆且可见范围无违规 …）
空输入聚合 max_severity() → UNVERIFIED（「一条都没有」不是「全合规」）。

聚合：max_severity(...) → FAIL > UNVERIFIED > PASS。
口诀：看见红就是红（浅克隆里的违规仍 FAIL）；没看见且历史不全才是 UNVERIFIED。
"""
from __future__ import annotations

PASS = 0
FAIL = 1
UNVERIFIED = 2

_RANK = {PASS: 0, UNVERIFIED: 1, FAIL: 2}
_LABEL = {PASS: "PASS", FAIL: "FAIL", UNVERIFIED: "UNVERIFIED"}


def label(code: int) -> str:
    """退出码 → 契约标签；未知码不猜绿，按 UNVERIFIED 报。"""
    return _LABEL.get(code, "UNVERIFIED")


def max_severity(*codes: int) -> int:
    """聚合多个判定：FAIL > UNVERIFIED > PASS（未知码一律当 UNVERIFIED）。

    迭代9-R2a：**空输入 → UNVERIFIED（不是 PASS）**。「没有任何判定」不是「全都合规」。
    """
    if not codes:
        return UNVERIFIED
    out = PASS
    for c in codes:
        c = UNVERIFIED if c not in _RANK else c
        if _RANK[c] > _RANK[out]:
            out = c
    return out


def selftest() -> int:
    """迭代9-R2a：三态聚合最小夹具（空输入/未知码/严格序 FAIL>UNVERIFIED>PASS）。"""
    ok = True
    cases = [
        ((), UNVERIFIED, "empty→UNVERIFIED"),
        ((PASS,), PASS, "PASS"),
        ((PASS, UNVERIFIED), UNVERIFIED, "PASS+UNV→UNV"),
        ((UNVERIFIED, FAIL), FAIL, "UNV+FAIL→FAIL"),
        ((FAIL, PASS), FAIL, "FAIL+PASS→FAIL"),
        ((99,), UNVERIFIED, "unknown→UNV"),
        ((0, -1), UNVERIFIED, "negative→UNV"),
        ((None,), UNVERIFIED, "None→UNV"),
    ]
    for codes, want, name in cases:
        got = max_severity(*codes)
        if got != want:
            ok = False
            print("SELFTEST verdict FAIL %s got=%r want=%r" % (name, got, want))
    if label(99) != "UNVERIFIED" or label(0) != "PASS" or label(1) != "FAIL" or label(2) != "UNVERIFIED":
        ok = False
        print("SELFTEST verdict label FAIL")
    if ok:
        print("SELFTEST verdict ALL PASS (%d cases)" % len(cases))
    return 0 if ok else 1


def is_red(code: int) -> bool:
    return code == FAIL


if __name__ == "__main__":  # 自述契约，供 --selftest 之外的最小 sanity
    print("verdict PASS=%d FAIL=%d UNVERIFIED=%d" % (PASS, FAIL, UNVERIFIED))
