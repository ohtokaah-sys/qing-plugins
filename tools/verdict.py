"""迭代8-R2a · 判定状态契约（单一出口，纯 stdlib）。

三态与退出码（全仓唯一约定，禁止各脚本再自定 rc）：
  PASS       = 0  全部合规
  FAIL       = 1  确凿违规（必须能被外部看到，不得被 UNVERIFIED 掩盖）
  UNVERIFIED = 2  无法判定（非 git / 空仓 / 浅克隆且可见范围无违规 …）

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
    """聚合多个判定：FAIL > UNVERIFIED > PASS（未知码一律当 UNVERIFIED）。"""
    out = PASS
    for c in codes:
        c = UNVERIFIED if c not in _RANK else c
        if _RANK[c] > _RANK[out]:
            out = c
    return out


def is_red(code: int) -> bool:
    return code == FAIL


if __name__ == "__main__":  # 自述契约，供 --selftest 之外的最小 sanity
    print("verdict PASS=%d FAIL=%d UNVERIFIED=%d" % (PASS, FAIL, UNVERIFIED))
