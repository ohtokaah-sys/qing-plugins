"""verdict.py — 唯一 rc 语义权威（shadow 期）。

rc 语义：
  PASS        -> 0
  FAIL        -> 1
  UNVERIFIED  -> 2   （没验证，不等于通过；不得当 PASS）
  ERROR       -> 3   （工具/证据/schema 损坏，不是被审对象的错）
  SKIP        -> 0   （仅聚合计数用；不得折算为 PASS 记入结果）

聚合优先级（最坏者胜）：ERROR(3) > FAIL(1) > UNVERIFIED(2) > PASS(0)。
"""
from dataclasses import dataclass, field
from typing import Iterable, Optional

PASS = "pass"
FAIL = "fail"
UNVERIFIED = "unverified"
ERROR = "error"
SKIP = "skip"

RC = {"pass": 0, "fail": 1, "unverified": 2, "error": 3, "skip": 0}


def rc_for(status: str) -> int:
    try:
        return RC[status]
    except KeyError:
        raise ValueError("unknown verdict status: %r" % (status,))


@dataclass
class Result:
    check_id: str
    status: str = PASS
    detail: str = ""
    findings: list = field(default_factory=list)
    evidence_digest: Optional[str] = None

    def __post_init__(self):
        rc_for(self.status)


def aggregate(statuses: Iterable[str]) -> int:
    """最坏者胜；没有任何真实判定（空集或全 SKIP）= UNVERIFIED(2)，不得算 PASS。"""
    order = {PASS: 0, SKIP: 0, UNVERIFIED: 1, FAIL: 2, ERROR: 3}
    worst = None
    for s in statuses:
        rc_for(s)
        if s == SKIP:
            continue
        if worst is None or order[s] > order[worst]:
            worst = s
    if worst is None:
        return rc_for(UNVERIFIED)
    return rc_for(worst)


def worst_status(statuses: Iterable[str]) -> str:
    """与 aggregate 同语义：无真实判定（空集/全 SKIP）→ UNVERIFIED。"""
    order = {PASS: 0, SKIP: 0, UNVERIFIED: 1, FAIL: 2, ERROR: 3}
    worst = None
    for s in statuses:
        rc_for(s)
        if s == SKIP:
            continue
        if worst is None or order[s] > order[worst]:
            worst = s
    return UNVERIFIED if worst is None else worst


def exit_code_for(worst_status: str, policy_raw=None):
    """rc 出口：UNVERIFIED 的退出码由 policy.verdicts.unverified_exit_code 决定（AUD-04：字段必须被消费）。"""
    rc = rc_for(worst_status)
    if worst_status == UNVERIFIED and isinstance(policy_raw, dict):
        v = ((policy_raw.get("verdicts") or {}).get("unverified_exit_code"))
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return rc
