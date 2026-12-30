"""verdict.py — 唯一 rc 语义权威（shadow 期）。

rc 语义（item 级）：
  PASS        -> 0
  FAIL        -> 1
  UNVERIFIED  -> 2   （没验证，不等于通过；不得当 PASS）
  ERROR       -> 3   （工具/证据/schema 损坏；item rc=3 仅内部诊断）
  SKIP        -> 0   （仅聚合计数用；不得折算为 PASS 记入结果）

聚合优先级（最坏者胜，worst_status/aggregate）：ERROR > FAIL > UNVERIFIED > PASS。
对外顶层 rc 由 exit_code_for() 给出，仅 0/1/2（TOP_RC 单一来源=timeouts.py）；
ERROR 折叠为 rc=2（UNVERIFIED）；空集/全 SKIP → UNVERIFIED rc=2。
"""
from dataclasses import dataclass, field
from typing import Iterable, Optional

PASS = "pass"
FAIL = "fail"
UNVERIFIED = "unverified"
ERROR = "error"
SKIP = "skip"

from .timeouts import TOP_RC   # T13 B1：对外顶层 rc 唯一允许集合（单一来源=timeouts.py）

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
    """T13 B1：对外顶层 rc 统一 0/1/2。ERROR（checker timeout/崩溃）折 UNVERIFIED rc=2（item rc=3 仅内部调试）。"""
    if worst_status == ERROR:
        return 2
    rc = rc_for(worst_status)
    if worst_status == UNVERIFIED and isinstance(policy_raw, dict):
        v = ((policy_raw.get("verdicts") or {}).get("unverified_exit_code"))
        if isinstance(v, int) and not isinstance(v, bool) and v in (0, 1, 2):
            return v
    return rc if rc in (0, 1, 2) else 2
