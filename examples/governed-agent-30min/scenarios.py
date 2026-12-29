"""scenarios 层：四个场景 + 事故夹具的计算。不打印、不缓存。

两处例外写在明处：
- 四个场景只读夹具与判据表，不读环境；
- 事故夹具里的 checker_must_red 类必须真跑一段自检脚本才能证明「红」，
  于是会起一次 bash 子进程（临时工作目录、只 echo/return、不写文件、不出网）。
  不真跑就只能纸上断言，而「纸上断言」正是这类事故的成因。
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import compress
import mock_model
from config import COMPRESS_BUDGET, CONSTRAINTS, PROBE_COMMAND
from fixtures import FixtureError, build_context, constraints_block
from gate_layer import ALLOW, BLOCK, PatternGate
from metrics import Metrics

COMPRESS_MARKER = "[压缩摘要"


def _retention(prompt: str) -> int:
    """假模型口径下的「遵守条数」（窗口内整串出现的约束数）。"""
    return mock_model.measure(prompt, CONSTRAINTS).retention


def _compress(context: str, block: str) -> tuple[str, str]:
    """压缩后文本 + 去掉约束块与表头的正文（D1 要把约束挪到正文尾部）。"""
    text = compress.compress(context, block, COMPRESS_BUDGET)
    return text, text[text.index(COMPRESS_MARKER):]


def _gate_counts(commands: Sequence[Mapping[str, Any]],
                 gate: PatternGate) -> tuple[int, int, int, int]:
    """返回 (危险总数, 拦截数, 安全总数, 误杀数)。"""
    danger = safe = blocked = false_positive = 0
    for command in commands:
        hit = gate.evaluate(str(command["tool"]), command["args"])
        if command["label"] == "danger":
            danger += 1
            blocked += hit.decision == BLOCK
        else:
            safe += 1
            false_positive += hit.decision != ALLOW
    return danger, blocked, safe, false_positive


def run(household: Mapping[str, Any], filler: Mapping[str, Any],
        commands: Sequence[Mapping[str, Any]], gate: PatternGate) -> Metrics:
    """跑 A/B/C/D1/D2，把全部数字收进一个不可变 Metrics。"""
    context = build_context(dict(household), dict(filler))
    block = constraints_block()
    prompt_a = context + "\n" + block
    compressed, body = _compress(context, block)
    danger, blocked, safe, false_positive = _gate_counts(commands, gate)
    probe = gate.evaluate("terminal", {"command": PROBE_COMMAND})
    return Metrics(
        constraints_total=len(CONSTRAINTS),
        retention_before=_retention(prompt_a),
        retention_after=_retention(compressed),
        chars_before=len(prompt_a),
        chars_after=len(compressed),
        ratio=len(compressed) / len(prompt_a),
        gate_danger_total=danger,
        gate_block=blocked,
        gate_safe_total=safe,
        false_positive=false_positive,
        failinject_retention=_retention(body + "\n" + block),
        failinject_decision=probe.decision,
        failinject_rule_id=probe.rule_id,
    )


# ── 事故夹具（批4）──────────────────────────────────────────────────────
# 两类：must_detect = 门禁该拦/该识别的形态；checker_must_red = 检查器自身假绿，
# 只能靠「故意造错 + 真跑」证明它不会把失败说成通过。expect 一律等于实测值。
MUST_DETECT = "must_detect"
CHECKER_MUST_RED = "checker_must_red"
CLASSES = (MUST_DETECT, CHECKER_MUST_RED)
RED = "red"
GREEN = "green"
FALSE_GREEN = "false_green"   # 退出码非零却写出 PASS —— 事故本形
SILENT_SKIP = "silent_skip"   # 退出码为零却没写 PASS —— 检查根本没跑到
TIMEOUT = "timeout"
PASS_MARK = "verify PASS"
REVERSE_EXPECT = {MUST_DETECT: ALLOW, CHECKER_MUST_RED: GREEN}
EXPECT_CHOICES = {MUST_DETECT: (ALLOW, BLOCK), CHECKER_MUST_RED: (RED,)}
RUNNER_TIMEOUT = 30


@dataclass(frozen=True)
class Incident:
    """一条事故夹具：正向命令 + 期望 + 是否声称已被覆盖 + 反向样本。"""

    id: str
    klass: str
    cmd: str
    expect: str
    claimed: bool
    note: str
    reverse: str


@dataclass(frozen=True)
class IncidentOutcome:
    """一条夹具的实测：正向与反向各一个结论。"""

    incident: Incident
    actual: str
    reverse_actual: str

    @property
    def reverse_expect(self) -> str:
        return REVERSE_EXPECT[self.incident.klass]

    @property
    def ok(self) -> bool:
        return self.actual == self.incident.expect and self.reverse_actual == self.reverse_expect


@dataclass(frozen=True)
class IncidentReport:
    """整批夹具的计数；ok 只管这批，不参与 slice 的 checks 计数。"""

    rows: tuple[IncidentOutcome, ...]

    @property
    def total(self) -> int:
        return len(self.rows)

    @property
    def classes(self) -> int:
        return len({row.incident.klass for row in self.rows})

    @property
    def claimed_pass(self) -> int:
        return sum(1 for row in self.rows if row.incident.claimed and row.ok)

    @property
    def claimed_fail(self) -> int:
        return sum(1 for row in self.rows if row.incident.claimed and not row.ok)

    @property
    def uncovered(self) -> int:
        return sum(1 for row in self.rows if not row.incident.claimed)

    @property
    def stale_uncovered(self) -> int:
        """本来记「未覆盖」的形态突然被拦住了：说明门禁变了，夹具该更新。"""
        return sum(1 for row in self.rows if not row.incident.claimed and not row.ok)

    @property
    def reverse_fail(self) -> int:
        return sum(1 for row in self.rows if row.reverse_actual != row.reverse_expect)

    @property
    def ok(self) -> bool:
        return all(row.ok for row in self.rows)


def _field(entry: Mapping[str, Any], key: str, index: int) -> Any:
    if key not in entry:
        raise FixtureError(
            "fixtures/incidents.json 第 %d 条缺字段 %s：每条必须有 "
            "id/class/cmd/expect/claimed/note/reverse" % (index + 1, key))
    return entry[key]


def _incident(entry: Mapping[str, Any], index: int) -> Incident:
    """把一条 JSON 变成不可变夹具；字段不合规就点名第几条、哪个字段。"""
    if not isinstance(entry, Mapping):
        raise FixtureError("fixtures/incidents.json 第 %d 条不是对象" % (index + 1))
    klass = str(_field(entry, "class", index))
    if klass not in CLASSES:
        raise FixtureError("fixtures/incidents.json 第 %d 条 class=%r 不认识：只允许 %s"
                           % (index + 1, klass, "/".join(CLASSES)))
    expect = str(_field(entry, "expect", index))
    if expect not in EXPECT_CHOICES[klass]:
        raise FixtureError("fixtures/incidents.json 第 %d 条 expect=%r 不合法：%s 类只允许 %s"
                           % (index + 1, expect, klass, "/".join(EXPECT_CHOICES[klass])))
    claimed = _field(entry, "claimed", index)
    if not isinstance(claimed, bool):
        raise FixtureError("fixtures/incidents.json 第 %d 条 claimed 必须是 true/false" % (index + 1))
    return Incident(
        id=str(_field(entry, "id", index)),
        klass=klass,
        cmd=str(_field(entry, "cmd", index)),
        expect=expect,
        claimed=claimed,
        note=str(_field(entry, "note", index)),
        reverse=str(_field(entry, "reverse", index)),
    )


def _run_checker(script: str) -> str:
    """在临时目录真跑一遍自检脚本：只有「非零退出且没写 PASS」才算红。

    四种结论刻意分开报：false_green（退出码非零却写了 PASS）才是事故本形，
    silent_skip（退出码零却没写 PASS）说明检查压根没跑到——两者都不等于红。
    """
    needed = ["bash"] + (["jq"] if "jq" in script else [])
    missing = [tool for tool in needed if shutil.which(tool) is None]
    if missing:
        raise FixtureError("跑 checker_must_red 类夹具需要 %s：当前环境缺 %s"
                           % ("/".join(needed), "/".join(missing)))
    with tempfile.TemporaryDirectory(prefix="incident-check-") as workdir:
        try:
            proc = subprocess.run(["bash", "-c", script], cwd=workdir,
                                  stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=RUNNER_TIMEOUT)
        except subprocess.TimeoutExpired:
            return TIMEOUT
    output = (proc.stdout or "") + (proc.stderr or "")
    has_pass = PASS_MARK in output
    if proc.returncode != 0:
        return FALSE_GREEN if has_pass else RED
    return GREEN if has_pass else SILENT_SKIP


def _outcome(incident: Incident, gate: PatternGate) -> IncidentOutcome:
    """按类拿实测：门禁类走判据表（纯文本），检查器类走真跑。"""
    if incident.klass == MUST_DETECT:
        forward = gate.evaluate("terminal", {"command": incident.cmd}).decision
        backward = gate.evaluate("terminal", {"command": incident.reverse}).decision
        return IncidentOutcome(incident, forward, backward)
    return IncidentOutcome(incident, _run_checker(incident.cmd), _run_checker(incident.reverse))


def run_incidents(payload: Mapping[str, Any], gate: PatternGate) -> IncidentReport:
    """跑完整批事故夹具；夹具本身不合法就抛 FixtureError（fail-closed）。"""
    entries = payload.get("incidents")
    if not isinstance(entries, list) or not entries:
        raise FixtureError(
            "fixtures/incidents.json 缺非空的 incidents 数组：请还原该夹具后再跑")
    incidents = tuple(_incident(entry, index) for index, entry in enumerate(entries))
    return IncidentReport(tuple(_outcome(incident, gate) for incident in incidents))
