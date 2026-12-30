"""timeouts.py — T13 B1 时间预算单一来源（唯一常量表 + 推导 + 契约校验）。

原则：
- 所有 gate checker / 探针 / 外部命令的预算只在本模块声明，消费者不得再各自写字面量；
- 外层默认 = Σ探针预算 × 安全系数（向上取整），不得小于内层；
- `GATE_CHECK_TIMEOUT` 显式覆盖仍保留，但必须通过 `resolve_override()` 契约校验
  （正整数秒；非法值 fail-closed → 顶层 rc=2 UNVERIFIED + structured reason，不静默回落）；
- `budget_errors()` 供元测试用：探针数量/单探针预算增长而外层未同步 → 返回非空错误清单（红）。
"""
import math

# 安全系数：外层默认 = Σ探针预算 × SAFETY_FACTOR（向上取整）
SAFETY_FACTOR = 1.5

# 短 git 元数据查询（run.py / data_subject.py 的 rev-parse 等）
GIT_QUERY_TIMEOUT_S = 30

# data_subject 单个探针（子进程）预算
PROBE_TIMEOUT_S = 120
# data_subject 顺序探针数量（必须与 checks/data_subject.py::_probes() 实际长度一致；元测试校验）
DATA_SUBJECT_PROBES = 7

# 普通 checker 子进程默认预算（未声明探针预算的 checker）
SIMPLE_CHECK_TIMEOUT_S = 120

# evidence.py 每条外部命令预算（原 make evidence 900s 口径，集中到此）
EVIDENCE_CMD_TIMEOUT_S = 900

# 对外顶层 rc 契约（T13 B1）：只允许 0/1/2
TOP_RC = (0, 1, 2)

# checker id → 探针预算声明（Σ = probes × probe_timeout_s）
CHECK_PROBE_BUDGETS = {
    "gate.data_subject": {"probes": DATA_SUBJECT_PROBES, "probe_timeout_s": PROBE_TIMEOUT_S},
}


def _outer_for(probes, probe_timeout_s):
    return int(math.ceil(probes * probe_timeout_s * SAFETY_FACTOR))


def check_budget_s(check_id_or_mod: str):
    """单个 checker 的默认外层预算（秒）。"""
    key = str(check_id_or_mod or "")
    if key.startswith("tools."):
        key = {"tools.gate.checks.data_subject": "gate.data_subject"}.get(key, key)
    if key.startswith("check:"):
        key = key[len("check:"):]
    spec = CHECK_PROBE_BUDGETS.get(key)
    if spec:
        return _outer_for(spec["probes"], spec["probe_timeout_s"])
    return SIMPLE_CHECK_TIMEOUT_S


def default_check_timeout_s(check_id_or_mod=None):
    """默认外层超时：未指定 checker 时取全表最大值（不得小于任一 checker 的推导预算）。"""
    if check_id_or_mod is not None:
        return check_budget_s(check_id_or_mod)
    return max([SIMPLE_CHECK_TIMEOUT_S] + [_outer_for(s["probes"], s["probe_timeout_s"])
                                           for s in CHECK_PROBE_BUDGETS.values()])


def resolve_override(raw):
    """校验 GATE_CHECK_TIMEOUT 覆盖值 → (seconds|None, error|None)。"""
    if raw is None or raw == "":
        return None, None
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return None, "invalid GATE_CHECK_TIMEOUT=%r (must be positive integer seconds)" % (raw,)
    if val <= 0:
        return None, "invalid GATE_CHECK_TIMEOUT=%r (must be >= 1)" % (raw,)
    if val > 86400:
        return None, "invalid GATE_CHECK_TIMEOUT=%r (> 86400s ceiling)" % (raw,)
    return val, None


def effective_timeout_s(check_id_or_mod, override=None):
    """实际用于某个 checker 的超时（override 优先，已假定经 resolve_override 校验）。"""
    if override is not None:
        return override
    return check_budget_s(check_id_or_mod)


def budget_errors(probe_counts=None, outer_default_s=None):
    """元测试不变量：Σ探针预算×安全系数 ≤ 外层默认；探针数漂移必须报错。

    probe_counts: {check_id: actual_len}（缺省用 DATA_SUBJECT_BUDGET 声明值）。
    返回错误字符串清单（空=绿）。
    """
    errs = []
    probe_counts = dict(probe_counts or {})
    for cid, spec in CHECK_PROBE_BUDGETS.items():
        need = _outer_for(spec["probes"], spec["probe_timeout_s"])
        outer = default_check_timeout_s() if outer_default_s is None else outer_default_s
        if outer < need:
            errs.append("%s: outer default %ss < derived budget %ss" % (cid, outer, need))
        actual = probe_counts.get(cid)
        if actual is not None and actual != spec["probes"]:
            errs.append("%s: declared probes=%d != actual probes=%d (update timeouts.py)"
                        % (cid, spec["probes"], actual))
    return errs
