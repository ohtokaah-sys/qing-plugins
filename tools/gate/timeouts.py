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

# ---- 迭代15-B6：evidence / CI 预算闭合（单源）----
# 实测（审计/慢机）：gate_selftests 整链 400–1060s；make ci 整链最慢 1455s（含 51 套 selftests）。
# evidence 里的 make-ci 是整链子项，不能沿用 900s 单命令预算（实测超时）。
MEASURED_GATE_SELFTESTS_SLOW_S = 1060
MEASURED_MAKE_CI_SLOW_S = 1455
EVIDENCE_MAKE_CI_TIMEOUT_S = 1800   # 覆盖实测 1455s + 余量，且必须 < CI steps 预算（evidence_budget_errors 校验）
# 按目标名查 evidence 外部命令预算；未声明的目标走 EVIDENCE_CMD_TIMEOUT_S
EVIDENCE_TARGET_TIMEOUTS = {"make-ci": EVIDENCE_MAKE_CI_TIMEOUT_S}
# 迭代16-S4（eval3 N4）：未命名目标的回退预算不再手写字面量 900，改为从整链预算派生（1800//2=900，保持既有口径）。
# 非整链 generic 目标（make-test/golden/conformance）本机实测 51.45s/1.42s/3.35s（2026-12-31 单样本），余量充足。
EVIDENCE_CMD_TIMEOUT_S = EVIDENCE_MAKE_CI_TIMEOUT_S // 2

# run_gate_selftests.py 每模块默认预算（原独立字面量 300，迁到此处单源；runner 直接 import）
GATE_SELFTEST_MODULE_TIMEOUT_S = 300

# ---- 迭代17-B5：第三方最小仓矩阵（make third-party-matrix / gen_third_party_matrix.py）单源预算 ----
# 实测（R17-B5 审计 eval2 F16-03/04、eval3 F1、eval4 N-03、eval6 F-01、eval7 F16-03、eval8 N-02）：
# 默认 45s → t2_selftest timeout（RC1）；240s → 16 pass / 0 fail / 0 timeout（RC0）。
MEASURED_THIRD_PARTY_T2_SLOW_S = 240
# Makefile 默认 TIMEOUT 与 gen_third_party_matrix.py 的 --timeout 默认均从本常量派生（元测试校验，不许各自写字面量）
THIRD_PARTY_MATRIX_TIMEOUT_S = 300

# ---- 迭代16-B3：ci_entry 外层步级超时预算（单源；_run 消费，ci_entry 内不得写字面量）----
# 普通步骤实测秒级；默认 300s 给足余量（慢步骤在下面按实测推导）。
CI_STEP_DEFAULT_TIMEOUT_S = 300
# 已知慢步骤：gate_selftests 实测慢机 1060s → 外层 = ceil(实测 × SAFETY_FACTOR) = 1590s（< CI full step 2100s）
CI_STEP_TIMEOUT_OVERRIDES = {
    "gate_selftests": int(math.ceil(MEASURED_GATE_SELFTESTS_SLOW_S * SAFETY_FACTOR)),
}


def ci_step_timeout_s(step_name):
    """ci_entry 步骤级超时（秒）：按步名查表，未声明走 CI_STEP_DEFAULT_TIMEOUT_S。"""
    return int(CI_STEP_TIMEOUT_OVERRIDES.get(str(step_name or ""), CI_STEP_DEFAULT_TIMEOUT_S))


def ci_step_budget_errors(step_overrides=None, default_s=None, full_step_min=None,
                          measured_selftests_s=None):
    """元测试不变量：步级预算覆盖实测慢机、单步预算 < CI full 步骤预算、默认值 > 0。

    入参可覆盖（模拟「只改一处预算」→ 必须返回错误清单，不许静默绿）。
    """
    errs = []
    ov = dict(CI_STEP_TIMEOUT_OVERRIDES if step_overrides is None else step_overrides)
    d = CI_STEP_DEFAULT_TIMEOUT_S if default_s is None else default_s
    full_s = (CI_FULL_STEP_TIMEOUT_MIN if full_step_min is None else full_step_min) * 60
    measured = MEASURED_GATE_SELFTESTS_SLOW_S if measured_selftests_s is None else measured_selftests_s
    if d <= 0:
        errs.append("ci step default budget %ss <= 0" % d)
    if d >= full_s:
        errs.append("ci step default budget %ss >= CI full step budget %ss" % (d, full_s))
    gs = ov.get("gate_selftests")
    if gs is None or gs < measured:
        errs.append("ci step gate_selftests budget %r < measured selftests slow %ss" % (gs, measured))
    for k, v in ov.items():
        if v <= 0:
            errs.append("ci step %s budget %ss <= 0" % (k, v))
        if v >= full_s:
            errs.append("ci step %s budget %ss >= CI full step budget %ss" % (k, v, full_s))
    return errs

# .github/workflows/ci.yml 的 timeout-minutes（分钟）——两处必须逐值一致（t13b1_selftest 读 ci.yml 比对）
CI_FULL_STEP_TIMEOUT_MIN = 35
CI_FULL_JOB_TIMEOUT_MIN = 40
CI_EVIDENCE_STEP_TIMEOUT_MIN = 40   # evidence 整链 = make-ci(≤1800s) + 其余 18 项，留出余量
CI_EVIDENCE_JOB_TIMEOUT_MIN = 45

# 对外顶层 rc 契约（T13 B1）：只允许 0/1/2
# 迭代19-B5 F18-04：unverified 出口码唯一常量（schema verdicts.unverified_exit_code const:2 / 文档同值）
UNVERIFIED_EXIT_CODE = 2
TOP_RC = (0, 1, UNVERIFIED_EXIT_CODE)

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


def evidence_cmd_timeout_s(target_name=None):
    """evidence 外部命令预算：按目标名查 EVIDENCE_TARGET_TIMEOUTS，未声明 → EVIDENCE_CMD_TIMEOUT_S。"""
    if target_name is None:
        return EVIDENCE_CMD_TIMEOUT_S
    return EVIDENCE_TARGET_TIMEOUTS.get(str(target_name), EVIDENCE_CMD_TIMEOUT_S)


def _default_or(val, fallback):
    """None 入参 → 模块常量默认值。"""
    return fallback if val is None else val


def evidence_budget_errors(evidence_make_ci_s=None, ci_step_min=None, ci_job_min=None,
                           measured_make_ci_s=None, runner_default_s=None,
                           generic_cmd_s=None):
    """元测试不变量：evidence make-ci 预算覆盖实测慢机、严格小于 CI 步骤预算；runner 默认值来自本模块。

    入参可覆盖（模拟「只改一处预算」→ 必须返回错误清单，不许静默绿）。
    """
    errs = []
    ev = _default_or(evidence_make_ci_s, EVIDENCE_MAKE_CI_TIMEOUT_S)
    step_min = _default_or(ci_step_min, CI_EVIDENCE_STEP_TIMEOUT_MIN)
    job_min = _default_or(ci_job_min, CI_EVIDENCE_JOB_TIMEOUT_MIN)
    measured = _default_or(measured_make_ci_s, MEASURED_MAKE_CI_SLOW_S)
    runner = _default_or(runner_default_s, GATE_SELFTEST_MODULE_TIMEOUT_S)
    if ev < measured:
        errs.append("evidence make-ci budget %ss < measured slow %ss" % (ev, measured))
    if ev < MEASURED_GATE_SELFTESTS_SLOW_S:
        errs.append("evidence make-ci budget %ss < measured selftests slow %ss" % (ev, MEASURED_GATE_SELFTESTS_SLOW_S))
    if step_min * 60 <= ev:
        errs.append("evidence make-ci budget %ss >= CI step budget %ss (raise ci.yml timeout-minutes)"
                    % (ev, step_min * 60))
    if job_min <= step_min:
        errs.append("CI job timeout %smin <= step timeout %smin" % (job_min, step_min))
    if runner <= 0 or runner != GATE_SELFTEST_MODULE_TIMEOUT_S:
        errs.append("runner default %ss != GATE_SELFTEST_MODULE_TIMEOUT_S %ss (must derive)" %
                    (runner, GATE_SELFTEST_MODULE_TIMEOUT_S))
    # 迭代16-S4（eval3 N4）：未命名目标回退预算必须由 make-ci 预算派生（//2），且 < CI 步骤预算。
    generic = _default_or(generic_cmd_s, EVIDENCE_CMD_TIMEOUT_S)
    if generic <= 0:
        errs.append("evidence generic fallback budget %ss <= 0" % generic)
    if generic != ev // 2:
        errs.append("evidence generic fallback budget %ss != make-ci budget//2 (%ss) (must derive)" %
                    (generic, ev // 2))
    if step_min * 60 <= generic:
        errs.append("evidence generic fallback budget %ss >= CI step budget %ss" % (generic, step_min * 60))
    return errs


def budget_errors(probe_counts=None, outer_default_s=None,
                  third_party_matrix_timeout_s=None, third_party_measured_s=None):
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
    tp_budget = _default_or(third_party_matrix_timeout_s, THIRD_PARTY_MATRIX_TIMEOUT_S)
    tp_measured = _default_or(third_party_measured_s, MEASURED_THIRD_PARTY_T2_SLOW_S)
    if tp_budget <= 0:
        errs.append("third-party matrix budget %ss <= 0" % tp_budget)
    if tp_measured <= 0:
        errs.append("third-party matrix measured slow %ss <= 0" % tp_measured)
    if tp_budget < tp_measured:
        errs.append("third-party matrix budget %ss < measured t2 selftest slow %ss"
                    % (tp_budget, tp_measured))
    return errs
