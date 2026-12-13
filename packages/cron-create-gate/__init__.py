#!/usr/bin/env python3
"""cron-create-gate — LLM Cron 创建**建议**（2026-10-09 由硬门禁退役而来）

历史：本插件曾以「LLM cron 是否带 `post_hook` 验证钩子」为**硬判据**阻断 create/update。

2026-10-09 地面实况复查（命令取证）：
  - `tools/cronjob_tools.py` 的 CRONJOB_SCHEMA 已**没有** `post_hook`
    （现存可设字段：`script` / `monitor` / `no_agent` / `context_from` / `continuity` …）；
    `_UPDATE_STEPS` 里也没有 `_update_post_hook`。
  - 本地 `post_hook` 执行器（`cron/scheduler.py` 的 `HOOK_TYPE_SCRIPT_MAP` / `_run_post_hook`）已不存在。
  - 上游 v0.21.1 把 cron 验证机制重构为 `cronjob_manage`；MEMORY 已固化口径：
    本地 post_hook 机制**升级中勿重放**，验证改由**独立验证 job** 承载。

⇒ 原判据**永远无法满足**（工具给不出该字段）＝会把**每一次** LLM cron 创建/更新都拦死。
   这是「纸老虎反过来咬人」的典型：门禁 100% 误报。

故 2026-10-09 **退役硬阻断**：本插件不再 `block`，只做**建议日志**（advisory）。
若日后要恢复硬门禁，必须先设计一个**可满足**的判据（登记在
`~/.hermes/governance/registry.yaml` 的 `cron-create-gate` 条目）。

保留 `no_agent` 快路径：no_agent 脚本天然比 LLM 可靠，引导仍然正确。
"""

import logging
from .host_imports import load_host_module

logger = logging.getLogger(__name__)

# ── C6（2026-11-26，卡 t_6c3c1a4c）：台账仪器层 ────────────────────────────
# 交付物 2 只要求「记台账 + 提示，不恢复 block」。判据见 _record_preflight_absence()。
try:
    try:
        import gate_lib as _gate_lib
    except ImportError:  # 2026-12-13：不再改 sys.path，按文件路径加载
        _gate_lib = load_host_module("gate_lib", "~/.hermes/scripts")
except Exception as _e:  # pragma: no cover
# reason: gate_lib 导入失败置 None：上层退回纯静态检查，缺库时判更严
    _gate_lib = None
    logger.warning("cron-create-gate: gate_lib 不可用（%s）—— 台账降级为仅日志", _e)

GATE_ID = "cron-preflight"
RULE_ID = "CRON-PREFLIGHT-001"

# 「建前预检结果」字段候选名。现状：**没有任何生产者会填它们**（实测 0），
# 所以「缺预检」是恒真的 —— 这正是硬门禁被退役的同构原因，故只记台账不拦。
_PREFLIGHT_FIELDS = ("preflight", "preflight_result", "preflight_ok", "precheck", "预检")
_PREFLIGHT_PROMPT_MARKS = ("预检：PASS", "预检: PASS", "preflight: PASS", "preflight_ok=true")

# 上游现存、且**可满足**的「可验证性」信号
_VERIFIABILITY_FIELDS = ("script", "monitor")


def _is_no_agent(args):
    return args.get("no_agent") is True


def _has_verifiability_signal(args):
    """上游可设字段里，哪些算「这条 cron 的产出是可核对的」。

    `script`  → 跑前采集/校验脚本，stdout 直接进 prompt（确定性）
    `monitor` → 变更检测门，输出未变则整轮跳过（确定性、零 LLM）
    """
    for field in _VERIFIABILITY_FIELDS:
        value = args.get(field)
        if isinstance(value, str) and value.strip():
            return field
        if isinstance(value, list) and value:
            return field
    return None


def should_advise(action, args):
    """是否值得提醒（**不阻断**）。只有 create/update 的 LLM cron 才看。"""
    if action not in ("create", "update"):
        return None
    if _is_no_agent(args):
        return None
    verdicts = []
    signal = _has_verifiability_signal(args)
    if not signal:
        prompt = args.get("prompt", "") or ""
        has_write = any(kw in prompt for kw in ("write_file", "写入", "保存", "落盘", "输出到", "写回"))
        if has_write:
            verdicts.append(
                "prompt 含写盘动作，但既没有 `script` 也没有 `monitor`：产出无人核对。"
                "建议配 `script`（跑前校验脚本）或另建一条 no_agent 独立验证 job。"
            )
        else:
            verdicts.append(
                "这条 LLM cron 既没有 `script` 也没有 `monitor`，也没有另立验证 job："
                "跑完成功与否只能靠它的自述。建议加 `monitor` 或配 no_agent 验证 job。"
            )

    # ADR-20261102 决策三：新主动型自动化先 observe 3 天。
    # 只提醒，不拦 —— 3 天是经验值，「紧急需要立刻推送」是合法例外。
    deliver = str(args.get("deliver") or "")
    if deliver.strip() and deliver.strip() != "local":
        verdicts.append(
            "这是一条**会主动推送**的 job（deliver=%s）。按 ADR-20261102 决策三，"
            "头 3 天算观察期：先只记录、不据此判断成败；观察期名单每天由 "
            "attention_budget.py 的 observe_period_jobs 字段机械列出，不靠人记。" % deliver
        )
    return " ".join(verdicts) if verdicts else None


def _has_preflight_field(args) -> bool:
    """有没有人能填出「建前预检结果」——现状恒 False（生产者=0），故只记不拦。"""
    if not isinstance(args, dict):
        return False
    for f in _PREFLIGHT_FIELDS:
        if args.get(f):
            return True
    prompt = str(args.get("prompt") or "")
    return any(m in prompt for m in _PREFLIGHT_PROMPT_MARKS)


def _record_preflight_absence(args, session_id="") -> dict | None:
    """C6 交付物 2：LLM cron create/update 缺建前预检字段 ⇒ 台账一条（**永不 block**）。

    返回台账记录摘要（夹具用）；不值得记的场景返回 None。
    """
    try:
        action = (args or {}).get("action", "") if isinstance(args, dict) else ""
        if action not in ("create", "update"):
            return None
        if _is_no_agent(args) or args.get("script"):
            return None  # 有机械检查（no_agent 或 建前 script）⇒ 不追"预检字段"
        if _has_preflight_field(args):
            return None
        job = str(args.get("name") or args.get("job_id") or args.get("id") or "")
        rec = {"gate": GATE_ID, "reason_code": "no_preflight_field", "action": action, "job": job}
        logger.info(
            "cron-create-gate(C6·advisory) 缺建前预检字段 action=%s job=%s / script=%s monitor=%s"
            " —— 生产者=0，只记台账不拦（恢复 block 需先造出可满足判据）",
            action, job or "-", bool(args.get("script")), bool(args.get("monitor")),
        )
        if _gate_lib is not None:
            try:
                _gate_lib.append_dec(GATE_ID, RULE_ID, "allow", hook="pre_tool_call", tool="cronjob",
                                     reason_code="no_preflight_field", target=job,
                                     session=str(session_id or ""))
            except Exception as exc:
            # reason: 仅记录日志，不改变后续流程（旁路降级）
                logger.warning("cron-create-gate: 台账写入失败（不影响建 job）: %s", exc)
        return rec
    except Exception as exc:  # 观察永不抛
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("cron-create-gate: _record_preflight_absence 异常（放过）: %s", exc)
        return None


def register(ctx):
    """注册 pre_tool_call hook（**仅建议，不阻断**）"""

    def pre_tool_call(tool_name, args, session_id=None, **kwargs):
        if tool_name != "cronjob":
            return None

        # C6：缺建前预检 ⇒ 台账（不拦）。放在 advice 之前：advice 可能为 None 提前 return。
        _record_preflight_absence(args, str(session_id or ""))

        advice = should_advise(args.get("action", ""), args)
        if advice is None:
            return None

        # 只记录，不返回 {"action": "block"} —— 见模块 docstring 的退役说明。
        logger.warning(
            "cron-create-gate(advisory) %s: no_agent=%s, script=%s, monitor=%s, prompt_len=%d | %s",
            args.get("action"),
            args.get("no_agent"),
            bool(args.get("script")),
            bool(args.get("monitor")),
            len(args.get("prompt", "") or ""),
            advice,
        )
        return None

    ctx.register_hook("pre_tool_call", pre_tool_call)
    logger.info("gate-registered dir=cron-create-gate")
    logger.info("cron-create-gate: pre_tool_call hook registered (advisory-only, 2026-10-09)")
