"""cron-create-gate 建议判定（advisory-only）。"""
import logging

from ._preflight import _VERIFIABILITY_FIELDS  # noqa: F401

logger = logging.getLogger(__name__)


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
