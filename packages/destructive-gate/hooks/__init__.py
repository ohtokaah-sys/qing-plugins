"""插件入口：register + pre/post 钩子（S21；源头 __init__.py:354-377 / 425-477）。

加载契约：root `__init__.py` 末尾 `from .hooks import register, _on_pre_tool_call, _on_post_tool_call`，
插件加载器仍从 root 拿到 register / 两个 hook（名字与对象身份不变）。

约束（docs/refactor/loader-evidence.md）：只 import 兄弟子模块，禁止 `from . import X`
（根包属性此刻可能尚未就绪）；import 期无副作用（不写文件、不起线程、不发网络）。
"""
import json
import re
from typing import Any, Optional

from ..evaluators.cost_verify import cost_gate_check
from ..evaluators.scan import _scan_tool_call
from ..rules.cost_table import _cost_lib
from ..rules.patterns import (
    _FS_CHECK_OFF,
    LOCAL_PATTERNS,
    ROOT_PATTERNS,
    _is_enabled,
    logger,
)
from ..state.atq import _AT_JOB_ID_RE, _at_queue_recheck
from ..state import approval_bridge


def _on_post_tool_call(tool_name: str, args: Any = None, result: Any = "", session_id: str = "",
                       **kwargs: Any) -> None:
    """D10 队列侧复检入口：terminal 提交 at 作业后，立刻核对队列里的正文。

    只处理「命令确实是 at 提交」这一种形态，其余一律不碰（本 hook 无拦截权，越界就是噪音）。
    作业号从 at 的返回文本 `job 123 at ...` 取；取不到只记 warning，不猜（宁可漏报不误杀别人的作业）。
    """
    try:
        if tool_name != "terminal" or not isinstance(args, dict):
            return
        cmd = args.get("command", "")
        if not isinstance(cmd, str) or not re.search(r"(?:^|[\s;&|(])at\s", cmd):
            return
        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
        ids = _AT_JOB_ID_RE.findall(text or "")
        if not ids:
            logger.warning("destructive-gate: at 提交但作业号未解析出来 ⇒ 跳过队列侧复检（正文提交侧已判过）")
            return
        for jid in ids:
            ok, note = _at_queue_recheck(jid)
            if ok:
                logger.error("destructive-gate: at 作业 %s 队列侧复检判违规（%s）——需人工复查", jid, note)
    except Exception:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.error("destructive-gate: at 队列侧复检异常（已提交作业未复检，需人工 atq）", exc_info=True)


def _on_pre_tool_call(tool_name: str = '', args: Any = None, **kwargs: Any) -> Optional[dict]:
    if not tool_name or args is None:
        return None

    # fail-secure 检查（root 域 flag）
    # 注：_is_enabled() 当前恒返回 True（保护不可关闭，见其 docstring）；
    #     此处保留防御性分支，供日后引入受控关闭通道时直接生效。
    enabled, flag_msg = _is_enabled()
    if not enabled:
        return {"action": "block", "message": flag_msg}
    # 2026-10-10 审查 7b0dbccc #4：_is_enabled() 当前恒返回 True，而它的 fail-secure 提示
    # （root 域 flag 缺失/不可读时的告警文案）原来**只在 enabled=False 时被消费** ⇒ 文案永远
    # 到不了人眼（保护本身不受影响，坏的是可观测性）。这里补上出声，不改判定语义。
    if flag_msg:
        logger.warning("destructive-gate fail-secure 提示：%s", flag_msg)

    # 2026-12-09 v2 §3 试点：接线读取自身 mode（只读取 + debug 日志，不改任何判据语义）
    _gl = _cost_lib(loud=False)
    _self_mode = "unknown"
    if _gl is not None:
        try:
            _self_mode = str((_gl.gate_policy("destructive-gate") or {}).get("mode") or "unset")
            if _self_mode.strip().lower() in ("shadow", "off", "false"):
                logger.warning("destructive-gate 是 safety 闸：忽略单闸 mode=%s，按 live 执行"
                               "（要全放行用 state/gates_off）", _self_mode)
        except Exception as exc:  # 读失败不阻断主链
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.debug("destructive-gate self mode read failed: %s", exc)
    logger.debug("destructive-gate self mode=%s", _self_mode)

    action, message = _scan_tool_call(tool_name, args)
    if action == 'escalate':
        # ⑥ hermes-agent#171163：软确认升级到宿主原生审批（approval.gate.request_tool_approval，
        #    与 Tier-2 危险命令同一个闸、同一套 allowlist、超时 fail-closed）。
        #    只有在「有人可答」时才会走到这里 —— 无人上下文由 approval_bridge 拦回确认码通道。
        return approval_bridge.escalate_payload(message, tool_name)
    if action == 'block':
        return {"action": "block", "message": message}
    if action == 'warn':
        # 2026-09-12: 框架 plugins.py:1804 只放行 block/approve，'warn' 一律被静默丢弃
        # → 兜底按 block 处理（任何遗留 warn 都不再是纸老虎）
        return {"action": "block", "message": message}

    # COST-001 支出闸（C4 / t_bb193160）：只加一条判据，不改动上面的破坏性判据。
    # 自身异常 → cost_gate_check 内部吞掉并出声（放行），不得阻断主链。
    cost_verdict = cost_gate_check(tool_name, args, **kwargs)
    if cost_verdict:
        return cost_verdict
    return None


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    logger.info("gate-registered dir=destructive-gate")
    # 2026-11-12（t_7a2279ef / D10）：post 只用于「at 作业提交后核对队列正文」这一件事。
    # post 阶段无拦截权 ⇒ 这是补偿（atrm），不是阻断；撤销失败会在日志里 error 出声。
    ctx.register_hook("post_tool_call", _on_post_tool_call)
    logger.info("destructive-gate v3: registered pre_tool_call + post_tool_call hooks (FS check %s, root patterns %s)",
                "OFF" if _FS_CHECK_OFF else "ON", ROOT_PATTERNS if ROOT_PATTERNS.exists() else LOCAL_PATTERNS)
