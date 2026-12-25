"""软确认握手（宿主策略判定/放行留痕/统一软通道；自 __init__.py 逐字节搬移）。

2026-12-24（上游 #173487 第 1/2 条）：
  · 不再读任何工作区里的「全权令牌文件」当放行凭据——模型 write_file 就能造；
  · 不再把确认码回给模型让它自己贴回来；
  · 是否「用户已选择脱手」只看宿主状态（/yolo、--yolo、approvals.mode=off、hermes -z 无人值守轮次），
    由 approval_bridge.host_bypass_active() 判定；插件只读不写。
  · 无人可答且宿主未开旁路 ⇒ 硬 block（不再退回确认码）。
"""
import json
import os
from datetime import datetime
from typing import Optional

from ..rules.patterns import _hermes_root, logger
from . import approval_bridge
from .backup import _cmd_hash

# 2026-11-07 修：本文件已确立 _hermes_root()，不得硬编码 ~/.hermes（非 default profile 会读错）。
# 2026-12-06 加 env 覆盖 = 测试隔离闸（生产不设，路径与旧行为一致）。
_HANDOFF_STATE_DIR = os.environ.get("HERMES_FULL_HANDOFF_STATE_DIR") or os.path.join(_hermes_root(), "state")
_HANDOFF_EXC = os.path.join(_HANDOFF_STATE_DIR, "full_handoff_exceptions.jsonl")


def _log_host_bypass(desc: str, cmd_text: str, pid: str, why: str) -> bool:
    """宿主旁路放行必须留痕；**留痕写不进去就不放行**（授权=这条记录本身）。

    字段说明：stage=intent 表示「软通道这一关决定放行」，同一条命令后面仍可能被 GW-001 等
    硬规则拦下（实测 `touch restart-flag; systemctl restart hermes` 就是这种：记录写了、
    最终 block）——审计时不能把「有记录」当成「执行过」。
    """
    try:
        os.makedirs(os.path.dirname(_HANDOFF_EXC), exist_ok=True)
        with open(_HANDOFF_EXC, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": datetime.now().isoformat(timespec="seconds"),
                "pid": pid,
                "stage": "intent",
                "desc": desc,
                "cmd": cmd_text[:300],
                "cmd_sha256": _cmd_hash(cmd_text),
                "via": "host_bypass",
                "why": why,
            }, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())      # 「授权=这条记录」⇒ 必须真落盘，不能只到内核缓冲
        return True
    except (OSError, UnicodeError):
        logger.error("destructive-gate: 宿主旁路放行留痕写盘失败 ⇒ 按未授权处理（fail-closed）", exc_info=True)
        return False


def _soft_confirm_gate(desc: str, cmd_text: str, confirm_match: Optional[object], pid: str = '') -> tuple[str, str]:
    """软标记统一通道：宿主旁路 → pass；有人可答 → escalate；否则 block（不回传确认码）。"""
    _who = pid or 'soft-confirm'
    # #173487 第 1 条：放行凭据只能是宿主状态（用户自己开），不是模型能写的文件。
    _bypass, _why = approval_bridge.host_bypass_active()
    if _bypass:
        if _log_host_bypass(desc, cmd_text, _who, _why):
            logger.warning("destructive-gate: %s 由宿主旁路放行（已留痕）: %s（%s）", _who, desc, _why)
            return 'pass', ''
        return 'block', (f"⏸ 破坏性操作待确认 · {desc}\n\n"
                         f"宿主旁路已开启，但放行留痕写不进去（{_HANDOFF_EXC}）⇒ 按未授权处理（fail-closed）。\n"
                         f"请修好 state 目录权限/空间后重试。")
    # #173487 第 2 条：确认码回给的是同一个模型，不算人工确认 ⇒ 一律不再接受 @confirm 放行。
    #   有人可答 → 宿主原生审批；无人可答 → block。
    can_escalate, _why = approval_bridge.should_escalate()
    if can_escalate:
        logger.info("destructive-gate: %s 升级到宿主原生审批（%s）", _who, _why)
        return 'escalate', (f"⏸ 破坏性操作待确认 · {desc}\n\n"
                           f"已交给宿主的人工审批通道（原生审批 · {_why}）—— 批准后本命令才会执行。\n"
                           f"命令预览：{cmd_text[:120]}")
    logger.warning("destructive-gate: %s 无人可答且宿主旁路未开 ⇒ block: %s", _who, desc)
    return 'block', (f"⏸ 破坏性操作已阻断 · {desc}\n\n"
                     f"当前上下文无人可答，宿主审批旁路也未开启 ⇒ 不执行。\n"
                     f"要脱手执行，请由用户在宿主侧显式开启旁路（/yolo 或 approvals.mode: off，或 hermes -z 无人值守轮次）后重试。\n"
                     f"命令预览：{cmd_text[:120]}")
