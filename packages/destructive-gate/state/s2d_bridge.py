"""§2D 助手脚本（s2d_gate.py）可用性闸 —— 单一来源。

上游评审意见（NousResearch/hermes-agent#171163）：「默认编辑路径引用 `s2d_gate.py`
与备份助手，但这些文件不在安装包内」⇒ 第三方装完只有两种结局：所有写入被永久拦死
（引导去跑一个本机不存在的脚本），或有人在某处加 try/except 把判据吞掉、变成静默放行。
两种都不可接受。

本模块把「有没有这个助手」当成**用户环境事实**来判定，不再假装包里带着它：

  ``HERMES_DG_S2D=auto``（默认）  助手在场 ⇒ 启用；不在场 ⇒ 停用 §2D 判据，并**一次**出声
  ``HERMES_DG_S2D=on``            强制要求助手在场：缺失 ⇒ 判据按 fail-closed 处理（保持拦截）
  ``HERMES_DG_S2D=off``           显式停用 §2D 判据（同样出声一次）
  ``HERMES_DG_S2D_GATE=<path>``   显式指定助手路径（否则用 ``<HERMES_ROOT>/scripts/s2d_gate.py``）

为什么默认 auto 而不是 on：§2D 的保护面依赖一个**不在包内**的外部脚本，把「有没有它」
按环境事实判，比声称自己一定具备该能力诚实。宿主（本机）安装时写 ``HERMES_DG_S2D=on``
即可恢复原有强度 —— 本仓的安装脚本与 docs/DEPLOY 都按这个口径写。

停用时的方向是**放行**（不拦），但每个被跳过的判据都会落一条 degraded.jsonl + 一次
logger.warning：静默放行绝对不允许，出声的降级才是可审计的降级。
"""
import os

from .._degraded import degraded
from ..rules.patterns import _S2D_GATE_SCRIPT, logger

_STATE = {"resolved": False, "enabled": False, "why": ""}


def s2d_gate_path() -> str:
    """助手脚本的绝对路径：``HERMES_DG_S2D_GATE`` 优先，否则 ``<HERMES_ROOT>/scripts/s2d_gate.py``。"""
    return os.environ.get("HERMES_DG_S2D_GATE") or _S2D_GATE_SCRIPT


def s2d_mode() -> str:
    """归一化后的口径：``auto`` / ``on`` / ``off``（非法值按 auto 处理，不静默当 on）。"""
    raw = (os.environ.get("HERMES_DG_S2D") or "auto").strip().lower()
    if raw in ("1", "on", "true", "yes", "require", "required"):
        return "on"
    if raw in ("0", "off", "false", "no", "disable", "disabled"):
        return "off"
    return "auto"


def _resolve() -> tuple:
    """(是否启用, 原因)。每进程只算一次 —— 环境变量在会话内不会变。"""
    if _STATE["resolved"]:
        return _STATE["enabled"], _STATE["why"]
    mode = s2d_mode()
    gate = s2d_gate_path()
    exists = bool(gate) and os.path.exists(gate)
    if mode == "off":
        enabled, why = False, "HERMES_DG_S2D=off（显式停用）"
    elif exists:
        enabled, why = True, "助手已就位"
    elif mode == "on":
        # 强制口径：缺助手也「启用」⇒ 调用方继续走原来的 fail-closed 路径（宁可拦）
        enabled, why = True, "按强制口径要求助手，但当前不可用（判据 fail-closed）"
    else:
        enabled, why = False, "助手不可用（未随包提供或未安装），本包停用 §2D 判据"
    _STATE.update(resolved=True, enabled=enabled, why=why)
    if mode == "off" or (not exists):
        # 出声一次：不能静默 —— 这是本模块存在的全部理由
        logger.warning("destructive-gate: §2D 集成%s —— %s", "已停用" if not enabled else "强制启用", why)
        degraded("s2d_bridge", f"§2D 集成 enabled={enabled} · {why} · gate={gate}")  # 路径只进台账，不进用户文案
    return enabled, why


def s2d_enabled() -> bool:
    """§2D 判据是否应参与判定（False ⇒ 调用方跳过 §2D 相关判据，已留痕）。"""
    return _resolve()[0]


def s2d_disabled_note() -> str:
    """给拦截/放行文案用的一句话说明（停用时为空串）。"""
    enabled, why = _resolve()
    return "" if enabled else f"§2D helper 不可用，本次不参与判定（{why}）"


def _reset_for_tests() -> None:
    """测试夹具用：清掉进程内缓存，让下一次调用重新读环境变量。"""
    _STATE.update(resolved=False, enabled=False, why="")
