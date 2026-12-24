"""原生审批桥（hermes-agent#171163 第 6 条）。

上游原话：**「A code returned to a tool is not independent human confirmation」**。
说得对：确认码是同一进程内回给工具的一串字符，模型自己就能抄回去重发 —— 它能防误触，
但**不构成人工确认**。宿主本来就有真人工通道（``pre_tool_call`` 钩子返回
``{"action": "approve", ...}`` ⇒ ``approval.gate.request_tool_approval``，与 Tier-2 危险命令
同一个闸、同一套 session/permanent allowlist、超时 fail-closed），没有理由不用它。

口径（选 B，用户 2026-12-20 裁决：**脱手工作要保住**）：

  ① 有人可答（本地交互 / 网关会话）⇒ 升级到原生审批，不再自抛确认码；
  ② 无人可答（cron / single-query / 无人值守平台，宿主在这些上下文里对插件升级**一律硬 deny
     且不可配置**）⇒ **不升级**，退回本包的「二次确认码」通道，并在文案里明写它不构成人工确认；
  ③ 拿不准（宿主 API 缺失/版本变了/import 失败）⇒ 按 ② 处理（保住脱手能力），原因写进日志。

  ``HERMES_DG_NATIVE_APPROVAL=off`` 可整体关掉升级（回到纯确认码，给宿主不支持该动作的装法兜底）；
  ``=on`` 强制尝试升级（仍受 ② 的上下文判定约束，绝不把 cron 打死）。
"""
import os

from ..rules.patterns import logger

_STATE = {"resolved": False, "available": False, "why": ""}

_NEGATIVE = (
    ("_is_cron_approval_context", "cron"),
    ("_is_single_query_approval_context", "single-query"),
    ("_is_unattended_platform_approval_context", "无人值守平台"),
)
_POSITIVE = (
    ("is_local_interactive_session", "本地交互会话"),
    ("_is_gateway_approval_context", "网关会话（审批卡）"),
)


def native_approval_available() -> bool:
    """宿主的原生审批通道是否可 import（缓存一次；失败只记一次 debug）。"""
    if _STATE["resolved"]:
        return _STATE["available"]
    try:
        from approval.context import is_local_interactive_session  # noqa: F401 —— 只探测可导入性
        from approval.gate import request_tool_approval  # noqa: F401
        if not callable(request_tool_approval):
            raise ImportError("request_tool_approval 不可调用")
        _STATE.update(resolved=True, available=True, why="approval.gate/context 可导入")
    except Exception as exc:  # noqa: BLE001  # reason: 宿主版本差异/依赖缺失不该让门禁崩；失败即降级到确认码通道并记 debug
        _STATE.update(resolved=True, available=False, why="宿主审批模块不可导入")  # 细节只进日志，不进用户文案
        logger.debug("destructive-gate: 原生审批不可用 ⇒ 退回确认码通道（detail=%s: %s）", type(exc).__name__, exc)
    return _STATE["available"]


def human_can_answer() -> 'tuple[bool, str]':
    """当前上下文里有没有「能点批准的人」⇒ (bool, 依据)。判不出来按「没有」处理。"""
    try:
        from approval import context as _ctx
    except Exception as exc:  # noqa: BLE001  # reason: approval 是可选的宿主能力；缺了要退回确认码，不能抛错阻断工具
        logger.debug("destructive-gate: approval.context 不可导入：%s: %s", type(exc).__name__, exc)
        return False, "宿主审批上下文不可用（按无人可答处理）"
    for fn, label in _NEGATIVE:
        probe = getattr(_ctx, fn, None)
        if not callable(probe):
            continue
        try:
            if probe():
                return False, f"{label}：宿主对插件升级一律硬 deny（不做升级）"
        except Exception as exc:  # noqa: BLE001  # reason: 探测函数签名随宿主版本变；出错按「无人可答」处理，宁可走确认码也不打死 cron
            logger.debug("destructive-gate: %s 探测异常：%s: %s ⇒ 不升级", label, type(exc).__name__, exc)
            return False, f"{label}上下文判定不可用（按无人可答处理）"
    for fn, label in _POSITIVE:
        probe = getattr(_ctx, fn, None)
        if not callable(probe):
            continue
        try:
            if probe():
                return True, label
        except Exception as exc:  # noqa: BLE001  # reason: 同上——探测异常不得冒泡进 pre_tool_call，否则整个门禁失效
            logger.debug("destructive-gate: %s 探测异常：%s: %s ⇒ 不升级", label, type(exc).__name__, exc)
            return False, f"{label}上下文判定不可用（按无人可答处理）"
    return False, "无交互用户、也不在网关会话内"


def host_bypass_active() -> 'tuple[bool, str]':
    """宿主侧是否已由用户开启审批旁路：/yolo、--yolo、approvals.mode=off，或 hermes -z 无人值守轮次。

    这是「用户自己选择脱手」的唯一合法来源（模型改不了这个状态）；插件只读不写。
    读不到 / 报错 ⇒ (False, ...) fail-closed（#173487 第 1 条）。
    """
    try:
        from approval import gate as _gate
    except Exception as exc:  # noqa: BLE001  # reason: approval 是可选宿主模块；缺了按「没开旁路」处理
        logger.debug("destructive-gate: approval.gate 不可导入：%s: %s", type(exc).__name__, exc)
        return False, "宿主审批模块不可用"
    fn = getattr(_gate, "is_approval_bypass_active", None)
    if callable(fn):
        try:
            if fn():
                return True, "宿主审批旁路已开启（yolo / approvals.mode=off）"
        except Exception as exc:  # noqa: BLE001  # reason: 探测异常按未开启处理，宁可 block
            logger.debug("destructive-gate: is_approval_bypass_active 异常：%s: %s", type(exc).__name__, exc)
    try:
        from gateway import session_finite as _sf
        ut = getattr(_sf, "unattended_turn", None)
        if callable(ut) and ut():
            return True, "宿主无人值守轮次（hermes -z）"
    except Exception as exc:  # noqa: BLE001  # reason: gateway 模块可能不存在；缺了只少一种旁路
        logger.debug("destructive-gate: session_finite 不可用：%s: %s", type(exc).__name__, exc)
    return False, "宿主审批旁路未开启"


def should_escalate() -> 'tuple[bool, str]':
    """是否把这次软确认升级到宿主原生审批。"""
    mode = (os.environ.get("HERMES_DG_NATIVE_APPROVAL") or "auto").strip().lower()
    if mode in ("0", "off", "false", "no", "disable", "disabled"):
        return False, "HERMES_DG_NATIVE_APPROVAL=off（显式要求走确认码）"
    if not native_approval_available():
        return False, "宿主无原生审批通道"
    can, why = human_can_answer()
    if mode in ("1", "on", "true", "yes", "force") and not can:
        logger.warning("destructive-gate: HERMES_DG_NATIVE_APPROVAL=on 但%s ⇒ 仍走确认码（不 hard-deny 无人上下文）", why)
    return can, why


def escalate_payload(message: str, tool_name: str = "") -> dict:
    """构造宿主 ``pre_tool_call`` 的原生审批返回值。

    ``rule_key`` 留空 ⇒ 宿主按 ``tool_name + hash(reason)`` 派生粒度，不同命令分别记忆
    ``[a]lways``，不会因为批准过一条 ``rm`` 就永久放行所有破坏性操作。
    """
    reason = (message or "破坏性操作待确认").strip()
    if tool_name:
        reason = f"{reason}\n[tool] {tool_name}"
    return {"action": "approve", "message": reason}


def _reset_for_tests() -> None:
    _STATE.update(resolved=False, available=False, why="")
