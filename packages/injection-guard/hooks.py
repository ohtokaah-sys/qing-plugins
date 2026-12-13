"""钩子：pre_tool_call（角色标记）+ transform_tool_result（单点分派器）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import json
import logging

from .config import (SCREEN_CONTENT_TOOLS, SCREEN_FULL_MAX_CHARS,
                     _INJECTION_PATTERNS, _UNAVAILABLE_LITERAL,
                     _WARNED_RESULT_TYPES)
from .mode import _decide_block
from .payloads import _unavailable_payload
from .screening import _screen_content, _screen_structured, _serialize_for_screen
from .telemetry import _probe

logger = logging.getLogger("plugins.injection-guard")

def _pre_tool_call(tool_name: str = "", args: dict = None, **kwargs):
    """扫描终端命令 / 写文件参数中的角色标记注入（保持 2026-07 以来的在线行为）。"""
    if tool_name not in ("terminal", "write_file", "patch"):
        return None
    if args is None:
        return None
    text = str(args)
    for pat in _INJECTION_PATTERNS:
        if pat.search(text):
            logger.warning("injection-guard: BLOCKED role-marker pattern in %s args", tool_name)
            _v, _blk = _decide_block(tool_name, "role-marker",
                                     getattr(pat, "pattern", "")[:64], text)
            if _blk:
                return {"action": "block", "message": "🚫 检测到提示注入模式，操作已阻断。"}
            return None
    return None

def _transform_tool_result(tool_name: str = "", args: dict = None, result=None, **kwargs):
    """单点分派器：本钩子的唯一注册者。顺序见模块 docstring。"""
    # ① memory 工具完整让给 memory-supersedes（它会返回替换串，我们不能抢）
    if tool_name == "memory":
        return None
    # ② 只筛外部内容入口
    if tool_name not in SCREEN_CONTENT_TOOLS:
        return None
    if not isinstance(result, str) or not result:
        # 2026-10-22 A 组（队列 5e194858 / f7421bf8 / c4c62b24）：结构化返回（dict/list）
        #   原来只留一条警告就放行 —— 等于「审查静默失效」。现在先序列化再过 L1/L2：
        #   · block / error ⇒ 直接返回拦截串（返回类型变了，但拦住比保类型重要）
        #   · pass ⇒ 返回 None，不动原对象（调用方按 dict 用）
        #   · warn ⇒ 结构化结果无法安全加注，留 warning 级日志（不静默）
        _ser = _serialize_for_screen(result)
        if _ser is None:
            if type(result).__name__ not in _WARNED_RESULT_TYPES:
                _WARNED_RESULT_TYPES.add(type(result).__name__)
                logger.warning("injection-guard: %s returned %s (无可审内容) — NOT screened",
                               tool_name, type(result).__name__)
            return None
        _structured = True
    else:
        _ser = result
        _structured = False
    if _structured:
        return _screen_structured(tool_name, args, result, _ser)
    # ③ 白名单（确定性：直接看本次调用的 args，不用 pre_tool_call 留下的可变状态）
    try:
        if _is_whitelisted(tool_name, args):
            logger.info("injection-guard: whitelisted path skipped screening (%s)", tool_name)
            return None
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: whitelist check failed, screening anyway: %s", exc)

    # ④ L1 → (warn 时) L2；⑤ 任何异常 → fail-closed 标注串
    try:
        out, verdict, stage = _screen_content(_ser, tool_name)
        _probe(tool_name, verdict, stage)
        if verdict == "block" and not _decide_block(tool_name, stage, "", _ser)[1]:
            return None  # shadow：只记账，原文放行
        return out
    except Exception as exc:  # noqa: BLE001
    # reason: 同上：dispatch 外层兜底，异常走不可用文案
        try:
            return _unavailable_payload(tool_name, "dispatcher", "分派器异常: %s" % exc)
        except Exception:  # noqa: BLE001
        # reason: 同上：异常统一返回不可用文案，不返回放行
            return _UNAVAILABLE_LITERAL
