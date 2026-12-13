"""模式折算：只读本闸 mode + 记账，判据零改（gate_lib 惰性导入）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import logging
import os
import sys

logger = logging.getLogger("plugins.injection-guard")

# ── 模式折算（2026-12-09 v2 §3：只读自身 mode + 记账；判据零改）───────────
_GATE_NAME = "injection-guard"


def _gate_lib():
    """惰性导入 gate_lib；失败返回 None（调用方 fail-secure）。"""
    try:
        import gate_lib  # 网关运行期 sys.path 已含 ~/.hermes/scripts
        return gate_lib
    except ImportError:
        try:
            _scripts = os.path.expanduser("~/.hermes/scripts")
            if _scripts not in sys.path:
                sys.path.append(_scripts)
            import gate_lib
            return gate_lib
        except ImportError as exc:
            logger.warning("injection-guard: gate_lib 不可用（fail-secure）：%s", exc)
            return None


def _decide_block(tool_name: str, stage: str, reason_code: str = "", target: str = ""):
    """把「判据判 block」按本闸 mode 折算 → (记账 verdict, 是否真拦)。

    live ⇒ ("block", True)；shadow/off 或全局开关 ⇒ ("shadow_block", False)。
    gate_lib 不可用 ⇒ fail-secure ("block", True)。只写台账，不改判据本身。
    """
    gl = _gate_lib()
    if gl is None:
        return "block", True
    try:
        verdict, should_block = gl.apply_mode(_GATE_NAME, "block")
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: apply_mode 失败（fail-secure）：%s", exc)
        return "block", True
    try:
        gl.append_dec(_GATE_NAME, rule_id=stage, verdict=verdict, hook="pre_tool_call",
                      tool=tool_name, reason_code=reason_code, target=(target or "")[:200])
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: append_dec 失败（不阻断）：%s", exc)
    if not should_block:
        logger.warning("injection-guard: SHADOW would_block tool=%s stage=%s code=%s",
                       tool_name, stage, reason_code)
    return verdict, should_block
