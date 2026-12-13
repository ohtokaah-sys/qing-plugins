"""模式折算：只读本闸 mode + 记账，判据零改（gate_lib 惰性导入）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import importlib.util
import logging
import os
import sys

logger = logging.getLogger("plugins.injection-guard")

# ── 模式折算（2026-12-09 v2 §3：只读自身 mode + 记账；判据零改）───────────
_GATE_NAME = "injection-guard"
_GATE_LIB = None  # 进程内只加载一次（等价 import 缓存）


def _load_gate_lib_by_file():
    """按文件路径加载宿主 gate_lib.py，不再向 sys.path 追加目录（2026-12-13 清理）。"""
    _p = os.path.join(os.path.expanduser("~/.hermes/scripts"), "gate_lib.py")
    _spec = importlib.util.spec_from_file_location("gate_lib", _p)
    if _spec is None or _spec.loader is None:
        raise ImportError("gate_lib.py 不可定位: %s" % _p)
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["gate_lib"] = _mod
    try:
        _spec.loader.exec_module(_mod)
    except BaseException:
    # reason: 加载失败也要把半成品模块从 sys.modules 摘掉，再原样抛出（不改异常语义）
        sys.modules.pop("gate_lib", None)
        raise
    return _mod


def _gate_lib():
    """惰性导入 gate_lib；失败返回 None（调用方 fail-secure）。"""
    global _GATE_LIB
    if _GATE_LIB is not None:
        return _GATE_LIB
    try:
        import gate_lib  # 网关运行期 sys.path 已含 ~/.hermes/scripts
        _GATE_LIB = gate_lib
        return _GATE_LIB
    except ImportError:
        try:
            _GATE_LIB = _load_gate_lib_by_file()
            return _GATE_LIB
        except (ImportError, OSError) as exc:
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
