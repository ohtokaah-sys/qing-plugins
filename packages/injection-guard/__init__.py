"""
injection-guard — 两层提示注入防护（v2.1 · 单点分派器）

L1（确定性、¥0）: HERMES_HOME/scripts/scan_injection.py —— 正则扫描
L2（语义、按需）: HERMES_HOME/screener/screener_prompt.txt + 通用文本模型
                  仅当 L1 命中 warn 时才调用（量小、成本低）

钩子：
  pre_tool_call          —— 角色标记检查（终端命令 / 写文件参数）
  transform_tool_result  —— **单点分派器**（本文件是该钩子的唯一注册者）

为什么必须是分派器（源码依据 model_tools.py::_apply_transform_tool_result_hook）：

    return next((r for r in hook_results if isinstance(r, str)), result)

  ⇒ first-string-wins：所有 handler 都执行，但**只有第一个返回 str 的生效**，其余被静默丢弃
  ⇒ fail-open：钩子抛异常 = 原样放行（`except Exception: logger.debug(...)`）
  三条设计后果：
    ① 不能「再注册一个处理函数」——会被更早的注册者静默吃掉（无日志、无报错）
    ② 不能靠「抛异常」表达阻断——异常只换来放行
    ③ fail-closed 必须在本文件内部实现（框架给的是 fail-open）

分派顺序（显式、自上而下；不依赖任何注册顺序）：
  ① tool_name == "memory"    → return None（完整让给 memory-supersedes，不抢）
  ② 非 SCREEN_CONTENT_TOOLS  → return None
  ③ 路径白名单               → return None（realpath 归一化后比对，防目录穿越）
  ④ L1 扫描 → block 直接阻断；warn 才进 L2；pass 原样放行
  ⑤ 内部任何异常 / 未知判定值 → 「审查不可用」标注串（fail-closed，绝不放行原文）

⚠️ 已知框架限制（读源码 + 微复现，非本插件可修）：`transform_tool_result` 在
   `plugins_dispatch.py` 的 `_HOOK_TIMEOUT_BOUNDED_HOOKS` 里，`_run_hook_callback_bounded`
   对「同一回调正在运行 / 上轮超时后 60s 抑制期内」的并发调用**直接返回 _HOOK_SKIPPED**
   ⇒ 同一批并发工具调用里只有第一个被审查，其余**静默原样放行**。
   本插件的对策只能是把单次耗时压到最短（见 L1/L2 超时常量）。

⚠️ 本文件自身不得出现注入字面量（角色标记等）——本机 pre_tool_call 会在写盘时拦下，
   故相关正则一律用字符串拼接构造。
"""

# ── 模块拆分（2026-12-13，纯搬家）────────────────────────────────────────────
# 每个子模块 = 一类职责；本文件只保留模块契约 docstring、公共面 re-export 与 register。
# 公共面不变：外部（golden 矩阵 / 冒烟测试 / 宿主 loader）仍按根模块名取函数。

import logging

from .config import (  # noqa: F401  re-export（公共面）
    CONTENT_SCREEN_WHITELIST, DECODED_NOTE_MAX_CHARS, ERROR_LOG_PATH,
    HERMES_HOME, HITS_LOG_PATH, JSON_RESULT_TOOLS, L1_SCAN_PATH, L1_TIMEOUT_S,
    L2_CURL_CONNECT_TIMEOUT_S, L2_CURL_MAX_TIME_S, L2_MAX_CHARS, L2_TIMEOUT_S,
    L2_WINDOW_CHARS, PROBE_PATH, SCREEN_CONTENT_TOOLS, SCREEN_FULL_MAX_CHARS,
    SCREEN_WINDOW_CHARS, SCREENER_BASE_URL, SCREENER_MODEL,
    SCREENER_PROMPT_PATH, STATE_DIR, VERSION, _INJECTION_PATTERNS,
    _PROBE_LOCK, _UNAVAILABLE_LITERAL, _WARNED_RESULT_TYPES,
    _any_component_is_link, _owner_guide_paths, _wh,
)
from .hooks import _pre_tool_call, _transform_tool_result  # noqa: F401
from .l1 import _clip, _run_l1_scan  # noqa: F401
from .l2 import (  # noqa: F401
    _get_api_key, _l1_findings_text, _l2_request, _parse_l2_verdict,
    _run_l2_screen, _strip_fence,
)
from .mode import _GATE_NAME, _decide_block, _gate_lib  # noqa: F401
from .payloads import (  # noqa: F401
    _REDACTED_PLACEHOLDER, _annotate_warn, _block_payload, _redact_verbatim,
    _unavailable_payload,
)
from .screening import (  # noqa: F401
    _is_whitelisted, _screen_content, _screen_structured, _serialize_for_screen,
)
from .telemetry import (  # noqa: F401
    _append_jsonl, _log_error, _log_hit, _probe,
)
from .url_scan import _sanitize_url_base64, _try_b64_decode  # noqa: F401

logger = logging.getLogger("plugins.injection-guard")


def register(ctx):
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    logger.info("gate-registered dir=injection-guard")
    ctx.register_hook("transform_tool_result", _transform_tool_result)
    logger.info("injection-guard v%s registered (single dispatcher: pre_tool_call + transform_tool_result)", VERSION)
