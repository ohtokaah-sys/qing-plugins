"""system_prompt_stability — pre_llm_call hook

检测系统提示字节稳定性，防缓存破坏（2026-08-04 CI #2 落地）。

背景：MEMORY.md 变更 → 摘要 15 分钟内再生（mtime 门控）→ 跨天会话下轮
系统提示字节变化 → 前缀缓存失效 → 全价重算。现有命中率监控是慢信号
（日级），本插件提供每轮即时信号。

机制：
- is_first_turn=True → 取 conversation_history[0]（role=system）算 sha256 存基线
- 后续轮次对比 → 不等 → logger.warning + append cache_break_events.log
- 防御：找不到 system 消息跳过；全 try/except 包住（三层安全网，照抄
  memory_summary_hook 模式）；绝不抛异常影响对话。

来源：CI #2026-08-04 #2 双区注入保缓存（TencentDB 启发 + 内部第十人
deleg_ba5c0fe9 复核落地路径）。
"""

import logging

from ._paths import (  # noqa: F401
    _HERMES_HOME, _STATE_DIR, _EVENTS_LOG, _event_log_path, _baseline_path,
)
from ._hook import _inject  # noqa: F401

logger = logging.getLogger(__name__)


def register(ctx) -> None:
    ctx.register_hook("pre_llm_call", _inject)
