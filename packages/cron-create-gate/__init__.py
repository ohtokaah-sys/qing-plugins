#!/usr/bin/env python3
"""cron-create-gate — LLM Cron 创建**建议**（2026-10-09 由硬门禁退役而来）

历史：本插件曾以「LLM cron 是否带 `post_hook` 验证钩子」为**硬判据**阻断 create/update。

2026-10-09 地面实况复查（命令取证）：
  - `tools/cronjob_tools.py` 的 CRONJOB_SCHEMA 已**没有** `post_hook`
    （现存可设字段：`script` / `monitor` / `no_agent` / `context_from` / `continuity` …）；
    `_UPDATE_STEPS` 里也没有 `_update_post_hook`。
  - 本地 `post_hook` 执行器（`cron/scheduler.py` 的 `HOOK_TYPE_SCRIPT_MAP` / `_run_post_hook`）已不存在。
  - 上游 v0.21.1 把 cron 验证机制重构为 `cronjob_manage`；MEMORY 已固化口径：
    本地 post_hook 机制**升级中勿重放**，验证改由**独立验证 job** 承载。

⇒ 原判据**永远无法满足**（工具给不出该字段）＝会把**每一次** LLM cron 创建/更新都拦死。
   这是「纸老虎反过来咬人」的典型：门禁 100% 误报。

故 2026-10-09 **退役硬阻断**：本插件不再 `block`，只做**建议日志**（advisory）。
若日后要恢复硬门禁，必须先设计一个**可满足**的判据（登记在
`~/.hermes/governance/registry.yaml` 的 `cron-create-gate` 条目）。

保留 `no_agent` 快路径：no_agent 脚本天然比 LLM 可靠，引导仍然正确。
"""

import logging

from .host_imports import load_host_module  # noqa: F401
from ._preflight import _record_preflight_absence  # noqa: F401
from ._policy import should_advise  # noqa: F401

logger = logging.getLogger(__name__)


def register(ctx):
    """注册 pre_tool_call hook（**仅建议，不阻断**）"""

    def pre_tool_call(tool_name, args, session_id=None, **kwargs):
        if tool_name != "cronjob":
            return None

        # C6：缺建前预检 ⇒ 台账（不拦）。放在 advice 之前：advice 可能为 None 提前 return。
        _record_preflight_absence(args, str(session_id or ""))

        advice = should_advise(args.get("action", ""), args)
        if advice is None:
            return None

        # 只记录，不返回 {"action": "block"} —— 见模块 docstring 的退役说明。
        logger.warning(
            "cron-create-gate(advisory) %s: no_agent=%s, script=%s, monitor=%s, prompt_len=%d | %s",
            args.get("action"),
            args.get("no_agent"),
            bool(args.get("script")),
            bool(args.get("monitor")),
            len(args.get("prompt", "") or ""),
            advice,
        )
        return None

    ctx.register_hook("pre_tool_call", pre_tool_call)
    logger.info("gate-registered dir=cron-create-gate")
    logger.info("cron-create-gate: pre_tool_call hook registered (advisory-only, 2026-10-09)")
