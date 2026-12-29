"""claim-verify-gate plugin — Rule 12a 机械门禁

transform_llm_output hook: 扫描 AI 回复中的代码状态声称。
无对应 grep/ls 验证块时注入 [⚠️ 未验证地面] 警告。
"""
import logging

from ._consts import GATE_SCRIPT  # noqa: F401
from ._scanner import _scan  # noqa: F401
from ._transform_hook import _transform_llm_output  # noqa: F401

logger = logging.getLogger(__name__)


def register(ctx):
    ctx.register_hook("transform_llm_output", _transform_llm_output)
    logger.info("claim-verify-gate: registered")
