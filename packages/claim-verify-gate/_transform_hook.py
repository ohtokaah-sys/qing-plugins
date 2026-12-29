"""claim-verify-gate transform hook。"""
import logging

from ._scanner import _scan

logger = logging.getLogger(__name__)


def _transform_llm_output(response_text, session_id=None, model=None, platform=None, **kwargs):
    """扫描回复，有未验证声称时注入警告。"""
    if not response_text:
        return response_text

    violations = _scan(response_text)
    if not violations:
        return None  # 无问题，不修改

    claims = [v["claim"] for v in violations[:3]]
    logger.info(f"claim-verify-gate: {len(violations)} unverified claims — {claims}")

    warning = (
        "\n\n---\n"
        f"⚠️ **机械门禁**：回复含 {len(violations)} 处代码状态声称"
        f"（{', '.join(claims)}），但未附带 grep/ls 验证输出。\n"
        "Rule 12a 要求声称前先验证地面实况。请补充验证命令后重发。"
    )
    return response_text + warning


