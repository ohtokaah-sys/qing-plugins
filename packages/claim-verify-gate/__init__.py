"""claim-verify-gate plugin — Rule 12a 机械门禁

transform_llm_output hook: 扫描 AI 回复中的代码状态声称。
无对应 grep/ls 验证块时注入 [⚠️ 未验证地面] 警告。
"""
import json
import logging
import os
import subprocess

logger = logging.getLogger(__name__)

GATE_SCRIPT = os.environ.get(
    "CLAIM_GATE_SCRIPT",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts", "claim_verify_gate.py"),
)


def _scan(text: str) -> list | None:
    """调用扫描脚本。返回 violations 列表或 None（无问题）。"""
    try:
        result = subprocess.run(
            ["python3", GATE_SCRIPT],
            input=text,
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 1:
            data = json.loads(result.stdout)
            return data.get("violations", [])
        return None
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"claim-verify-gate: scan failed — {e}")
        return None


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


def register(ctx):
    ctx.register_hook("transform_llm_output", _transform_llm_output)
    logger.info("claim-verify-gate: registered")
