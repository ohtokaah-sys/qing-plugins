"""claim-verify-gate 扫描调用。"""
import json
import logging
import subprocess

from ._consts import GATE_SCRIPT

logger = logging.getLogger(__name__)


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
    except Exception as e:  # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"claim-verify-gate: scan failed — {e}")
        return None


