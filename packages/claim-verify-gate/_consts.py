"""claim-verify-gate 常量（脚本路径）。"""
import os

GATE_SCRIPT = os.environ.get(
    "CLAIM_GATE_SCRIPT",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts", "claim_verify_gate.py"),
)


