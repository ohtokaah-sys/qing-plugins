"""checkpolicy.py — 检查器取 policy 路径的唯一入口（T4b4c N4）。

runner 通过 env `GATE_POLICY_OVERRIDE` 注入被评估的 policy 文件（PR/push 模式 = 锚策略快照；
shadow/local = 仓库/--profile 指定文件）。检查器不得绕过本函数硬读候选树 gate-policy.json。
"""
import os

DEFAULT = "gate-policy.json"


def resolve(repo_root=".", default=DEFAULT):
    ov = (os.environ.get("GATE_POLICY_OVERRIDE") or "").strip()
    if ov:
        return ov
    p = os.path.join(repo_root, default)
    if not os.path.isfile(p):
        alt = os.path.join(repo_root, "release-gate.policy.yaml")
        if os.path.isfile(alt):
            return alt
    return p
