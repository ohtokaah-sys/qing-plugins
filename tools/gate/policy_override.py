"""policy_override.py — B12：`--profile` 物化覆盖（GATE_POLICY_OVERRIDE）的读取辅助。

语义与 compiled_policy._policy_override_applies 一致：
  · 只在“对当前仓库根（repo_root == cwd）的默认 policy 文件”求 policy 时生效；
  · source 为空或 basename ∈ {gate-policy.json, release-gate.policy.yaml}；
  · 覆盖文件路径不能等于默认 policy 路径本身。
返回已解析 dict（override），不适用/未设置 → None（调用方走原有默认读取，行为不变）。
"""
import json
import os

_DEFAULT_NAMES = ("gate-policy.json", "release-gate.policy.yaml")


def policy_override_obj(source=None, repo_root=None, env_var="GATE_POLICY_OVERRIDE"):
    p = (os.environ.get(env_var) or "").strip()
    if not p or not os.path.isfile(p):
        return None
    if os.path.abspath(repo_root or ".") != os.path.abspath(os.getcwd()):
        return None
    bn = os.path.basename(source) if isinstance(source, str) else "gate-policy.json"
    if bn not in _DEFAULT_NAMES:
        return None
    if os.path.abspath(p) == os.path.abspath(os.path.join(repo_root or ".", bn)):
        return None
    try:
        with open(p, encoding="utf-8") as fh:
            obj = json.loads(fh.read())
    except (OSError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None
