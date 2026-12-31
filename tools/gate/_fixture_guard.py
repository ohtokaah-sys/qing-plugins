"""_fixture_guard.py — R15-B13 第三方仓夹具缺失守卫。

第三方仓只带 tools/+packages/+_gate_loader.py，不带 qing 仓级夹具
（.github/ approvals/ tests/ docs/ release-gate.policy.yaml gate-manifest.json profile/qing）。
依赖这些夹具的 selftest 在夹具缺失时输出结构化 UNVERIFIED(fixture-missing) 并 exit 2，
由 run_gate_selftests.py 归类 unverified(fixture-missing)——不装红（fail）不装绿（pass）。
qing 主仓夹具齐全 → 本守卫全部放行，原断言路径不变。
"""
import os
import subprocess
import sys


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _emit(why, paths=None):
    detail = ", ".join(paths) if paths else ""
    msg = "UNVERIFIED(fixture-missing): "
    if detail:
        msg += detail + ((" — " + why) if why else "")
    else:
        msg += why or "repo fixture missing"
    print(msg)
    raise SystemExit(2)


def require(paths, why="", root=None):
    """缺任一仓库级夹具 → UNVERIFIED(fixture-missing) rc=2。"""
    root = root or repo_root()
    miss = [p for p in paths if not os.path.exists(os.path.join(root, p))]
    if miss:
        _emit(why, miss)


def require_git_head_prev(why="", root=None):
    root = root or repo_root()
    r = subprocess.run(["git", "-C", root, "rev-parse", "HEAD~1"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        _emit(why or "git 历史不足（无 HEAD~1）")


def require_policy_field(pol, key_path, why=""):
    """merged policy 某字段（点号路径）为空/缺失 → fixture-missing（policy 级夹具缺）。"""
    cur = pol
    for k in key_path.split("."):
        cur = cur.get(k) if isinstance(cur, dict) else None
        if cur is None:
            break
    if not cur:
        _emit(why or ("policy 字段 %s 为空/缺失" % key_path))
