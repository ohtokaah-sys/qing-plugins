#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""仓树边界（单一来源）：`/tmp` 的豁免/产出重定向**只作用于仓树之外**。

为什么单独一个模块（迭代6-Q S1 / ENV 环境不变性）：

- 旧实现按「包文件自己是否落在 /tmp」整体删掉 `/tmp/` 前缀（`dba6d3f`）：
  仓被 clone 在 `/tmp` 时，`/tmp` 整片不再被豁免 ⇒ 仓外 `/tmp` 路径的**原语义**（产出重定向
  `S3_tmp_output`、`echo x > /tmp/x` 放行）一起被打翻，基线 `NAS-001` 负例翻红。
- 反过来，简单删掉这处特判也不行：仓落在 `/tmp` 下时，整棵仓会被 `/tmp` 豁免/产出重定向放行
  （仓内 `write_file` 应拦却放行）。

正确不变量：**路径在仓树内 ⇒ 永不走 `/tmp` 豁免/重定向；仓外 `/tmp` 路径保持原语义。**
本模块只回答「这个路径是不是在仓树里」，判定逻辑由调用方（`push_guard._output_redirect` /
`s2d._s2d_exempt`）自己决定怎么用——不在这里改任何门禁语义。

`HERMES_DG_REPO_ROOT` 可显式覆盖仓树根（夹具/环境矩阵用），但只接受「本包实际所在的仓根」：
必须存在、包含本包（`packages/destructive-gate`）且是本文件祖先 —— 不能把边界指到不存在/无关目录。
缺省按包位置（`packages/<pkg>/…`）向上找 `.git` 或 `packages/destructive-gate` 目录，找不到时按包布局上溯 4 层兜底。

另外（迭代7-Q）：插件从 HOME 加载、Agent 实际目标仓在 `/tmp` 时，目标仓内路径同样必须受保护。
判定是**性质**而不是**位置**（迭代7-R1b 修正）：路径在任意 git worktree 内 **且未被 git 忽略**
（`git -C <root> check-ignore` rc=0 ⇒ 忽略 ⇒ 不算仓内）才算仓内。只看"在某个 `.git` 下面"会误伤
落在 git 仓库工作区里的缓存/临时目录（例：`~/.hermes` 本身是 git 仓，其 `cache/` 被 `.gitignore` 忽略，
而 `TMPDIR` 就在 `~/.hermes/cache/scratch`）。check-ignore 出错一律 fail-closed ⇒ 算仓内。
不缓存（新建仓/新 .gitignore 后不会拿陈旧结论）。
"""
import os
import subprocess

# 迭代7-R3：输入信任边界表 + 前置条件（R3 元测试 test_registry 断言非空）
INPUT_BOUNDARY = {
    "trusted": ["静态常量 REPO_TREE（由模块位置推出）", "静态白名单（.git 目录形态）"],
    "untrusted": ["HERMES_DG_REPO_ROOT（env）", "任意路径（含符号链接/相对路径/不存在路径）",
                  "git check-ignore 输出（可能出错）"],
    "derived": ["_safe_abspath(path)（realpath 后）", "_in_git_worktree(path)（worktree ∧ 未被 git 忽略，判不了 fail-closed）"],
}
PRECONDITIONS = ()

_MAX_WALK = 64


def _safe_abspath(raw: str) -> str:
    """纯字符串展开（无 fs 读写副作用）：str 入参下不抛异常，无需 except 兜底。"""
    return os.path.realpath(os.path.abspath(os.path.expanduser(str(raw))))


def _under(path: str, root: str) -> bool:
    p = path.rstrip(os.sep) + os.sep
    r = root.rstrip(os.sep) + os.sep
    return p == r or p.startswith(r)


def _valid_env_root() -> str:
    """HERMES_DG_REPO_ROOT 校验：无效值一律忽略（回落自动探测），不得成为绕过口。"""
    env = (os.environ.get("HERMES_DG_REPO_ROOT") or "").strip()
    if not env:
        return ""
    cand = _safe_abspath(env)
    here = _safe_abspath(__file__)
    if not cand or not here:
        return ""
    if not os.path.isdir(cand) or not _under(here, cand):
        return ""
    if not os.path.isdir(os.path.join(cand, "packages", "destructive-gate")):
        return ""
    return cand


def _detect_repo_tree() -> str:
    env = _valid_env_root()
    if env:
        return env
    here = _safe_abspath(__file__)
    d = os.path.dirname(here)
    for _ in range(_MAX_WALK):
        if os.path.isdir(os.path.join(d, ".git")) or \
                os.path.isdir(os.path.join(d, "packages", "destructive-gate")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(here))))


REPO_TREE = _detect_repo_tree()


def _git_worktree_root(path: str) -> str:
    """向上找最近的 `.git`（目录=独立仓，文件=git worktree/submodule）；找不到返回 ""。"""
    d = path if os.path.isdir(path) else os.path.dirname(path)
    d = _safe_abspath(d) if d else ""
    if not d:
        return ""
    for _ in range(_MAX_WALK):
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return ""
        d = parent
    return ""


def _git_ignored(path: str, root: str):
    """三态：True=ignored；False=未忽略；None=无法判断（出错/超时/缺 git/不在 root 下）。"""
    try:
        rel = os.path.relpath(path, root)
    except ValueError:
        return None
    try:
        r = subprocess.run(["git", "-C", root, "check-ignore", "-q", "--", rel],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:  # noqa: BLE001
        # reason: git 缺失/超时/被拦 → 判断不了是否忽略 → 上层按仓内 fail-closed
        return None
    if r.returncode == 0:
        return True
    if r.returncode == 1:
        return False
    return None


def _in_git_worktree(path: str) -> bool:
    """在 git worktree 内且未被忽略 → True。新建/不存在路径同样按 .gitignore 规则判。
    无法判断（None）⇒ fail-closed 当仓内（宁可多拦，不可放行仓内文件）。"""
    root = _git_worktree_root(path)
    if not root:
        return False
    ign = _git_ignored(path, root)
    if ign is None:
        return True
    return not ign


def in_repo_tree(path: str) -> bool:
    """路径落在本包仓树内，或在任意 git worktree 内且未被忽略 → True（raw / realpath 两向都算）。"""
    raw = os.path.abspath(os.path.expanduser(str(path)))
    real = _safe_abspath(raw) or raw
    for p in (raw, real):
        if _under(p, REPO_TREE) or _in_git_worktree(p):
            return True
    return False
