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
迭代8-R2b：**弃用 `.gitignore` / `git check-ignore` 作为安全边界**（它是输入方可改写的代理属性：
目标仓往 `.gitignore` 加 `*.md` 就能把文件判成「仓外」）。判据改回**本质属性**——路径（raw 与
realpath 两向）在任意 git worktree 内，或在本包仓树内 → 仓内；唯一例外是**静态可信临时根**
（passwd 锚定 `~/.hermes/cache`，默认 TMPDIR 落点 `~/.hermes/cache/scratch` 在此之下；`$HERMES_HOME`
只作校验过的 env_derived 根，不再直接从 env 派生，迭代9-R1），它不是靠 `.gitignore`
开的口子。目标仓即使在 `/tmp` 也照受保护。符号链接按 raw/real 两向都判，指向仓里/从仓里指出去都算仓内。
"""
import logging
import os

_LOG = logging.getLogger(__name__)

# 迭代8-R2b：输入信任边界表 + 前置条件（R3 元测试断言非空）
# 迭代9-R1：env 派生不得标 static/trusted —— 可信根基准改 passwd 锚定的账号 ~/.hermes（不读 $HOME），
#   $HERMES_HOME（env）只在校验通过（落账号 .hermes 树内、非他仓、不与他仓树相交）时作 env_derived 根。
INPUT_BOUNDARY = {
    "trusted": ["静态常量 REPO_TREE（由模块位置推出）", "静态白名单（.git 目录形态）",
                "静态可信临时根（passwd 锚定 ~/.hermes/cache 与 ~/.hermes/cron/output，含其下 TMPDIR）"],
    "untrusted": ["HERMES_DG_REPO_ROOT（env）", "任意路径（含符号链接/相对路径/不存在路径）",
                  ".gitignore / git check-ignore 输出（输入方可改写的代理属性，已弃用）",
                  "HERMES_HOME（env）—— 只作 env_derived 根，须过校验且永不标 static/trusted",
                  "TMPDIR（仅当它落在可信 cache 根下才信）",
                  "显式 --trusted-root 之外的任何运行时根参数"],
    "derived": ["_safe_abspath(path)（realpath 后）",
                "_in_git_worktree(path)（worktree 本质属性；不再看 gitignore）"],
}
PRECONDITIONS = ()

_MAX_WALK = 64


def _hermes_root() -> str:
    return os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")


def _safe_abspath(raw: str) -> str:
    """纯字符串展开（无 fs 读写副作用）：str 入参下不抛异常，无需 except 兜底。"""
    return os.path.realpath(os.path.abspath(os.path.expanduser(str(raw))))


def _under(path: str, root: str) -> bool:
    p = path.rstrip(os.sep) + os.sep
    r = root.rstrip(os.sep) + os.sep
    return p == r or p.startswith(r)


def _module_repo_root() -> str:
    """本包实际所在仓根（按 __file__ 真实祖先锚定，静态事实，不吃 env）。"""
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


def _valid_env_root() -> str:
    """HERMES_DG_REPO_ROOT 校验（迭代8-R2b）：只接受与 __file__ 锚定仓根**完全相同**的 realpath。

    子目录 / 符号链接指到他处 / 不存在 / 无关目录 → 一律回落真根（E8 B2 的「收窄绕过」关闭）。
    指到真根自己的符号链接（realpath 后相等）等价真根 → 放行，与自动探测同一结果。
    """
    env = (os.environ.get("HERMES_DG_REPO_ROOT") or "").strip()
    if not env:
        return ""
    cand = _safe_abspath(env)
    root = _module_repo_root()
    if not root or cand != root or not os.path.isdir(cand):
        return ""
    return cand


def _detect_repo_tree() -> str:
    return _valid_env_root() or _module_repo_root()


REPO_TREE = _detect_repo_tree()

# 迭代8-R2b：静态可信运行时根 —— 只有这里面的路径不算「仓内」（即便 $HERMES_HOME 本身是 git 仓）。
# 名单写死在代码里（不读被审仓的 .gitignore）：cache（含 TMPDIR 默认落点 scratch）与 cron/output。
_TRUSTED_RUNTIME_SUBDIRS = ("cache", os.path.join("cron", "output"))


def _account_home() -> str:
    """账号真实 home（passwd 查，不看 $HOME）：HOME 被清空/改写时可信根仍锚在真实位置。"""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    except Exception:  # noqa: BLE001  # reason: 无 passwd（容器/异常环境）→ 退回 expanduser，方向偏严
        return os.path.expanduser("~")


# 迭代9-R1：显式可信根登记（--trusted-root 的库内接口）—— 不经 env，显式调用才生效，写日志留痕。
_EXPLICIT_TRUSTED_ROOTS = []


def _account_hermes_tree() -> str:
    """passwd 锚定的账号 ~/.hermes（不看 $HOME / $HERMES_HOME env）。"""
    return _safe_abspath(os.path.join(_account_home(), ".hermes"))


def _root_in_repo(r: str) -> bool:
    """迭代9-R4a-fix：可信根校验 —— 只拒「根落在仓内（含 == 仓）」；**根含仓（仓在根下）保留根**。

    旧 R1 做「双向包含都拒」：当被检仓 clone 在 `~/.hermes/cache/scratch/…`（可信根下，常见基线场景）时，
    整条可信根被丢弃 → 测试往 scratch 写临时目录被 v6 拦（R4a 的 B1 红）。现在：
      · root inside repo / root == repo → 不可信（防 env 把可信根指进仓里）
      · repo inside root → 根仍作临时根；**仓内路径仍受保护**（见 `_is_trusted_tmp` 先判 repo 内 → False）
    `_validated_env_hermes_home` 不放松：HERMES_HOME 指到仓内照样拒（用本函数）。
    """
    return _under(_safe_abspath(r), REPO_TREE)


def _root_intersects_repo(r: str) -> bool:
    """兼容别名（迭代9-R1 的旧名字）：语义已收窄为「根在仓内」——见 `_root_in_repo`。"""
    return _root_in_repo(r)


def _validated_env_hermes_home() -> str:
    """$HERMES_HOME（env）校验（迭代9-R1）—— 通过才作 env_derived 根，永不标 static/trusted。

    通过条件：存在且是目录；落在账号 ~/.hermes 树内（profile 目录）；不与他仓树相交；
    自身最近的 git worktree 只能是账号 ~/.hermes 本身（指到某个仓里 → 丢弃）。
    """
    raw = (os.environ.get("HERMES_HOME") or "").strip()
    if not raw:
        return ""
    cand = _safe_abspath(raw)
    acct = _account_hermes_tree()
    if not os.path.isdir(cand) or not _under(cand, acct):
        return ""
    if _root_intersects_repo(cand):
        return ""
    w = _git_worktree_root(cand)
    if w and _safe_abspath(w) != acct:
        return ""
    return cand


def register_trusted_root(path: str, note: str = "") -> tuple:
    """显式可信根（迭代9-R1，--trusted-root 的库内接口）：同样过双向包含校验 + worktree 校验，日志留痕。"""
    cand = _safe_abspath(path)
    w = _git_worktree_root(cand)
    wt_ok = (not w) or _safe_abspath(w) == _account_hermes_tree()
    ok = os.path.isdir(cand) and not _root_intersects_repo(cand) and wt_ok
    if ok:
        _EXPLICIT_TRUSTED_ROOTS.append(cand)
        _LOG.warning("TRUSTED-ROOT-EXPLICIT %s note=%r", cand, note)
    else:
        _LOG.warning("TRUSTED-ROOT-REJECTED %s note=%r (inside repo tree / contains repo tree)",
                     cand, note)
    return cand, ok


def _trusted_runtime_roots() -> list:
    """可信运行时根（迭代9-R1/R4a-fix）：基准只认 passwd 锚定的 ~/.hermes；$HERMES_HOME 只作校验过的
    env_derived 根；根落在仓内（含 == 仓）→ 拒绝；仓落在根下 → 根保留（仓内路径由 _is_trusted_tmp 优先保护）。"""
    bases = [_account_hermes_tree()]
    envh = _validated_env_hermes_home()
    if envh:
        bases.append(envh)
    roots = []
    for b in bases:
        if _root_intersects_repo(b):
            continue
        for sub in _TRUSTED_RUNTIME_SUBDIRS:
            r = _safe_abspath(os.path.join(b, sub))
            if not _root_intersects_repo(r):
                roots.append(r)
    for r in list(_EXPLICIT_TRUSTED_ROOTS):
        if not _root_intersects_repo(r):
            roots.append(r)
    t = (os.environ.get("TMPDIR") or "").strip()
    if t:
        tp = _safe_abspath(t)
        # TMPDIR 只有在它落在可信 cache 根下才信；否则忽略（防 env 把 TMPDIR 指到仓内开口子）
        if any(_under(tp, r) for r in roots) and not _root_intersects_repo(tp):
            roots.append(tp)
    return roots


def _is_trusted_tmp(path: str) -> bool:
    # 迭代9-R4a-fix：仓内路径优先受保护 —— 即使仓本身在可信根下（如 clone 在 ~/.hermes/cache/scratch 里），
    # 仓树内路径也不得因可信根放行（root 只放行仓外路径）
    rp = _safe_abspath(path)
    if _under(rp, REPO_TREE) or _under(os.path.abspath(str(path)), REPO_TREE):
        return False
    roots = _trusted_runtime_roots()
    if not any(_under(path, r) for r in roots) and not any(_under(rp, r) for r in roots):
        return False
    # 迭代8-R3 修：可信根里「自己就是一个仓」的路径（例如把目标仓 clone 到 cache/scratch 下）仍算仓内 ——
    # 只有「嵌套在 Hermes 外围 .git 里」的缓存路径才算可信临时根（目标仓即使在 /tmp 也受保护的同义）。
    w = _git_worktree_root(path)
    return not (w and any(_under(w, r) for r in roots))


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


def _in_git_worktree(path: str) -> bool:
    """在任意 git worktree 内 → True。迭代8-R2b：弃用 `.gitignore`（代理属性）作安全边界。"""
    return bool(_git_worktree_root(path))


def in_repo_tree(path: str) -> bool:
    """路径落在本包仓树内，或在任意 git worktree 内 → True（raw / realpath 两向都算）。

    例外：静态可信运行时根（$HERMES_HOME/cache、/cron/output 与 cache 下 TMPDIR）不算仓内。
    迭代8-R2b：不再使用 `git check-ignore` / `.gitignore` —— 目标仓加 `*.md` 到 .gitignore
    不得把 `README.md` 变成「仓外」。
    """
    raw = os.path.abspath(os.path.expanduser(str(path)))
    real = _safe_abspath(raw) or raw
    for p in (raw, real):
        if _is_trusted_tmp(p):
            continue
        if _under(p, REPO_TREE) or _in_git_worktree(p):
            return True
    return False
