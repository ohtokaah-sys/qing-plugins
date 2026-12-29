#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单一可信根 accessor（迭代10 T2 / 不变量 I3）。

纪律（全仓唯一允许读 HERMES_HOME/HOME/passwd 的地方）：
  · 基准根 = passwd 查到的账号 home 下 `.hermes`；**不读 HERMES_HOME / HOME 当基准**。
  · 无 passwd / 无账号 home / 显式根非法 → rc=2（UNVERIFIED / 不可用），绝不回退
    HOME / expanduser("~")。
  · 显式可信根只经 policy / register（add_explicit_root）注入，过 realpath 规范化 +
    目录存在 + 非仓内（repo_root）校验；不合法整条拒绝（fail-closed）。
  · 其它模块一律用 `hermes_home()`（路径）或 `resolve()`（路径+trust+rc）。
"""
from __future__ import annotations

import json
import os
import pwd

# 不可用时的占位路径（保证调用方 os.path.join 不崩，同时指向不存在位置 → 操作必失败，
# 不回退到 HOME/env 的真实目录）。
UNVERIFIED_ROOT = "/nonexistent/hermes-trustroot-unverified"

_TRUSTED_EXPLICIT_ROOTS = []
_HARNESS_ACCOUNT_HOME = None


def set_account_home_for_tests(path: str) -> bool:
    """仅供 tests/golden/run_matrix.py 沙箱使用：把 passwd 锚定 home 指到沙箱（生产代码不调用）。

    不是 env 开关：只能被 Python 代码显式调用；返回 True=已设置（路径绝对且为现存目录）。
    """
    global _HARNESS_ACCOUNT_HOME
    if not isinstance(path, str) or not os.path.isabs(path):
        return False
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        return False
    _HARNESS_ACCOUNT_HOME = real
    return True


def _under(p: str, root: str) -> bool:
    p = p.rstrip(os.sep) + os.sep
    r = root.rstrip(os.sep) + os.sep
    return p == r or p.startswith(r)


def account_home():
    """passwd 锚定的账号 home；不可用返回 None（不回退 $HOME / expanduser）。

    沙箱（tests/golden）由代码显式调 set_account_home_for_tests 覆盖——不是 env 开关。
    """
    if _HARNESS_ACCOUNT_HOME:
        return _HARNESS_ACCOUNT_HOME
    home = ""
    try:
        pw = pwd.getpwuid(os.getuid())
        home = getattr(pw, "pw_dir", "") or ""
    except Exception:  # reason: 无 passwd（容器/异常环境）→ UNVERIFIED
        home = ""
    if not home or not os.path.isabs(home):
        return None
    return os.path.realpath(home)


def _git_worktree_root(path: str) -> str:
    """从 path 向上找第一个含 .git 的目录（普通仓/worktree 均可）；找不到 → ""。"""
    cur = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(cur, ".git")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            return ""
        cur = nxt


def _account_hermes_tree() -> str:
    home = account_home()
    if home is None:
        return ""
    return os.path.realpath(os.path.join(home, ".hermes"))


def validate_explicit_root(path, repo_root=None):
    """显式可信根校验 → (realpath|None, err)。绝对、realpath 干净、存在目录、不在仓内/非他仓 worktree。"""
    if not isinstance(path, str) or path.strip() == "":
        return None, "empty path"
    if not os.path.isabs(path):
        return None, "not absolute: %r" % path
    norm = os.path.normpath(path)
    real = os.path.realpath(path)
    if real != norm:
        return None, "not realpath-clean (symlink or ..): norm=%s real=%s" % (norm, real)
    if not os.path.isdir(real):
        return None, "not a directory: %r" % path
    if repo_root:
        rr = os.path.realpath(str(repo_root))
        if _under(real, rr):
            return None, "inside repo tree: %s in %s" % (real, rr)
    wt = _git_worktree_root(real)
    acct_tree = _account_hermes_tree()
    if wt and real != acct_tree and wt != acct_tree:
        return None, "inside a git worktree: %s (worktree=%s)" % (real, wt)
    return real, ""


def add_explicit_root(path, note="", repo_root=None):
    """register_trusted_root 的唯一实现：校验不过 → (None, False)，不静默扩权。"""
    real, err = validate_explicit_root(path, repo_root=repo_root)
    if err:
        return None, False
    if real not in _TRUSTED_EXPLICIT_ROOTS:
        _TRUSTED_EXPLICIT_ROOTS.append(real)
    return real, True


def explicit_roots(repo_root=None):
    """已注入的显式根 + `<root>/state/trusted_roots.json`（policy 风格，逐条校验）。"""
    out = list(_TRUSTED_EXPLICIT_ROOTS)
    path = os.path.join(hermes_home(), "state", "trusted_roots.json")
    data = None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:  # reason: 缺文件/坏 JSON = 没有显式根（不扩权）
        data = None
    if data is None:
        return out
    items = data.get("roots", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return out
    for it in items:
        p = it.get("path") if isinstance(it, dict) else it
        real, err = validate_explicit_root(p, repo_root=repo_root)
        if not err and real not in out:
            out.append(real)
    return out


def resolve(explicit=None, repo_root=None):
    """唯一可信根入口 → dict(path, trust, rc, error)。

    trust ∈ {"passwd", "policy-explicit", "unverified"}；rc: 0 可用 / 2 UNVERIFIED。
    """
    home = account_home()
    if home is None:
        return {"path": None, "trust": "unverified", "rc": 2,
                "error": "passwd account home unavailable"}
    if explicit:
        for item in explicit:
            p = item.get("path") if isinstance(item, dict) else item
            _real, err = validate_explicit_root(p, repo_root=repo_root)
            if err:
                return {"path": None, "trust": "unverified", "rc": 2,
                        "error": "explicit root invalid: %s" % err}
    acct = os.path.realpath(os.path.join(home, ".hermes"))
    # env_derived 根（profile 隔离）：$HERMES_HOME 只有通过 passwd 树内 + 非仓内 + 非他仓 worktree 校验才采用；
    # 不通过 → 回落 passwd 锚定根（绝不采信裸 env）。
    env_root = validated_env_hermes_home(repo_root=repo_root)
    if env_root and env_root != acct and os.path.isdir(env_root):
        return {"path": env_root, "trust": "env-derived-validated", "rc": 0, "error": ""}
    return {"path": acct, "trust": "passwd", "rc": 0, "error": ""}


def hermes_home() -> str:
    """可信 Hermes 根路径；不可用 → UNVERIFIED_ROOT（调用方操作必失败，不会落进 HOME）。"""
    r = resolve()
    if r["rc"] == 0 and r["path"]:
        return r["path"]
    return UNVERIFIED_ROOT


def status() -> int:
    return resolve()["rc"]


def validated_env_hermes_home(repo_root=None) -> str:
    """$HERMES_HOME 只作 env_derived 根：必须落在 passwd 锚定的 ~/.hermes 树内、不在被审仓内。"""
    raw = (os.environ.get("HERMES_HOME") or "").strip()
    if not raw:
        return ""
    cand = os.path.realpath(os.path.abspath(raw))
    home = account_home()
    if home is None:
        return ""
    acct = os.path.realpath(os.path.join(home, ".hermes"))
    if not os.path.isdir(cand) or not _under(cand, acct):
        return ""
    if repo_root:
        rr = os.path.realpath(str(repo_root))
        if _under(cand, rr):
            return ""
    wt = _git_worktree_root(cand)
    if wt and os.path.realpath(wt) != acct:
        return ""
    return cand
