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

`HERMES_DG_REPO_ROOT` 可显式覆盖仓树根（夹具/环境矩阵用）；缺省按包位置（`packages/<pkg>/…`）
向上找 `.git` 或 `packages/destructive-gate` 目录，找不到时按包布局上溯 4 层兜底。
"""
import os


def _detect_repo_tree() -> str:
    env = (os.environ.get("HERMES_DG_REPO_ROOT") or "").strip()
    if env:
        return os.path.realpath(os.path.abspath(os.path.expanduser(env)))
    here = os.path.realpath(os.path.abspath(__file__))
    d = os.path.dirname(here)
    while True:
        if os.path.isdir(os.path.join(d, ".git")) or \
                os.path.isdir(os.path.join(d, "packages", "destructive-gate")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(here))))


def _under(path: str, root: str) -> bool:
    p = path.rstrip(os.sep) + os.sep
    r = root.rstrip(os.sep) + os.sep
    return p == r or p.startswith(r)


REPO_TREE = _detect_repo_tree()


def in_repo_tree(path: str) -> bool:
    """路径（原样或 realpath）落在仓树内 → True。符号链接两向都算：raw 在仓内、或 real 指向仓内。"""
    try:
        raw = os.path.abspath(os.path.expanduser(str(path)))
    except (TypeError, ValueError):
        return False
    try:
        real = os.path.realpath(raw)
    except OSError:
        real = raw
    return _under(raw, REPO_TREE) or _under(real, REPO_TREE)
