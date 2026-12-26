#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""声明核对·当前树名称卫生（迭代7-R4）。

判据：`git ls-files` 列出的全部 tracked 文件里，不得出现内部别名 / 真实姓名（字面表见下）。
- 别名表以**码点转义**存放：本脚本自身不带字面，因此扫描结果不会被"扫描器自己"污染。
- 只管当前工作树（HEAD 树）；历史 commit message 的披露见 KNOWN_LIMITS.md（不改写历史）。
- 判据输入边界：trusted=本文件码点表；untrusted=工作树文件内容；derived=git ls-files 列表。
输出：命中逐条 `HIT <file>:<line>`；无命中 `OK name-hygiene tracked=<N> aliases=<M> hits=0`。
rc: 0=零命中；1=有命中；2=git 不可用（UNVERIFIED，不静默 0）。
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 码点转义（勿改回字面；本行也不写代号字面，否则扫描器会命中自己）
ALIASES = ["\u5c0fD", "\u5218\u52c7", "\u6e38\u5b9d\u624d", "\u5d14\u8fdc\u6d9b",
           "\u6768\u65db", "\u5e38\u9752", "\u4fdd\u548c", "\u957f\u9752",
           "\u0044\u0053\u0048"]


def main() -> int:
    r = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if r.returncode != 0:
        print("UNVERIFIED(git-unavailable)：git ls-files 失败，无法判定当前树")
        return 2
    files = [f for f in r.stdout.splitlines() if f]
    hits = []
    scanned = 0
    for f in files:
        p = os.path.join(ROOT, f)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                lines = fh.readlines()
        except (UnicodeDecodeError, OSError):
            continue  # 二进制/不可读文件不参与文本判定
        scanned += 1
        for i, line in enumerate(lines, 1):
            for a in ALIASES:
                if a in line:
                    hits.append((f, i))
                    break
    for f, i in hits:
        print("HIT %s:%d" % (f, i))
    if hits:
        print("FAIL name-hygiene hits=%d tracked=%d aliases=%d" % (len(hits), scanned, len(ALIASES)))
        return 1
    print("OK name-hygiene tracked=%d aliases=%d hits=0" % (scanned, len(ALIASES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
