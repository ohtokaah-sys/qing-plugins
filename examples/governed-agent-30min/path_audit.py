"""运行期读取审计：记录每次 open，并判定是否全部落在仓库或解释器安装内。

为什么用 audit hook 而不是包一层 open：包 open 会漏掉 io.open / Path.read_text，
audit hook 是解释器级的——看不到就说明真的没读。
"""
from __future__ import annotations

import os
import sys
import sysconfig
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

REPO = "repo"
INTERPRETER = "interpreter"
OUTSIDE = "outside"


@dataclass(frozen=True)
class ReadReport:
    """读取路径分类结果：三类各自有序去重，expected_missing 是「该读却没读到」。

    迭代6-Q S2：`records` = 审计 hook 实际记到的 open 次数（去重前）。**0 条记录 ⇒ ok=False**
    ——旧实现空记录时 missing=[]（`is_file()` 全为真就算过），PATHS 会假绿。
    expected_missing 也改判「期望路径 ⊆ 实际观测到的读取」，不再只看文件存在。
    """

    repo: tuple[str, ...]
    interpreter: tuple[str, ...]
    outside: tuple[str, ...]
    expected_missing: tuple[str, ...]
    records: int = 0

    @property
    def ok(self) -> bool:
        return self.records > 0 and not self.outside and not self.expected_missing


class ReadAudit:
    """audit hook 装不上就抛——宁可失败也不假装审计过。"""

    def __init__(self) -> None:
        self.paths: list[str] = []
        self.active = False
        sys.addaudithook(self._on_open)

    def __enter__(self) -> "ReadAudit":
        self.active = True
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.active = False

    def _on_open(self, event: str, args: tuple[object, ...]) -> None:
        if not self.active or event != "open" or not args:
            return
        value = args[0]
        if isinstance(value, (str, bytes, os.PathLike)):
            self.paths.append(os.fsdecode(value))


def interpreter_roots() -> tuple[str, ...]:
    """解释器自身的安装根：标准库/站点包都算「运行环境」，不算外部数据依赖。"""
    roots = {sys.prefix, sys.base_prefix}
    for key in ("stdlib", "platstdlib", "purelib", "platlib"):
        value = sysconfig.get_paths().get(key)
        if value:
            roots.add(value)
    return tuple(sorted({os.path.realpath(root) for root in roots if root}))


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root + os.sep)


def _absolute(raw: str) -> str:
    return os.path.realpath(raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw))


def classify(paths: Sequence[str], repo_root: Path,
             expected: Sequence[Path]) -> ReadReport:
    """把记录的路径分到 repo / interpreter / outside，并检查期望路径是否都真被读到。

    VACUITY 下限（迭代6-Q S2）：期望路径集合必须 ⊆ 实际观测到的读取集合（按 realpath 比），
    且 `records>0`；旧实现只查 `Path(path).is_file()` —— 文件在盘上但根本没读也算过。
    """
    repo = os.path.realpath(str(repo_root))
    roots = interpreter_roots()
    buckets: dict[str, list[str]] = {REPO: [], INTERPRETER: [], OUTSIDE: []}
    seen: set[str] = set()
    for raw in paths:
        path = _absolute(raw)
        if path in seen:
            continue
        seen.add(path)
        buckets[_bucket(path, repo, roots)].append(path)
    observed = set(seen) | {_absolute(raw) for raw in paths}
    missing = tuple(sorted(str(path) for path in expected
                           if os.path.realpath(str(path)) not in observed))
    return ReadReport(tuple(sorted(buckets[REPO])), tuple(sorted(buckets[INTERPRETER])),
                      tuple(sorted(buckets[OUTSIDE])), missing, len(paths))


def _bucket(path: str, repo: str, roots: Sequence[str]) -> str:
    if _inside(path, repo):
        return REPO
    return INTERPRETER if any(_inside(path, root) for root in roots) else OUTSIDE
