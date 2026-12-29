"""按文件位置加载 packages/destructive-gate（目录名带连字符，不能当包名 import）。

为什么有这个模块：包目录名含 `-`，只能走 spec_from_file_location + submodule_search_locations。
这段手法原先散在 demo/demo.py 里，示例若要第二份就会漂移，所以抽到仓根一处。

两条消费路径：
  · load_gate_package —— hooks 全链（demo 用，会读宿主机 root 域判据表）
  · load_pattern_table —— 只要判据表（示例用，只读仓内文件）
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Final, Sequence

PACKAGE_DIRNAME: Final[str] = "destructive-gate"
DEFAULT_ALIAS: Final[str] = "qing_demo_gate"


def package_dir(repo_root: Path) -> Path:
    """仓内 destructive-gate 的位置（不做 profile/HOME 推导）。"""
    return Path(repo_root) / "packages" / PACKAGE_DIRNAME


@dataclass(frozen=True)
class GateHandle:
    """按路径加载后的门禁句柄：别名、包、两个常用子模块。"""

    name: str
    package: ModuleType
    guard_protocol: ModuleType
    patterns: ModuleType


def load_gate_package(repo_root: Path, alias: str = DEFAULT_ALIAS) -> GateHandle:
    """把门禁包按文件位置加载成别名包，返回句柄（不改包内任何判据）。"""
    pkg = package_dir(repo_root)
    init = pkg / "__init__.py"
    if not init.is_file():
        raise ImportError(f"缺 {pkg}（仓库根={repo_root}）：请在完整仓库里运行")
    spec = importlib.util.spec_from_file_location(
        alias, init, submodule_search_locations=[str(pkg)])
    if spec is None or spec.loader is None:
        raise ImportError(f"无法构造 {pkg} 的 import spec")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return GateHandle(alias, module,
                      importlib.import_module(alias + ".guard_protocol"),
                      importlib.import_module(alias + ".rules.patterns"))


def load_pattern_table(repo_root: Path) -> Sequence[dict[str, Any]]:
    """读仓内判据表镜像 patterns.json（与 patterns.yaml 逐条同源）。

    为什么不复用包内 _load_patterns()：它在 import 期优先读宿主机 root 域的
    /etc 判据表，并加载用户状态目录——与本示例「运行时只读仓库内文件」冲突。
    """
    path = package_dir(repo_root) / "patterns.json"
    if not path.is_file():
        raise FileNotFoundError(f"缺 {path}：请在完整仓库里运行（仓库根={repo_root}）")
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("patterns", []))
