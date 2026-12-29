"""断言 compose 的挂载面与网络面：至多一条挂载、必须只读、不出网。

为什么自检而不是只写注释：注释不会红。这条断言在 --selftest-paths 里跑，
谁把挂载改成可写、加第二条挂载、或删掉 network_mode，都会当场 RC≠0。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

VOLUMES_KEY = "volumes:"
ITEM_RX = re.compile(r"^\s*-\s*[\"']?([^\"'\s]+)[\"']?\s*$")
NETWORK_LINE = "network_mode: none"
FORBIDDEN_IN_MOUNT = ("~", "$HOME", "/home/")   # 三种写法覆盖 HOME 与其下任何状态目录
MAX_MOUNTS = 1
READONLY_SUFFIX = ":ro"


@dataclass(frozen=True)
class ComposeReport:
    """挂载清单 + 网络声明 + 问题清单（空即通过）。"""

    volumes: tuple[str, ...]
    network_none: bool
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def _mount_entries(lines: list[str]) -> tuple[str, ...]:
    """只取 volumes: 之下连续的 `- …` 行；没有 volumes 段就是零挂载。"""
    entries: list[str] = []
    in_block = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(VOLUMES_KEY):
            in_block = True
            continue
        if not in_block or not stripped or stripped.startswith("#"):
            continue
        match = ITEM_RX.match(line)
        if not match:
            in_block = False
            continue
        entries.append(match.group(1))
    return tuple(entries)


def problems_for(volumes: tuple[str, ...], network_none: bool) -> tuple[str, ...]:
    """三条判据逐条查：条数上限、只读后缀、不得挂 HOME/状态目录。"""
    found: list[str] = []
    if len(volumes) > MAX_MOUNTS:
        found.append(f"挂载 {len(volumes)} 条 > 上限 {MAX_MOUNTS} 条")
    found.extend(f"{item} 未以 {READONLY_SUFFIX} 结尾" for item in volumes
                 if not item.endswith(READONLY_SUFFIX))
    found.extend(f"{item} 命中禁止挂载的宿主目录" for item in volumes
                 if any(token in item for token in FORBIDDEN_IN_MOUNT))
    if not network_none:
        found.append(f"缺 {NETWORK_LINE}：容器会出网")
    return tuple(found)


def inspect(path: Path) -> ComposeReport:
    """读 compose 文本做断言（读 yaml 太重，且这里只需要结构面）。"""
    if not path.is_file():
        return ComposeReport((), False, (f"缺 {path}：示例目录不完整",))
    text = path.read_text(encoding="utf-8")
    volumes = _mount_entries(text.splitlines())
    network_none = NETWORK_LINE in text
    return ComposeReport(volumes, network_none, problems_for(volumes, network_none))
