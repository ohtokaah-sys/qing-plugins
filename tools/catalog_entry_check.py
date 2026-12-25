#!/usr/bin/env python3
"""上游 catalog 条目 ↔ 插件包一致性断言（G1 的仓内轻量 schema 断言）。

为什么另写一份：上游 `scripts/validate_plugin_catalog.py` 在 hermes-agent 仓里，
CI 跑 qing-plugins 时不一定在场。这个脚本只做**可在本仓内自证**的结构断言，
完整校验仍以个人侧 pre_pr_gate.sh 调用的上游活体校验器为准（那份才是判据本体）。

断言（任一不满足 ⇒ rc=1）：
  A1 catalog 必有字段：name/repo/sha/description/maintainer/tier/category/version/capabilities
  A2 sha 必须是 40 位小写 hex
  A3 catalog.name == plugin.yaml 的 name
  A4 catalog.version == plugin.yaml 的 version
  A5 catalog.capabilities.provides_hooks == plugin.yaml 的 provides_hooks（v2 键；旧键 hooks 不再算数）
  A6 plugin.yaml 必须用 v2 键 provides_hooks（不再写旧键 hooks）
  A7 catalog.capabilities.requires_env ⊆ plugin.yaml capabilities.requires_env（若两边都有）

用法：python3 tools/catalog_entry_check.py <catalog.yaml> [--plugin-dir <dir>]
退出码：0 全过 / 1 断言失败 / 2 前置缺失（文件不存在/解析不了）
"""
import argparse
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("CATALOG-CHECK MISSING_DEP: PyYAML 未安装", file=sys.stderr)
    sys.exit(2)

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REQUIRED = ("name", "repo", "sha", "description", "maintainer", "tier", "category",
            "version", "capabilities")


def _load_yaml(p: Path):
    try:
        with open(p, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except Exception as e:  # noqa: BLE001
        print(f"CATALOG-CHECK PARSE_FAIL {p}: {e}", file=sys.stderr)
        return None


def check(catalog_path: Path, plugin_dir: Path | None) -> int:
    cat = _load_yaml(catalog_path)
    if not isinstance(cat, dict):
        print("CATALOG-CHECK FAIL catalog 不是 mapping")
        return 1
    fails = []
    for k in REQUIRED:
        if k not in cat or cat[k] in (None, ""):
            fails.append(f"A1 缺字段 {k}")
    if not SHA_RE.match(str(cat.get("sha", ""))):
        fails.append(f"A2 sha 不是 40 位小写 hex: {cat.get('sha')!r}")
    caps = cat.get("capabilities") or {}
    if not isinstance(caps, dict):
        fails.append("A1 capabilities 不是 mapping")
        caps = {}

    if plugin_dir is None:
        sub = str(cat.get("subdir") or "").strip("/")
        plugin_dir = plugin_dir or (Path(".").resolve() / sub if sub else None)
    man_path = None
    if plugin_dir:
        for cand in (plugin_dir / "plugin.yaml", plugin_dir / "hermes-plugin.yaml"):
            if cand.is_file():
                man_path = cand
                break
    if man_path is None:
        fails.append("A3 找不到 plugin.yaml（--plugin-dir 或 catalog.subdir 指错？）")
        print("\n".join("FAIL " + f for f in fails))
        return 1

    man = _load_yaml(man_path)
    if not isinstance(man, dict):
        fails.append(f"A3 plugin.yaml 解析失败: {man_path}")
        print("\n".join("FAIL " + f for f in fails))
        return 1

    if cat.get("name") != man.get("name"):
        fails.append(f"A3 name 不一致 catalog={cat.get('name')!r} plugin.yaml={man.get('name')!r}")
    if str(cat.get("version")) != str(man.get("version")):
        fails.append(f"A4 version 不一致 catalog={cat.get('version')!r} plugin.yaml={man.get('version')!r}")

    if "hooks" in man and "provides_hooks" not in man:
        fails.append("A6 plugin.yaml 仍用旧键 hooks（v2 清单要求 provides_hooks）")
    man_hooks = set(man.get("provides_hooks") or [])
    cat_hooks = set(caps.get("provides_hooks") or [])
    if man_hooks != cat_hooks:
        fails.append(f"A5 provides_hooks 不一致 catalog={sorted(cat_hooks)} plugin.yaml={sorted(man_hooks)}")

    man_env = set(((man.get("capabilities") or {}).get("requires_env")) or [])
    cat_env = set(caps.get("requires_env") or [])
    extra = cat_env - man_env
    if extra:
        fails.append(f"A7 catalog.requires_env 有插件未声明的项: {sorted(extra)}")

    if fails:
        for f in fails:
            print("FAIL " + f)
        print(f"CATALOG-CHECK fail={len(fails)}")
        return 1
    print("CATALOG-CHECK PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("catalog")
    ap.add_argument("--plugin-dir", default=None)
    a = ap.parse_args()
    cp = Path(a.catalog)
    if not cp.is_file():
        print(f"CATALOG-CHECK MISSING {cp}", file=sys.stderr)
        return 2
    pd = Path(a.plugin_dir) if a.plugin_dir else None
    if pd is not None and not pd.is_dir():
        print(f"CATALOG-CHECK MISSING plugin-dir {pd}", file=sys.stderr)
        return 2
    return check(cp, pd)


if __name__ == "__main__":
    sys.exit(main())
