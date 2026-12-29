"""合成冒烟测试（Q3）：stdlib-only，无网络、无真实数据、不读生产状态。

被测包：memory_summary_hook
跑法：python3 packages/memory_summary_hook/tests/test_smoke.py   或   make pkgtest
"""
import importlib.util
import os
import sys

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "smoke_memory_summary_hook"


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    m = _load()
    checks = []
    checks.append(("干净摘要无威胁", bool(not m._threat_scan("## 摘要\n- P1: 约束仍在"))))
    checks.append(("约束守卫保键", bool("P1" in (m._apply_constraint_guard("## 摘要\n- P1: 约束仍在") or ""))))
    for label, ok in checks:
        print(("PASS " if ok else "FAIL ") + label)
    bad = [l for l, ok in checks if not ok]
    print("SUMMARY pass=%d fail=%d" % (len(checks) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
