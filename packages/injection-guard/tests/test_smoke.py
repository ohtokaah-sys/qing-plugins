"""合成冒烟测试（Q3）：stdlib-only，无网络、无真实数据、不读生产状态。

被测包：injection-guard
跑法：python3 packages/injection-guard/tests/test_smoke.py   或   make pkgtest
断言取自 2026-12-13 探针实测值（探针脚本见台账记录），断言失败即行为变更。
"""
import importlib.util
import os
import sys

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "smoke_injection_guard"


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    m = _load()
    checks = []
    checks.append(("围栏剥离", bool(m._strip_fence("```\nhello\n```") == "hello")))
    checks.append(("空命中无摘要", bool(m._l1_findings_text({"hits": []}) == "")))
    for label, ok in checks:
        print(("PASS " if ok else "FAIL ") + label)
    bad = [l for l, ok in checks if not ok]
    print("SUMMARY pass=%d fail=%d" % (len(checks) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
