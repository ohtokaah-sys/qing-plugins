"""合成冒烟测试（Q3）：stdlib-only，无网络、无真实数据、不读生产状态。

被测包：claim-verify-gate
跑法：python3 packages/claim-verify-gate/tests/test_smoke.py   或   make pkgtest
"""
import importlib.util
import os
import sys

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "smoke_claim_verify_gate"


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
    checks.append(("空文本不炸且不产断言", bool(m._scan("") in (None, []))))
    checks.append(("短文本不炸", bool(isinstance(m._scan("今天周二"), (list, type(None))))))
    for label, ok in checks:
        print(("PASS " if ok else "FAIL ") + label)
    bad = [l for l, ok in checks if not ok]
    print("SUMMARY pass=%d fail=%d" % (len(checks) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
