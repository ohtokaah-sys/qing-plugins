"""迭代17-B6（eval9 P2-a）：trustroot_gate 默认扫描根从 policy 的 scan_roots 派生 / --root 显式指定。

用法：python3 tests/ci/test_trustroot_scan_roots.py
"""
import importlib.util
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_spec = importlib.util.spec_from_file_location(
    "trustroot_gate_r17b6", os.path.join(ROOT, "tools", "trustroot_gate.py"))
trg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trg)


def t_default_derived_from_policy():
    roots = trg.default_roots(ROOT)
    assert roots == [os.path.join(ROOT, "packages", "destructive-gate"),
                     os.path.join(ROOT, "tools")], roots
    return "repo policy scan_roots → %r" % (roots,)


def t_third_party_policy_override():
    td = tempfile.mkdtemp(prefix="trg-roots-")
    p = os.path.join(td, "p.yaml")
    with open(p, "w", encoding="utf-8") as f:
        f.write("version: 1\nscan_roots: [src, lib]\n")
    roots = trg.default_roots(os.path.join(td, "repo"), p)
    assert roots == [os.path.join(td, "repo", "src"), os.path.join(td, "repo", "lib")], roots
    # 合法 scan_roots 不被 schema 判错
    assert trg._policy_scan_roots(p) == ["src", "lib"]
    return "第三方 policy scan_roots 生效：%r" % (roots,)


def t_invalid_scan_roots_fail_closed():
    td = tempfile.mkdtemp(prefix="trg-roots-")
    for bad in ("scan_roots: [/etc]\n", "scan_roots: ['../x']\n", "scan_roots: []\n"):
        p = os.path.join(td, "bad.yaml")
        with open(p, "w", encoding="utf-8") as f:
            f.write("version: 1\n" + bad)
        assert trg._policy_scan_roots(p) is None, bad
    # --root 显式参数优先于 policy 派生（main 的 args.root or default_roots(...)）
    return "非法 scan_roots 返回 None（回落 legacy 默认；load_policy 另报 errs rc2）"


passed, failed = [], []
for name, fn in list(globals().items()):
    if name.startswith("t_") and callable(fn):
        try:
            print("PASS", name, "-", fn())
            passed.append(name)
        except Exception as e:  # noqa
            print("FAIL", name, "-", repr(e))
            failed.append(name)
print("SUMMARY pass=%d fail=%d total=%d" % (len(passed), len(failed), len(passed) + len(failed)))
sys.exit(1 if failed else 0)
