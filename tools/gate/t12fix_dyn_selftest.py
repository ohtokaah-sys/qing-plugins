#!/usr/bin/env python3
"""t12fix_dyn_selftest.py — T12-2 Batch1 C：no_third_party 动态 import 扫描夹具（P1-4）。

规则（selfcheck.py 内声明）：
- 静态可判 → stdlib/tools.* 放行；第三方命中
- 无法静态判定（变量/表达式/非字面量）→ fail-closed 命中 "<dynamic-import>"
- 唯一显式豁免：DYN_ALLOW_SITES 两个已知内部加载点（_check_exec.main / registry._pointer_ok）
- importlib.util.spec_from_file_location + exec_module 不属 import 调用，明确放行
- 限制：subprocess 字符串里的 import 不在 AST 扫描范围
"""
import os
import sys
import tempfile

from . import selfcheck as SC


def _mk(base, rel, code):
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(code)
    return p


def _scan(base):
    return [x.split(":", 2)[2] for x in SC.scan_third_party(base)]


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    t = tempfile.mkdtemp(prefix="t12fix-dyn-")

    def case(name, files, want_hit, rel=None):
        d = os.path.join(t, name)
        for r, c in files.items():
            _mk(d, r, c)
        mods = _scan(d)
        if want_hit:
            rec(name, len(mods) > 0, mods)
        else:
            rec(name, len(mods) == 0, mods)
        if rel is not None:
            rec(name + "_site", all(x[1] == rel for x in SC.scan_third_party(d)), SC.scan_third_party(d))

    case("static_import_yaml_hit", {"a.py": "import yaml\n"}, True)
    case("importlib_const_yaml_hit", {"a.py": "import importlib\nimportlib.import_module('yaml')\n"}, True)
    case("importlib_kw_name_hit", {"a.py": "import importlib\nimportlib.import_module(name='yaml')\n"}, True)
    case("dunder_import_hit", {"a.py": "__import__('yaml')\n"}, True)
    case("dunder_import_name_hit", {"a.py": "__import__(name='yaml')\n"}, True)
    case("importlib_alias_hit", {"a.py": "import importlib as il\nil.import_module('yaml')\n"}, True)
    case("from_importlib_alias_hit", {"a.py": "from importlib import import_module as im\nim('yaml')\n"}, True)
    case("builtins_dunder_hit", {"a.py": "import builtins\nbuiltins.__import__('yaml')\n"}, True)
    case("variable_target_failclosed_hit", {"a.py": "import importlib\ndef f(x):\n    return importlib.import_module(x)\n"}, True)
    case("expr_target_failclosed_hit", {"a.py": "import importlib\nimportlib.import_module('ya' + 'ml')\n"}, True)
    case("stdlib_const_ok", {"a.py": "import importlib\nimportlib.import_module('os')\n__import__('json')\n"}, False)
    case("internal_const_ok", {"a.py": "import importlib\nimportlib.import_module('tools.gate.run')\n"}, False)
    case("relative_import_ok", {"a.py": "from . import x\nimport os\n"}, False)
    case("spec_from_file_ok",
         {"a.py": "import importlib.util\nspec=importlib.util.spec_from_file_location('m','/x.py')\nm=importlib.util.module_from_spec(spec)\nspec.loader.exec_module(m)\n"}, False)
    case("allow_site_check_exec_main",
         {"_check_exec.py": "import importlib\ndef main(argv):\n    return importlib.import_module(argv[0])\n"}, False)
    case("allow_site_registry_pointer_ok",
         {"registry.py": "import importlib\ndef _pointer_ok(p):\n    mod, _, fn = p.partition(':')\n    return importlib.import_module(mod)\n"}, False)
    case("allow_site_not_other_func",
         {"_check_exec.py": "import importlib\ndef evil(x):\n    return importlib.import_module(x)\n"}, True)
    case("real_tools_gate_clean", {"x.py": "pass\n"}, False)
    rec("real_repo_tools_gate_clean", SC.scan_third_party(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools", "gate")) == [], SC.scan_third_party(
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "tools", "gate"))[:3])

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-40s %s %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T12FIX_DYN_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
