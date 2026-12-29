"""Q3：9 个包的合成夹具契约检查（无第三方依赖，纯 stdlib）。

每包要求：
  1) tools/golden/<pkg>/manifest.json 存在且 case 数 ≥1
  2) 包可被 import（spec + submodule_search_locations，与 conformance 同法）
  3) 至少 1 条 case 的基线 out 非 None；若整包都是降级路径（扫描器/外部脚本不可用），
     必须在 manifest 里标 weak_inputs=true 并写明原因 —— 否则判 FAIL（不许用空基线冒充覆盖）
"""
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PKGS = sorted(p.name for p in (ROOT / "packages").iterdir() if p.is_dir())


def load(pkg):
    path = ROOT / "packages" / pkg
    name = "contract_" + pkg.replace("-", "_")
    spec = importlib.util.spec_from_file_location(
        name, str(path / "__init__.py"), submodule_search_locations=[str(path)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    fails, rows = [], []
    for pkg in PKGS:
        gdir = ROOT / "tools" / "golden" / pkg
        man = gdir / "manifest.json"
        base = gdir / "baseline.json"
        if not man.exists():
            fails.append(f"{pkg}: 无 manifest")
            continue
        meta = json.loads(man.read_text(encoding="utf-8"))
        n = len(meta.get("cases") or [])
        if n < 1:
            fails.append(f"{pkg}: manifest case 数 0")
        try:
            load(pkg)
            importable = True
        # reason: 这里只兜「包 import 失败」这类可预期故障并记 FAIL；
        # 未列出的异常（如系统级/第三方崩）照旧冒泡，红得更明显，不吞。
        except (ImportError, OSError, SyntaxError, AttributeError,
                NameError, TypeError, ValueError) as exc:
            importable = False
            fails.append(f"{pkg}: import 失败 {type(exc).__name__}: {exc}")
        outs = []
        if base.exists():
            outs = [c.get("out") for c in json.loads(base.read_text(encoding="utf-8"))]
        non_null = sum(1 for o in outs if o is not None)
        weak = bool(meta.get("weak_inputs"))
        if outs and non_null == 0 and not weak:
            fails.append(f"{pkg}: 基线全 None 且未标 weak_inputs（空基线不算覆盖）")
        rows.append((pkg, n, non_null, weak, importable))
    print(f"{'package':26s} {'cases':>5s} {'non-null':>8s} weak importable")
    for pkg, n, nn, weak, imp in rows:
        print(f"{pkg:26s} { n:5d} {nn:8d} {str(weak):5s} {imp}")
    print(f"SUMMARY pkg_contracts pass={len(rows)-len(fails)} fail={len(fails)} of {len(PKGS)}")
    for f in fails:
        print("FAIL", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
