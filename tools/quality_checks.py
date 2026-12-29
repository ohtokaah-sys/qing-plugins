#!/usr/bin/env python3
"""代码规模/结构机械检查（零第三方依赖）——qing-plugins CODE_QUALITY 闸的原型。

用法：
    python3 quality_checks.py --root <repo> [--baseline tools/quality_baseline.json]
    python3 quality_checks.py --root <repo> --no-baseline        # 无视旧账，全部按新标准判
    python3 quality_checks.py --root <repo> --write-baseline out.json
    python3 quality_checks.py --self-test                        # 闸自检：好样本必须绿，坏样本必须红

退出码：0 = 无新增违规；1 = 有违规（CI 红）；2 = 用法错误。
"""
import argparse
import ast
import json
import os
import subprocess
import sys

MAX_FILE_LINES = 600
MAX_FUNC_LINES = 80
MAX_NESTING = 4
MAX_CCN = 15
MIN_PKG_MODULES = 3
WIDE = ("Exception", "BaseException", "bare")
THRESHOLD_KEYS = ("max_file_lines", "max_func_lines", "max_nesting", "max_ccn",
                  "min_pkg_modules")


def apply_thresholds(path):
    """阈值是数据不是代码：从 tools/quality_thresholds.json 读，缺省用本文件常量。

    ⛔ 改阈值必须同时改 thresholds 文件的 _history（含 adr 路径），由 threshold_audit.py 校验。
    """
    global MAX_FILE_LINES, MAX_FUNC_LINES, MAX_NESTING, MAX_CCN, MIN_PKG_MODULES
    if not path:
        return {}
    data = json.load(open(path, encoding="utf-8"))
    v = data.get("values", {})
    MAX_FILE_LINES = v.get("max_file_lines", MAX_FILE_LINES)
    MAX_FUNC_LINES = v.get("max_func_lines", MAX_FUNC_LINES)
    MAX_NESTING = v.get("max_nesting", MAX_NESTING)
    MAX_CCN = v.get("max_ccn", MAX_CCN)
    MIN_PKG_MODULES = v.get("min_pkg_modules", MIN_PKG_MODULES)
    return v


SCAN_SUBS = ("packages", "tools/gate")  # 质量闸扫描范围（2026-12-27 T4b3e：gate 控制面纳入）


def _py_files(root, sub=None):
    subs = (sub,) if sub else SCAN_SUBS
    for s in subs:
        base = os.path.join(root, s)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = [d for d in dns if d != "__pycache__"]
            for fn in sorted(fns):
                if fn.endswith(".py"):
                    yield os.path.join(dp, fn)


def _ccn(node):
    n = 1
    for x in ast.walk(node):
        if isinstance(x, (ast.If, ast.For, ast.AsyncFor, ast.While,
                          ast.ExceptHandler, ast.IfExp, ast.Assert)):
            n += 1
        elif isinstance(x, ast.BoolOp):
            n += len(x.values) - 1
        elif isinstance(x, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            n += sum(1 for g in x.generators for _ in g.ifs)
    return n


def _depth(node, cur=0):
    """函数体内控制流块的最大嵌套深度。"""
    blocks = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
              ast.Try, ast.Match)
    best = cur
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue  # 内部函数单独计
        nxt = cur + 1 if isinstance(child, blocks) else cur
        best = max(best, _depth(child, nxt))
    return best


def _wide_reason(src_lines, handler):
    """宽 except 必须带 `# reason:` （本行或上一行）。"""
    i = handler.lineno - 1
    ctx = src_lines[i] + " " + (src_lines[i + 1] if i + 1 < len(src_lines) else "")
    return "reason:" in ctx or "hygiene:ignore" in ctx


def _module_checks(path, root, out):
    """C01 文件行数 + C05 顶层包模块数（只约束插件顶层包，不管内部子包）。"""
    if out["file_lines"] > MAX_FILE_LINES:
        out["violations"].append(f"file_lines={out['file_lines']}>{MAX_FILE_LINES}")
    mods = len([f for f in os.listdir(os.path.dirname(path))
                if f.endswith(".py") and f != "__init__.py"
                and os.path.isfile(os.path.join(os.path.dirname(path), f))])
    _is_top_pkg = (os.path.basename(path) == "__init__.py"
                   and os.path.dirname(os.path.dirname(path)) == os.path.join(root, "packages"))
    if _is_top_pkg and mods < MIN_PKG_MODULES:  # C05：只约束插件顶层包，不管内部子包
        out["violations"].append(f"pkg_modules={mods}<{MIN_PKG_MODULES}")


def _func_violations(n, out):
    """C02/C03/C04：单函数行数/嵌套/CCN。"""
    size = (n.end_lineno or n.lineno) - n.lineno + 1
    if size > MAX_FUNC_LINES:
        out["violations"].append(f"func_lines={size}>{MAX_FUNC_LINES} @{n.lineno} {n.name}")
    d = _depth(n)
    if d > MAX_NESTING:
        out["violations"].append(f"nesting={d}>{MAX_NESTING} @{n.lineno} {n.name}")
    c = _ccn(n)
    if c > MAX_CCN:
        out["violations"].append(f"ccn={c}>{MAX_CCN} @{n.lineno} {n.name}")


def _except_violation(n, lines, out):
    """C06：裸 except / 无 reason 的宽 except。"""
    t = n.type
    name = "bare" if t is None else (t.id if isinstance(t, ast.Name) else "other")
    if name not in WIDE:
        return
    out["wide_except"] += 1
    if name == "bare":
        out["violations"].append(f"bare_except @{n.lineno}")
    elif not _wide_reason(lines, n):
        out["violations"].append(f"wide_except_no_reason @{n.lineno}")


def _call_violation(n, out):
    """C11：sys.path.insert。"""
    if (n.func.attr == "insert" and isinstance(n.func.value, ast.Attribute)
            and n.func.value.attr == "path"):
        out["violations"].append(f"sys_path_insert @{n.lineno}")


def _node_violations(n, lines, out):
    """单个 AST 节点上的 C02/C03/C04/C06/C11 检查。"""
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
        _func_violations(n, out)
    elif isinstance(n, ast.ExceptHandler):
        _except_violation(n, lines, out)
    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
        _call_violation(n, out)


def _todo_checks(lines, out):
    for ln, text in enumerate(lines, 1):
        st = text.strip()
        if (st.startswith("# TODO") or st.startswith("# FIXME")) and "DEBT-" not in st:
            out["violations"].append(f"todo_without_id @{ln}")


def measure(path, root):
    src = open(path, encoding="utf-8").read()
    lines = src.splitlines()
    rel = os.path.relpath(path, root)
    out = {"path": rel, "file_lines": len(lines), "violations": [], "wide_except": 0}
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        out["violations"].append(f"syntax: {e}")
        return out
    _module_checks(path, root, out)
    for n in ast.walk(tree):
        _node_violations(n, lines, out)
    _todo_checks(lines, out)
    out["score"] = {
        "file_lines": out["file_lines"],
        "func_max": max([(n.end_lineno or n.lineno) - n.lineno + 1 for n in ast.walk(tree)
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] or [0]),
        "wide_except": out["wide_except"],
    }
    return out


def check_pkg_shape(root):
    bad = []
    base = os.path.join(root, "packages")
    if not os.path.isdir(base):
        return bad
    for pkg in sorted(os.listdir(base)):
        d = os.path.join(base, pkg)
        if not os.path.isdir(d):
            continue
        for f in ("plugin.yaml", "__init__.py", "README.md"):
            if not os.path.isfile(os.path.join(d, f)):
                bad.append(f"{pkg}/{f}")
    return bad


def check_fixtures(root, baseline):
    """每包要么有能跑绿的 tests/*.py，要么在旧账里登记（debt 字段）。"""
    base = os.path.join(root, "packages")
    missing, unlisted = [], []
    if not os.path.isdir(base):
        return missing, unlisted
    for pkg in sorted(os.listdir(base)):
        d = os.path.join(base, pkg)
        if not os.path.isdir(d):
            continue
        tests = [f for f in os.listdir(os.path.join(d, "tests"))
                 if f.endswith(".py")] if os.path.isdir(os.path.join(d, "tests")) else []
        if tests:
            continue
        missing.append(pkg)
        if pkg not in baseline.get("fixtures_exempt", {}):
            unlisted.append(pkg)
    return missing, unlisted


def load_baseline(path):
    if not path or not os.path.isfile(path):
        return {}
    data = json.load(open(path, encoding="utf-8"))
    data.setdefault("files", {})
    data.setdefault("fixtures_exempt", {})
    return data


def _compare_file(r, known, red, improved, ratchet_ok, warn=None, debt_ok=False):
    """单文件：无旧账条目→全红；有→只判「比旧账更差」，变好记 INFO，窄修豁免记 WARN。

    KL-12 窄修（负责人 2026-12-24 22:52 授权）：func_max 下降 且 wide_except 不上升 且
    全仓 debt_totals 不上升 ⇒ file_lines 上升不算 WORSE（记 WARN），其余情况原样红。
    """
    warn = warn if warn is not None else []
    base = known.get(r["path"])
    if not base:
        red.extend(f"{r['path']}: {v}" for v in r["violations"])
        return
    worse = []
    func_down = "func_max" in base and r["score"]["func_max"] < base["func_max"]
    wide_except_up = r["score"]["wide_except"] > base.get("wide_except", 0)
    file_lines_up_lenient = func_down and not wide_except_up and debt_ok
    if "file_lines" in base and r["score"]["file_lines"] > base["file_lines"]:
        msg = f"file_lines={r['score']['file_lines']}>{base.get('file_lines')}"
        if file_lines_up_lenient:
            warn.append(f"{r['path']}: {msg} 但 func_max={r['score']['func_max']}<{base['func_max']}"
                        f" 且 wide_except 未升、debt_totals 未升 → 允许（KL-12 窄修）")
        else:
            worse.append(msg)
    if "func_max" in base and r["score"]["func_max"] > base["func_max"]:
        worse.append(f"func_max={r['score']['func_max']}>{base.get('func_max')}")
    if wide_except_up:
        worse.append(f"wide_except={r['score']['wide_except']}>{base.get('wide_except')}")
    red.extend(f"{r['path']}: WORSE {w}" for w in worse)
    if (("file_lines" in base and r["score"]["file_lines"] < base["file_lines"])
            or func_down
            or r["score"]["wide_except"] < base.get("wide_except", 0)):
        improved.append(f"{r['path']}: now {r['score']} vs baseline {base}")
    ratchet_ok.append(r["path"])


def run(root, baseline_path, honor_baseline=True):
    bl = load_baseline(baseline_path) if honor_baseline else {}
    known = bl.get("files", {})
    results = [measure(p, root) for p in _py_files(root)]
    red, ratchet_ok, improved, warn = [], [], [], []
    debt_now = sum(len(r["violations"]) for r in results if r["path"] in known)
    debt_prev = (bl.get("debt_totals") or {}).get("violations")
    debt_ok = debt_prev is not None and debt_now <= debt_prev
    for r in results:
        if not r["violations"]:
            continue
        _compare_file(r, known, red, improved, ratchet_ok, warn=warn, debt_ok=debt_ok)
    shape = check_pkg_shape(root)
    missing, unlisted = check_fixtures(root, bl)
    debt = {k: v for k, v in known.items() if k in [r["path"] for r in results]}
    if debt_prev is not None and debt_now > debt_prev:
        red.append(f"debt-increased: {debt_now} > {debt_prev}（全仓债总量只降不升）")
    return {"red": red, "shape": shape, "fixtures_missing": missing, "warn": warn,
            "fixtures_unlisted": unlisted, "grandfathered": debt,
            "improved": improved, "measured": results,
            "debt_now": debt_now, "debt_prev": debt_prev}


def _git_json(root, sha, path):
    """T4d-fix4c P1-3：读 base sha 下的 json blob（不可得 → None）。"""
    if not sha or not path:
        return None
    r = subprocess.run(["git", "-C", root, "show", "%s:%s" % (sha, path)], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except Exception:  # noqa: BLE001  # reason: 坏 json 视作不可得（不阻断，由其它检查兜底）
        return None


def _th_loosen_red(bv, cv):
    red = []
    for k in ("max_file_lines", "max_func_lines", "max_nesting", "max_ccn"):
        if k in bv and cv.get(k, 0) > bv[k]:
            red.append("threshold-loosened: %s %s>%s" % (k, cv.get(k), bv[k]))
    if "min_pkg_modules" in bv and cv.get("min_pkg_modules", 1) < bv["min_pkg_modules"]:
        red.append("threshold-loosened: min_pkg_modules %s<%s" % (cv.get("min_pkg_modules"), bv["min_pkg_modules"]))
    return red


def _bl_raise_red(bbl, cbl):
    red = []
    bf, cf = bbl.get("files") or {}, cbl.get("files") or {}
    for k, v in bf.items():
        nv = cf.get(k)
        if not isinstance(nv, dict):
            continue
        for f in ("file_lines", "func_max", "wide_except"):
            if f in v and nv.get(f, 0) > v[f]:
                red.append("baseline-raised: %s %s %s>%s" % (k, f, nv.get(f), v[f]))
    red.extend("baseline-entry-added: %s" % k for k in cf if k not in bf)
    bt = (bbl.get("debt_totals") or {}).get("violations")
    ct = (cbl.get("debt_totals") or {}).get("violations")
    if bt is not None and ct is not None and ct > bt:
        red.append("baseline-debt-raised: %s>%s" % (ct, bt))
    return red


def base_gate_red(root, base_sha, local_dev=False):
    """T4d-fix5 P1-2：--base 必须可解析、!=HEAD、且属允许锚（event 锚或 --local-dev HEAD~1）→ 否则红。"""
    sys.path.insert(0, os.path.abspath(root))
    try:
        from tools.gate import context as _ctx
        ok, why = _ctx.base_allowed(os.path.abspath(root), base_sha, local_dev=local_dev)
    except Exception as e:  # noqa: BLE001  # reason: 导入失败 → fail-closed 红
        return ["base-check-error: %r" % (e,)]
    return [] if ok else [why]


def base_monotonic_red(root, base_sha, baseline_path, thresholds_path):
    """候选 baseline/thresholds 相对 base 只许降不许放宽（base blob 为基准；缺失 → 红）。"""
    red = []

    def _rel(p):
        return os.path.relpath(os.path.abspath(p), root).replace(os.sep, "/") if p else None

    bth = _git_json(root, base_sha, _rel(thresholds_path))
    tp = os.path.join(root, _rel(thresholds_path)) if thresholds_path else None
    if bth is None and thresholds_path:
        red.append("base-evidence-missing: thresholds %s" % (_rel(thresholds_path),))
    if bth and tp and os.path.isfile(tp):
        red.extend(_th_loosen_red(bth.get("values") or {}, json.load(open(tp, encoding="utf-8")).get("values") or {}))
    bbl = _git_json(root, base_sha, _rel(baseline_path))
    bp = os.path.join(root, _rel(baseline_path)) if baseline_path else None
    if bbl is None and baseline_path:
        red.append("base-evidence-missing: baseline %s" % (_rel(baseline_path),))
    if bbl and bp and os.path.isfile(bp):
        red.extend(_bl_raise_red(bbl, json.load(open(bp, encoding="utf-8"))))
    return red


def _write_baseline_file(args, root, res):
    files = {}
    for r in res["measured"]:
        if r["violations"]:
            files[r["path"]] = {**r["score"], "debt": args.debt_id}
    missing, _ = check_fixtures(root, {})
    data = {"_note": "旧代码豁免账本：只许降不许升；新增文件不得入账",
            "files": files,
            "fixtures_exempt": {m: args.debt_id for m in missing}}
    # 2026-12-13 修：原实现只写 files/fixtures_exempt，把 debt_totals 丢掉 ⇒ 之后的 --assert-debt
    # 拿不到基线总量，判定「无法证明总量未升」直接硬红（本轮 CI 踩了两次）。
    total = 0
    for r in res["measured"]:
        v = r.get("violations") or []
        total += len(v) if isinstance(v, (list, tuple)) else int(v)
    data["debt_totals"] = {"violations": total}
    json.dump(data, open(args.write_baseline, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2, sort_keys=True)
    print(f"baseline written: {args.write_baseline} files={len(files)} "
          f"fixtures_exempt={len(missing)}")


def _print_report(res):
    for r in res["measured"]:
        if r["violations"] and r["path"] in res["grandfathered"]:
            print(f"WARN(grandfathered) {r['path']} | {len(r['violations'])} 处 "
                  f"{r['score']}")
    for line in res["red"]:
        print(f"FAIL {line}")
    for x in res["shape"]:
        print(f"FAIL pkg_shape missing {x}")
    for x in res["fixtures_missing"]:
        print(f"WARN(fixtures) {x} 无 tests/*.py")
    for x in res["fixtures_unlisted"]:
        print(f"FAIL fixtures_unlisted {x}")
    for x in res["improved"]:
        print(f"INFO debt-reduced {x}")
    for x in res.get("warn", []):
        print(f"WARN(lenient) {x}")


def _summary_rc(res):
    print(f"DEBT now={res.get('debt_now')} baseline={res.get('debt_prev')}")
    hard = len(res["red"]) + len(res["shape"]) + len(res["fixtures_unlisted"])
    print(f"SUMMARY files={len(res['measured'])} grandfathered={len(res['grandfathered'])} "
          f"hard_fail={hard}")
    return 1 if hard else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="qing-plugins code quality gate")
    ap.add_argument("--root", default=".")
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--no-baseline", action="store_true")
    ap.add_argument("--write-baseline", default=None)
    ap.add_argument("--debt-id", default="P1-REFACTOR")
    ap.add_argument("--assert-debt", action="store_true",
                    help="要求 baseline 里记录了 debt_totals，且全仓债总量不得上升")
    ap.add_argument("--thresholds", default=None)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--base", default=None, help="T4d-fix4c P1-3：base sha（候选 baseline/thresholds 相对 base 只许降）")
    ap.add_argument("--local-dev", action="store_true", help="T4d-fix5 P1-2：允许 --base HEAD~1（self-asserted）")
    args = ap.parse_args(argv)

    eff = apply_thresholds(args.thresholds)
    if eff and not args.quiet:
        print(f"THRESHOLDS {eff}")

    root = os.path.abspath(args.root)
    res = run(root, args.baseline, honor_baseline=not args.no_baseline)

    if args.write_baseline:
        _write_baseline_file(args, root, res)
        return 0

    base = args.base
    if base:
        res["red"].extend(base_gate_red(root, base, args.local_dev))
        if not res["red"] or not any(x.startswith("base-") for x in res["red"]):
            res["red"].extend(base_monotonic_red(root, base, args.baseline, args.thresholds))
    if args.assert_debt and res.get("debt_prev") is None:
        res["red"].append("debt-increased: baseline 缺 debt_totals，无法证明总量未升")
    if not args.quiet:
        _print_report(res)
    return _summary_rc(res)


if __name__ == "__main__":
    sys.exit(main())
