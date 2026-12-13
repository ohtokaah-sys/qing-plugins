#!/usr/bin/env python3
"""golden 矩阵跑批器（只读夹具，仓库外运行）。

用法：
  python3 run_matrix.py destructive-gate --record
  python3 run_matrix.py destructive-gate

每条 case 只调一个模块级函数（名字重构前后不变，靠 __init__.py re-export）；
记录 action + 归一化后的完整对象，逐条 diff。归一化只做四类：临时目录、时间戳、
确认码、本机私有主机标识（基线是公开仓夹具，不能把真实主机名/IP 固化进去）。
"""
import importlib.util
import json
import os
import re
import sys
import tempfile
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

S2D_STUB = '''#!/usr/bin/env python3
"""golden 夹具 s2d_gate.py 桩：只回答 is-ephemeral / is-valid-backup。"""
import sys
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
paths = sys.argv[2:]
EXEMPT = ("/tmp/golden-exempt/", "/home/user/.hermes/state/guard_failures/")
if cmd == "is-ephemeral":
    sys.exit(0 if paths and paths[0].startswith(EXEMPT) else 1)
if cmd == "is-ephemeral-many":
    for p in paths:
        print("1" if p.startswith(EXEMPT) else "0")
    sys.exit(0)
sys.exit(1)
'''


def _load_loader():
    spec = importlib.util.spec_from_file_location("golden_loader", os.path.join(HERE, "loader.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["golden_loader"] = mod
    spec.loader.exec_module(mod)
    return mod


def prepare_sandbox():
    # 固定父目录：不随 TMPDIR 漂移（曾经漂到 /tmp 触发“临时目录产出重定向”，导致同一用例两环境判定不同）
    _cache = os.path.expanduser("~/.hermes/cache")
    try:
        # 干净 runner 上 ~/.hermes/cache 不存在，原实现直接 FileNotFoundError ⇒ 7/7 golden 全红（2026-12-13 CI 实测）
        os.makedirs(_cache, exist_ok=True)
        tmp = tempfile.mkdtemp(prefix="golden-", dir=_cache)
    except OSError:
        tmp = tempfile.mkdtemp(prefix="golden-")
    home = os.path.join(tmp, "hermes_home")
    os.makedirs(os.path.join(home, "state"), exist_ok=True)
    os.makedirs(os.path.join(home, "scripts"), exist_ok=True)
    with open(os.path.join(home, "scripts", "s2d_gate.py"), "w", encoding="utf-8") as f:
        f.write(S2D_STUB)
    os.environ["HERMES_HOME"] = home
    os.environ["HERMES_RISK_OVERRIDE_LOG"] = os.path.join(tmp, "risk_overrides.log")
    for rel in ("docs/existing.md", "docs/second.md"):
        p = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write("fixture\n")
    return tmp


def _private_host_tokens():
    """本机私有主机标识（~/.hermes/l0_hosts.yaml 的取值）→ 基线里归一化为 <HOST>。

    基线进公开仓，真主机名/IP 不得落盘（2026-12-13 隐私清洗）。干净 runner 上
    没有该配置 ⇒ 空表、逐字比对（更严，不放水）。
    """
    path = os.path.expanduser("~/.hermes/l0_hosts.yaml")
    data = {}
    try:
        import yaml
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (OSError, ImportError, ValueError):
        data = {}
    vals = []
    for v in (data.values() if isinstance(data, dict) else []):
        if isinstance(v, (str, int)):
            vals.append(str(v))
        elif isinstance(v, list):
            vals.extend(str(x) for x in v if isinstance(x, (str, int)))
    skip = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
    # 长值优先：短主机名先替换会让长 IP 失去匹配
    return sorted({v for v in vals if len(v) >= 4 and v not in skip}, key=len, reverse=True)


def normalize(text, tmp):
    text = text.replace(tmp, "<TMP>")
    for tok in _private_host_tokens():
        text = text.replace(tok, "<HOST>")
    text = re.sub(r"/home/[^/\"]+", "<HOME>", text)
    text = re.sub(r"@confirm:[0-9A-Fa-f]{6}", "@confirm:<CODE>", text)
    text = re.sub(r"\b[0-9A-Fa-f]{6}\b", "<CODE>", text)
    text = re.sub(r"\d{8}_\d{4}", "<TS>", text)
    return text


def load_cases(package, tmp):
    subs = {
        "{FLAG}": "/home/user/.hermes/state/restart-flag",
        "{ST}": "/home/user/.hermes/state/",
        "{TMP}": tmp,
        "{NAS}": "/mnt/" + "nas",
        "{APIKEY}": "s" + "k-" + hashlib.sha256(b"golden-fixture").hexdigest()[:32],
    }
    gd = os.path.join(REPO, "tools", "golden", package)
    with open(os.path.join(gd, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    cases = []
    for entry in manifest["cases"]:
        with open(os.path.join(REPO, entry["file"]), encoding="utf-8") as f:
            raw = f.read()
        for k, v in subs.items():
            raw = raw.replace(k, v)
        cases.append(json.loads(raw))
    return cases, os.path.join(gd, "baseline.json")


def apply_sets(mods, sets):
    saved = []
    for key, value in (sets or {}).items():
        hit = 0
        for m in mods:
            if hasattr(m, key):
                saved.append((m, key, getattr(m, key)))
                setattr(m, key, value)
                hit += 1
        if not hit:
            raise RuntimeError("set 目标不存在: " + key)
    return saved


def _run_cases(mod, mods, cases):
    """逐条跑 fixture → results。异常只兜业务异常（见下方 reason 注释），系统级异常照旧炸。"""
    results = []
    for case in cases:
        fn = getattr(mod, case["fn"], None)
        if fn is None:
            results.append({"id": case["id"], "error": "missing fn " + case["fn"]})
            continue
        saved = apply_sets(mods, case.get("set"))
        try:
            out = fn(*case.get("args", []))
        # reason: golden 夹具要把插件崩溃当「数据」记进基线（baseline 里确有 __exception__ 用例），
        # 但只兜业务异常；SystemExit/KeyboardInterrupt 这类系统级异常照旧直接炸。
        except (AttributeError, TypeError, ValueError, KeyError, IndexError, LookupError,
                ArithmeticError, AssertionError, RuntimeError, OSError, ImportError) as exc:
            out = {"__exception__": type(exc).__name__ + ": " + str(exc)}
        finally:
            for m, key, value in saved:
                setattr(m, key, value)
        results.append({"id": case["id"], "fn": case["fn"],
                        "out": json.loads(json.dumps(out, ensure_ascii=False, default=str))})
    return results


def _record(text, results, baseline_path):
    with open(baseline_path, "w", encoding="utf-8") as f:
        f.write(text)
    print("recorded %d cases -> %s" % (len(results), baseline_path))
    return 0


def _diff(results, baseline):
    """逐条比对 + 打印。返回 0/1（与拆分前完全同一文案与判定）。"""
    base_map = {r["id"]: r for r in baseline}
    diffs = []
    for r in results:
        b = base_map.get(r["id"])
        if b != r:
            diffs.append((r["id"], json.dumps(b, ensure_ascii=False)[:500] if b else "<无基线>",
                          json.dumps(r, ensure_ascii=False)[:500]))
    for e in sorted(set(base_map) - {r["id"] for r in results}):
        diffs.append((e, "基线有、本轮没有", ""))
    if not diffs:
        print("OK %d cases, 0 diff" % len(results))
        return 0
    print("DIFF %d/%d" % (len(diffs), len(results)))
    for d in diffs:
        print(" -", d[0])
        print("   base:", d[1])
        print("   now :", d[2])
    return 1


def main():
    if len(sys.argv) < 2:
        print("usage: run_matrix.py <package> [--record]")
        return 2
    package = sys.argv[1]
    record = "--record" in sys.argv
    tmp = prepare_sandbox()
    loader = _load_loader()

    module_name = "golden_" + package.replace("-", "_")
    mod = loader.load_plugin(os.path.join(REPO, "packages", package), module_name)
    mods = loader.plugin_modules(module_name)

    cases, baseline_path = load_cases(package, tmp)
    # 退化输入（空集合）：manifest 里 0 条 case ⇒ 一条用例都没跑，不能报 OK 0 cases
    if not cases:
        print("FAIL 退化输入：%s manifest 里 0 条 case，等于没跑" % package)
        return 2
    results = _run_cases(mod, mods, cases)

    text = normalize(json.dumps(results, ensure_ascii=False, indent=1, sort_keys=True), tmp)
    results = json.loads(text)
    if record:
        return _record(text, results, baseline_path)

    if not os.path.exists(baseline_path):
        print("缺少基线: " + baseline_path)
        return 2
    with open(baseline_path, encoding="utf-8") as f:
        baseline = json.load(f)
    # 退化输入（空表）：基线是空列表 ⇒ diffs 恒空、必然绿。空基线不是「无差异」，是「没判据」
    if not baseline:
        print("FAIL 退化输入：基线 %s 为空列表，无从比对" % baseline_path)
        return 2
    return _diff(results, baseline)


if __name__ == "__main__":
    sys.exit(main())

# 基线文件由 tools/golden/<pkg>/manifest.json 指向，sha 记录在 manifest 里。
