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
import pathlib
import re
import sys
import tempfile
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
_TOOLS = os.path.join(REPO, "tools")
if _TOOLS not in sys.path:
    sys.path.append(_TOOLS)  # 迭代6-Q S1：沙箱选基与 tools/evidence.py 共用 tools/sandbox_base.py

S2D_STUB = '''#!/usr/bin/env python3
"""golden 夹具 s2d_gate.py 桩：只回答 is-ephemeral / is-valid-backup。"""
import sys
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
paths = sys.argv[2:]
EXEMPT = ("/tmp/golden-exempt/", "/home/user/.hermes/state/guard_failures/")
if cmd == "is-ephemeral":
    p = paths[0] if paths else ""
    if p.startswith(EXEMPT):
        print(f"S2D-EPHEMERAL {p} 判定依据：桩豁免前缀")
        sys.exit(0)
    # 迭代6-Q S1：桩契约必须与真 gate 一致——「不放行」也要带 S2D-NOT-EPHEMERAL 前缀出声。
    # 旧桩 rc=1 且 stdout 空 ⇒ eph 归因成「§2D helper 不可用」的 fail-closed 分支（错误归因）。
    print(f"S2D-NOT-EPHEMERAL {p} 判定依据：桩默认不豁免")
    sys.exit(1)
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


# ── 密闭沙箱（2026-12-13 修：本地与 CI/容器必须逐字节一致）────────────────
# 旧实现只换 HERMES_HOME，HOME/TMPDIR 还是 runner 的，于是同一份夹具在两种环境下判定不同：
#   · runner 的 HOME=/tmp/h（CI 容器）⇒ 沙箱落在 /tmp 下 ⇒ 命中 _TMP_PREFIXES 的
#     「临时目录产出重定向」⇒ S1/S2/S3 整体翻转（本机 block/pass，容器全走 redirect）；
#   · 重定向目标用 expanduser("~") 展开 ⇒ 基线里固化的是**录制机**的真实 HOME；
#   · N1 读根域判据库 /etc/hermes/destructive-gate/patterns.yaml ⇒ 文案随「是否部署」而变。
# 现在四件事全部钉死：①沙箱父目录排除 /tmp ②临时 HOME ③TMPDIR 也在沙箱内
# ④HERMES_*/DG_*/DESTRUCTIVE_GATE_* 部署指针清零后按夹具需要重设，根域指针指到沙箱空目录。


def _link_hermes_into_home(home, sandbox_home):
    """把 <沙箱>/home/.hermes 指到 <沙箱>/hermes_home，让 HOME 展开与 HERMES_HOME 指向同一处。

    Linux/macOS：符号链接，零拷贝且与真机目录结构一致（行为不变）。
    Windows：普通用户默认没有 SeCreateSymbolicLinkPrivilege，os.symlink 直接抛
    OSError(1314, 客户端没有所需的特权)（维护者 2026-12-15 Win11 + py3.13 实跑），
    所以退两档——① junction（cmd /c mklink /J，不需要提升权限，仍是同一处目录，S* 用例
    依赖「~/.hermes 与 HERMES_HOME 同一处」的语义得以保留）；② junction 也建不起来才用
    目录副本（copytree）并把语义降级**出声**：副本模式下两处不再共享文件，谁靠这条不变量的
    用例会在跑批里自己红，而不是静默变成另一套判据。
    """
    link = os.path.join(sandbox_home, ".hermes")
    try:
        os.symlink(home, link)
        return "symlink"
    except (OSError, NotImplementedError):
        pass  # reason: 无符号链接权限（Windows 1314）；下面按平台退 junction / 副本，都是显式分支
    if os.name == "nt":
        import subprocess

        try:
            r = subprocess.run(["cmd", "/c", "mklink", "/J", link, home],
                               capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            r = None  # reason: 拿不到 cmd 或超时；继续走副本兜底，不在这里中断跑批
        if r is not None and r.returncode == 0 and os.path.isdir(link):
            return "junction"
        print("WARN Windows junction 建不起来，退目录副本（~/.hermes 与 HERMES_HOME 不再共享文件）："
              f"{(r.stderr or r.stdout or '').strip()[:200] if r else 'no cmd'}", file=sys.stderr)
    import shutil

    shutil.copytree(home, link)
    print(f"WARN 沙箱 .hermes 用目录副本而非链接（平台={os.name}）：两处不再共享同一份文件，"
          "依赖该不变量的用例会自己红", file=sys.stderr)
    return "copy"


def _sandbox_base():
    """沙箱父目录（迭代6-Q S1/AUD-09）：与 tools/evidence.py 的 SCRATCH 共用 tools/sandbox_base.py。

    优先 /var/tmp（Linux/macOS 均有、不随 TMPDIR 漂），显式排除 /tmp。GOLDEN_SANDBOX_BASE
    留给非常规 runner（只读根等）。
    """
    import sandbox_base as _sb  # 仓根 tools/ 已在 sys.path（由各 runner 注入）
    return _sb.sandbox_base()


def prepare_sandbox():
    """建沙箱并把环境钉成可复现的一套；返回 (tmp, sandbox_home)。"""
    base = _sandbox_base()
    if base is None:
        # 没有非 /tmp 的父目录：照跑，但漂移可能必须出声（不许静默）
        print("WARN 沙箱父目录只有 /tmp：S1/S2/S3 会被「临时目录产出重定向」接管，判定可能随环境漂移",
              file=sys.stderr)
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="golden-", dir=base))
    home = os.path.join(tmp, "hermes_home")
    os.makedirs(os.path.join(home, "state"), exist_ok=True)
    os.makedirs(os.path.join(home, "scripts"), exist_ok=True)
    with open(os.path.join(home, "scripts", "s2d_gate.py"), "w", encoding="utf-8") as f:
        f.write(S2D_STUB)
    # ①部署指针清零：本机带着 gateway 注入的 HERMES_*/DG_*，容器一个都没有
    for key in [k for k in os.environ if k.startswith(("HERMES_", "DG_", "DESTRUCTIVE_GATE_"))]:
        del os.environ[key]
    # ②临时 HOME：产出区/脚本/状态路径都从这里展开，不再指向 runner 的真实 HOME
    sandbox_home = os.path.join(tmp, "home")
    sandbox_tmp = os.path.join(tmp, "tmp")
    os.makedirs(sandbox_home, exist_ok=True)
    os.makedirs(sandbox_tmp, exist_ok=True)
    os.environ["HOME"] = sandbox_home
    _link_hermes_into_home(home, sandbox_home)  # ~/.hermes 与 HERMES_HOME 同一处，两条路径族都落在沙箱
    # ③固定 TMPDIR：插件内部 tempfile 落沙箱，不落 runner 的 /tmp
    for key in ("TMPDIR", "TMP", "TEMP"):
        os.environ[key] = sandbox_tmp
    os.environ["HERMES_HOME"] = home
    # ④产出区 slug 钉死：_output_slug()（evaluators/push_guard.py:37）解析顺序是
    #   ①HERMES_OUTPUT_SLUG ②<HERMES_HOME>/config/output_redirect.yaml ③由 HERMES_HOME 推导
    #   ④回落 main+告警。只靠 ②③ 拿结果等于把可复现性押在「沙箱目录叫 hermes_home」这种巧合上：
    #   谁改了 HERMES_HOME 目录名、或哪个 runner 带一份 output_redirect.yaml，重定向路径就变。
    #   显式给 ① ⇒ 任何环境都收敛到同一 slug，重定向文案 `<HOME>/hermes-local/产出区/golden/…` 稳定。
    os.environ["HERMES_OUTPUT_SLUG"] = "golden"
    os.environ["HERMES_RISK_OVERRIDE_LOG"] = os.path.join(tmp, "risk_overrides.log")
    for rel in ("docs/existing.md", "docs/second.md"):
        f2 = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(f2), exist_ok=True)
        with open(f2, "w", encoding="utf-8") as f:
            f.write("fixture\n")
    return tmp, sandbox_home


def pin_deployment_pointers(mods, tmp):
    """把根域部署指针（/etc/hermes/destructive-gate）指到沙箱里的空目录。

    N1 断言的 NET-001 文案由**部署判据库**提供：本机 /etc 在位（定制文案），干净容器
    不在位（仓内文案）⇒ 同一用例两种文案，基线只能在录制机成立。指到沙箱空目录 =
    两个环境都处于「未部署根域」这一状态，判据统一来自仓内 patterns.yaml。
    """
    if os.environ.get("GOLDEN_DEPLOYMENT") == "1":
        return  # 人工对「部署库在位」口径：N1 文案会随 /etc 变，CI 与 make golden 永不设置
    if not any(hasattr(m, "ROOT_PATTERNS") for m in mods):
        return  # 该包没有根域判据库（仓内只有 destructive-gate 有）
    root = pathlib.Path(os.path.join(tmp, "etc", "hermes", "destructive-gate"))
    pin = {"ROOT_DIR": root, "ROOT_PATTERNS": root / "patterns.yaml",
           "ROOT_FLAG": root / "risk_enabled.flag"}
    for key, val in pin.items():
        for m in mods:
            if hasattr(m, key):
                setattr(m, key, val)
    # rules/patterns.py 在 import 时就把判据读进 _patterns 缓存，且各模块是 `from … import _patterns`
    # 的**值拷贝** ⇒ 只改指针不刷新缓存等于白改（2026-12-13 实测：N1 仍吐部署库文案）。
    for m in mods:
        loader_fn = getattr(m, "_load_patterns", None)
        if callable(loader_fn):
            fresh = loader_fn()
            for target in mods:
                if hasattr(target, "_patterns"):
                    target._patterns = fresh
            break


def _private_host_tokens():
    """本机私有主机标识（~/.hermes/l0_hosts.yaml 的取值）→ 基线里归一化为 <HOST>。

    基线进公开仓，真主机名/IP 不得落盘（2026-12-13 隐私清洗）。干净 runner 上
    没有该配置 ⇒ 空表、逐字比对（更严，不放水）。
    """
    path = os.path.expanduser("~/.hermes/l0_hosts.yaml")
    data = {}
    try:
        import sys as _sys
        _sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))  # repo root → tools.yaml_mini
        from tools import yaml_mini as _ym   # T5b2：去 PyYAML
        with open(path, encoding="utf-8") as f:
            data = _ym.load(f.read()) or {}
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


def normalize(text, tmp, home=None):
    # 顺序要紧：沙箱 HOME 在沙箱根**之下**，先替 HOME 才能保住 <HOME> 这个既有占位；
    # 反了会全变成 <TMP>/home/… ⇒ 与历史基线（<HOME>/hermes-local/…）逐字不符。
    if home:
        text = text.replace(home, "<HOME>")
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
    tmp, sandbox_home = prepare_sandbox()
    loader = _load_loader()

    module_name = "golden_" + package.replace("-", "_")
    mod = loader.load_plugin(os.path.join(REPO, "packages", package), module_name)
    mods = loader.plugin_modules(module_name)
    # 迭代10-T2 / T2-fix：可信根锚定 passwd，沙箱用代码级 override（非 env 开关）指到 sandbox_home。
    # 先加载一次拿到 trustroot 并设 override；再清掉其它子模块重载 —— 让模块级根路径常量
    # （_S2D_PENDING / _S2D_GATE_SCRIPT / _NET_ALLOW_FILE 等）按沙箱根重新计算，而不是停在 import 时的真实 home。
    for _m in mods:
        _set = getattr(_m, "set_account_home_for_tests", None)
        if _set is not None:
            _set(sandbox_home)
    _keep = [k for k in list(sys.modules) if k.startswith(module_name + ".") and k.endswith(".trustroot")]
    _reload = [k for k in list(sys.modules)
               if k.startswith(module_name + ".") and k not in _keep]
    for _k in _reload:
        sys.modules.pop(_k, None)
    sys.modules.pop(module_name, None)
    mod = loader.load_plugin(os.path.join(REPO, "packages", package), module_name)
    mods = loader.plugin_modules(module_name)
    pin_deployment_pointers(mods, tmp)  # 根域判据库不参与夹具：本机/容器同一判据源
    print("SANDBOX hermetic: HOME=<HOME> TMPDIR=<TMP>/tmp HERMES_HOME=<TMP>/hermes_home "
          "HERMES_OUTPUT_SLUG=golden deploy-pointers=cleared")

    cases, baseline_path = load_cases(package, tmp)
    # 退化输入（空集合）：manifest 里 0 条 case ⇒ 一条用例都没跑，不能报 OK 0 cases
    if not cases:
        print("FAIL 退化输入：%s manifest 里 0 条 case，等于没跑" % package)
        return 2
    results = _run_cases(mod, mods, cases)

    text = normalize(json.dumps(results, ensure_ascii=False, indent=1, sort_keys=True), tmp, sandbox_home)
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
