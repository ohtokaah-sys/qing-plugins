"""CI 可移植检查（零第三方依赖）。

公开仓库的 legacy 回归脚本依赖真实部署环境（pyyaml/requests、本机路径、
真实网关），不适合在 CI 跑；这里只跑「可移植」的部分：

1. 语法：全部 .py 可编译
2. 结构：9 个包各有 plugin.yaml + __init__.py，且声明了 hook
3. 隐私：仓库自身扫描 0 命中；扫描器能命中植入的假密钥（防止规则被写坏成恒不命中）
4. 声明：README 含中英脱敏声明；config.env.example 无真实密钥形态

本地要跑全量回归（需要真实环境）用 `make test`；统一入口是 `python3 tools/ci_entry.py`。

用法：
  python3 tools/ci_checks.py            # 人读：PASS/FAIL 逐条 + 末行 SUMMARY
  python3 tools/ci_checks.py --json     # 机读：stdout 只有一行 JSON（checks/summary/rc），
                                        # 退出码语义不变（0 全过 / 1 有 FAIL / 2 注册表守卫触发）
"""
import importlib.util
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGES = os.path.join(ROOT, "packages")

# 迭代17-B6：consumer 自声明——经 compile_policy 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "compile_policy"



def load_expected(root=None):
    """T12-9：包清单路径来自 compile_policy(root).contract.ci_packages；未配置 → SkipCheck（UNVERIFIED/跳过），不再假定固定 profile 目录；缺失/坏 JSON/空表 → RuntimeError fail-closed。"""
    r = root or ROOT
    if ROOT not in sys.path:
        sys.path.append(ROOT)
    try:
        from tools.gate.compiled_policy import compile_policy
        pol = compile_policy(repo_root=r).to_dict()
        rel = (pol.get("contract") or {}).get("ci_packages") or ""
    except Exception as e:  # noqa: BLE001  # reason: 读不到 policy → fail-closed
        raise RuntimeError("policy unavailable for ci_packages: %r" % (e,))
    if not str(rel).strip():
        raise SkipCheck("contract.ci_packages 未配置（按设计跳过/UNVERIFIED，不假定 profile 目录）")
    p = os.path.join(r, str(rel))
    if not os.path.isfile(p):
        raise RuntimeError("profile packages missing: %s" % rel)
    try:
        doc = json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: 坏数据 → fail-closed
        raise RuntimeError("profile packages bad json: %r" % (e,))
    pkgs = doc.get("packages") if isinstance(doc, dict) else None
    if not isinstance(pkgs, list) or not pkgs or any(not isinstance(x, str) or not x.strip() for x in pkgs):
        raise RuntimeError("profile packages list empty/invalid")
    return [x.strip() for x in pkgs]

HOOKS = ("pre_llm_call", "pre_tool_call", "post_tool_call",
         "transform_llm_output", "transform_tool_result")

fails = []
runs = []
# 结构化结果：文本输出与 --json 输出都由这一份记录渲染，两种模式的计数不会漂移。
RECORDS = []
JSON_MODE = "--json" in sys.argv[1:]


def _cli_anchor_sha():
    """迭代10-T3-fix：顶层 ci_entry 解析后传入的 `--anchor-sha`（仅转发给需要外锚的子检查）。"""
    a = sys.argv[1:]
    for i, x in enumerate(a):
        if x == "--anchor-sha" and i + 1 < len(a):
            return a[i + 1]
        if x.startswith("--anchor-sha="):
            return x.split("=", 1)[1]
    return ""


_ANCHOR_SHA = _cli_anchor_sha()
_ANCHOR_CONSUMERS = ("tools/check_declaration_consistency.py",)
# 只跑一半的保护：检查表下限（只增不减）。删掉注册表里的任一 entry、或循环半途中断
# 导致后面的检查没跑，都会让下面的两道守卫报红 ——「剩 3 项都 PASS 所以绿」是纸门。
# 原判据为什么错（2026-12-14）：下限写的是 13 而注册表实际 14 项，第 14 项
# kl01_counterproof 落在下限之外，删掉它 runs=13 >= MIN_CHECKS 仍然全绿。
# 2026-12-26（迭代6-Q S4）：加 patterns_mirror（patterns.yaml↔json 语义一致 + 变异夹具）→ 15。
# 2027-01-02（迭代19-B6 eval8 N-03）：加 control_policy（单跑也要校验控制面 policy/manifest 摘要）→ 16。
MIN_CHECKS = 16


class SkipCheck(Exception):
    """检查项诚实 SKIP（判据不可用，例如缺可选依赖）——不算 pass、不算 fail，计数进 skip。"""


class UnverifiedCheck(Exception):
    """前提不可用（子脚本 rc=2 + 末行 UNVERIFIED，如无可用 base 锚）——不算 pass、不算 fail，
    计数进 unverified（R15-B4 eval8 F-02：不把「无 CI 本地仓」永久染红）。"""


def check(name, fn):
    runs.append(name)
    try:
        detail = fn()
        RECORDS.append({"name": name, "status": "pass", "detail": str(detail or "")})
        if not JSON_MODE:
            print(f"PASS {name}" + (f" | {detail}" if detail else ""))
    except SkipCheck as e:
        RECORDS.append({"name": name, "status": "skip", "detail": str(e)})
        if not JSON_MODE:
            print(f"SKIP {name} | {e}")
    except UnverifiedCheck as e:
        RECORDS.append({"name": name, "status": "unverified", "detail": str(e)})
        if not JSON_MODE:
            print(f"UNVERIFIED {name} | {e}")
    except AssertionError as e:
        fails.append(name)
        RECORDS.append({"name": name, "status": "fail", "detail": str(e)})
        if not JSON_MODE:
            print(f"FAIL {name} | {e}")


def syntax():
    n = 0
    for base in ("packages", "tools", "tests"):
        for dp, _, fns in os.walk(os.path.join(ROOT, base)):
            for fn in fns:
                if fn.endswith(".py"):
                    py_compile.compile(os.path.join(dp, fn), doraise=True,
                                       cfile=os.path.join(tempfile.gettempdir(), fn + "c"))
                    n += 1
    # 空集合保护：目录走空/通配写坏时 n=0，「0 files 编译通过」等于没验
    assert n > 0, "0 个 .py 被编译 —— packages/ 与 tools/ 走空，语法检查空转"
    return "%d files" % n


def structure():
    # 空表保护：清单来自 profile（空/缺/坏 → RuntimeError，check() 记 fail）
    expected = load_expected()
    missing = []
    for p in expected:
        d = os.path.join(PACKAGES, p)
        if not os.path.isdir(d):
            missing.append(p + "/")
            continue
        for f in ("plugin.yaml", "__init__.py"):
            if not os.path.isfile(os.path.join(d, f)):
                missing.append(f"{p}/{f}")
    assert not missing, missing
    return f"{len(expected)} packages"


def hooks_declared():
    expected = load_expected()
    bad = []
    for p in expected:
        src = open(os.path.join(PACKAGES, p, "__init__.py"), encoding="utf-8").read()
        if not any(h in src for h in HOOKS):
            bad.append(p)
    assert not bad, bad
    return "hooks ok"


def repo_clean():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "privacy_scan.py")],
                       capture_output=True, text=True, cwd=ROOT)
    line = [l for l in (r.stdout or "").splitlines() if l.startswith("TOTAL")]
    scanned = [l for l in (r.stdout or "").splitlines() if l.startswith("SCANNED")]
    assert line and line[0].endswith("0"), (r.stdout or r.stderr)[-400:]
    # 空集合保护：扫了 0 个文件时 TOTAL 必然为 0 —— 「0 命中」是假绿（忽略表/走目录写坏）
    assert scanned, "隐私扫描输出缺 SCANNED 行，无法确认扫过文件数"
    n_scanned = int(scanned[0].split()[1])
    assert n_scanned > 0, "隐私扫描扫了 0 个文件 —— 空转，不是干净"
    return "%s / %s" % (line[0], scanned[0])


def _link_problem(full):
    if not os.path.islink(full):
        return None
    target = os.readlink(full)
    rel = os.path.relpath(full, ROOT)
    if os.path.isabs(target):
        return f"绝对软链 {rel} -> {target}"
    if not os.path.exists(full):
        return f"悬空软链 {rel} -> {target}"
    return None


def _symlink_problems():
    """符号链接不许指向仓外、不许悬空。"""
    bad = []
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for name in files + dirs:
            p = _link_problem(os.path.join(root, name))
            if p:
                bad.append(p)
    return bad


def _tracked_backups():
    """不许有 .v1/.bak/.orig 之类备份物入库。"""
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT,
                             capture_output=True, text=True).stdout.split("\n")
    bad = [f"备份物入库 {path}" for path in tracked
           if re.search(r"(\.v\d+|\.orig|\.bak|~)$", path)]
    return bad, tracked


def repo_hygiene():
    """仓内卫生：符号链接不许指向仓外、不许悬空；不许有 .v1/.bak/.orig 之类备份物入库。

    两类都真实发生过：patterns.yaml 曾是 mode=120000 的绝对软链指向 /etc/hermes/...（外部
    clone 得到悬空链接）；packages/destructive-gate/__init__.py.v1 曾入库三个月。
    """
    link_bad = _symlink_problems()
    backup_bad, tracked = _tracked_backups()
    files = [t for t in tracked if t.strip()]
    # 空集合保护：git ls-files 返回空（不是 git 仓 / 索引坏了）时上面两项都恒空
    assert files, "git ls-files 返回 0 个文件 —— 卫生检查空转"
    bad = link_bad + backup_bad
    assert not bad, "; ".join(bad[:5])
    return "软链/备份物 0 违规（%d 个跟踪文件）" % len(files)


def _run(script):
    """跑同仓脚本，最后一行回显作为检查结果，rc!=0 即 AssertionError。"""
    cmd = [sys.executable, script]
    if _ANCHOR_SHA and script in _ANCHOR_CONSUMERS:
        cmd += ["--anchor-sha", _ANCHOR_SHA]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out = (r.stdout or r.stderr).strip()
    tail = out.splitlines()[-1] if out else ""
    if r.returncode == 2 and tail.startswith("UNVERIFIED"):
        raise UnverifiedCheck(script + ": " + tail)
    assert r.returncode == 0, script + " rc=%d: " % r.returncode + tail
    return tail


def scanner_alive():
    """植入一个假密钥，扫描器必须命中；并跑一遍规则正负矩阵——保证规则不是空转。"""
    # 2026-12-13：不再改 sys.path，按文件路径加载仓库内扫描器
    _p = os.path.join(ROOT, "tools", "privacy_scan.py")
    _spec = importlib.util.spec_from_file_location("privacy_scan", _p)
    assert _spec is not None and _spec.loader is not None, "privacy_scan.py 不可定位: %s" % _p
    privacy_scan = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(privacy_scan)
    fake = "s" + "k" + "-" + "A" * 24
    assert privacy_scan.RULES["SECRET"].search(fake), "SECRET 规则未命中假密钥"
    # 2026-12-14：单条 SECRET 规则活着不代表别的维度活着。整张正负矩阵（路径/主机/IP/凭据/
    # 人名 + 干净树绿 + 阳性树红 + 空清单 rc=2 + 字节码维度）挂在同一个检查里跑，
    # 这样「规则被悄悄改弱」会在 make ci 直接红，而不是等评审来发现。
    p = subprocess.run([sys.executable, _p, "--selftest"], cwd=ROOT,
                       capture_output=True, text=True)
    out = (p.stdout or "") + (p.stderr or "")
    fails = [ln for ln in out.splitlines() if ln.startswith("FAIL")]
    assert p.returncode == 0 and "SELFTEST PASS" in out and not fails, \
        "privacy_scan --selftest 未通过：" + ("；".join(fails[:3]) or out[-300:])
    return "rule alive + selftest pass(%d 项)" % len(
        [ln for ln in out.splitlines() if ln.startswith("PASS selftest-")])


def declarations():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "脱敏公开版" in readme and "desensitized public edition" in readme, "README 缺脱敏声明"
    env = open(os.path.join(ROOT, "config.env.example"), encoding="utf-8").read()
    # 空文件保护：空 env 里当然搜不到密钥形态 —— 这不是干净，是没内容
    assert env.strip(), "config.env.example 为空 —— 密钥形态检查空转"
    assert not re.search(r"(sk-[A-Za-z0-9]{20,}|[A-Za-z0-9]{32,})", env), "env 样例疑似含真实密钥"
    return "ok"


def patterns_mirror():
    """S4：patterns.yaml ↔ patterns.json 语义一致（无 PyYAML 时诚实 SKIP，不计 pass）。"""
    p = os.path.join(ROOT, "tools", "check_patterns_mirror.py")
    r = subprocess.run([sys.executable, p], cwd=ROOT, capture_output=True, text=True)
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    tail = out.splitlines()[-1] if out else ""
    if r.returncode == 77:
        raise SkipCheck(tail)
    assert r.returncode == 0, f"rc={r.returncode}: {tail}"
    return tail


def control_plane_policy():
    """迭代19-B6（eval8 N-03）：单跑 ci_checks 也要校验控制面 policy/摘要。

    走与 make ci 同一条判据：`python3 -m tools.gate.manifest --check`（覆盖 gate-policy.json
    等控制面摘要 + manifest/lock 一致性），避免「单独跑 ci_checks 全绿」对 policy 篡改失明。
    缺 .git 的便携副本诚实 SKIP（摘要无从验）；其余任何非 0 一律红（rc=2 UNVERIFIED 按未验证）。"""
    if not os.path.isdir(os.path.join(ROOT, ".git")):
        raise SkipCheck("非 git 仓库（缺 .git）：控制面摘要校验不可用")
    r = subprocess.run([sys.executable, "-m", "tools.gate.manifest", "--check"],
                       cwd=ROOT, capture_output=True, text=True)
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    tail = out.splitlines()[-1] if out else f"rc={r.returncode}"
    if r.returncode == 2 and tail.startswith("UNVERIFIED"):
        raise UnverifiedCheck(f"manifest --check: {tail}")
    assert r.returncode == 0 and "MANIFEST-CHECK OK" in out, \
        f"manifest --check rc={r.returncode}: {tail}"
    return tail


CHECKS = [
    ("syntax", syntax),
    ("structure", structure),
    ("hooks", hooks_declared),
    ("repo_clean", repo_clean),
    ("scanner_alive", scanner_alive),
    ("declarations", declarations),
    ("repo_hygiene", repo_hygiene),
    ("except_reason", lambda: _run("tools/check_except_reason.py")),
    ("declaration_consistency", lambda: _run("tools/check_declaration_consistency.py")),
    ("golden", lambda: _run("tools/run_golden_all.py")),
    ("conformance", lambda: _run("tools/conformance_guard.py")),
    ("degraded_channel", lambda: _run("tools/check_degraded_channel.py")),
    ("except_policy", lambda: _run("tools/check_except_policy.py")),
    ("patterns_mirror", patterns_mirror),
    # 迭代19-B6（eval8 N-03）：单跑 ci_checks 不再对控制面 policy 篡改失明——走 manifest --check 同一判据。
    ("control_policy", control_plane_policy),
    # KL-01 可执行反证：两套 wide_except 口径的计数差异 + X 类样例文件:行 + 协议锚点。
    # 它不判代码好坏——它判「KL-01 这个取舍还成不成立」，失效即 rc=2，迫使 KL 重新评估。
    ("kl01_counterproof", lambda: _run("tools/kl01_wide_except_diff.py")),
]


def _emit(rc):
    """JSON 模式把结构化结果打到 stdout（一行）；文本模式不加任何东西。

    两条路都从同一份 RECORDS 渲染 ⇒ 计数不可能一处说 14、一处说 13。
    """
    if not JSON_MODE:
        return rc
    summary = {"pass": sum(1 for r in RECORDS if r["status"] == "pass"),
               "fail": sum(1 for r in RECORDS if r["status"] == "fail"),
               "skip": sum(1 for r in RECORDS if r["status"] == "skip"),
               "unverified": sum(1 for r in RECORDS if r["status"] == "unverified"),
               "total": len(RECORDS)}
    print(json.dumps({"checks": RECORDS, "summary": summary, "rc": rc}, ensure_ascii=False))
    return rc


def _registry_fail(detail):
    """注册表守卫的失败也走同一条出口：文本打 FAIL 行，JSON 进 checks 列表。"""
    detail = str(detail)
    RECORDS.append({"name": "check-registry", "status": "fail", "detail": detail})
    if not JSON_MODE:
        print(f"FAIL check-registry | {detail}")
    return _emit(2)


def main():
    """先守注册表再跑检查：删项/重名/半跑都在这里变成 rc!=0。

    守卫放在「跑」之前（①②）和之后（③）各一半：
    ①② 只看注册表，删掉一项的提交会在毫秒级报红，不会先跑 40 秒再绿；
    ③ 看实际跑了几项，专防「循环被 break / 异常被吞」这类运行时截断。
    """
    if len(CHECKS) < MIN_CHECKS:
        return _registry_fail(f"注册表只剩 {len(CHECKS)} 项 < 下限 {MIN_CHECKS}：有检查项被删了")
    names = [n for n, _ in CHECKS]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        return _registry_fail(f"注册表重名 {dup} —— 删一项+复制一项可让条数不变")
    for name, fn in CHECKS:
        check(name, fn)
    if not JSON_MODE:
        n_pass = sum(1 for r in RECORDS if r["status"] == "pass")
        n_skip = sum(1 for r in RECORDS if r["status"] == "skip")
        n_unv = sum(1 for r in RECORDS if r["status"] == "unverified")
        print(f"SUMMARY pass={n_pass} fail={len(fails)} skip={n_skip} "
              f"unverified={n_unv} of {len(runs)} checks")
    if len(runs) != len(CHECKS):
        truncated = f"只跑了 {len(runs)}/{len(CHECKS)} 项 —— 检查表在运行中被截断"
        RECORDS.append({"name": "check-runs", "status": "fail", "detail": truncated})
        if not JSON_MODE:
            print(f"FAIL check-runs | {truncated}")
        return _emit(2)
    if fails:
        return _emit(1)
    if any(r["status"] == "unverified" for r in RECORDS):
        return _emit(2)
    return _emit(0)


if __name__ == "__main__":
    sys.exit(main())
