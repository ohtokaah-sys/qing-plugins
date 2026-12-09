"""CI 可移植检查（零第三方依赖）。

公开仓库的 legacy 回归脚本依赖真实部署环境（pyyaml/requests、本机路径、
真实网关），不适合在 CI 跑；这里只跑「可移植」的部分：

1. 语法：全部 .py 可编译
2. 结构：9 个包各有 plugin.yaml + __init__.py，且声明了 hook
3. 隐私：仓库自身扫描 0 命中；扫描器能命中植入的假密钥（防止规则被写坏成恒不命中）
4. 声明：README 含中英脱敏声明；config.env.example 无真实密钥形态

本地要跑全量回归（需要真实环境）用 `make test`。
"""
import os
import py_compile
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGES = os.path.join(ROOT, "packages")
EXPECTED = [
    "l0-safety-guard", "destructive-gate", "injection-guard", "conclusion-anchor",
    "cron-create-gate", "intent-drift-guard", "memory_summary_hook",
    "system_prompt_stability", "claim-verify-gate",
]
HOOKS = ("pre_llm_call", "pre_tool_call", "post_tool_call",
         "transform_llm_output", "transform_tool_result")

fails = []


def check(name, fn):
    try:
        detail = fn()
        print(f"PASS {name}" + (f" | {detail}" if detail else ""))
    except AssertionError as e:
        fails.append(name)
        print(f"FAIL {name} | {e}")


def syntax():
    n = 0
    for base in ("packages", "tools"):
        for dp, _, fns in os.walk(os.path.join(ROOT, base)):
            for fn in fns:
                if fn.endswith(".py"):
                    py_compile.compile(os.path.join(dp, fn), doraise=True,
                                       cfile=os.path.join(tempfile.gettempdir(), fn + "c"))
                    n += 1
    return f"{n} files"


def structure():
    missing = []
    for p in EXPECTED:
        d = os.path.join(PACKAGES, p)
        if not os.path.isdir(d):
            missing.append(p + "/")
            continue
        for f in ("plugin.yaml", "__init__.py"):
            if not os.path.isfile(os.path.join(d, f)):
                missing.append(f"{p}/{f}")
    assert not missing, missing
    return f"{len(EXPECTED)} packages"


def hooks_declared():
    bad = []
    for p in EXPECTED:
        src = open(os.path.join(PACKAGES, p, "__init__.py"), encoding="utf-8").read()
        if not any(h in src for h in HOOKS):
            bad.append(p)
    assert not bad, bad
    return "hooks ok"


def repo_clean():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "privacy_scan.py")],
                       capture_output=True, text=True, cwd=ROOT)
    line = [l for l in (r.stdout or "").splitlines() if l.startswith("TOTAL")]
    assert line and line[0].endswith("0"), (r.stdout or r.stderr)[-400:]
    return line[0]


def scanner_alive():
    """植入一个假密钥，扫描器必须命中——保证规则不是空转。"""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import privacy_scan  # noqa: E402  (仓库内模块，零第三方依赖)
    fake = "s" + "k" + "-" + "A" * 24
    assert privacy_scan.RULES["SECRET"].search(fake), "SECRET 规则未命中假密钥"
    return "rule alive"


def declarations():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "脱敏公开版" in readme and "desensitized public edition" in readme, "README 缺脱敏声明"
    env = open(os.path.join(ROOT, "config.env.example"), encoding="utf-8").read()
    assert not re.search(r"(sk-[A-Za-z0-9]{20,}|[A-Za-z0-9]{32,})", env), "env 样例疑似含真实密钥"
    return "ok"


check("syntax", syntax)
check("structure", structure)
check("hooks", hooks_declared)
check("repo_clean", repo_clean)
check("scanner_alive", scanner_alive)
check("declarations", declarations)

print(f"SUMMARY pass={6 - len(fails)} fail={len(fails)}")
sys.exit(1 if fails else 0)
