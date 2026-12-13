#!/usr/bin/env python3
"""v8 夹具：override 留痕日志的「一条记录 = 物理一行」不变式（双向）。

背景（2026-09-22 实测）：
  `_log_override()` 原用 `cmd={command[:120]}` 原样写入，只截长度、不处理换行
  ⇒ 多行命令被写成「1 条记录 + N 行裸续行」。下游 `risk_audit.sh` 按**物理行**计数
  ⇒ 读数 70 / 真值 40（虚高 75%）。
  日志现状：82 物理行 = 52 真记录 + 30 碎片。

本夹具验两件事：
  A) 写入侧 —— 任何形态的输入，写出来的记录数恒等于 1（正例），且单行输入不被误伤（反例）。
  B) 读写契约 —— 用 `risk_audit.sh` 里**逐字复刻**的 awk 判据数写入结果，必须等于真实条数；
     同时用**修复前**的旧判据复算，必须 ≥ 旧值（证明旧判据确实失真，即夹具没有空转）。

用法：
  pytest -q test_v8_log_sanitize.py
  python3 test_v8_log_sanitize.py                      # 直接跑当前生产模块
  python3 test_v8_log_sanitize.py <旧模块路径>           # 跑修复前副本 → 必须 FAIL（反向验证）
"""
import importlib.machinery
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

def _plugin_path(pkg: str) -> str:
    """定位被测包：HERMES_ROOT → 本仓 packages/ → 本机安装（~/.hermes/plugins）。

    隔离 HOME（HOME=/tmp/isolated_home make test）下不得依赖 ~/.hermes/plugins 真实路径；
    仓内 packages/<pkg> 已是自包含副本，默认跑它。位置可用 HERMES_ROOT 覆盖
    （变异验收：HERMES_ROOT=<改坏副本根> 跑本夹具必须 FAIL）。
    """
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    cands = []
    root = os.environ.get("HERMES_ROOT")
    if root:
        cands += [os.path.join(root, "packages", pkg, "__init__.py"),
                  os.path.join(root, "plugins", pkg, "__init__.py")]
    cands += [os.path.join(repo, "packages", pkg, "__init__.py"),
              os.path.expanduser(f"~/.hermes/plugins/{pkg}/__init__.py")]
    for c in cands:
        if os.path.isfile(c):
            return c
    raise SystemExit("找不到被测包 %s，试过：%s" % (pkg, cands))


PLUGIN = _plugin_path("destructive-gate")
NL = chr(10)
TAB = chr(9)

# 记录格式：<ts> | code=.. | cmd_sha256=.. | session=.. | cmd=..
REC = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \| code=\S+ \| cmd_sha256=[0-9a-f]+ \| "
    r"session=\S* \| cmd=.*$"
)
# 与 risk_audit.sh:18 修复后**逐字一致**的 awk 程序
AWK_NEW = "/^[0-9]{4}-[0-9]{2}-[0-9]{2} / { if (substr($0,1,10) >= d) c++ } END { print c+0 }"
# 修复前旧判据的等价程序：`awk '$0 >= d' file | wc -l`（物理行 + 字典序比较）
AWK_OLD = "$0 >= d { c++ } END { print c+0 }"


def load_mod(path=PLUGIN):
    """按文件路径加载模块 —— 兼容 .bak.xxx 这类无 .py 扩展名的副本，并按**包**加载。

    插件 __init__.py 内含相对导入（from .rules.patterns import ...）：必须给
    submodule_search_locations 并先登记 sys.modules，否则 ModuleNotFoundError。
    """
    path = str(path)
    name = "dg_fixture_under_test"
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_file_location(
        name, path, loader=loader,
        submodule_search_locations=[os.path.dirname(path)])
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    try:
        loader.exec_module(m)
    except BaseException:
        for _k in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            sys.modules.pop(_k, None)
        raise
    return m


def _bind_override_log(mod, path):
    """把被测包**及其所有已加载子模块**的 OVERRIDE_LOG 绑定重定向到 path。

    2026-12-13（迭代 2）：仓内插件已拆成 rules/ + state/ 子模块，写日志的 _log_override 住在
    state/override.py，用的是**那个模块**的 OVERRIDE_LOG 全局 ⇒ 只改包级 re-export 不生效，
    隔离 HOME 下会去写 ~/.hermes/state/risk_overrides.log。不依赖实现把常量留在哪一层。
    """
    pkg = mod.__name__
    bound = [m for n, m in list(sys.modules.items())
             if m is not None and (m is mod or n.startswith(pkg + "."))
             and hasattr(m, "OVERRIDE_LOG")]
    assert bound, "被测模块没暴露 OVERRIDE_LOG —— 夹具失配，应当 FAIL"
    for m in bound:
        setattr(m, "OVERRIDE_LOG", path)
    return len(bound)


def write_one(mod, command, session="sess-x"):
    """把 OVERRIDE_LOG 指向临时文件，真实调用 _log_override，返回原始文本。"""
    d = tempfile.mkdtemp(prefix="dgate_fixture_")
    p = Path(d) / "risk_overrides.log"
    _bind_override_log(mod, p)
    mod._log_override("ABC123", command, session)
    return p.read_text(encoding="utf-8")


def physical_lines(raw):
    return [l for l in raw.split(NL) if l]


def awk_count(path, program, since="2000-01-01"):
    r = subprocess.run(["awk", "-v", "d=" + since, program, str(path)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"awk 失败: {r.stderr.strip()[:200]}")
    return int((r.stdout or "0").strip() or 0)


# ── 用例：(名称, 输入, 期望物理行数) ─────────────────────────────────────────
CASES = [
    ("P1 多行命令(# @checkpoint 形态)", "# @checkpoint: 重启前先验证" + NL + "ls -l" + NL + "touch /tmp/x", 1),
    ("P2 CRLF 换行", "a" + "\r\n" + "b", 1),
    ("P3 裸 CR", "a" + "\r" + "b", 1),
    ("P4 以换行开头", NL + "ls -l", 1),
    ("P5 以换行结尾", "ls -l" + NL, 1),
    ("P6 含 TAB", "grep" + TAB + "x", 1),
    ("P7 多行 + 超长(>200字)", ("echo " + "x" * 200 + NL) * 3, 1),
    ("P8 纯换行", NL * 5, 1),
    ("P9 空命令", "", 1),
    ("N1 单行普通命令", "ls -l /tmp", 1),
    ("N2 单行短命令", "date", 1),
    ("N3 已含字面量反斜杠n", "echo '" + chr(92) + "n'", 1),
]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else PLUGIN
    print(f"被测模块: {path}")
    mod = load_mod(path)
    fails = []

    # A) 写入侧：行数不变式
    for name, cmd, want in CASES:
        raw = write_one(mod, cmd)
        got = len(physical_lines(raw))
        ok = (got == want)
        print(f"  {'✅' if ok else '❌'} {name:<32} 物理行 {got} (期望 {want})")
        if not ok:
            fails.append(name)
        # 记录格式必须匹配
        for l in physical_lines(raw):
            if not REC.match(l):
                print(f"      ❌ 格式不符: {l[:100]}")
                fails.append(name + ":format")
                break

    # 反例：单行命令**不得**被转义污染
    raw = write_one(mod, "ls -l /tmp")
    if chr(92) + "n" in raw:
        print("  ❌ 反例污染：单行命令被写入转义序列")
        fails.append("N-escape-pollution")
    else:
        print("  ✅ 反例 单行命令未被转义污染")

    # B) 读写契约：
    #    新写入侧 → 新旧判据应一致（= 3），无碎片可数；
    #    旧写入侧（.bak）→ 旧判据 > 3（失真），新判据仍 = 3（读取侧修复把旧数据救回）。
    sanitized = (len(physical_lines(write_one(mod, "# c" + NL + "ls"))) == 1)
    d = tempfile.mkdtemp(prefix="dgate_contract_")
    p = Path(d) / "risk_overrides.log"
    _bind_override_log(mod, p)
    for i in range(3):
        mod._log_override("C%05d" % i, "# @checkpoint: 多行" + NL + "echo %d" % i + NL + "ls", "s")
    new_n = awk_count(p, AWK_NEW)
    old_n = awk_count(p, AWK_OLD)
    print(f"  契约：写入 3 条多行记录 → 新判据 {new_n}（须 =3）｜旧判据 {old_n}"
          f"（写入侧{'已消毒 ⇒ 须 =3' if sanitized else '未消毒 ⇒ 须 >3'}）")
    if new_n != 3:
        fails.append("contract-new-awk")
    if sanitized:
        if old_n != 3:
            fails.append("contract-old-awk-should-also-be-3")
    elif old_n <= 3:
        print("      ⚠️ 旧判据未失真 —— 反向验证失效（夹具在空转）")
        fails.append("contract-old-awk-not-distorted")

    print()
    if fails:
        print(f"❌ FAIL — {len(fails)} 项: {sorted(set(fails))}")
        return 1
    print("✅ PASS — 写入侧行数不变式 + 读写契约（含旧判据反向验证）全部通过")
    return 0


def test_current_module_satisfies_invariant():
    """pytest 入口（2026-09-22 加）。

    来源：审查意见 20260922_151435 指出本文件 docstring 宣称可用 `pytest -q` 运行，
    但文件内无任何 test_* 函数 ⇒ pytest 收集 0 条、**静默空转**（"测试通过"是假的）。
    此处补一个真入口，与脚本模式**同源**（都走 main）——避免两条路径行为分叉。
    """
    _saved = sys.argv
    sys.argv = [_saved[0], PLUGIN]
    try:
        assert main() == 0
    finally:
        sys.argv = _saved


if __name__ == "__main__":
    sys.exit(main())
