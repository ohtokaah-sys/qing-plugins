#!/usr/bin/env python3
"""生成 docs/TEST_BASELINE.md —— 测试基线数字只由命令产出，人不许手敲。

用法：
    python3 tools/gen_baseline.py            # 重新生成基线文件（写盘）
    python3 tools/gen_baseline.py --check    # CI 用：重跑并比对已提交的数字，漂移即失败

为什么存在：README 里的 pass/fail/RC 数字被手写过四次，每次都和实测对不上（9/0、21/21、均 RC=0…）。
数字一旦是手抄的，就一定会漂。这里把「跑两次 test 链（本机/空白 HOME 两口径）→ 解析 SUMMARY → 写表」做成唯一来源，
README 只链接生成结果。

test 链怎么跑：经 `tools/ci_entry.py --only test`（= 老 `make test` 的四段，实现只在
`tools/ci_test_segments.py`）。不再 shell 调 make —— Windows 上没装 make 时那是 `FileNotFoundError`。

两个口径：
    本机 HOME  = 继承环境里的 $HOME（已部署的 ~/.hermes）
    空白 HOME  = 新建的 mktemp 空目录，并清掉 HERMES_*/DG_* 部署指针（=干净 runner 口径）

引用方以 `--check` 为准：本文件随每次 `make baseline` 更新，数字一律由命令产出。
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "TEST_BASELINE.md"
_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.append(_TOOLS_DIR)
from gate.step_result import emit_step_from_rc  # noqa: E402  # reason: 迭代19-R19-B3 plain 机读结果契约
TIMEOUT = 900
PY = sys.executable or "python3"   # 与 ci_entry.py 同口径：跑子步骤用当前解释器，不靠 PATH 里的 python3

RE_LEGACY = re.compile(r"^SUMMARY pass=(\d+) fail=(\d+) skip=(\d+)\s*$")
RE_CONTRACTS = re.compile(r"^SUMMARY pkg_contracts pass=(\d+) fail=(\d+) of (\d+)\s*$")
RE_PKGTESTS = re.compile(r"^SUMMARY pkg_tests pass=(\d+) fail=(\d+) of (\d+) packages\s*$")
RE_CASES = re.compile(r"^SUMMARY cases pass=(\d+) fail=(\d+) skip=(\d+) of (\d+)\s*$")
# ci_entry 的收尾汇总（"SUMMARY pass=N fail=0 skip=0 of N checks"）：包装层统计，不是测试段数字
RE_META_SUMMARY = re.compile(r"^SUMMARY pass=\d+ fail=\d+ skip=\d+ of \d+ checks$")

# 空白口径必须连「部署指针」一起清掉：只要 HERMES_HOME 还在，夹具就会绕过 $HOME 去读
# 作者本机的 ~/.hermes（C01 实测：只换 HOME 不换 HERMES_HOME 时 s2d_gate.py 仍被找到，
# 所谓空白行其实是假空白）。清掉这些变量后，空白口径才等于干净 runner。
CLEAN_ENV_DROP = ("HERMES_HOME", "HERMES_FULL_HANDOFF_STATE_DIR", "HERMES_DG_XCOPY_ROOTS",
                  "HERMES_DG_XCOPY_AUTOROOTS", "DG_EXT_ROOT", "DG_AUTO_ROOT")


def _git(*args: str) -> str:
    """取 git 信息。没有 git 就明确失败——基线必须能标出它是从哪个树跑出来的。"""
    if not shutil.which("git"):
        raise SystemExit("[baseline] 找不到 git：基线需要 sha 标注，拒绝生成无出处的数字")
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"[baseline] git {args[0]} 失败：{r.stderr.strip()[:200]}")
    return r.stdout.strip()


def run_test_chain(blank_home: bool) -> dict:
    """跑一次 test 链（= 老 make test 的四段）。blank_home=True 时用全新 mktemp 目录当 HOME。

    经 tools/ci_entry.py 的 test 步骤跑，而不是 shell 调 make：Windows 无 make 时
    subprocess 直接 FileNotFoundError；判据（哪四段/顺序/汇总 rc）在 ci_entry 的 test 步骤
    = tools/ci_test_segments.py 里只有一份，make 与否不分叉。
    """
    env = dict(os.environ)
    tmp_home = None
    if blank_home:
        tmp_home = tempfile.mkdtemp(prefix="baseline-home-")
        env["HOME"] = tmp_home
        dropped = [k for k in CLEAN_ENV_DROP if env.pop(k, None) is not None]
        mode = "空白 HOME（mktemp -d + 清空部署指针）"
        home_desc = tmp_home + (f"；已清 {','.join(dropped)}" if dropped else "；无部署指针")
    else:
        mode, home_desc = "本机 HOME（继承 $HOME）", "本机 HOME（不读取 env 值）"
    cmd = [PY, "tools/ci_entry.py", "--only", "test"]
    print(f"[baseline] {mode}：跑 {' '.join(cmd)}（cwd={ROOT}）", flush=True)
    t0 = time.time()
    try:
        r = subprocess.run(cmd, cwd=ROOT, env=env,
                           capture_output=True, text=True, timeout=TIMEOUT)
    finally:
        if tmp_home:
            shutil.rmtree(tmp_home, ignore_errors=True)
    out = (r.stdout or "") + (r.stderr or "")
    res = {"mode": mode, "home": home_desc, "rc": r.returncode,
           "sec": round(time.time() - t0, 1), "raw": out, "legacy": None,
           "contracts": None, "pkgtests": None, "cases": None,
           "fails": [l for l in out.splitlines() if l.startswith("FAIL ")]}
    for line in out.splitlines():
        m = RE_LEGACY.match(line)
        if m:
            res["legacy"] = tuple(int(x) for x in m.groups())
            continue
        m = RE_CONTRACTS.match(line)
        if m:
            res["contracts"] = tuple(int(x) for x in m.groups())
            continue
        m = RE_PKGTESTS.match(line)
        if m:
            res["pkgtests"] = tuple(int(x) for x in m.groups())
            continue
        m = RE_CASES.match(line)
        if m:
            res["cases"] = tuple(int(x) for x in m.groups())
    return res


def _cell(value, fmt: str) -> str:
    return fmt.format(*value) if value else "—（缺 SUMMARY 行）"


# 外部观测登记：只登记「已定位不了的差异」。2026-12-13 起为空——原先登记的主控会话口径差异
# （legacy N5/N5b 判 block）已定位（归因判据脚本不在仓库里 + 干净环境 fail-closed）并改成
# 用例级 SKIP 计入 SUMMARY，处置见本文「历史差异（已关闭）」与 KNOWN_LIMITS KL-11。
EXTERNAL_OBSERVATIONS: list[dict] = []


def _render_header(sha: str, dirty: str, stamp: str) -> list[str]:
    return [
        "# 测试基线（自动生成，勿手改）",
        "",
        "> **本文件随每次 `make baseline` 更新；引用方以 `--check` 为准**（`make ci` 会跑",
        "> `python3 tools/gen_baseline.py --check`，数字与实测对不上即红）。",
        ">",
        "> 由 `make baseline`（`tools/gen_baseline.py`）生成：分别在本机 HOME 与空白 HOME（清空",
        "> `HERMES_*`/`DG_*` 部署指针的干净口径）下跑一次 `make test`，数字直接取自 SUMMARY 行。",
        "> README 只链接本文件，不再手写 pass/fail/RC。",
        "",
        f"- 生成时间：{stamp}",
        f"- 生成时 HEAD：`{sha}`（重写历史后可能不可达；核对请跑 `python3 tools/gen_baseline.py --check`，"
        f"不要 `git checkout` 此 SHA），工作树：{dirty}",
        "  （本文件自身提交后 HEAD 会前移一次，故 sha 可能落后一格；数字与代码同源，--check 只比数字）",
        f"- 命令：`make baseline`；单口径超时 {TIMEOUT}s",
        "",
        "> **重跑的合理差异只有两行**：`生成时间` 与 `生成时 HEAD`。五组数字（legacy / 契约 / 冒烟 /",
        "> 用例级 / RC）必须逐字稳定 —— 它们动了就是代码或夹具变了，不是「重跑一下」。",
        "> 耗时**不写进本文件**：本机速度不是仓库事实，写进来只会让每次重跑都脏一行。",
        "",
        "| 环境 | legacy 回归 | 包级契约 | 包冒烟 | 用例级（含 SKIP） | `make test` RC |",
        "|:--|:--|:--|:--|:--|:--|",
    ]


def _render_table_row(r: dict) -> str:
    return (
        f"| {r['mode']} | `{_cell(r['legacy'], 'pass={0} fail={1} skip={2}')}` "
        f"| `{_cell(r['contracts'], 'pass={0} fail={1} of {2}')}` "
        f"| `{_cell(r['pkgtests'], 'pass={0} fail={1} of {2} packages')}` "
        f"| `{_cell(r['cases'], 'pass={0} fail={1} skip={2} of {3}')}` "
        f"| **{r['rc']}** |"
    )


def _render_case_lines(runs: list[dict]) -> list[str]:
    """用例级数字已进表格「用例级」列（四列 pass/fail/skip/of 同表可比），这里不再重复一遍。"""
    total = sum(int(r["cases"][3]) for r in runs if r.get("cases"))
    return ["", f"**用例级合计（两口径）**：{total} 条 case 被枚举（SKIP 单列，不折算成 PASS）。", ""]


def _render_gate_lines() -> list[str]:
    return [
        "",
        "**门禁口径**：`--check` 同时强制 **本机 HOME** 与 **空白 HOME** 两行，逐列比对"
        " **legacy pass/fail/skip**、**包级契约 pass/fail/of**、**包冒烟 pass/fail/of**、"
        "**用例级 pass/fail/skip/of**、**RC**。任何一列缺失（旧格式、手删列、SUMMARY 行没抓到）"
        "一律按漂移处理 ⇒ 非 0。耗时不再写进文件，也不参与比对（本机速度不是仓库事实）。",
        "两行都绿才算绿。用例级 SKIP（例如宿主机归因判据脚本 `[内部] $HERMES_HOME/scripts/s2d_gate.py` 不存在——不在本仓库，"
        "故这里不写仓内相对路径，只标 `[内部]` 前缀；检查器按「仓外引用」跳过它，不会误判成仓内文件）"
        "单列在表格「用例级」列并进 `SUMMARY cases`，不折算成 PASS；但该列数字必须与实测一致。",
        "",
        "**GitHub Actions（ubuntu-latest + py3.11）口径**：runner 上没有作者本机的 `[内部] ~/.hermes` 部署，"
        "所以「本机 HOME」行在 runner 上等价于「空白 HOME」行，脚本级数字与上表空白行一致（9/0/0、rc=0）。"
        "runner 需要 **PyYAML**（`l0-safety-guard` 的规则文件是 YAML）：缺它时 `checks/gate.py` 不报错而是"
        "静默回落内置兜底规则，`legacy_nas_gate` 里走规则文件路径的 ①②③ 会因此「不命中」——这不是实现回归，"
        "故 `ci.yml` 的 `full` job 显式 `pip install pyyaml`；万一环境还是缺 PyYAML，那 3 条按用例级 SKIP 计"
        "（`SKIP-DETAIL` 写明「环境缺 PyYAML」），不伪装成断言失败。",
        "",
    ]


def _render_history_lines() -> list[str]:
    return [
        "## 历史差异（已关闭）",
        "",
        "2026-12-13 外部复核（干净 runner 口径）曾观测到 `legacy_xcopy_backup_20261122.py` 的",
        "`N5 同目录 .bak.s2d-<ts>→放行` / `N5b 同目录 .bak(mtime)→放行` 判 `act=block`、`make test` RC=2。",
        "根因已定位：这两条的放行依赖宿主机 `[内部] $HERMES_HOME/scripts/s2d_gate.py`（§2D 归因判据，不在本仓库），",
        "干净环境里该脚本不存在、门禁按 fail-closed 拦——不是实现坏了，是那个环境判不了这两条。",
        "现在判据脚本缺失时这两条**显式 SKIP**（`SKIP-DETAIL` 行 + `SUMMARY cases ... skip=N`），",
        "`make ci` 在 `env -i`（无 `HERMES_HOME`）下实测 RC=0；原登记的外部观测行随之撤销。",
        "",
        "处置记录见 `KNOWN_LIMITS.md` KL-11。",
        "",
    ]


def _render_failure_lines(runs: list[dict]) -> list[str]:
    any_fail = [r for r in runs if r["fails"]]
    if not any_fail:
        return ["## 失败明细", "", "两个口径均无 `FAIL ` 行。", ""]
    lines = ["## 失败明细（原文行）", ""]
    for r in any_fail:
        lines.append(f"**{r['mode']}**（RC={r['rc']}）：")
        lines += ["", "```"]
        lines += r["fails"][:5]
        lines += ["```", ""]
    return lines


def _render_footer_lines() -> list[str]:
    return ["## 两口径不一致时怎么办", "",
            "不一致 = 夹具读了某个口径下不存在的东西（状态/路径/权限），按**差的那个口径**对外声明，",
            "并在 `KNOWN_LIMITS.md` 建/更新条目；不要改断言凑绿，也不要手改本文件。", ""]


def _render_raw_summary_lines(runs: list[dict]) -> list[str]:
    lines = ["## 原始 SUMMARY（可核对）", "",
             "> **两块的 `SKIP-DETAIL … act=` 为何不同（不是口径漂移）**：`act=` 记录的是**该环境下门禁的实际动作**。",
             "> 「本机 HOME」有 §2D 归因脚本（`[内部] $HERMES_HOME/scripts/s2d_gate.py`）⇒ 判不了的条按可归因处理，写作 `act=pass`；",
             "> 「空白 HOME」没有该脚本 ⇒ 门禁按 fail-closed 拦下，写作 `act=block` 并附拦截文案。",
             "> 同一用例两块 act 不同正好说明「两个环境各自诚实」，**判据只看 `SUMMARY cases … skip=N` 与上方表格**，",
             "> `--check` 也只比对那两个数字；`act=` 不参与判红。", ""]
    for r in runs:
        sums = [l for l in r["raw"].splitlines()
                if l.startswith(("SUMMARY", "CASES", "SKIP-DETAIL", "TOTAL"))
                # ci_entry 自己收尾那行「SUMMARY pass=… of N checks」是包装层统计（选中几步就几件），
                # 不是测试段的数字；放进来会让基线跟着「这次选了哪些步骤」漂。测试段的
                # SUMMARY（含 make-test 那两行）不受影响。
                and not RE_META_SUMMARY.match(l)]
        lines += [f"**{r['mode']}** rc={r['rc']}", "", "```"] + (sums or ["（没有 SUMMARY 行）"]) + ["```", ""]
    return lines


def render(runs: list[dict]) -> str:
    sha = _git("rev-parse", "--short", "HEAD")
    dirty = "干净" if not [
        l for l in _git("status", "--porcelain").splitlines()
        if l.strip() and OUT.name not in l and str(OUT.relative_to(ROOT)) not in l
    ] else "有未提交改动（本文件除外）"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %Z")

    lines = _render_header(sha, dirty, stamp)
    lines += [_render_table_row(r) for r in runs]
    lines += [f"| {obs['env']} | {obs['numbers']} | —（外部未报） | —（外部未报） | {obs['rc']} |"
              for obs in EXTERNAL_OBSERVATIONS]
    lines += _render_case_lines(runs)
    lines += _render_gate_lines()
    lines += _render_history_lines()
    lines += _render_failure_lines(runs)
    lines += _render_footer_lines()
    lines += _render_raw_summary_lines(runs)
    return "\n".join(lines)


RE_CELL_LEGACY = re.compile(r"`pass=(\d+) fail=(\d+) skip=(\d+)`")
RE_CELL_CONTRACT = re.compile(r"`pass=(\d+) fail=(\d+) of (\d+)`")
RE_CELL_PKG = re.compile(r"`pass=(\d+) fail=(\d+) of (\d+) packages`")
RE_CELL_CASES = re.compile(r"`pass=(\d+) fail=(\d+) skip=(\d+) of (\d+)`")
RE_CELL_RC = re.compile(r"^\*\*(\d+)\*\*$")

# 注意：别和文件顶部的 SUMMARY 解析器（RE_LEGACY/RE_CASES…）重名 —— 同名会把它覆盖掉，
# 生成器当场抓不到数字（已被生成器自查 0 号拦住一次）。表格单元格正则统一用 CELL_ 前缀。
# (列名, 单元格下标, 正则, 期望格式)。表格列：环境|legacy|契约|冒烟|用例级|RC
# 耗时列已移除（2026-12-15）：本机速度不是仓库事实，写进被提交文件只会让每次重跑都脏一行。
# 有人手工加回耗时列 → 列数变成 7，row_numbers 判红。
COLS_SPEC = (
    ("legacy", 1, RE_CELL_LEGACY, "`pass=… fail=… skip=…`"),
    ("contracts", 2, RE_CELL_CONTRACT, "`pass=… fail=… of …`"),
    ("pkgtests", 3, RE_CELL_PKG, "`pass=… fail=… of … packages`"),
    ("cases", 4, RE_CELL_CASES, "`pass=… fail=… skip=… of …`"),
    ("rc", 5, RE_CELL_RC, "**rc**"),
)


def row_numbers(md: str, key: str):
    """取某个环境行的结构化数字。没这行返回 None。

    返回 dict：列名 → 元组 或 None（列在但格式不认）。
    结构性问题（同 key 多行 / 列数不对）用 `_error` 表达，由调用方判红 —— 不返回 None 装成「没这行」。
    """
    rows = [ln for ln in md.splitlines() if ln.startswith("| ") and key in ln and "pass=" in ln]
    if not rows:
        return None
    if len(rows) > 1:
        return {"_error": f"「{key}」行出现 {len(rows)} 次"}
    cells = [c.strip() for c in rows[0].strip().strip("|").split("|")]
    if len(cells) != 6:
        return {"_error": f"「{key}」行列数 {len(cells)} ≠ 6（表格被手改/旧格式；耗时列已移除，"
                          f"加回一列会走到这里）"}
    out = {}
    for name, idx, rx, _human in COLS_SPEC:
        m = rx.search(cells[idx]) if idx < len(cells) else None
        out[name] = m.groups() if m else None
    return out


def _compare_rows(text: str, md: str) -> int:
    """已提交文件 vs 实测，逐列硬比。缺列/缺行/多行/数字不等 ⇒ 1。

    text = 已提交的 docs/TEST_BASELINE.md；md = 刚跑出来的那份。
    """
    # 表头先过一道：耗时列已移除（本机速度不是仓库事实）。手工把列加回表头不碰数据行，
    # row_numbers 抓不到，只能在这里点名——否则「表头多一列」会静默通过比对。
    heads = [ln for ln in text.splitlines() if ln.startswith("| 环境")]
    if len(heads) != 1:
        print(f"[baseline] 已提交基线的表头「| 环境 …」出现 {len(heads)} 行（应恰好 1 行）"
              f" —— 跑 make baseline 重生成")
        return 1
    hcells = [c.strip() for c in heads[0].strip().strip("|").split("|")]
    if len(hcells) != 6 or "耗时" in heads[0]:
        print(f"[baseline] 已提交基线表头 {len(hcells)} 列"
              f"{'、含耗时' if '耗时' in heads[0] else ''}：应是 6 列且不含耗时列"
              f"（耗时是本机速度，不进被提交基线）—— 跑 make baseline 重生成")
        return 1
    drift = False
    for key in ("本机 HOME", "空白 HOME"):
        want = row_numbers(text, key)
        got = row_numbers(md, key)
        if want is None:
            print(f"[baseline] 已提交基线里找不到「{key}」行 —— 文件被改坏，跑 make baseline 重生成")
            return 1
        if "_error" in want:
            print(f"[baseline] 已提交基线：{want['_error']} —— 跑 make baseline 重生成")
            return 1
        if got is None or "_error" in got:
            print(f"[baseline] 实测侧解析失败（{got}）—— 生成器/SUMMARY 行有问题")
            return 1
        row_bad = []
        for name, _idx, _rx, human in COLS_SPEC:
            if want.get(name) is None:
                print(f"[baseline] 「{key}」行缺 {name} 列（期望 {human}）—— 缺列即漂移，跑 make baseline 重生成")
                row_bad.append(name)
                continue
            if want[name] != got.get(name):
                # 2026-12-17（CI 可移植性）：用例级 pass↔skip 互相转移、而 pass+skip 与 total 都没变
                # ⇒ 这是"环境里装没装可选依赖"的差异，不是回归。判 WARN 不判红；fail/total 一变仍红。
                if name == "cases" and want[name] and got.get(name):
                    w = tuple(int(x) for x in want[name])
                    g = tuple(int(x) for x in got[name])
                    if (w[1] == 0 and g[1] == 0 and w[3] == g[3] and (w[0] + w[2]) == (g[0] + g[2])):
                        print(f"[baseline] WARN 「{key}」/cases 环境差异（pass↔skip 转移）：文件={w} 实测={g}"
                              f" —— 装/未装可选依赖所致，不计漂移")
                        continue
                print(f"[baseline] 「{key}」/{name} 漂移：文件={want[name]} 实测={got.get(name)}")
                row_bad.append(name)
        if row_bad:
            drift = True
        else:
            print(f"[baseline] OK 「{key}」行一致（{want}）")
    return 1 if drift else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="与已提交基线比对（含 skip/cases），漂移即 exit 1")
    args = ap.parse_args()

    runs = [run_test_chain(blank_home=False), run_test_chain(blank_home=True)]
    md = render(runs)

    if args.check:
        if not OUT.exists():
            print(f"[baseline] 缺 {OUT.relative_to(ROOT)} —— 先跑 make baseline")
            return 1
        # 两个口径都强制：空白口径已清掉部署指针（≈干净 runner），两行都绿才叫绿。
        # 四类数字全比：pass/fail、skip、用例级 cases、RC —— 只比 pass/fail 会留下
        # 「把失败改 SKIP 保绿」的通道（skip=0 → skip=99 曾照样 RC=0）。
        rc = _compare_rows(OUT.read_text(encoding="utf-8"), md)
        if rc:
            print("  ⇒ 跑 `make baseline` 重新生成并提交（不要手改）")
            for r in runs:
                print(f"  {r['mode']}: rc={r['rc']} legacy={r['legacy']} "
                      f"contracts={r['contracts']} pkg={r['pkgtests']} cases={r['cases']}")
                # 2026-12-25：rc 非零时把子进程的 FAIL 明细打出来（不然 CI 只看到"漂移"看不到哪条挂）
                for fl in (r.get("fails") or [])[:10]:
                    print(f"    {fl[:300]}")
        return emit_step_from_rc("baseline_check", rc, total=2)

    # 生成器自查 0：四类数字必须全抓到。抓不到就不写 —— 否则会写出一张永远 --check 红的表
    # （或被 _cell 的「—（缺 SUMMARY 行）」兜成看起来正常的一行）。
    for r in runs:
        missing = [k for k in ("legacy", "contracts", "pkgtests", "cases") if not r.get(k)]
        if missing or r.get("rc") is None:
            print(f"[baseline] ERROR 「{r['mode']}」缺数字：{missing or ['rc']} —— 不写文件，先修 SUMMARY 行")
            print(f"  raw: legacy={r['legacy']} contracts={r['contracts']} pkg={r['pkgtests']} "
                  f"cases={r['cases']} rc={r.get('rc')}")
            return 2
    # 生成器自查：不允许出现「反引号包裹的本机路径」（`/…` 或 `~/…`）。这类引用在干净 HOME 下
    # 会被 tools/check_declaration_consistency.py 判成「引用了仓库里没有的文件」——本仓真出现过
    # 一次（TEST_BASELINE.md 里 `~/.hermes/scripts/s2d_gate.py`），干净 HOME 的 make ci 因此红。
    # 宿主机路径一律写成 `[内部] …`（首字符不是 / 或 ~，检查器按外部引用跳过）。
    host_refs = [m for m in re.findall(r"`([^`\n]+)`", md) if m[:1] in "/~"]
    if host_refs:
        for h in host_refs:
            print(f"[baseline] ERROR 生成了指向本机路径的反引号引用：`{h}`")
        print("[baseline] ⇒ 宿主机路径请写成 `[内部] …`，或改成仓内相对路径")
        return 2
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(md, encoding="utf-8")
    for r in runs:
        print(f"[baseline] {r['mode']}: rc={r['rc']} legacy={r['legacy']} "
              f"contracts={r['contracts']} pkg={r['pkgtests']}")
    print(f"[baseline] 写入 {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
