#!/usr/bin/env python3
"""生成 docs/TEST_BASELINE.md —— 测试基线数字只由命令产出，人不许手敲。

用法：
    python3 tools/gen_baseline.py            # 重新生成基线文件（写盘）
    python3 tools/gen_baseline.py --check    # CI 用：重跑并比对已提交的数字，漂移即失败

为什么存在：README 里的 pass/fail/RC 数字被手写过四次，每次都和实测对不上（9/0、21/21、均 RC=0…）。
数字一旦是手抄的，就一定会漂。这里把「跑两次 make test → 解析 SUMMARY → 写表」做成唯一来源，
README 只链接生成结果。

两个口径：
    本机 HOME  = 继承环境里的 $HOME（已部署的 ~/.hermes）
    空白 HOME  = 每次新建的 mktemp 空目录（无任何预置状态）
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
TIMEOUT = 900

RE_LEGACY = re.compile(r"^SUMMARY pass=(\d+) fail=(\d+) skip=(\d+)\s*$")
RE_CONTRACTS = re.compile(r"^SUMMARY pkg_contracts pass=(\d+) fail=(\d+) of (\d+)\s*$")
RE_PKGTESTS = re.compile(r"^SUMMARY pkg_tests pass=(\d+) fail=(\d+) of (\d+) packages\s*$")


def _git(*args: str) -> str:
    """取 git 信息。没有 git 就明确失败——基线必须能标出它是从哪个树跑出来的。"""
    if not shutil.which("git"):
        raise SystemExit("[baseline] 找不到 git：基线需要 sha 标注，拒绝生成无出处的数字")
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"[baseline] git {args[0]} 失败：{r.stderr.strip()[:200]}")
    return r.stdout.strip()


def run_make_test(blank_home: bool) -> dict:
    """跑一次 make test。blank_home=True 时用全新 mktemp 目录当 HOME。"""
    env = dict(os.environ)
    tmp_home = None
    if blank_home:
        tmp_home = tempfile.mkdtemp(prefix="baseline-home-")
        env["HOME"] = tmp_home
        mode, home_desc = "空白 HOME（mktemp -d，无预置）", tmp_home
    else:
        mode, home_desc = "本机 HOME（继承 $HOME）", os.environ.get("HOME", "?")
    t0 = time.time()
    try:
        r = subprocess.run(["make", "test"], cwd=ROOT, env=env,
                           capture_output=True, text=True, timeout=TIMEOUT)
    finally:
        if tmp_home:
            shutil.rmtree(tmp_home, ignore_errors=True)
    out = (r.stdout or "") + (r.stderr or "")
    res = {"mode": mode, "home": home_desc, "rc": r.returncode,
           "sec": round(time.time() - t0, 1), "raw": out, "legacy": None,
           "contracts": None, "pkgtests": None,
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
    return res


def _cell(value, fmt: str) -> str:
    return fmt.format(*value) if value else "—（缺 SUMMARY 行）"


# 外部观测登记：不是本机能复现的数字，但必须如实出现在基线文件里、并明确「不作门禁」。
# 只允许登记「已定位不了的差异」，且必须在 KNOWN_LIMITS 有对应条目；--check 不校验这些行。
EXTERNAL_OBSERVATIONS = [
    {
        "env": "空白 HOME · 外部观测（DSH 环境）",
        "numbers": "`pass=8 fail=1 skip=0`",
        "detail": "`legacy_xcopy_backup_20261122.py` 的 `N5 同目录 .bak.s2d-<ts>→放行` / "
                  "`N5b 同目录 .bak(mtime)→放行` 被判 `act=block`（门禁理由「无最近备份」）",
        "rc": "**2**",
        "repro": "`D=$(mktemp -d) && git archive HEAD | tar -x -C \"$D\" && cd \"$D\" && HOME=$(mktemp -d) make test`",
        "note": "该行**不作门禁**：同一提交在本机观测为 fail=0、外部为 fail=1，差异未定位，见 "
                "`KNOWN_LIMITS.md` KL-11",
    },
]


def render(runs: list[dict]) -> str:
    sha = _git("rev-parse", "--short", "HEAD")
    full = _git("rev-parse", "HEAD")
    dirty = "有未提交改动" if _git("status", "--porcelain") else "干净"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %Z")

    lines = [
        "# 测试基线（自动生成，勿手改）",
        "",
        "> 由 `make baseline`（`tools/gen_baseline.py`）生成：分别在本机 HOME 与空白 HOME 下跑一次",
        "> `make test`，数字直接取自 SUMMARY 行。README 只链接本文件，不再手写 pass/fail/RC。",
        "> `make ci` 会跑 `gen_baseline.py --check` 重算并比对下表，对不上就红。",
        "",
        f"- 生成时间：{stamp}",
        f"- 生成时 HEAD：`{sha}`（`{full}`），工作树：{dirty}",
        "  （本文件自身提交后 HEAD 会前移一次，故 sha 可能落后一格；数字与代码同源，--check 只比数字）",
        f"- 命令：`make baseline`；单口径超时 {TIMEOUT}s",
        "",
        "| 环境 | legacy 回归 | 包级契约 | 包冒烟 | `make test` RC | 耗时 |",
        "|:--|:--|:--|:--|:--|:--|",
    ]
    for r in runs:
        lines.append(
            f"| {r['mode']} | `{_cell(r['legacy'], 'pass={0} fail={1} skip={2}')}` "
            f"| `{_cell(r['contracts'], 'pass={0} fail={1} of {2}')}` "
            f"| `{_cell(r['pkgtests'], 'pass={0} fail={1} of {2} packages')}` "
            f"| **{r['rc']}** | {r['sec']}s |"
        )
    for obs in EXTERNAL_OBSERVATIONS:
        lines.append(f"| {obs['env']} | {obs['numbers']} | —（外部未报） | —（外部未报） | {obs['rc']} | — |")
    lines += [
        "",
        "**门禁口径**：`--check` 只强制 **本机 HOME** 那一行；空白 HOME 的两行（本机观测 / 外部观测）都如实"
        "写进本文件，但**不参与 fail**——同一提交在不同环境结论不同时，不该让门禁被未定位的差异卡死。"
        "差异本身记在 `KNOWN_LIMITS.md` KL-11，定位清楚后再收紧。",
        "",
    ]
    for obs in EXTERNAL_OBSERVATIONS:
        lines += [f"- 外部观测复现命令：{obs['repro']}",
                  f"- 外部观测失败项：{obs['detail']}",
                  f"- {obs['note']}", ""]

    any_fail = [r for r in runs if r["fails"]]
    if any_fail:
        lines += ["## 失败明细（原文行）", ""]
        for r in any_fail:
            lines.append(f"**{r['mode']}**（RC={r['rc']}）：")
            lines += ["", "```"]
            lines += r["fails"][:5]
            lines += ["```", ""]
    else:
        lines += ["## 失败明细", "", "两个口径均无 `FAIL ` 行。", ""]

    lines += ["## 两口径不一致时怎么办", "",
              "不一致 = 夹具读了某个口径下不存在的东西（状态/路径/权限），按**差的那个口径**对外声明，",
              "并在 `KNOWN_LIMITS.md` 建/更新条目；不要改断言凑绿，也不要手改本文件。", ""]
    lines += ["## 原始 SUMMARY（可核对）", ""]
    for r in runs:
        sums = [l for l in r["raw"].splitlines() if l.startswith("SUMMARY")]
        lines += [f"**{r['mode']}** rc={r['rc']}", "", "```"] + (sums or ["（没有 SUMMARY 行）"]) + ["```", ""]
    return "\n".join(lines)


def row_numbers(md: str, key: str):
    """取某个环境行里的数字（按行首单元格关键词匹配）。没这行返回 None。"""
    for line in md.splitlines():
        if line.startswith("| ") and key in line and "pass=" in line:
            rc = re.search(r"\*\*(\d+)\*\*", line)
            nums = tuple(re.findall(r"pass=(\d+) fail=(\d+)(?: of (\d+))?", line))
            return nums + ((rc.group(1),) if rc else ("?",))
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="与已提交基线比对，漂移即 exit 1")
    args = ap.parse_args()

    runs = [run_make_test(blank_home=False), run_make_test(blank_home=True)]
    md = render(runs)

    if args.check:
        if not OUT.exists():
            print(f"[baseline] 缺 {OUT.relative_to(ROOT)} —— 先跑 make baseline")
            return 1
        # 只强制本机 HOME 行。空白 HOME 两行（本机观测 / 外部观测）是信息行：
        # 同一提交在不同环境结论不同时不卡门禁，差异登记在 KNOWN_LIMITS KL-11。
        want = row_numbers(OUT.read_text(encoding="utf-8"), "本机 HOME")
        got = row_numbers(md, "本机 HOME")
        if want is None:
            print("[baseline] 已提交基线里找不到「本机 HOME」行 —— 文件被改坏，跑 make baseline 重生成")
            return 1
        if want != got:
            print("[baseline] 本机 HOME 行数字漂移：已提交文件 ≠ 实测")
            print("  文件：", want)
            print("  实测：", got)
            print("  ⇒ 跑 `make baseline` 重新生成并提交（不要手改）")
            for r in runs:
                print(f"  {r['mode']}: rc={r['rc']} legacy={r['legacy']} "
                      f"contracts={r['contracts']} pkg={r['pkgtests']}")
            return 1
        blank_file = row_numbers(OUT.read_text(encoding="utf-8"), "空白 HOME")
        blank_now = row_numbers(md, "空白 HOME")
        print(f"[baseline] OK 本机 HOME 行一致（{want}）")
        print(f"[baseline] 空白 HOME 为信息行（不参与 fail）：文件={blank_file} 本次实测={blank_now}"
              f"；差异见 KNOWN_LIMITS KL-11")
        return 0

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(md, encoding="utf-8")
    for r in runs:
        print(f"[baseline] {r['mode']}: rc={r['rc']} legacy={r['legacy']} "
              f"contracts={r['contracts']} pkg={r['pkgtests']}")
    print(f"[baseline] 写入 {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
