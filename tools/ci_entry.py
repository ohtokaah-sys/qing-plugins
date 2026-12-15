#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 单入口：一条命令 = 老 `make ci` 的同一套检查（入口本身纯标准库，Windows/PowerShell 侧也能跑；
第 5 步 scripts/adopt_smoke.py 要调 bash，属唯一例外，见文末「提示」）。

为什么有它：`make ci` 只能在装了 make 的机器上用。把整条链收进一个 Python 入口后，
「跑全套检查」这件事就不再依赖 make（bash 只剩第 5 步一处，缺了会红不会静默跳过），
退出码语义与 `make ci` 保持一致（0=全绿，非 0=有失败）。

链上五步（顺序 = 老 make ci 的顺序，privacy_scan 单列是为了拿到它自己的机读结果）：
  1. ci_checks.py                            结构与规则层（含仓级隐私两条）
  2. privacy_scan.py                         隐私扫描（与 1 里的两条互为对照，重复但有独立结论）
  3. gen_baseline.py --check                 测试基线一致性
  4. tests/ci/test_ci_checks_degenerate.py   退化夹具（守卫真的会红吗）
  5. scripts/adopt_smoke.py                  外部最短路径冒烟 + 退化

用法：
  python3 tools/ci_entry.py                      # 等价 make ci：人读，末行 SUMMARY
  python3 tools/ci_entry.py --json               # 机读：stdout 整份是 JSON（rc 在 JSON 里）
  python3 tools/ci_entry.py --only privacy_scan  # 只跑指定步骤（逗号分隔可多选）：未选的记 skip，
                                                # 不让 rc 非 0（rc 只由 fail 决定），JSON 带 partial=true
  python3 tools/ci_entry.py --list               # 列步骤名

--json 结构（固定）：
  {"checks":[{"name","status","detail"}], "summary":{"pass","fail","skip","total"},
   "rc":N, "partial":true|false}
  status 取值只有小写三态 pass|fail|skip；出现集合外的值（含大写 "PASS"）⇒ stderr 报「非法 status」
  且进程非 0（不认识的状态不许静默传进 JSON —— 下游按 status 计数时会被吞掉，正是假绿的来源）。
  partial=true 表示这次是部分执行（--only）：未选步骤各记一条 skip，skip 不导致非 0。
  末行 SUMMARY 只在文本模式打：JSON 模式下 stdout 必须整份可解析（下游 `json.load` 直接吃），
  一行人读尾巴会让它当场 ValueError。两者数字同源（同一份 records），不会一处说 12 一处说 13。

退出码（只由 fail 决定）：0=没有 fail（含只有 skip 的部分执行）｜1=有 fail
                       ｜2=参数错误（--only 未知步骤）/ 子检查器给出非法 status
提示：本入口本身是纯标准库，但链上第 5 步 scripts/adopt_smoke.py 需要 bash（调 quickstart/check.sh），
      缺 bash 时该步记 fail（RC≠0），不静默跳过；Windows 走 Git-Bash / WSL。
"""
import argparse
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable or "python3"

# (步骤名, 参数(相对仓根), 该步骤支持 --json 吗)
STEPS = (
    ("ci_checks", ["tools/ci_checks.py"], True),
    ("privacy_scan", ["tools/privacy_scan.py"], True),
    ("baseline_check", ["tools/gen_baseline.py", "--check"], False),
    ("degenerate", ["tests/ci/test_ci_checks_degenerate.py"], False),
    ("adopt_smoke", ["scripts/adopt_smoke.py"], False),
)

# 可点名的扩展步骤（不在默认链里）：`test` = 老 `make test` 的那四段，实现只在
# tools/ci_test_segments.py（Makefile 的 test 目标也转发到它，判据只有一份）。
# 为什么不进默认链：链上第 3 步 gen_baseline --check 自己就要跑两遍这四段（两口径），
# test 若也在默认链，一次 make ci 就会把四段回归跑三遍 —— 检查链会从「结构检查」变成全量回归。
# 要用就点名：python3 tools/ci_entry.py --only test（tools/gen_baseline.py 就是这么调的）。
EXTRA_STEPS = (
    ("test", ["tools/ci_test_segments.py"], False),
)
ALL_STEPS = STEPS + EXTRA_STEPS
TAG = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}
LEGAL_STATUS = ("pass", "fail", "skip")


def _run(argv):
    return subprocess.run([PY] + argv, cwd=str(ROOT), capture_output=True, text=True)


def _tail(text):
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _jsonable(name, argv):
    """跑支持 --json 的检查器，把它的 checks 抬进来；它吐不出合法 JSON 就是红，不许当通过。

    status 只认小写 pass|fail|skip：集合外的值（含大写 "PASS"）记一条 fail 并让整步 rc=2，
    同时往 stderr 报「非法 status」——不认识的状态原样抬进 JSON，下游按 status 计数时会静默吞掉。
    """
    p = _run(argv + ["--json"])
    try:
        data = json.loads(_tail(p.stdout))
    except ValueError:
        why = _tail(p.stderr) or "stdout 最后一行不是 JSON"
        return ([{"name": name, "status": "fail",
                  "detail": "子检查器没吐可解析 JSON（rc=%d）：%s" % (p.returncode, why[:200])}],
                p.returncode or 1)
    records, illegal = [], []
    for c in data.get("checks") or []:
        item = str(c.get("name") or name)
        raw = str(c.get("status") or "")
        if raw not in LEGAL_STATUS:
            illegal.append("%s=%r" % (item, raw))
            records.append({"name": item, "status": "fail",
                            "detail": "非法 status %r（只允许 pass|fail|skip）：%s"
                                      % (raw, str(c.get("detail") or "")[:150])})
            continue
        records.append({"name": item, "status": raw,
                        "detail": str(c.get("detail") or "")})
    if not records:
        records = [{"name": name, "status": "fail",
                    "detail": "子检查器给了空 checks：0 项检查不算通过"}]
    if data.get("rc") != p.returncode:
        records.append({"name": name + ".rc-mismatch", "status": "fail",
                        "detail": "JSON rc=%s 与进程 rc=%d 不一致" % (data.get("rc"), p.returncode)})
    if illegal:
        print("ERROR 非法 status：%s（只允许小写 pass|fail|skip，大小写敏感）"
              % ", ".join(illegal), file=sys.stderr)
        return records, 2
    return records, p.returncode


def _plain(name, argv, echo):
    """不吐 JSON 的步骤：文本原样转出，整步算一条，detail 取最后一行。"""
    p = _run(argv)
    out = (p.stdout or "") + (p.stderr or "")
    if echo and out:
        print(out.rstrip())
    detail = _tail(out) or "（无输出）"
    return [{"name": name, "status": "pass" if p.returncode == 0 else "fail",
             "detail": "rc=%d | %s" % (p.returncode, detail[:200])}], p.returncode


def main(argv):
    ap = argparse.ArgumentParser(description="CI 单入口（等价 make ci；入口纯 Python，第 5 步需 bash）")
    ap.add_argument("--json", action="store_true", help="机读输出：stdout 整份是 JSON，带 rc/partial，不含任何人读尾巴")
    ap.add_argument("--only", action="append", default=[], metavar="NAME",
                    help="只跑指定步骤（逗号分隔可多选）：未选的记 skip 且不让 rc 非 0（rc 只由 fail 决定），"
                         "JSON 带 partial=true。可选：%s" % ", ".join(s[0] for s in ALL_STEPS))
    ap.add_argument("--list", action="store_true", help="列步骤名后退出（默认链 5 步 + 可点名的 test）")
    args = ap.parse_args(argv)

    names = [s[0] for s in STEPS]              # 默认链（= make ci），顺序即输出顺序
    all_names = [s[0] for s in ALL_STEPS]      # 含扩展步骤（--only 点名用）
    if args.list:
        for n in all_names:
            print(n)
        return 0
    picked = [x.strip() for chunk in args.only for x in chunk.split(",") if x.strip()]
    unknown = [x for x in picked if x not in all_names]
    if unknown:
        print("ERROR 未知步骤 %s；可选：%s" % (unknown, ", ".join(all_names)), file=sys.stderr)
        return 2
    selected = picked or names
    text = not args.json

    chosen = [s[0] for s in ALL_STEPS if s[0] in selected]
    records, rc = [], 0
    for name, step_argv, jsonable in ALL_STEPS:
        if name not in selected:
            # 没跑就不编造它内部的检查名：整步记一条 skip，看得见「这项没验」。
            # 扩展步骤（test）没被点名时整条不出现 —— 默认链的检查条数不因它变动。
            if name in names:
                records.append({"name": name, "status": "skip", "detail": "未选中（--only）"})
            continue
        if text:
            print("== [%d/%d] %s: %s ==" % (chosen.index(name) + 1, len(chosen), name,
                                            " ".join(["<python>"] + step_argv)))
        try:
            got, step_rc = _jsonable(name, step_argv) if jsonable else _plain(name, step_argv, text)
        except OSError as exc:
            got, step_rc = [{"name": name, "status": "fail", "detail": "起不来：%s" % exc}], 2
        if step_rc != 0 and not any(c["status"] == "fail" for c in got):
            got.append({"name": name + ".step-rc", "status": "fail",
                        "detail": "步骤 rc=%d 却没有任何 fail 记录（rc 只由 fail 决定）" % step_rc})
        if text and jsonable:
            for c in got:
                print(TAG.get(c["status"], "FAIL") + " " + c["name"]
                      + (" | " + c["detail"] if c["detail"] else ""))
        records.extend(got)
        if step_rc != 0 and rc == 0:
            rc = step_rc

    summary = {k: sum(1 for r in records if r["status"] == k) for k in ("pass", "fail", "skip")}
    summary["total"] = len(records)
    partial = set(selected) != set(names)
    rc = 0 if summary["fail"] == 0 else (rc or 1)   # rc 只由 fail 决定：只有 skip 的部分执行必须是 0
    if args.json:
        print(json.dumps({"checks": records, "summary": summary, "rc": rc,
                          "partial": partial}, ensure_ascii=False))
    else:
        if partial:
            print("NOTE 部分执行（--only）：未选步骤记 skip，skip 不导致非 0；JSON 模式下带 partial=true")
        print("SUMMARY pass=%d fail=%d skip=%d of %d checks"
              % (summary["pass"], summary["fail"], summary["skip"], summary["total"]))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
