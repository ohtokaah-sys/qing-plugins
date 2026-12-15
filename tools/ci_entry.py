#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 单入口：一条命令 = 老 `make ci` 的同一套检查（纯标准库，Windows/PowerShell 侧也能跑）。

为什么有它：`make ci` 只能在装了 make 的机器上用。把整条链收进一个 Python 入口后，
「跑全套检查」这件事就不再依赖 make / bash，退出码语义与 `make ci` 保持一致（0=全绿，非 0=有失败）。

链上五步（顺序 = 老 make ci 的顺序，privacy_scan 单列是为了拿到它自己的机读结果）：
  1. ci_checks.py                            结构与规则层（含仓级隐私两条）
  2. privacy_scan.py                         隐私扫描（与 1 里的两条互为对照，重复但有独立结论）
  3. gen_baseline.py --check                 测试基线一致性
  4. tests/ci/test_ci_checks_degenerate.py   退化夹具（守卫真的会红吗）
  5. scripts/adopt_smoke.py                  外部最短路径冒烟 + 退化

用法：
  python3 tools/ci_entry.py                      # 等价 make ci：人读，末行 SUMMARY
  python3 tools/ci_entry.py --json               # 机读：stdout 整份是 JSON（rc 在 JSON 里）
  python3 tools/ci_entry.py --only privacy_scan  # 只跑指定步骤（逗号分隔可多选）
  python3 tools/ci_entry.py --list               # 列步骤名

--json 结构（固定）：
  {"checks":[{"name","status","detail"}], "summary":{"pass","fail","skip","total"}, "rc":N}
  末行 SUMMARY 只在文本模式打：JSON 模式下 stdout 必须整份可解析（下游 `json.load` 直接吃），
  一行人读尾巴会让它当场 ValueError。两者数字同源（同一份 records），不会一处说 12 一处说 13。

退出码：0=全部 pass｜1=有 fail｜2=参数错误/步骤起不来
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
TAG = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}


def _run(argv):
    return subprocess.run([PY] + argv, cwd=str(ROOT), capture_output=True, text=True)


def _tail(text):
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _jsonable(name, argv):
    """跑支持 --json 的检查器，把它的 checks 抬进来；它吐不出合法 JSON 就是红，不许当通过。"""
    p = _run(argv + ["--json"])
    try:
        data = json.loads(_tail(p.stdout))
    except ValueError:
        why = _tail(p.stderr) or "stdout 最后一行不是 JSON"
        return ([{"name": name, "status": "fail",
                  "detail": "子检查器没吐可解析 JSON（rc=%d）：%s" % (p.returncode, why[:200])}],
                p.returncode or 1)
    records = [{"name": str(c.get("name") or name),
                "status": str(c.get("status") or "fail"),
                "detail": str(c.get("detail") or "")} for c in data.get("checks") or []]
    if not records:
        records = [{"name": name, "status": "fail",
                    "detail": "子检查器给了空 checks：0 项检查不算通过"}]
    if data.get("rc") != p.returncode:
        records.append({"name": name + ".rc-mismatch", "status": "fail",
                        "detail": "JSON rc=%s 与进程 rc=%d 不一致" % (data.get("rc"), p.returncode)})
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
    ap = argparse.ArgumentParser(description="CI 单入口（等价 make ci，纯 Python）")
    ap.add_argument("--json", action="store_true", help="机读输出：stdout 整份是 JSON")
    ap.add_argument("--only", action="append", default=[], metavar="NAME",
                    help="只跑指定步骤（逗号分隔可多选）：%s" % ", ".join(s[0] for s in STEPS))
    ap.add_argument("--list", action="store_true", help="列步骤名后退出")
    args = ap.parse_args(argv)

    names = [s[0] for s in STEPS]
    if args.list:
        for n in names:
            print(n)
        return 0
    picked = [x.strip() for chunk in args.only for x in chunk.split(",") if x.strip()]
    unknown = [x for x in picked if x not in names]
    if unknown:
        print("ERROR 未知步骤 %s；可选：%s" % (unknown, ", ".join(names)), file=sys.stderr)
        return 2
    selected = picked or names
    text = not args.json

    records, rc = [], 0
    for i, (name, step_argv, jsonable) in enumerate(STEPS, 1):
        if name not in selected:
            # 没跑就不编造它内部的检查名：整步记一条 skip，看得见「这项没验」。
            records.append({"name": name, "status": "skip", "detail": "未选中（--only）"})
            continue
        if text:
            print("== [%d/%d] %s: %s ==" % (i, len(STEPS), name, " ".join(["<python>"] + step_argv)))
        try:
            got, step_rc = _jsonable(name, step_argv) if jsonable else _plain(name, step_argv, text)
        except OSError as exc:
            got, step_rc = [{"name": name, "status": "fail", "detail": "起不来：%s" % exc}], 2
        if text and jsonable:
            for c in got:
                print(TAG.get(c["status"], "FAIL") + " " + c["name"]
                      + (" | " + c["detail"] if c["detail"] else ""))
        records.extend(got)
        if step_rc != 0 and rc == 0:
            rc = step_rc

    summary = {k: sum(1 for r in records if r["status"] == k) for k in ("pass", "fail", "skip")}
    summary["total"] = len(records)
    if args.json:
        print(json.dumps({"checks": records, "summary": summary, "rc": rc}, ensure_ascii=False))
    else:
        print("SUMMARY pass=%d fail=%d skip=%d of %d checks"
              % (summary["pass"], summary["fail"], summary["skip"], summary["total"]))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
