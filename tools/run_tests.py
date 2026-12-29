"""Run every package regression script; any non-zero exit fails the build."""
import glob
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 夹具可自报用例级计数（含 SKIP），格式：CASES pass=20 fail=0 skip=1 of 21
CASE_RE = re.compile(r"^CASES pass=(\d+) fail=(\d+) skip=(\d+) of (\d+)\s*$")


def _tracked_legacy_count():
    """「只跑一半」防线：工作树里发现的脚本数必须等于 git index 里 legacy/*/*.py 的条数。

    少一条就说明有脚本被漏扫（改名/挪目录/glob 失效），这时「剩下的都过了」不等于绿。
    非 git 工作树（导出的 tarball）返回 None——没有索引可比，不做此比对。
    """
    try:
        top = subprocess.run(["git", "-C", ROOT, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=15)
        # 必须是「本目录就是仓库根」才算数：否则 git 会向上找到父仓库，返回 0 个文件，
        # 把非 git 工作树误判成「脚本全丢」（2026-12-13 退化输入实测踩到过）。
        if top.returncode != 0 or os.path.realpath(top.stdout.strip()) != os.path.realpath(ROOT):
            return None
        out = subprocess.run(["git", "-C", ROOT, "ls-files", "legacy/*/*.py"],
                             capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return len([l for l in out.stdout.splitlines() if l.strip()])


def _discover_scripts():
    """发现并校验回归脚本集合；返回 None 表示输入退化，调用方按失败处理。"""
    files = sorted(glob.glob(os.path.join(ROOT, "legacy", "*", "*.py")))
    print(f"tests: {len(files)}")
    if not files:
        # 空集合不得算成功：0 个用例的通过是"什么都没测"，按失败处理。
        print("ERROR 没有找到任何回归脚本（legacy/*/*.py），按失败处理")
        return None
    tracked = _tracked_legacy_count()
    if tracked is not None and tracked != len(files):
        print(f"ERROR 发现的回归脚本 {len(files)} 个 ≠ index 里 {tracked} 个：有脚本被漏扫，不得算绿")
        return None
    return files


def _parse_case(lines: list[str]):
    """从脚本输出中取用例级自报计数（含 SKIP）。"""
    case = None
    for line in lines:
        match = CASE_RE.match(line)
        if match:
            case = tuple(int(x) for x in match.groups())
    return case


def _run_script(f: str) -> dict:
    """执行单个脚本，返回原始输出与解析后的退出码/用例计数/失败摘要。"""
    pkg = os.path.dirname(os.path.dirname(f))
    t0 = time.time()
    case = None
    lines = []
    try:
        r = subprocess.run([sys.executable, f], capture_output=True, text=True,
                           timeout=180, cwd=pkg,
                           env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        rc = r.returncode
        lines = [l for l in ((r.stdout or "") + (r.stderr or "")).strip().splitlines() if l.strip()]
        case = _parse_case(lines)
        if rc == 0:
            tail = lines[-1:]
        else:
            # 失败时不能只留末行：末行常是 CLEANUP / 日志尾巴，会把「为什么红」藏掉
            # （2026-12-13 外部复核就是把 CLEANUP 行当成了失败原因）。
            cause = [l for l in lines if l.startswith(("FAIL-DETAIL", "FATAL", "ERROR"))]
            tail = (cause or lines[-3:])[:3]
    except subprocess.TimeoutExpired:
        rc, tail = "TIMEOUT", []
    return {"rc": rc, "tail": tail, "case": case, "lines": lines,
            "seconds": time.time() - t0}


def _case_note(case) -> str:
    if case is None:
        return ""
    return f" cases pass={case[0]} fail={case[1]} skip={case[2]} of {case[3]}"


def _execute_scripts(files: list[str]) -> dict:
    """逐层执行脚本，实时打印每项结果并累计通过/失败/跳过计数。"""
    passed = failed = skipped = 0
    c_pass = c_fail = c_skip = c_total = 0
    for f in files:
        result = _run_script(f)
        rc = result["rc"]
        case = result["case"]
        lines = result["lines"]
        tail = result["tail"]
        if rc == 77:  # 显式退役/不适用：计入 skip，不计 pass 也不计 fail
            skipped += 1
            print(f"SKIP {os.path.basename(f)} rc=77 | {' | '.join(tail)[:100]}")
            continue
        ok = rc == 0
        # 退化输入防线：脚本自称 rc=0 但用例数为 0，或自报用例级 fail>0（自相矛盾）⇒ 不许算绿。
        if ok and case is not None:
            if case[3] <= 0:
                ok = False
                tail = ["ERROR 脚本报告 0 个用例——没判定过任何行为，不算绿"] + tail
            elif case[1] > 0:
                ok = False
                tail = [f"ERROR 脚本自报 CASES fail={case[1]} 却返回 rc=0（计数与退出码矛盾）"] + tail
        if case is not None:
            c_pass += case[0]
            c_fail += case[1]
            c_skip += case[2]
            c_total += case[3]
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {os.path.basename(f)} rc={rc} "
              f"{result['seconds']:.1f}s{_case_note(case)} {' ⏎ '.join(tail)[:300]}")
        # 用例级 SKIP 的明细要在 runner 输出里留痕：否则基线只看到 skip=3，看不到为什么。
        for line in lines:
            if line.startswith("SKIP-DETAIL "):
                print(f"SKIP-DETAIL {os.path.basename(f)} :: {line[len('SKIP-DETAIL '):]}")
    return {"passed": passed, "failed": failed, "skipped": skipped,
            "c_pass": c_pass, "c_fail": c_fail, "c_skip": c_skip, "c_total": c_total}


def _output_summary(result: dict) -> int:
    """输出汇总行并决定 runner 退出码。"""
    print(f"SUMMARY pass={result['passed']} fail={result['failed']} skip={result['skipped']}")
    if result["c_total"]:
        # 用例级计数（含 SKIP）单独一行：SKIP 不折算成 PASS，也不会在汇总里消失。
        print(f"SUMMARY cases pass={result['c_pass']} fail={result['c_fail']} "
              f"skip={result['c_skip']} of {result['c_total']}")
    if result["failed"]:
        return 1
    if result["passed"] == 0:
        # 退化输入：全部脚本 SKIP（rc=77）或全部没通过 ⇒ 什么都没验证，不得算绿。
        print("ERROR 没有任何回归脚本通过（全 SKIP / 全失败）——不得算绿")
        return 2
    return 0


def main():
    files = _discover_scripts()
    if files is None:
        return 2
    result = _execute_scripts(files)
    return _output_summary(result)


if __name__ == "__main__":
    sys.exit(main())
