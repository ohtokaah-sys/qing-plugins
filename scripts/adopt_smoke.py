#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模拟「别人刚拿到这个仓」的最短路径（纯标准库：tempfile/pathlib）。

老版是 bash + `mktemp -d`（把临时目录钉在系统临时目录上）+ 手工拼路径：Windows 侧没有 mktemp，
固定路径也不再是「随便哪台机器都有的」。这里改成 tempfile.mkdtemp（尊重 TMPDIR）
+ pathlib 拼路径，逻辑一个字没放宽：

  正常路径：把 quickstart/ 最小子集拷进空目录，跑它的入口脚本必须 RC=0
  退化路径：把 04 用例的期望 UNKNOWN 改成 PASS，同一个入口脚本必须非 0（否则守卫是纸糊的）

check.sh 本身仍是 bash（它是给「拿到仓的人」的 30 秒入口，仓里保留原样）；
这台机器没有 bash 时直接以 2 退出并说明——缺依赖不是 SKIP，更不是 PASS。
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _check(work):
    # 用 pathlib 拼绝对路径：老版是 `cd $T/quickstart && bash check.sh` 的相对引用，
    # 静态依赖检查会把它误读成「仓根下有 scripts/check.sh」。
    return subprocess.run(["bash", str(work / "check.sh")], cwd=str(work),
                          capture_output=True, text=True)


def main():
    bash = shutil.which("bash")
    if not bash:
        print("FAIL 需要 bash 跑 quickstart/check.sh（Windows 侧用 Git-Bash 或 WSL）；缺依赖不算通过")
        return 2

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="adopt_smoke-"))
    try:
        shutil.copytree(ROOT / "quickstart", tmp / "quickstart")
        shutil.copy2(ROOT / "ADOPT.md", tmp / "ADOPT.md")
        qs = tmp / "quickstart"

        print("== 正常路径：空目录里跑最小子集 ==")
        p = _check(qs)
        print((p.stdout or "").rstrip())
        print("SMOKE_RC=%d" % p.returncode)
        if p.returncode != 0:
            print("FAIL 最小子集单独跑不通（别人拿到仓的第一步就断）")
            return 1

        print("== 退化路径：把 UNKNOWN 用例的期望改成 PASS（必须红） ==")
        case = qs / "cases" / "04_screenshot_only.json"
        try:
            spec = json.loads(case.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # 用例读不出来 = 退化自测没跑成 = 红；不许把它当成「没问题」放过去。
            raise SystemExit("FAIL 读不到退化用例 %s：%s" % (case.name, exc))
        spec["expected"] = "PASS"
        case.write_text(json.dumps(spec, ensure_ascii=False, indent=1), encoding="utf-8")
        p2 = _check(qs)
        print("DEGRADE_RC=%d（期望非 0）" % p2.returncode)
        if p2.returncode == 0:
            print("FAIL 退化用例没被抓到：UNKNOWN 被当 PASS 也照样绿")
            print((p2.stdout or "").rstrip())
            return 1
        print("SUMMARY adopt_smoke ok normal=0 degrade=%d" % p2.returncode)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("adopt_smoke", main(), total=1))
