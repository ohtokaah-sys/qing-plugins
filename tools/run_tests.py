"""Run every package regression script; any non-zero exit fails the build."""
import glob
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    files = sorted(glob.glob(os.path.join(ROOT, "legacy", "*", "*.py")))
    print(f"tests: {len(files)}")
    if not files:
        # 空集合不得算成功：0 个用例的通过是"什么都没测"，按失败处理。
        print("ERROR 没有找到任何回归脚本（legacy/*/*.py），按失败处理")
        return 2
    passed = failed = skipped = 0
    for f in files:
        pkg = os.path.dirname(os.path.dirname(f))
        t0 = time.time()
        try:
            r = subprocess.run([sys.executable, f], capture_output=True, text=True,
                               timeout=180, cwd=pkg,
                               env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            rc = r.returncode
            lines = [l for l in ((r.stdout or "") + (r.stderr or "")).strip().splitlines() if l.strip()]
            if rc == 0:
                tail = lines[-1:]
            else:
                # 失败时不能只留末行：末行常是 CLEANUP / 日志尾巴，会把「为什么红」藏掉
                # （2026-12-13 外部复核就是把 CLEANUP 行当成了失败原因）。
                cause = [l for l in lines if l.startswith(("FAIL-DETAIL", "FATAL", "ERROR"))]
                tail = (cause or lines[-3:])[:3]
        except subprocess.TimeoutExpired:
            rc, tail = "TIMEOUT", []
        if rc == 77:  # 显式退役/不适用：计入 skip，不计 pass 也不计 fail
            skipped += 1
            print(f"SKIP {os.path.basename(f)} rc=77 | {' | '.join(tail)[:100]}")
            continue
        ok = rc == 0
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {os.path.basename(f)} rc={rc} "
              f"{time.time() - t0:.1f}s {' ⏎ '.join(tail)[:300]}")
    print(f"SUMMARY pass={passed} fail={failed} skip={skipped}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
