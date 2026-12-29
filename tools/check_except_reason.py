"""Q2 纪律检查：packages/ 下每个宽 except 必须带 `# reason:`（本行尾或紧随一行），
否则计为违规。存量走 grandfather（tools/except_grandfather.txt，按「文件 + 允许条数」记账），
新增任何无 reason 的宽 except 立即 FAIL。

用法：
  python3 tools/check_except_reason.py            # 退出码 0/2
  python3 tools/check_except_reason.py --strict   # 实际条数低于 grandfather 也 FAIL（强制烧账）
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GRANDFATHER = ROOT / "tools" / "except_grandfather.txt"
WIDE = re.compile(r"^\s*except(\s+Exception|\s+BaseException|\s*)\s*(as\s+\w+)?\s*:")


def load_grandfather():
    allowed = {}
    for line in GRANDFATHER.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            allowed[parts[0]] = int(parts[1])
    return allowed


def count_unannotated():
    per_file = {}
    total = 0
    n_files = 0
    for p in sorted((ROOT / "packages").rglob("*.py")):
        if "__pycache__" in str(p):
            continue
        n_files += 1
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        bad = 0
        for i, l in enumerate(lines):
            if not WIDE.match(l):
                continue
            nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            if "reason:" in l or nxt.startswith("# reason:"):
                continue
            bad += 1
        if bad:
            per_file[str(p.relative_to(ROOT))] = bad
            total += bad
    return per_file, total, n_files


def main():
    strict = "--strict" in sys.argv
    allowed = load_grandfather()
    per_file, total, n_files = count_unannotated()
    # 空集合保护：packages/ 走空（或 rglob 写坏）时 total=0 恒绿，等于一条源码都没查
    if n_files == 0:
        print("FAIL 退化输入：packages/ 下 0 个 .py —— except 检查空转")
        return 2
    fails, stale = [], []
    for path, bad in sorted(per_file.items()):
        cap = allowed.get(path, 0)
        if bad > cap:
            fails.append(f"{path}: 无 reason 的宽 except {bad} 处 > 允许 {cap} 处")
    for path, cap in sorted(allowed.items()):
        actual = per_file.get(path, 0)
        if actual < cap:
            stale.append(f"{path}: 实际 {actual} < 记账 {cap}（请下调 grandfather）")
    print(f"宽 except 无 reason 合计 {total} 处，覆盖 {len(per_file)} 个文件（扫过 {n_files} 个 .py）；"
          f"grandfather 记账 {sum(allowed.values())} 处")
    for s in stale:
        print("HINT", s)
    if fails:
        for f in fails:
            print("FAIL", f)
        return 2
    if strict and stale:
        return 2
    print("OK 无新增无 reason 的宽 except")
    return 0


if __name__ == "__main__":
    sys.exit(main())
