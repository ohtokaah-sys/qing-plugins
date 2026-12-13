"""Q5 声明一致性检查：文档声称的东西必须真的在仓库里（反之给 WARN）。

三类检查：
  A 包索引：README 表格里 `pkg-name` 形式的包名，必须存在于 packages/<pkg>/
  B 文件引用：README/其他 md 里反引号包裹的仓库内路径，必须 git ls-files 命中
    - 跳过：目录、外部约定路径（以 / 或 ~ 开头）、URL、非路径词（不含 . 或 /）
  C 反向 WARN（不算红）：packages/ 下 .py 至少被一处 md 提到；未提到的列出但只 WARN

退出码：A/B 有违规 → 2；只有 WARN → 0。
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GRANDFATHER = ROOT / "tools" / "declaration_grandfather.txt"
EXTERNAL_PREFIX = ("/", "~", "http://", "https://", "git@")
# 分支名长得像路径（release/iso-home-20261213），文档里引用分支是正当的，不能判成「文件不存在」
RATIO_RE = re.compile(r"^[0-9.]+/[0-9.]+$")   # 4/21、9/0 这类测试计数不是路径
BRANCH_PREFIXES = ("release/", "feat/", "fix/", "chore/", "hotfix/", "refactor/", "origin/")
PATH_RE = re.compile(r"`([A-Za-z0-9_./-]+)`")
PKG_CELL_RE = re.compile(r"`([a-z0-9][a-z0-9-]{2,40})`")


def tracked():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout
    return set(x for x in out.split("\n") if x)


def md_files():
    return [p for p in ROOT.rglob("*.md") if ".git" not in p.parts]


def check_packages(readme_text, tracked_files, fails):
    for m in PKG_CELL_RE.finditer(readme_text):
        name = m.group(1)
        if "-" not in name:
            continue
        if name.startswith("hermes-plugin-"):   # 旧仓命名空间（迁移表里的仓库名），不是包目录
            continue
        # 只判「像包名」的：packages 下确实有一批同名目录
        if not (ROOT / "packages" / name).is_dir():
            if any((ROOT / "packages" / d.name).name == name for d in (ROOT / "packages").iterdir()):
                continue
            if name.endswith(("-gate", "-guard", "-hook", "-stability", "-anchor", "-verify")):
                fails.append(f"包索引声称 `{name}`，但 packages/{name}/ 不存在")


def check_paths(files, tracked_files, fails, grand=set()):
    known_dirs = set()
    for t in tracked_files:
        parts = t.split("/")
        for i in range(1, len(parts)):
            known_dirs.add("/".join(parts[:i]))
    for f in files:
        rel = str(f.relative_to(ROOT))
        for m in PATH_RE.finditer(f.read_text(encoding="utf-8", errors="replace")):
            ref = m.group(1)
            if ref.startswith("qing-plugins/"):   # 文档以仓名打头时按仓根解析
                ref = ref[len("qing-plugins/"):]
            ref = ref.rstrip("/")
            if RATIO_RE.match(ref):
                continue  # 比例/计数（4/21）不是路径引用
            if ref.startswith(BRANCH_PREFIXES):
                continue  # 分支名不是路径引用
            if ref.startswith(EXTERNAL_PREFIX) or ref in known_dirs:
                continue
            if ref.startswith(".") or "<" in ref or ref in (".py", ".sh", ".md"):
                continue
            looks_path = ("/" in ref) or ref.endswith((".py", ".sh", ".md", ".yaml", ".yml", ".json"))
            if not looks_path:
                continue
            if ref in tracked_files:
                continue
            # 允许「文件名在仓内任意位置存在」这种简写引用
            if any(t.endswith("/" + ref) for t in tracked_files):
                continue
            if ref.endswith("/") and any(d.endswith("/" + ref.rstrip("/")) for d in known_dirs):
                continue
            if any(d.endswith("/" + ref) for d in known_dirs):
                continue
            if (rel, ref) in grand:
                continue
            fails.append(f"{rel}: 引用 `{ref}`，但仓库里没有这个文件/目录")


def check_reverse(tracked_files):
    docs = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in md_files())
    warns = []
    for t in sorted(tracked_files):
        if not t.startswith("packages/") or not t.endswith(".py"):
            continue
        if "__pycache__" in t or t.endswith("/__init__.py"):
            continue
        base = t.split("/")[-1]
        if base in docs or t in docs:
            continue
        warns.append(f"WARN 未被任何文档提到：{t}")
    return warns


def main():
    tracked_files = tracked()
    files = md_files()
    readme = (ROOT / "README.md")
    grand = set()
    if GRANDFATHER.exists():
        for line in GRANDFATHER.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                parts = line.split("\t")
                if len(parts) == 2:
                    grand.add((parts[0], parts[1]))
    fails = []
    if readme.exists():
        check_packages(readme.read_text(encoding="utf-8"), tracked_files, fails)
    check_paths(files, tracked_files, fails, grand)
    warns = check_reverse(tracked_files)
    print(f"md 文件 {len(files)} 个，跟踪文件 {len(tracked_files)} 个")
    for w in warns[:10]:
        print(w)
    if len(warns) > 10:
        print(f"... 另有 {len(warns)-10} 条 WARN")
    if fails:
        for f in fails:
            print("FAIL", f)
        return 2
    print(f"OK 声明与实际一致（FAIL 0，WARN {len(warns)}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
