"""Q5 声明一致性检查：文档声称的东西必须真的在仓库里（反之给 WARN）。

三类检查：
  A 包索引：README 表格里 `pkg-name` 形式的包名，必须存在于 packages/<pkg>/
  B 文件引用：README/其他 md 里反引号包裹的仓库内路径，必须 git ls-files 命中
    - 跳过：目录、外部约定路径（以 / 或 ~ 开头）、URL、非路径词（不含 . 或 /）
  C 反向 WARN（不算红）：packages/ 下 .py 至少被一处 md 提到；未提到的列出但只 WARN

grandfather 白名单（tools/declaration_grandfather.txt）只许下降，不许新增：
  - 每行 = 文档路径 \t 引用路径 \t 理由与失效判据（第三列必填，缺了直接 FAIL）
  - 文件头必须有 `# ENTRY_CAP=<n>`；条目数 > 上限 → FAIL
  - ENTRY_CAP 相对上一提交（HEAD~1）只许降不许升 → 升了 FAIL
  - 条目已失效（引用现在存在 / 文档已不再引用）→ FAIL，逼你删条目
  CI 的 portable job 用 actions/checkout fetch-depth: 2，保证 HEAD~1 可读；本检查只需要 HEAD~1，不要求全历史。

退出码：A/B 有违规 → 2；只有 WARN → 0。
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GRANDFATHER = ROOT / "tools" / "declaration_grandfather.txt"
EXTERNAL_PREFIX = ("/", "~", "http://", "https://", "git@")

# 迭代7-R2：输入信任边界表 + 前置条件（R3 元测试断言非空；声明核对依赖 git 证据，缺前置必须显式 UNVERIFIED）
INPUT_BOUNDARY = {
    "trusted": ["tools/declaration_grandfather.txt（含 ENTRY_CAP 头）", "git ls-files 输出（固定命令）"],
    "untrusted": ["README/md 反引号里的路径文本", "文件系统扫描结果（可能与 git 索引不一致）"],
    "derived": ["tracked_files（git ls-files）", "grandfather 条目与上限"],
}
PRECONDITIONS = ("git_worktree", "head_prev_readable")


def _git_ok(*args: str) -> bool:
    r = subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True)
    return r.returncode == 0


def precondition_failures() -> list[str]:
    """返回未满足的前置条件名（空=全部满足）。判断不了 ⇒ 算未满足（fail-closed）。"""
    unmet: list[str] = []
    if not _git_ok("rev-parse", "--is-inside-work-tree"):
        unmet.append("no-git-worktree")
    else:
        if not _git_ok("rev-parse", "--verify", "HEAD~1"):
            unmet.append("no-head-prev")
    return unmet
PATH_RE = re.compile(r"`([A-Za-z0-9_./-]+)`")
PKG_CELL_RE = re.compile(r"`([a-z0-9][a-z0-9-]{2,40})`")
CAP_RE = re.compile(r"^\s*#\s*ENTRY_CAP\s*=\s*(\d+)\s*$", re.M)


def tracked():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout
    files = set(x for x in out.split("\n") if x)
    if files:
        return files
    # 非 git 树（源码导出包）：退化为文件系统扫描，避免把全部引用误报成缺失
    return set(
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts
    )


def md_files():
    return [p for p in ROOT.rglob("*.md") if ".git" not in p.parts]


def load_grandfather():
    """返回 (entries: dict[(doc, ref)] -> reason, cap: int|None)"""
    entries = {}
    cap = None
    if not GRANDFATHER.exists():
        return entries, cap
    for line in GRANDFATHER.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            m = CAP_RE.match(line)
            if m:
                cap = int(m.group(1))
            continue
        parts = line.split("\t")
        doc = parts[0].strip()
        ref = parts[1].strip() if len(parts) > 1 else ""
        reason = "\t".join(parts[2:]).strip() if len(parts) > 2 else ""
        entries[(doc, ref)] = reason
    return entries, cap


CAP_BASELINE = ROOT / "tools" / "entry_cap_baseline.json"   # 迭代8-R3：ENTRY_CAP 的长记忆下限


def _cap_of(text):
    m = CAP_RE.search(text or "")
    return int(m.group(1)) if m else None


def _visible_history_caps():
    """可见 git 历史里 declaration_grandfather.txt 每个版本的 ENTRY_CAP（去重）。"""
    r = subprocess.run(["git", "log", "--format=%H", "--", "tools/declaration_grandfather.txt"],
                       cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        return []
    caps = []
    for rev in r.stdout.split()[:200]:
        s = subprocess.run(["git", "show", f"{rev}:tools/declaration_grandfather.txt"],
                           cwd=ROOT, capture_output=True, text=True)
        if s.returncode == 0:
            c = _cap_of(s.stdout)
            if c is not None:
                caps.append(c)
    return caps


def baseline_cap():
    """tools/entry_cap_baseline.json 记的下限；缺/坏 → None（不阻断老仓，偏严由历史兜）。"""
    try:
        import json
        d = json.loads(CAP_BASELINE.read_text(encoding="utf-8"))
        v = d.get("min_entry_cap")
        return int(v) if isinstance(v, int) and not isinstance(v, bool) else None
    except (OSError, ValueError, TypeError):
        return None


def prior_cap():
    """已提交/历史里的 ENTRY_CAP 下限（迭代8-R3 长记忆）：取四处的最小值 ——
      ① 可见 git 历史里该文件的每个版本（全量克隆 = 真历史最小值）
      ② tools/entry_cap_baseline.json 的 min_entry_cap（浅克隆窗口外的记忆）
      ③ HEAD ④ HEAD~1（工作区脏时 HEAD 就是上一版；CI 干净 checkout 时 HEAD~1 是真上一版）
    为什么这样洗不掉「抬上限 + 补空提交」：全量克隆里旧的低值永远在历史里；浅克隆窗口只剩
    新高值时，baseline 文件记着旧低值（改它 = 改受审文件，会进 diff），所以补空提交不改变任何 inputs。
    """
    caps = list(_visible_history_caps())
    b = baseline_cap()
    if b is not None:
        caps.append(b)
    for ref in ("HEAD", "HEAD~1"):
        r = subprocess.run(["git", "show", f"{ref}:tools/declaration_grandfather.txt"],
                           cwd=ROOT, capture_output=True, text=True)
        if r.returncode == 0:
            c = _cap_of(r.stdout)
            if c is not None:
                caps.append(c)
    return min(caps) if caps else None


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


def _collect_dirs(tracked_files):
    known_dirs = set()
    for t in tracked_files:
        parts = t.split("/")
        for i in range(1, len(parts)):
            known_dirs.add("/".join(parts[:i]))
    return known_dirs


def _normalize_ref(ref):
    """反引号引用归一；返回 None 表示按规则跳过（外部路径/占位/非路径词）。"""
    if ref.startswith("qing-plugins/"):   # 文档以仓名打头时按仓根解析
        ref = ref[len("qing-plugins/"):]
    ref = ref.rstrip("/")
    if ref.startswith(EXTERNAL_PREFIX) or ref.startswith("."):
        return None
    if "<" in ref or ref in (".py", ".sh", ".md"):
        return None
    if "/" not in ref and not ref.endswith((".py", ".sh", ".md", ".yaml", ".yml", ".json")):
        return None
    return ref


def _ref_resolves(ref, tracked_files, known_dirs):
    if ref in tracked_files:
        return True
    # 允许「文件名在仓内任意位置存在」这种简写引用
    if any(t.endswith("/" + ref) for t in tracked_files):
        return True
    return any(d.endswith("/" + ref) for d in known_dirs)


def find_missing_paths(files, tracked_files):
    """返回 [(md 相对路径, 引用)]：文档反引号引用但仓内查无此物"""
    missing = []
    known_dirs = _collect_dirs(tracked_files)
    for f in files:
        rel = str(f.relative_to(ROOT))
        for m in PATH_RE.finditer(f.read_text(encoding="utf-8", errors="replace")):
            ref = _normalize_ref(m.group(1))
            if ref is None or ref in known_dirs:
                continue
            if not _ref_resolves(ref, tracked_files, known_dirs):
                missing.append((rel, ref))
    return missing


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


def _audit_entries(entries, missing, missing_set, fails):
    # 1) grandfather 每行必须有第三列（理由 + 失效判据）
    for (doc, ref), reason in entries.items():
        if not reason:
            fails.append(f"grandfather 条目缺第三列（理由 + 失效判据）：{doc} -> {ref}")

    # 2) 白名单之外的失效引用 = FAIL
    for rel, ref in missing:
        if (rel, ref) in entries:
            continue
        fails.append(f"{rel}: 引用 `{ref}`，但仓库里没有这个文件/目录")

    # 3) 白名单条目已失效（只许下降：修好了就必须删条目）
    for doc, ref in entries:
        if (doc, ref) not in missing_set:
            fails.append(
                f"grandfather 过期条目：{doc} -> {ref}"
                f"（引用已存在或文档已不再引用；请删除条目并把 ENTRY_CAP 下调）"
            )


def _audit_cap(entries, cap, fails):
    # 4) 条目数 <= ENTRY_CAP
    if cap is None:
        fails.append("grandfather 缺 `# ENTRY_CAP=<n>` 声明（条目数只许下降，必须有上限）")
    elif len(entries) > cap:
        fails.append(f"grandfather 条目数 {len(entries)} > ENTRY_CAP {cap}（只许下降，不许新增）")

    # 5) ENTRY_CAP 相对已提交版本只许降不许升（迭代8-R3：历史扫描 + baseline 长记忆）
    prev = prior_cap()
    if prev is not None and cap is not None and cap > prev:
        fails.append(f"grandfather ENTRY_CAP {prev} → {cap}：上限只许下降不许上升"
                     f"（历史最小值/baseline 记着旧低值；补提交洗不掉）")
    # 6) baseline 与当前上限一致：下调后必须同步把 baseline 写成新值（否则下一次抬升会被旧 baseline 放过）
    b = baseline_cap()
    if b is not None and cap is not None and b > cap:
        fails.append(f"ENTRY_CAP {cap} < tools/entry_cap_baseline.json min_entry_cap {b}："
                     f"已下调请把 baseline 同步改成 {cap}（长记忆只许跟着降）")


def _report(files, tracked_files, entries, cap, missing, warns, fails):
    print(f"md 文件 {len(files)} 个，跟踪文件 {len(tracked_files)} 个")
    print(f"grandfather {len(entries)} 条，ENTRY_CAP {cap}，失效引用 {len(missing)} 条")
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


def main():
    unmet = precondition_failures()
    if unmet:
        print("UNVERIFIED(%s)：声明核对需要 git 工作树 + HEAD~1（浅克隆 fetch-depth=2 即可，不要求全历史）；"
              "在非 git 导出包或 HEAD~1 不可读的克隆上不能给 0（在仓库里重跑）" % ",".join(unmet))
        return 2
    tracked_files = tracked()
    files = md_files()
    readme = (ROOT / "README.md")
    fails = []
    # 空集合保护：md 被清空时 A/B 两类检查都零迭代 → 恒绿；跟踪文件为空时 B 类全部误判跳过
    if not files:
        print("FAIL 退化输入：仓内 0 个 .md —— 声明一致性没有检查对象")
        return 2
    if not tracked_files:
        print("FAIL 退化输入：git ls-files 与文件系统扫描都是 0 个文件")
        return 2
    if not readme.exists():
        # 原来 README 不存在就静默跳过 A 类；缺 README 本身就是声明缺失，必须红
        fails.append("README.md 不存在 —— 包索引检查没有对象，不能静默跳过")
    else:
        check_packages(readme.read_text(encoding="utf-8"), tracked_files, fails)

    missing = find_missing_paths(files, tracked_files)
    entries, cap = load_grandfather()
    missing_set = set(missing)

    _audit_entries(entries, missing, missing_set, fails)
    _audit_cap(entries, cap, fails)
    warns = check_reverse(tracked_files)
    return _report(files, tracked_files, entries, cap, missing, warns, fails)


if __name__ == "__main__":
    sys.exit(main())
