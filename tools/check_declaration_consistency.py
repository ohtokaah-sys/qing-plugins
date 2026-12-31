"""Q5 声明一致性检查：文档声称的东西必须真的在仓库里（反之给 WARN）。

三类检查：
  A 包索引：README 表格里 `pkg-name` 形式的包名，必须存在于 packages/<pkg>/
  B 文件引用：README/其他 md 里反引号包裹的仓库内路径，必须 git ls-files 命中
    - 跳过：目录、外部约定路径（以 / 或 ~ 开头）、URL、非路径词（不含 . 或 /）
  C 反向 WARN（不算红）：packages/ 下 .py 至少被一处 md 提到；未提到的列出但只 WARN

grandfather 白名单（tools/declaration_grandfather.txt）只许下降，不许新增：
  - 每行 = 文档路径 \t 引用路径 \t 理由与失效判据（第三列必填，缺了直接 FAIL）
  - 文件头必须有 `# ENTRY_CAP=<n>`；条目数 > 上限 → FAIL
  - ENTRY_CAP 相对受保护 base（origin/main 的 merge-base / --base <rev>）只许降不许升 → 升了 FAIL
    迭代9-R1：base 不可锚或 base 上 baseline/ENTRY_CAP 都读不到 → UNVERIFIED(rc=2)，不给绿；
    不再看同仓 HEAD~1 与工作区 baseline 自证。CI 需能读 origin/main（fetch-depth: 0）或显式 --base。
  - 条目已失效（引用现在存在 / 文档已不再引用）→ FAIL，逼你删条目

退出码：A/B 有违规 → 2；只有 WARN → 0。
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# T5c6：--root <dir>（judge view 只读评估：git 跟踪清单/文档/基线都取该目录；anchor 仍只来自 --anchor-sha/策略，不用 --root 绕过）
for _i, _a in enumerate(sys.argv[1:]):
    if _a == "--root" and _i + 3 <= len(sys.argv):
        ROOT = pathlib.Path(sys.argv[_i + 2]).resolve()
    elif _a.startswith("--root="):
        ROOT = pathlib.Path(_a.split("=", 1)[1]).resolve()
GRANDFATHER = ROOT / "tools" / "declaration_grandfather.txt"
EXTERNAL_PREFIX = ("/", "~", "http://", "https://", "git@")

# 迭代7-R2：输入信任边界表 + 前置条件（R3 元测试断言非空；声明核对依赖 git 证据，缺前置必须显式 UNVERIFIED）
INPUT_BOUNDARY = {
    "trusted": ["tools/declaration_grandfather.txt（含 ENTRY_CAP 头）", "git ls-files 输出（固定命令）"],
    "untrusted": ["README/md 反引号里的路径文本", "文件系统扫描结果（可能与 git 索引不一致）"],
    "derived": ["tracked_files（git ls-files）", "grandfather 条目与上限"],
}
PRECONDITIONS = ("git_worktree", "base_anchor")


def _git_ok(*args: str) -> bool:
    r = subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True)
    return r.returncode == 0


def _git(*args: str):
    return subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True)


def _rev_commit(rev: str) -> str:
    if not rev:
        return ""
    r = _git("rev-parse", "--verify", "--quiet", rev + "^{commit}")
    return r.stdout.strip() if r.returncode == 0 else ""


def _explicit_base_arg() -> str:
    """显式 `--base <rev>` / `--base=<rev>`（argv，显式留痕）。"""
    argv = list(sys.argv[1:])
    for i, a in enumerate(argv):
        if a == "--base" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--base="):
            return a.split("=", 1)[1]
    return ""


# 受保护 base 候选（远程跟踪分支——只有维护者能推进；PR 作者改不了）
PROTECTED_BASE_REFS = ("origin/main", "origin/master", "refs/remotes/origin/main", "refs/remotes/origin/master")


POLICY_PATH = ROOT / "release-gate.policy.yaml"


def _explicit_anchor_arg() -> str:
    """迭代10-T3-fix：CI 顶层解析后显式传入的 `--anchor-sha <sha>`（不是 --base/本地 ref）。"""
    argv = list(sys.argv[1:])
    for i, a in enumerate(argv):
        if a == "--anchor-sha" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--anchor-sha="):
            return a.split("=", 1)[1]
    return ""


_HEX40 = __import__("re").compile(r"^[0-9a-f]{40}$")


def _valid_anchor_hint(sha: str) -> str:
    """顶层传入的 anchor sha：交给 anchor_provider.resolve_explicit（与 policy 锚共用
    tools.gate.anchor 同一套不变量）。R15-B4：不再自建祖先/自锚判断 —— judge view
    （.git/GATE_JUDGE_VIEW）走 provider-view，普通仓走 provider（自锚/非祖先仍拒）。"""
    s = (sha or "").strip()
    if not s:
        return ""
    _tool_dir = str(pathlib.Path(__file__).resolve().parent)
    for _d in (_tool_dir, str(ROOT / "tools")):
        if _d not in sys.path:
            sys.path.append(_d)
    import anchor_provider as ap  # 不可用 → 调用方按 UNVERIFIED 处理
    pol = ap.load_policy(str(ROOT / "release-gate.policy.yaml"))
    if not isinstance(pol, dict):
        return ""
    res = ap.resolve_explicit(pol.get("anchor") or {}, pol.get("repo") or {}, s, repo=str(ROOT))
    return res["sha"] if (res.get("rc") == 0 and res.get("sha")) else ""


def base_anchor():
    """迭代10-T3 外锚：只认 policy.anchor.provider（event/api/tag/ledger）解析出的受保护锚。

    T3-fix：CI 顶层 ci_entry 解析一次后可用 `--anchor-sha <sha>` 传入（省嵌套网络）；仍拒绝
    `--base`/本地 ref。显式锚校验走 anchor_provider.resolve_explicit（R15-B4：与 policy 锚
    同一套不变量）；显式锚给了但被拒 → UNVERIFIED，不回落到 policy 锚。
    无 policy / 无锚 / 锚不可用 / replace/grafts → ("", 原因) → UNVERIFIED(rc=2)。
    """
    ex = _explicit_base_arg()
    if ex:
        return "", "explicit-base-rejected(T3: anchor only from policy.anchor)"
    raw_hint = (_explicit_anchor_arg() or "").strip()
    if raw_hint:
        try:
            hint = _valid_anchor_hint(raw_hint)
        except Exception as exc:  # noqa: BLE001 - provider 不可用 → UNVERIFIED（fail-closed）
            return "", "anchor-unverified:provider-error:%r" % (exc,)
        if hint:
            return hint, "ci-top-level-anchor-sha"
        return "", "anchor-unverified:explicit-anchor-rejected"
    _tool_dir = str(pathlib.Path(__file__).resolve().parent)
    for _d in (_tool_dir, str(ROOT / "tools")):
        if _d not in sys.path:
            sys.path.append(_d)
    ap = None
    try:
        import anchor_provider as ap
    except Exception as exc:  # noqa: BLE001 - provider 不可用 → UNVERIFIED
        return "", "anchor-provider-unavailable:%r" % (exc,)
    res = ap.anchor_from_policy(str(ROOT / "release-gate.policy.yaml"), repo=str(ROOT))
    if res.get("rc") != 0 or not res.get("sha"):
        return "", "anchor-unverified:" + str(res.get("error") or "no-anchor")
    return res["sha"], (res.get("source") or "policy-anchor")


def _show_file(rev: str, rel: str):
    r = _git("show", f"{rev}:{rel}")
    return r.stdout if r.returncode == 0 else ""


def anchor_cap(rev: str = ""):
    """锚定提交上的 ENTRY_CAP 下限 = min(base 上的 ENTRY_CAP, base 上的 entry_cap_baseline 的 min_entry_cap)。
    任一样缺/不可读 → None（调用方按 UNVERIFIED 处理，不给绿）。"""
    sha = rev or base_anchor()[0]
    if not sha:
        return None
    gc = _cap_of(_show_file(sha, "tools/declaration_grandfather.txt"))
    try:
        import json
        v = json.loads(_show_file(sha, "tools/entry_cap_baseline.json") or "{}").get("min_entry_cap")
    except (ValueError, TypeError, AttributeError):
        v = None
    if gc is None or not isinstance(v, int) or isinstance(v, bool):
        return None
    return min(gc, v)


def _policy_readable() -> str:
    """T6a：policy 必须存在且可解析为 YAML 映射且有 anchor 段；否则返回原因串（fail-closed，不因 --anchor-sha 显式传入而跳过）。"""
    if not POLICY_PATH.is_file():
        return "policy-missing"
    try:
        txt = POLICY_PATH.read_text(encoding="utf-8")
    except OSError:
        return "policy-unreadable"
    try:
        if str(ROOT) not in sys.path:
            sys.path.append(str(ROOT))
        from tools import yaml_mini as _ym
        doc = _ym.load(txt)
    except Exception:  # noqa: BLE001  # reason: 解析失败按 precondition 未满足（fail-closed）
        return "policy-unparseable"
    if not isinstance(doc, dict) or not isinstance(doc.get("anchor"), dict):
        return "policy-no-anchor-section"
    return ""


def precondition_failures() -> list[str]:
    """返回未满足的前置条件名（空=全部满足）。判断不了 ⇒ 算未满足（fail-closed）。"""
    unmet: list[str] = []
    pol_err = _policy_readable()
    if pol_err:
        unmet.append(pol_err)
    if not _git_ok("rev-parse", "--is-inside-work-tree"):
        unmet.append("no-git-worktree")
    else:
        sha, _why = base_anchor()
        if not sha:
            unmet.append("no-base-anchor")
        elif anchor_cap(sha) is None:
            unmet.append("no-base-baseline")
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
    """ENTRY_CAP 下限（迭代9-R1：外部锚）—— 只认受保护 base 上的值（见 base_anchor()）：
    base 版 declaration_grandfather 的 ENTRY_CAP 与 base 版 entry_cap_baseline.json 取最小。
    base 不可锚 / 两样都读不到 → None → precondition_failures() 判 UNVERIFIED（不给绿）。
    为什么洗不掉「同提交抬 ENTRY_CAP + baseline」：比的是 base 上的旧值，被审提交里怎么改都不参与比较。
    """
    return anchor_cap()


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


def _repo_name_prefix():
    """T6b1：从 policy.repo.slug 取仓名尾段；读不到 → 空串（不猜测、不静默放行）。"""
    try:
        if str(ROOT) not in sys.path:
            sys.path.append(str(ROOT))
        from tools import yaml_mini as _ym
        doc = _ym.load(POLICY_PATH.read_text(encoding="utf-8"))
        slug = str(((doc or {}).get("repo") or {}).get("slug") or "")
        return slug.rsplit("/", 1)[-1] if "/" in slug else ""
    except Exception:  # noqa: BLE001  # reason: 仓名读不到则不做前缀归一（保持原引用）
        return ""


def _normalize_ref(ref):
    """反引号引用归一；返回 None 表示按规则跳过（外部路径/占位/非路径词）。"""
    _pref = _repo_name_prefix() + "/"
    if _pref != "/" and ref.startswith(_pref):   # 文档以仓名打头时按仓根解析（仓名来自 policy）
        ref = ref[len(_pref):]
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

    # 5) ENTRY_CAP 相对受保护 base 只许降不许升（迭代9-R1：外部锚，不再看同仓 HEAD~1/baseline 自证）
    prev = prior_cap()
    if prev is None:
        fails.append("ENTRY_CAP 无法与受保护 base 比较（base 锚/基线不可读）—— UNVERIFIED，不给绿")
    elif cap is not None and cap > prev:
        fails.append(f"grandfather ENTRY_CAP {prev} → {cap}：上限只许下降不许上升"
                     f"（受保护 base 上的旧值；同提交改 baseline 也不参与比较）")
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
        print("UNVERIFIED(%s)：声明核对需要 git 工作树 + 受保护 base（迭代10-T3：只认 release-gate.policy.yaml"
              " 的 anchor.provider=event|api|tag|ledger；--base/origin-main 回退已废弃）；"
              "在无 policy、无锚、或 anchor 上 baseline/ENTRY_CAP 不可读时不能给 0"
              % ",".join(unmet))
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
