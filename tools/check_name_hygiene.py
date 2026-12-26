#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""声明核对·当前树名称卫生（迭代7-R4 / 迭代9-R2a 覆盖与解码加固）。

判据：`git ls-files` 列出的全部 tracked 文件里，不得出现内部别名 / 真实姓名（字面表见下）。
- 别名表以**码点转义**存放：本脚本自身不带字面，因此扫描结果不会被"扫描器自己"污染。
- 只管当前工作树（HEAD 树）；历史 commit message 的披露见 KNOWN_LIMITS.md（不改写历史）。
- 判据输入边界：trusted=本文件码点表；untrusted=工作树文件内容；derived=git ls-files 列表。
- 迭代9-R2a 三条加固（原实现是「静默 skip」的洞）：
  ① tracked-but-missing/不可读 → **不 skip**：列 MISSING 并给 rc=2（UNVERIFIED，不给绿）；
  ② 非 UTF-8（UTF-16 BOM / latin-1 / 任意二进制）→ 不再 `continue`：按 BOM→utf-16 / 回退
     utf-8(errors=replace)+latin-1 解码**照扫**（fail-closed 方向：宁可多扫不许漏扫）；
  ③ 覆盖率下限：scanned < tracked（除缺失外）或 scanned/tracked < MIN_COVERAGE(0.95) → rc=2。
输出：命中逐条 `HIT <file>:<line>`；无命中 `OK name-hygiene tracked=<N> scanned=<N> aliases=<M> hits=0`。
rc: 0=零命中且全覆盖；1=有命中；2=UNVERIFIED（git 不可用 / 有 tracked 缺失 / 覆盖率不足）。
跑法：python3 tools/check_name_hygiene.py [--selftest]
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIN_COVERAGE = 0.95
# 码点转义（勿改回字面；本行也不写代号字面，否则扫描器会命中自己）
# 迭代9-R2a：\u6768\u65db（错码点，永不可能命中）→ \u6768\u65f8（「姓名别名4」，U+65F8；旧表 typo 见 KNOWN_LIMITS）
ALIASES = ["\u5c0fD", "\u5218\u52c7", "\u6e38\u5b9d\u624d", "\u5d14\u8fdc\u6d9b",
           "\u6768\u65f8", "\u5e38\u9752", "\u4fdd\u548c", "\u957f\u9752",
           "\u0044\u0053\u0048"]


def _decode(raw: bytes):
    """返回解码后的文本（永远返回 str —— 不静默 skip）。BOM 优先，其次 utf-8，再回退 replace。"""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # 非 UTF-8：可能是 UTF-16 无 BOM（含 NUL 字节）或 latin-1/二进制 —— 照扫（fail-closed）
        if b"\x00" in raw[:4096]:
            for enc in ("utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(enc)
                except UnicodeDecodeError:
                    continue
        return raw.decode("utf-8", errors="replace")


def _scan(root: str):
    """返回 (rc, lines_to_print)。"""
    r = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True)
    if r.returncode != 0:
        return 2, ["UNVERIFIED(git-unavailable)：git ls-files 失败，无法判定当前树"]
    files = [f for f in r.stdout.splitlines() if f]
    hits, missing, scanned = [], [], 0
    for f in files:
        p = os.path.join(root, f)
        if not os.path.isfile(p):
            missing.append(f)          # 迭代9-R2a：tracked-but-missing 不再静默 skip
            continue
        try:
            with open(p, "rb") as fh:
                text = _decode(fh.read())
        except OSError:
            missing.append(f)
            continue
        scanned += 1
        for i, line in enumerate(text.splitlines(), 1):
            if any(a in line for a in ALIASES):
                hits.append((f, i))
    lines = ["HIT %s:%d" % (f, i) for f, i in hits]
    for f in missing:
        lines.append("MISSING %s" % f)
    total = len(files)
    cov = (scanned / total) if total else 1.0
    if hits:
        lines.append("FAIL name-hygiene hits=%d tracked_total=%d scanned=%d missing=%d aliases=%d"
                     % (len(hits), total, scanned, len(missing), len(ALIASES)))
        return 1, lines
    if missing or cov < MIN_COVERAGE:
        lines.append("UNVERIFIED(covered=%.0f%% < %.0f%% or missing=%d)：tracked_total=%d scanned=%d aliases=%d"
                     % (cov * 100, MIN_COVERAGE * 100, len(missing), total, scanned, len(ALIASES)))
        return 2, lines
    lines.append("OK name-hygiene tracked_total=%d scanned=%d missing=0 aliases=%d hits=0"
                 % (total, scanned, len(ALIASES)))
    return 0, lines


def main(root: str = None) -> int:
    rc, lines = _scan(root or ROOT)
    for ln in lines:
        print(ln)
    return rc


def selftest() -> int:
    """迭代9-R2a 夹具：tracked-missing / UTF-16 命中 / latin-1 命中 / 覆盖率下限 / 真实别名码点 / 干净。"""
    import shutil
    import tempfile
    alias = ALIASES[4]                      # 姓名别名4（修好码点的那条）
    ok = True
    tmp = tempfile.mkdtemp(prefix="nh-selftest-")

    def _mk(name, files):
        d = os.path.join(tmp, name)
        os.makedirs(d)
        subprocess.run(["git", "init", "-q", "-b", "main", d], check=True)
        for rel, data in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p) or d, exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-C", d, "commit", "-q", "-m", "seed"], check=True)
        return d

    def _chk(name, cond, detail=""):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + (" " + str(detail) if detail else ""))
        ok = ok and cond

    try:
        # ① 干净仓 → 0
        d1 = _mk("clean", {"a.txt": b"hello\n"})
        rc1, _ = _scan(d1)
        _chk("selftest clean→rc=0", rc1 == 0, rc1)
        # ② 别名（修好的码点）在 utf-8 → 1
        d2 = _mk("hit", {"b.txt": (alias + "\n").encode("utf-8")})
        rc2, l2 = _scan(d2)
        _chk("selftest utf8 alias hit→rc=1", rc2 == 1 and any(x.startswith("HIT b.txt") for x in l2), rc2)
        # ③ UTF-16（带 BOM）里的别名 → 1（旧实现会 UnicodeDecodeError → skip → 假绿）
        d3 = _mk("u16", {"c.txt": ("x " + alias + "\n").encode("utf-16")})
        rc3, l3 = _scan(d3)
        _chk("selftest utf-16 alias hit→rc=1", rc3 == 1 and any("c.txt" in x for x in l3), rc3)
        # ④ latin-1（非 UTF-8）里的别名 → 1
        d4 = _mk("latin1", {"d.txt": b"caf\xe9 " + (alias + "\n").encode("utf-8")})
        rc4, l4 = _scan(d4)
        _chk("selftest 非UTF-8(混latin-1字节) alias hit→rc=1", rc4 == 1 and any("d.txt" in x for x in l4), (rc4, l4[:1]))
        # ⑤ tracked-but-missing → 2（不静默 skip）
        d5 = _mk("missing", {"e.txt": b"clean\n"})
        os.remove(os.path.join(d5, "e.txt"))
        rc5, l5 = _scan(d5)
        _chk("selftest tracked-but-missing→rc=2 且列 MISSING", rc5 == 2 and any("MISSING e.txt" in x for x in l5), rc5)
        # ⑥ 覆盖率下限：scanned < 95% → 2（用 missing 造）
        d6 = _mk("cov", {"f%d.txt" % i: b"clean\n" for i in range(20)})
        for i in range(3):
            os.remove(os.path.join(d6, "f%d.txt" % i))
        rc6, _ = _scan(d6)
        _chk("selftest 覆盖率<95%→rc=2", rc6 == 2, rc6)
        # ⑦ 别名表：姓名别名4 码点必须是 U+65F8（不是 typo 的 U+65DB）
        _chk("selftest 别名码点含 姓名别名4(U+65F8) 且不含 typo U+65DB",
             ("\u6768\u65f8" in ALIASES) and ("\u6768\u65db" not in ALIASES), None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST name-hygiene " + ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
