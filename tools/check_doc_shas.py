#!/usr/bin/env python3
"""docs 里的 commit SHA 可达性检查（影子期只 WARN，不判红）。

为什么存在：历史被重写后，旧提交号在本仓 `git cat-file` 里已经查不到，文档却还把它
写成「检出/核对入口」。读文档的人照着 checkout 会直接踩空，而他没有任何提示。
这里把「文档里的提交号」当数据现读一遍，查不到且同段没有声明的，记 WARN。

判据（全部可机械复现）：
- 候选：`*.md` 里 7–40 位十六进制串，且至少含一个 a–f 字母。纯数字串按日期/计数
  处理，64 位 sha256 因长度越界天然不入候选。
- 命中后先看同一段落块（空行分块）有没有声明：不可达 | 重写 | 已失效 | 历史留档 |
  历史记录 | 快照内容见本文件 —— 有声明记「已声明」，不出 WARN。
- md5 / sha1 / sha256 / sha512 / 指纹 / checksum 所在行整行跳过：那是摘要，不是 git 对象。
- FILE_WAIVERS 里的文件整份跳过，理由写在常量上。

退出码：影子期恒为 0（WARN 只打印不判红）。`--strict` 时有 WARN 即 1 ——
判红要主控批，别自己把闸门调成红。

用法：
    python3 tools/check_doc_shas.py              # 扫全仓 *.md
    python3 tools/check_doc_shas.py docs/        # 只扫指定目录/文件
    python3 tools/check_doc_shas.py --strict     # 影子期外：WARN 判红
    python3 tools/check_doc_shas.py --selftest   # 双夹具自检（死 SHA 必 WARN / 现读必静默）
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# 文件级豁免：这些 md 里的 hex 不是 git 对象。新增一条必须写清理由。
FILE_WAIVERS = {
    "docs/AUDIT_RESPONSE_LEDGER.md": "表内 12 位 hex 是复核指纹（sha256 前 12 位），不是提交号",
}

# 同段落块出现任一词 ⇒ 该引用已自我声明为不可达/留档，不算 WARN。
MARKERS = ("不可达", "重写", "已失效", "历史留档", "历史记录", "快照内容见本文件")

# 摘要行：整行跳过（md5/sha256 片段与 7 位短号同形，只能靠上下文区分）。
# 「队列」是因为本仓把审查队列条目编号写成 8 位 hex，也不是 git 对象。
RE_NOISE = re.compile(r"md5|sha1|sha256|sha512|指纹|checksum|队列", re.I)

# 前面紧贴下划线的是标识符/任务号（`t_7a2279ef`），不是独立十六进制串。
RE_HEX = re.compile(r"(?<![0-9A-Za-z_])[0-9a-fA-F]{7,40}(?![0-9A-Za-z])")
RE_LETTER = re.compile(r"[a-fA-F]")


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def _reachable(sha: str) -> bool:
    return _git("cat-file", "-t", sha).returncode == 0


def _blocks(lines: list[str]) -> list[str]:
    """按空行切块，返回每个非空块的文本。"""
    blocks: list[str] = []
    cur: list[str] = []
    for line in lines:
        if line.strip():
            cur.append(line)
        elif cur:
            blocks.append("\n".join(cur))
            cur = []
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def _fence_noise_lines(lines: list[str]) -> set[int]:
    """围栏代码块里若有 md5sum/sha256sum，块内的裸摘要不是 git 对象，整块跳过。"""
    skip: set[int] = set()
    start = -1
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            if start < 0:
                start = i
            else:
                if RE_NOISE.search("\n".join(lines[start : i + 1])):
                    skip.update(range(start, i + 1))
                start = -1
    return skip


def _iter_md(targets: list[str]) -> list[Path]:
    if not targets:
        paths = sorted(ROOT.rglob("*.md"))
    else:
        paths = []
        for t in targets:
            p = Path(t if Path(t).is_absolute() else ROOT / t)
            if p.is_dir():
                paths.extend(sorted(p.rglob("*.md")))
            elif p.is_file():
                paths.append(p)
    return [p for p in paths if ".git" not in p.parts]


def scan(paths: list[Path]) -> dict:
    stats = {"files": 0, "candidates": 0, "ok": 0, "declared": 0, "warn": 0}
    warns: list[str] = []
    for path in paths:
        try:
            rel = path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            rel = str(path)
        if rel in FILE_WAIVERS:
            print(f"WAIVE {rel} —— {FILE_WAIVERS[rel]}")
            continue
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        # 行号 → 所属块号（空行记 -1）
        block_for: list[int] = []
        block_id = -1
        in_block = False
        for line in lines:
            if line.strip():
                if not in_block:
                    block_id += 1
                    in_block = True
                block_for.append(block_id)
            else:
                in_block = False
                block_for.append(-1)
        blocks = _blocks(lines)
        fence_skip = _fence_noise_lines(lines)
        stats["files"] += 1
        for idx, line in enumerate(lines):
            if idx in fence_skip or RE_NOISE.search(line):
                continue
            for m in RE_HEX.finditer(line):
                cand = m.group(0)
                if not RE_LETTER.search(cand):
                    continue
                stats["candidates"] += 1
                if _reachable(cand):
                    stats["ok"] += 1
                    continue
                bid = block_for[idx]
                block_text = blocks[bid] if 0 <= bid < len(blocks) else line
                if any(mk in block_text for mk in MARKERS):
                    stats["declared"] += 1
                    continue
                stats["warn"] += 1
                warns.append(f"WARN {rel}:{idx + 1} `{cand}` 不可达，且同段没有声明")
    for w in warns:
        print(w)
    print(
        f"SCANNED {stats['files']} files / {stats['candidates']} hex candidates："
        f"可达 {stats['ok']}，已声明不可达 {stats['declared']}，WARN {stats['warn']}"
    )
    if stats["warn"]:
        print("影子期口径：WARN 不判红（判红要主控批，加 --strict 才 1）")
    return stats


def _selftest() -> int:
    """双夹具：①死 SHA 必须 WARN；②现读 HEAD 必须无 WARN。"""
    tmp = Path(tempfile.mkdtemp(prefix="doc-sha-fixture-"))
    head = _git("rev-parse", "--short", "HEAD").stdout.strip()
    dead = tmp / "dead.md"
    dead.write_text("- 核对请 `git show deadbeefdeadbeefdeadbeefdeadbeefdeadbeef`。\n", encoding="utf-8")
    live = tmp / "live.md"
    live.write_text(f"- 生成时 HEAD：`{head}`，工作树干净。\n", encoding="utf-8")
    rc = 0
    got = scan([dead])
    if got["warn"] == 1:
        print("PASS 夹具①：死 SHA 判 WARN")
    else:
        print(f"FAIL 夹具①：期望 WARN=1，实得 {got['warn']}")
        rc = 1
    got = scan([live])
    if got["warn"] == 0 and got["ok"] >= 1:
        print(f"PASS 夹具②：现读引用 `{head}` 无 WARN")
    else:
        print(f"FAIL 夹具②：期望 WARN=0 且可达，实得 WARN={got['warn']} ok={got['ok']}")
        rc = 1
    return rc


def main(argv: list[str]) -> int:
    strict = "--strict" in argv
    if "--selftest" in argv:
        return _selftest()
    targets = [a for a in argv if not a.startswith("--")]
    if _git("rev-parse", "--is-inside-work-tree").returncode != 0:
        print(f"SKIP 不是 git 工作树：{ROOT}")
        return 0
    stats = scan(_iter_md(targets))
    if strict and stats["warn"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
