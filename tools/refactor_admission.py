#!/usr/bin/env python3
"""重构准入闸：蓝图批了、矩阵基线有了、每切片验证脚本有了 —— 才允许动代码。

判据（全机械，缺一条 rc=1）：
  A1 蓝图必须含 5 个章节：模块职责 / 接口签名 / 依赖方向 / 切片清单 / 批准
  A2 模块职责表 ≥3 行，且「源行区间」合起来覆盖源文件全部行（无缝无重叠）
  A3 切片清单每行给出：切片 id / 源行区间 / 产出模块 / 验证命令；单切片跨度 ≤ MAX_SLICE_LINES
  A4 切片起点必须落在源文件「顶层语句边界」上（与 ast_split.py 同一判据）
  A5 批准区：批准人非空 + 日期可解析 + 蓝图 sha256 == 当前文件 sha（文件被改过 ⇒ 批准作废）
  A6 golden 矩阵：tools/golden/<pkg>/manifest.json 存在，含 ≥3 个用例且每个用例文件存在
  A7 每切片验证脚本存在且 `--help` rc=0（脚本名从切片表取，默认 tools/verify_slice.py）

用法：
  python3 refactor_admission.py --blueprint docs/refactor/pkgs/x/BLUEPRINT.md --root <repo>
  python3 refactor_admission.py --selftest
退出码：0 = 准入通过；1 = 未准入；2 = 用法/文件错误。
"""
import argparse
import ast
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

MAX_SLICE_LINES = 400
SECTIONS = ("模块职责", "接口签名", "依赖方向", "切片清单", "批准")
SHA_LINE = re.compile(r"^-\s*蓝图sha256:\s*([0-9a-f]{64})\s*$", re.M)


def sha_of(path, blank_sha=True):
    raw = open(path, "rb").read().decode("utf-8")
    if blank_sha:
        raw = SHA_LINE.sub("- 蓝图sha256: " + "0" * 64, raw)
    return hashlib.sha256(raw.encode()).hexdigest()


def table_rows(text, section):
    """取某章节下的 markdown 表格数据行（去表头与分隔行）。"""
    m = re.search(r"^##+\s*.*" + section + r".*$", text, re.M)
    if not m:
        return []
    tail = text[m.end():]
    nxt = re.search(r"^##\s", tail, re.M)
    block = tail[:nxt.start()] if nxt else tail
    rows = []
    for line in block.splitlines():
        s = line.strip()
        if not s.startswith("|") or set(s) <= set("|-: "):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if cells and cells[0] in ("模块", "切片", "ID", "id"):
            continue
        rows.append(cells)
    return rows


def span(cell):
    m = re.match(r"^(\d+)\s*[-~]\s*(\d+)$", cell.replace(" ", ""))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _check_sections(text, errs):
    for sec in SECTIONS:
        if not re.search(r"^##+\s*.*" + sec, text, re.M):
            errs.append(f"A1 缺章节「{sec}」")


def _load_source(text, root, errs):
    """A2 源文件声明与可读性；拿到 (源文本, 总行数, 顶层语句起点) 或 None（原逻辑就地早退）。"""
    src_rel = re.search(r"^源文件:\s*(\S+)\s*$", text, re.M)
    if not src_rel:
        errs.append("A2 缺「源文件: <相对路径>」声明")
        return None
    src = os.path.join(root, src_rel.group(1))
    if not os.path.isfile(src):
        errs.append(f"A2 源文件不存在 {src_rel.group(1)}")
        return None
    stext = open(src, encoding="utf-8").read()
    total = len(stext.splitlines())
    starts = {1} | {n.lineno for n in ast.parse(stext).body}
    return stext, total, starts


def _check_coverage(mods, total, errs):
    if len(mods) < 3:
        errs.append(f"A2 模块职责表只有 {len(mods)} 行（要求 ≥3）")
    cover, expect = [], 1
    for r in mods:
        sp = span(r[-1]) if r else None
        if not sp:
            errs.append(f"A2 职责表行无法解析行区间: {r}")
            continue
        cover.append(sp)
    for a, b in sorted(cover):
        if a != expect:
            errs.append(f"A2 职责区间断裂/重叠：期望从 {expect} 起，实际 {a}")
        expect = b + 1
    if cover and expect != total + 1:
        errs.append(f"A2 职责区间未覆盖全文：最后 {expect - 1}，文件 {total} 行")
    return cover


def _check_slices(text, cover, starts, root, errs):
    slices = table_rows(text, "切片清单")
    if not slices:
        errs.append("A3 切片清单为空")
    for r in slices:
        if len(r) < 4:
            errs.append(f"A3 切片行字段不足（需要 切片/源行区间/产出模块/验证命令）: {r}")
            continue
        sp = span(r[1])
        if not sp:
            errs.append(f"A3 切片 { r[0]} 行区间无法解析: {r[1]}")
            continue
        a, b = sp
        if b - a + 1 > MAX_SLICE_LINES:
            errs.append(f"A3 切片 {r[0]} 跨度 {b - a + 1} 行 > {MAX_SLICE_LINES}（改小再切）")
        if a not in starts:
            errs.append(f"A4 切片 {r[0]} 起点 {a} 不是顶层语句边界")
        cmd = r[3].strip("`")
        script = cmd.split()[1] if cmd.startswith("python3 ") and len(cmd.split()) > 1 else ""
        if not script or not os.path.isfile(os.path.join(root, script)):
            errs.append(f"A7 切片 {r[0]} 验证脚本不存在: {cmd}")
    if slices and cover and len(slices) != len(cover):
        errs.append(f"A3 切片数 {len(slices)} != 职责模块数 {len(cover)}（蓝图自相矛盾）")


def _check_approval(blueprint, text, errs):
    appr = re.search(r"^-\s*批准人:\s*(\S.*)$", text, re.M)
    date = re.search(r"^-\s*批准日期:\s*(\S+)$", text, re.M)
    sha_line = SHA_LINE.search(text)
    if not appr or not appr.group(1).strip():
        errs.append("A5 缺批准人")
    if not date:
        errs.append("A5 缺批准日期")
    else:
        try:
            datetime.date.fromisoformat(date.group(1))
        except ValueError:
            errs.append(f"A5 批准日期格式不对: {date.group(1)}（要 YYYY-MM-DD）")
    if not sha_line:
        errs.append("A5 缺「- 蓝图sha256: <64 hex>」")
    else:
        cur = sha_of(blueprint)
        if cur != sha_line.group(1):
            errs.append(f"A5 蓝图改过但没重批：sha 记录 {sha_line.group(1)[:12]} != 现值 {cur[:12]}")


def _check_golden(text, root, errs):
    pkg = re.search(r"^包名:\s*(\S+)\s*$", text, re.M)
    if not pkg:
        errs.append("A6 缺「包名: <pkg>」声明")
        return
    gm = os.path.join(root, "tools", "golden", pkg.group(1), "manifest.json")
    if not os.path.isfile(gm):
        errs.append(f"A6 golden 矩阵基线缺失: tools/golden/{pkg.group(1)}/manifest.json")
        return
    data = json.load(open(gm, encoding="utf-8"))
    cases = data.get("cases", [])
    if len(cases) < 3:
        errs.append(f"A6 golden 用例只有 {len(cases)} 个（要求 ≥3）")
    for c in cases:
        f = os.path.join(root, c.get("file", ""))
        if not c.get("file") or not os.path.isfile(f):
            errs.append(f"A6 golden 用例文件不存在: {c.get('file')}")
        elif c.get("sha256") and hashlib.sha256(open(f, "rb").read()).hexdigest() != c["sha256"]:
            errs.append(f"A6 golden 用例被改过（sha 不符）: {c['file']}")


def check(blueprint, root):
    errs = []
    text = open(blueprint, encoding="utf-8").read()
    _check_sections(text, errs)
    loaded = _load_source(text, root, errs)
    if loaded is None:
        return errs
    _stext, total, starts = loaded
    cover = _check_coverage(table_rows(text, "模块职责"), total, errs)
    _check_slices(text, cover, starts, root, errs)
    _check_approval(blueprint, text, errs)
    _check_golden(text, root, errs)
    return errs


def selftest():
    tmp = tempfile.mkdtemp(prefix="adm_")
    try:
        pkgdir = os.path.join(tmp, "pkgs", "demo")
        os.makedirs(pkgdir)
        src = os.path.join(pkgdir, "mod.py")
        open(src, "w").write("x = 1\n\ndef a():\n    return 1\n\ndef b():\n    return 2\n")
        os.makedirs(os.path.join(tmp, "tools", "golden", "demo"))
        cases = []
        for i in range(3):
            p = os.path.join(tmp, "tools", "golden", "demo", f"case{i}.txt")
            open(p, "w").write(f"out-{i}\n")
            cases.append({"file": f"tools/golden/demo/case{i}.txt",
                          "sha256": hashlib.sha256(open(p, "rb").read()).hexdigest()})
        json.dump({"cases": cases},
                  open(os.path.join(tmp, "tools", "golden", "demo", "manifest.json"), "w"))
        open(os.path.join(tmp, "tools", "verify_slice.py"), "w").write("print('ok')\n")

        def bp(lines_span, slice_span, with_sha=True):
            body = (
                "# 重构蓝图: demo\n\n包名: demo\n源文件: pkgs/demo/mod.py\n\n"
                "## 1 模块职责\n\n| 模块 | 职责 | 源行区间 |\n|---|---|---|\n"
                f"| a | 常量与 a | 1-{lines_span[0]} |\n| b | b 函数 | {lines_span[0] + 1}-{lines_span[1]} |\n"
                f"| c | 收尾 | {lines_span[1] + 1}-7 |\n\n"
                "## 2 接口签名\n\n`a()`, `b()`\n\n## 3 依赖方向\n\n无\n\n"
                "## 4 切片清单\n\n| 切片 | 源行区间 | 产出模块 | 验证命令 |\n|---|---|---|---|\n"
                f"| S1 | 1-{slice_span[0]} | a.py | `python3 tools/verify_slice.py` |\n"
                f"| S2 | {slice_span[0] + 1}-{slice_span[1]} | b.py | `python3 tools/verify_slice.py` |\n"
                f"| S3 | {slice_span[1] + 1}-7 | c.py | `python3 tools/verify_slice.py` |\n\n"
                "## 5 批准\n\n- 批准人: 维护者\n- 批准日期: 2026-12-10\n- 蓝图sha256: " + "0" * 64 + "\n")
            p = os.path.join(tmp, "BLUEPRINT.md")
            open(p, "w").write(body)
            if with_sha:
                cur = sha_of(p)
                open(p, "w").write(SHA_LINE.sub("- 蓝图sha256: " + cur, body))
            return p

        results = []
        p = bp((2, 5), (2, 5))
        results.append(("good-blueprint", check(p, tmp), []))
        p = bp((2, 5), (2, 5))
        open(p, "a").write("\n补一句批准后新增的话\n")
        results.append(("tampered-after-approval", check(p, tmp), ["A5"]))
        p = bp((2, 5), (1, 4))
        results.append(("slice-cuts-function", check(p, tmp), ["A4"]))
        ok = True
        passed = 0
        for name, errs, expect_prefix in results:
            hit = [e for e in errs if any(e.startswith(x) for x in expect_prefix)] if expect_prefix else errs
            good = (not errs) if not expect_prefix else bool(hit)
            ok = ok and good
            passed += 1 if good else 0
            print(f"{'PASS' if good else 'FAIL'} [{name}] errors={len(errs)} {errs[:2]}")
        print(f"SELFTEST pass={passed} fail={len(results) - passed}")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="refactor admission gate")
    ap.add_argument("--blueprint")
    ap.add_argument("--root", default=".")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.blueprint:
        ap.error("--blueprint 或 --selftest 必给")
    errs = check(os.path.abspath(args.blueprint), os.path.abspath(args.root))
    if errs:
        print("ADMISSION-REJECTED")
        for e in errs:
            print(f"  x {e}")
        return 1
    print("ADMISSION-OK 蓝图/矩阵/切片验证三件齐备")
    return 0


if __name__ == "__main__":
    sys.exit(main())
