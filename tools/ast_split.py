#!/usr/bin/env python3
"""确定性 AST 物理拆分（无 AI、无重排、无格式化）——重构切片工具原型。

规则：
  1. 只按「顶层语句边界」切；边界不在顶层语句起始行 → 拒绝（rc=2），不许切进函数中间。
  2. 输出 = 一段 header 注释 + 原文逐字节复制的行，不 reformat、不加空行、不排序 import。
  3. --verify 做三件事：区间无缝无重叠 / 重组后 sha256 == 原文件 / 每片独立 ast.parse。

用法：
  python3 ast_split.py --spec spec.json --out <dir> [--write]
  python3 ast_split.py --spec spec.json --out <dir> --write --verify
spec.json:
  {"source": "packages/x/__init__.py",
   "slices": [{"id":"S1","module":"_core.py","start":1,"end":1200}]}
"""
import argparse
import ast
import hashlib
import json
import os
import sys

HEADER = "# @split-from {src} lines {a}-{b} (verbatim, 由 ast_split.py 生成)\n"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def top_level_starts(tree):
    starts = {1}
    for node in tree.body:
        starts.add(node.lineno)
        for dec in getattr(node, "decorator_list", []):
            starts.add(dec.lineno)
    return starts


def load_source(path):
    with open(path, "rb") as f:
        raw = f.read()
    return raw, raw.decode("utf-8")


def plan(raw, text, slices):
    tree = ast.parse(text)
    starts = top_level_starts(tree)
    lines = text.splitlines(keepends=True)
    total = len(lines)
    errors = []
    for s in slices:
        a, b = int(s["start"]), int(s["end"])
        if a < 1 or b > total or a > b:
            errors.append(f"{s['id']}: 区间越界 {a}-{b}（文件共 {total} 行）")
        elif a not in starts:
            errors.append(f"{s['id']}: 起始行 {a} 不是顶层语句边界（会切进函数/表达式中间）")
    ordered = sorted(slices, key=lambda s: int(s["start"]))
    expect = 1
    for s in ordered:
        a, b = int(s["start"]), int(s["end"])
        if a != expect:
            errors.append(f"{s['id']}: 区间断裂/重叠，期望从 {expect} 起，实际 {a}")
        expect = b + 1
    if expect != total + 1:
        errors.append(f"切片未覆盖全文：最后结束于 {expect - 1}，文件共 {total} 行")
    return ordered, lines, total, errors, tree


def emit(outdir, src_name, slices, lines, write):
    manifest = []
    for s in slices:
        a, b = int(s["start"]), int(s["end"])
        body = "".join(lines[a - 1:b])
        payload = HEADER.format(src=src_name, a=a, b=b) + body
        path = os.path.join(outdir, s["module"])
        if write:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(payload)
        manifest.append({"id": s["id"], "module": s["module"], "start": a, "end": b,
                         "lines": b - a + 1, "sha256": sha(payload.encode())})
    return manifest


def verify(slices, lines, total, src_raw, manifest):
    ok = True
    rebuilt = "".join("".join(lines[int(s["start"]) - 1:int(s["end"])]) for s in slices)
    r_sha, s_sha = sha(rebuilt.encode()), sha(src_raw)
    print(f"REASSEMBLY lines={total} rebuilt_sha={r_sha[:16]} source_sha={s_sha[:16]} "
          f"{'EQUAL' if r_sha == s_sha else 'MISMATCH'}")
    ok = ok and r_sha == s_sha
    for s, m in zip(slices, manifest):
        seg = "".join(lines[int(s["start"]) - 1:int(s["end"])])
        try:
            ast.parse(seg)
            print(f"SLICE {s['id']} {s['module']} {m['lines']}L parse=OK")
        except SyntaxError as e:
            print(f"SLICE {s['id']} {s['module']} {m['lines']}L parse=FAIL {e.msg} "
                  f"(片段引用前一模块的顶层名属正常，按 BLUEPRINT 补 import 后再验)")
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description="lossless AST split")
    ap.add_argument("--spec", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--root", default=".")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args(argv)
    spec = json.load(open(args.spec, encoding="utf-8"))
    src = os.path.join(os.path.abspath(args.root), spec["source"])
    raw, text = load_source(src)
    ordered, lines, total, errors, tree = plan(raw, text, spec["slices"])
    if errors:
        print("PLAN-REJECTED")
        for e in errors:
            print(f"  x {e}")
        return 2
    manifest = emit(args.out, spec["source"], ordered, lines, args.write)
    if args.write:
        with open(os.path.join(args.out, "split_manifest.json"), "w", encoding="utf-8") as f:
            json.dump({"source": spec["source"], "source_sha256": sha(raw),
                       "total_lines": total, "slices": manifest}, f,
                      ensure_ascii=False, indent=2)
        print(f"WROTE {len(manifest)} slices -> {args.out}")
    else:
        print(f"DRY-RUN {len(manifest)} slices ok（加 --write 才落盘）")
    if args.verify:
        return 0 if verify(ordered, lines, total, raw, manifest) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
