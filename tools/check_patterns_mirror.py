#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patterns.yaml ↔ patterns.json 语义一致检查（迭代6-Q S4）。

`packages/destructive-gate/rules/patterns.py` 的注释承诺「与 patterns.yaml 同源，由 CI 校验一致」。
本脚本就是那个 CI 校验：

  · 语义比较（解析后结构相等；YAML 的 date 归一成 ISO 字符串；忽略键顺序）。
  · 无 PyYAML 时**诚实 SKIP**：rc=77 + 一行「SKIP … 不能校验」，不当绿也不当红
    （ci_checks.patterns_mirror 把 77 记成 status=skip，SUMMARY 里 skip 可见）。
  · 自带变异夹具（默认开，`--no-selftest` 可关）：拿一份临时副本改 patterns.json 任一键值
    ⇒ 同一比较函数必须报红（rc=1）；还原 ⇒ 必须转绿（rc=0）。这是为了让「检查会红」
    本身有夹具，不是只写在文档里。

实测背景：加这条检查时立刻抓到真漂移——yaml 有 33 条、json 只有 32 条（缺 REDIR-001，
零依赖环境读 json 会少一条规则）。修复是把 json 从 yaml 逐条重生成（diff 仅新增 REDIR-001）。

用法：python3 tools/check_patterns_mirror.py [--yaml P] [--json P] [--no-selftest]
rc：0=一致且夹具绿 / 1=漂移或夹具红 / 77=缺 PyYAML 显式 SKIP
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_YAML = os.path.join(ROOT, "packages", "destructive-gate", "patterns.yaml")
DEFAULT_JSON = os.path.join(ROOT, "packages", "destructive-gate", "patterns.json")
RC_SKIP = 77


def _norm(x):
    if isinstance(x, dict):
        return {k: _norm(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_norm(v) for v in x]
    if isinstance(x, (datetime.date, datetime.datetime)):
        return x.isoformat()
    return x


def compare_struct(yaml_obj, json_obj) -> list[str]:
    """返回差异列表（空 = 语义一致）。按 id 对齐后逐条比，便于定位。"""
    y, j = _norm(yaml_obj), _norm(json_obj)
    diffs: list[str] = []
    for key in sorted(set(y) | set(j)):
        if key == "patterns":
            continue
        if y.get(key) != j.get(key):
            diffs.append(f"顶层键 {key}: yaml={y.get(key)!r} json={j.get(key)!r}")
    yp = {p.get("id"): p for p in y.get("patterns", [])}
    jp = {p.get("id"): p for p in j.get("patterns", [])}
    for pid in sorted(set(yp) - set(jp), key=str):
        diffs.append(f"yaml 有 json 无: {pid}")
    for pid in sorted(set(jp) - set(yp), key=str):
        diffs.append(f"json 有 yaml 无: {pid}")
    for pid in sorted(set(yp) & set(jp), key=str):
        if yp[pid] != jp[pid]:
            fields = sorted(set(yp[pid]) | set(jp[pid]))
            bad = [f for f in fields if yp[pid].get(f) != jp[pid].get(f)]
            diffs.append(f"规则 {pid} 字段不同: {', '.join(bad)}")
    return diffs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yaml", default=DEFAULT_YAML)
    ap.add_argument("--json", default=DEFAULT_JSON)
    ap.add_argument("--no-selftest", action="store_true")
    args = ap.parse_args(argv)

    try:
        import yaml
    except Exception as exc:  # noqa: BLE001
        print(f"SKIP patterns-mirror 不能校验：缺可选依赖 PyYAML（{exc}）", flush=True)
        return RC_SKIP

    def load_pair(yp: str, jp: str):
        with open(yp, encoding="utf-8") as fh:
            y = yaml.safe_load(fh)
        with open(jp, encoding="utf-8") as fh:
            j = json.load(fh)
        return y, j

    y, j = load_pair(args.yaml, args.json)
    diffs = compare_struct(y, j)
    if diffs:
        print(f"FAIL patterns-mirror 漂移 {len(diffs)} 处：")
        for d in diffs:
            print("  - " + d)
        return 1
    print(f"OK patterns-mirror 语义一致：yaml==json（规则 {len(j.get('patterns', []))} 条）")

    if args.no_selftest:
        return 0

    # 变异夹具：改 json 任一键值 ⇒ 必须红；还原 ⇒ 必须绿
    tmpd = tempfile.mkdtemp(prefix="patterns-mirror-selftest-")
    try:
        mut_json = os.path.join(tmpd, "patterns.json")
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(j, fh, ensure_ascii=False, indent=1)
        y0, j0 = load_pair(args.yaml, mut_json)
        if compare_struct(y0, j0):
            print("FAIL patterns-mirror selftest 基线副本不一致（未变异就红）")
            return 1
        mut = copy.deepcopy(j0)
        first = mut["patterns"][0]
        first["block"] = not bool(first.get("block"))
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(mut, fh, ensure_ascii=False, indent=1)
        y1, j1 = load_pair(args.yaml, mut_json)
        red = compare_struct(y1, j1)
        if not red:
            print("FAIL patterns-mirror selftest 变异（改 block 键值）后没有变红——检查形同虚设")
            return 1
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(j0, fh, ensure_ascii=False, indent=1)
        y2, j2 = load_pair(args.yaml, mut_json)
        if compare_struct(y2, j2):
            print("FAIL patterns-mirror selftest 还原后仍红")
            return 1
        print(f"OK patterns-mirror selftest 变异→红（{red[0]}），还原→绿")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
