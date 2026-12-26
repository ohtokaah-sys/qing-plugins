#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patterns.yaml ↔ patterns.json 语义一致检查（迭代6-Q S4 + 迭代7-Q 严格序列比较）。

`packages/destructive-gate/rules/patterns.py` 的注释承诺「与 patterns.yaml 同源，由 CI 校验一致」。
本脚本就是那个 CI 校验：

  · 严格序列比较（迭代7-Q：旧实现按 id 建 dict，重复 id 被后项覆盖、列表顺序漂移看不见；
    现在比条数、顺序、重复 id、以及每项全部字段的语义相等；YAML date 归一成 ISO 字符串）。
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


def _pid(p):
    return p.get("id") if isinstance(p, dict) else None


def compare_struct(yaml_obj, json_obj) -> list[str]:
    """返回差异列表（空 = 语义一致）。

    迭代7-Q：**按序列严格比较**（旧实现按 id 建 dict：重复 id 后项覆盖前项、条目顺序调换
    都看不见 ⇒ 假绿）。判据：顶层键全等；patterns 是列表且条数相等；各自无重复 id
    （缺 id 也按 None 参与，重复同样报）；逐下标 id 一致 + 每项全部字段语义相等；
    多出/少掉的条目逐条列下标与 id。

    迭代8-P：**空集合必红**（旧实现两边都缺 `patterns` 或都是空列表时 yp==jp==[]
    ⇒ 空==空 假绿）。判据：顶层须是映射、两边都须有 `patterns` 键、且两边条数都 >0；
    缺字段/空列表/空文件（None）逐条列出差异，rc=1。
    """
    y, j = _norm(yaml_obj), _norm(json_obj)
    diffs: list[str] = []
    if not isinstance(y, dict):
        diffs.append(f"yaml 顶层不是映射: {type(y).__name__}")
    if not isinstance(j, dict):
        diffs.append(f"json 顶层不是映射: {type(j).__name__}")
    yd = y if isinstance(y, dict) else {}
    jd = j if isinstance(j, dict) else {}
    for key in sorted(set(yd) | set(jd)):
        if key == "patterns":
            continue
        if yd.get(key) != jd.get(key):
            diffs.append(f"顶层键 {key}: yaml={yd.get(key)!r} json={jd.get(key)!r}")
    if "patterns" not in yd:
        diffs.append("yaml 缺 patterns 字段")
    if "patterns" not in jd:
        diffs.append("json 缺 patterns 字段")
    yp, jp = yd.get("patterns"), jd.get("patterns")
    if not isinstance(yp, list) or not isinstance(jp, list):
        diffs.append(f"patterns 不是列表: yaml={type(yp).__name__} json={type(jp).__name__}")
        return diffs
    if not yp or not jp:
        diffs.append(f"patterns 集合为空（空==空 不算一致）: yaml={len(yp)} json={len(jp)}")
    if len(yp) != len(jp):
        diffs.append(f"规则条数不同: yaml={len(yp)} json={len(jp)}")
    for side, lst in (("yaml", yp), ("json", jp)):
        seen: dict = {}
        for idx, p in enumerate(lst):
            pid = _pid(p)
            if pid in seen:
                diffs.append(f"{side} 重复 id {pid!r}（下标 {seen[pid]} 与 {idx}）")
            else:
                seen[pid] = idx
    for idx in range(min(len(yp), len(jp))):
        a, b = yp[idx], jp[idx]
        aid, bid = _pid(a), _pid(b)
        if aid != bid:
            diffs.append(f"顺序/条目不同 下标 {idx}: yaml_id={aid!r} json_id={bid!r}")
            continue
        if a != b:
            if isinstance(a, dict) and isinstance(b, dict):
                fields = sorted(set(a) | set(b))
                bad = [f for f in fields if a.get(f) != b.get(f)]
                diffs.append(f"规则 {aid} 下标 {idx} 字段不同: {', '.join(bad)}")
            else:
                diffs.append(f"规则 {aid} 下标 {idx} 类型/内容不同: yaml={a!r} json={b!r}")
    for idx in range(min(len(yp), len(jp)), len(yp)):
        diffs.append(f"yaml 多出条目 下标 {idx}: id={_pid(yp[idx])!r}")
    for idx in range(min(len(yp), len(jp)), len(jp)):
        diffs.append(f"json 多出条目 下标 {idx}: id={_pid(jp[idx])!r}")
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
        # 迭代7-Q 夹具：重复 id / 条目顺序调换 / 34 vs 33 都必须红
        def _write_and_compare(obj):
            with open(mut_json, "w", encoding="utf-8") as fh:
                json.dump(obj, fh, ensure_ascii=False, indent=1)
            ya, jb = load_pair(args.yaml, mut_json)
            return compare_struct(ya, jb)

        dupl = copy.deepcopy(j0)
        dupl["patterns"].append(copy.deepcopy(dupl["patterns"][0]))
        red_dup = _write_and_compare(dupl)
        if not red_dup or not any("重复 id" in d or "规则条数不同" in d for d in red_dup):
            print("FAIL patterns-mirror selftest 重复 id 后没有变红")
            return 1
        swapped = copy.deepcopy(j0)
        swapped["patterns"][0], swapped["patterns"][1] = swapped["patterns"][1], swapped["patterns"][0]
        red_swap = _write_and_compare(swapped)
        if not red_swap:
            print("FAIL patterns-mirror selftest 顺序调换后没有变红")
            return 1
        extra = copy.deepcopy(j0)
        extra["patterns"].append(copy.deepcopy(extra["patterns"][0]))
        extra["patterns"][-1]["id"] = "EXTRA-999"
        red_cnt = _write_and_compare(extra)
        if not red_cnt or not any("规则条数不同" in d or "json 多出条目" in d for d in red_cnt):
            print("FAIL patterns-mirror selftest 条数不一致（%d vs %d）没有变红"
                  % (len(j0.get("patterns", [])), len(extra["patterns"])))
            return 1
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(j0, fh, ensure_ascii=False, indent=1)
        y2, j2 = load_pair(args.yaml, mut_json)
        if compare_struct(y2, j2):
            print("FAIL patterns-mirror selftest 还原后仍红")
            return 1
        # 迭代8-P 夹具：空集合/缺字段必须红（旧实现 空==空 假绿）；正常基线必须绿
        empty_y = os.path.join(tmpd, "fy.yaml")
        empty_j = os.path.join(tmpd, "fj.json")
        one = copy.deepcopy(j0)
        one["patterns"] = one["patterns"][:1]
        zero = copy.deepcopy(j0)
        zero["patterns"] = []

        def _rc_for(yw, jw):
            with open(empty_y, "w", encoding="utf-8") as fh:
                if yw is None:
                    fh.write("")
                else:
                    yaml.safe_dump(yw, fh, allow_unicode=True, sort_keys=False)
            with open(empty_j, "w", encoding="utf-8") as fh:
                json.dump(jw, fh, ensure_ascii=False, indent=1)
            return main(["--yaml", empty_y, "--json", empty_j, "--no-selftest"])

        p_cases = [
            ("空 yaml 文件 + 空 json 对象", None, {}),
            ("两边空 patterns 列表", zero, zero),
            ("yaml 空列表 / json 单条", zero, one),
            ("yaml 单条 / json 空列表", one, zero),
            ("两边缺 patterns 字段", {"version": 1}, {"version": 1}),
        ]
        for label, yw, jw in p_cases:
            rc = _rc_for(yw, jw)
            if rc == 0:
                print(f"FAIL patterns-mirror selftest 空集合夹具未变红（假绿）：{label}")
                return 1
        if _rc_for(y0, j0) != 0:
            print("FAIL patterns-mirror selftest 正常基线（有效 patterns）未返 0")
            return 1
        print(f"OK patterns-mirror selftest 变异→红（{red[0]}），重复id/顺序/条数→红，"
              f"空集合/单边空/缺字段→红，还原→绿（基线 {len(j0.get('patterns', []))} 条）")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
