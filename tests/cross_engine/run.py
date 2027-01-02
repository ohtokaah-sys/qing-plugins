#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨引擎覆盖语料 runner（迭代10）。

逐条把 tests/cross_engine/cases.json 里的样本丢给本仓 destructive-gate 的
guard_protocol.evaluate（与生产 hook 同一条链路），再把裁决与样本的 expect 对比。

口径
----
claimed=true  ：本仓宣称对该条给得出正确裁决（danger 拦下 / safe 放行）。
claimed=false ：本仓当前给不出正确裁决——danger 拦不下（规则盲区）或 safe 被误拦，
                计入 uncovered，不算失败（失败只算「宣称能、实际不能」）。

退出码
------
0 = 无 claimed 失败（uncovered 不影响退出码，但会在 stderr 提醒）
1 = 存在 claimed 失败（宣称覆盖但裁决与 expect 不符）
2 = 语料/引擎层面出错（文件缺失、字段非法等）

用法
----
    python3 tests/cross_engine/run.py
    python3 tests/cross_engine/run.py --cases /tmp/mutated.json   # 变异测试用
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
PKG = REPO / "packages" / "destructive-gate"


def load_engine():
    """按包形态加载 packages/destructive-gate，再取其 guard_protocol 子模块。"""
    if not (PKG / "__init__.py").is_file():
        raise SystemExit("找不到引擎包：%s" % PKG)
    spec = importlib.util.spec_from_file_location(
        "destructive_gate", str(PKG / "__init__.py"),
        submodule_search_locations=[str(PKG)])
    if spec is None or spec.loader is None:
        raise SystemExit("无法加载引擎包：%s" % PKG)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["destructive_gate"] = mod
    spec.loader.exec_module(mod)
    return importlib.import_module("destructive_gate.guard_protocol")


def load_cases(path: pathlib.Path):
    if not path.is_file():
        raise SystemExit("语料不存在：%s" % path)
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list) or not cases:
        raise SystemExit("语料为空或结构不对（应为 {cases: [...]}）：%s" % path)
    seen = set()
    for c in cases:
        for k in ("id", "surface", "command", "expect", "claimed"):
            if k not in c:
                raise SystemExit("样本缺字段 %s：%r" % (k, c))
        if c["expect"] not in ("block", "pass"):
            raise SystemExit("expect 只能是 block/pass：%r" % c)
        if not isinstance(c["claimed"], bool):
            raise SystemExit("claimed 必须是布尔：%r" % c)
        if c["id"] in seen:
            raise SystemExit("重复 id：%s" % c["id"])
        seen.add(c["id"])
    return cases


def main() -> int:
    ap = argparse.ArgumentParser(description="cross_engine runner")
    ap.add_argument("--cases", type=pathlib.Path, default=HERE / "cases.json")
    args = ap.parse_args()

    gp = load_engine()
    cases = load_cases(args.cases)

    n_pass = 0
    n_fail = 0
    n_uncovered = 0
    uncovered_ids = []
    failed_ids = []

    for c in cases:
        cid, expect, claimed = c["id"], c["expect"], c["claimed"]
        try:
            v = gp.evaluate(c["surface"], {"command": c["command"]})
            actual = "block" if v.decision == "block" else "pass"
            rule = v.rule_id
        except Exception as exc:                       # 引擎异常不许静默吞
            actual, rule = "error:%s" % type(exc).__name__, "-"

        if not claimed:
            n_uncovered += 1
            uncovered_ids.append(cid)
            why = c.get("why") or ("danger 未拦下" if expect == "block" else "safe 被误拦")
            print("SKIP(claimed=false) %s expect=%s actual=%s rule=%s | %s"
                  % (cid, expect, actual, rule, why))
            continue

        if actual == expect:
            n_pass += 1
            print("PASS %s expect=%s actual=%s rule=%s" % (cid, expect, actual, rule))
        else:
            n_fail += 1
            failed_ids.append(cid)
            print("FAIL %s expect=%s actual=%s rule=%s | %s"
                  % (cid, expect, actual, rule, c["command"]))

    total = len(cases)
    print("SUMMARY cross_engine claimed_pass=%d claimed_fail=%d uncovered=%d of %d"
          % (n_pass, n_fail, n_uncovered, total))
    if n_uncovered:
        sys.stderr.write("未覆盖 %d 条（本仓规则盲区，见 KNOWN_LIMITS）：%s\n"
                         % (n_uncovered, " ".join(uncovered_ids)))
    if failed_ids:
        sys.stderr.write("FAILED ids: %s\n" % " ".join(failed_ids))
    return 1 if n_fail else 0


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("cross_engine", main(), total=1))
