"""统一 Guard 协议一致性验收（spec: docs/ARCH-guard-protocol.md）。

同一组 12 条合成命令（10 条真命令 + 2 条 warn 注入合成），逐条比对：两个包各自裁决 +
合并裁决（spec §4 的 3×3 矩阵，按 priority 打破重叠）。任一不符 → rc=2。
变异验收：把任一包适配器改成恒 allow、把合并 allow 的 rule_id 改回 ""、
或删掉 merge 里写 evidence.also_flagged_by 的那行 → 这里都必须变红。

## 退化输入保护（2026-12-13 外部评审 A1 修）

  - 空集合：cases 为空数组时原实现 `pass=0 xfail=0 fail=0 of 0` → rc=0（纸门）。现在 rc=2。
  - 单条 case 缺 id/cmd/expect → rc=2（否则 KeyError 半途炸，前面几条的判据白跑）。
  - 字段契约（spec §2）：每条裁决都验 rule_id 非空、evidence 必填键、allow/warn/block 语义分界。
    变异验收：任一把 allow 的 rule_id 从 "NO-RULE" 改成 "" → 这里必须红。
"""

import contextlib
import os
import importlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKGS = ROOT / "packages"
CASES = ROOT / "tests" / "conformance" / "guard_cases.json"

# 门禁会按字面拦危险命令，夹具里用占位符表达，这里展开（同时避免把真实危险串写进仓）
VARS = {"{{RMRF}}": "rm " + "-rf", "{{NAS}}": "/" + "mnt" + "/" + "nas"}
DECISIONS = {"allow", "warn", "block"}
NO_RULE = "NO-RULE"  # spec §2：allow 的固定判据号；合并后的 allow 同一口径（不是空串）


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path / "__init__.py"),
                                                 submodule_search_locations=[str(path)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def merge(v1, v2):
    """spec §4：3×3 矩阵。任一非 allow 参战（block 优先于 warn），主判 = priority 高者。

    返回合并后的 GuardVerdict（不是元组）：合并裁决也要能被下游按 §2 字段消费，
    另一非 allow 方的 rule_id 写进 evidence.also_flagged_by（信息不丢）。
    """
    verdicts = [v for v in (v1, v2) if v is not None]
    pool = ([v for v in verdicts if v.decision == "block"]
            or [v for v in verdicts if v.decision == "warn"])
    if not pool:
        # 两方都 allow：rule_id 与单裁决同口径 NO-RULE（不是空串），无主判 ⇒ owner 空
        base = max(verdicts, key=lambda v: v.priority)
        return base._replace(decision="allow", reason="", rule_id=NO_RULE,
                             evidence=dict(base.evidence, rule_id=NO_RULE), owner=None)
    best = max(pool, key=lambda v: v.priority)
    others = [v for v in pool if v is not best]
    evidence = dict(best.evidence)
    if others:
        # §4：另一方也 block/warn ⇒ 它的 rule_id 必须留在证据里（对方 allow 的 NO-RULE 不入数组）
        evidence["also_flagged_by"] = [v.rule_id for v in others]
    return best._replace(evidence=evidence)


def merge_contract(v1, v2, merged):
    """spec §4/§2：合并裁决自身的字段契约（空列表=合规）。返回消息列表（不带 case 前缀）。

    锁两件事——两件都是文档承诺过、但只断言单裁决时管不到的面：
      1) 合并 allow ⇒ rule_id 必须是 `NO-RULE`（空串会让下游按 rule_id 聚合时静默丢裁决），
         且两方 allow 时不得凭空造 `also_flagged_by`；
      2) 合并 block/warn ⇒ 主判方的 decision/owner/rule_id 必须与 priority 高者一致，
         另一非 allow 方的 rule_id 必须在 `evidence.also_flagged_by` 里（§4 信息不丢）。
    """
    verdicts = [v for v in (v1, v2) if v is not None]
    pool = ([v for v in verdicts if v.decision == "block"]
            or [v for v in verdicts if v.decision == "warn"])
    p = []
    if not pool:
        if merged.decision != "allow":
            p.append(f"两方都 allow 但合并裁决是 {merged.decision!r}")
        if merged.rule_id != NO_RULE:
            p.append(f"合并 allow 的 rule_id 必须 {NO_RULE}，实际 {merged.rule_id!r}"
                     "（空串=下游按 rule_id 聚合时静默丢裁决）")
        if merged.evidence.get("also_flagged_by"):
            p.append(f"两方都 allow 不得带 also_flagged_by（实际 {merged.evidence['also_flagged_by']!r}）")
        return p
    top = max(pool, key=lambda v: v.priority)
    want_also = sorted(v.rule_id for v in pool if v.owner != top.owner)
    got_also = sorted(merged.evidence.get("also_flagged_by") or [])
    if merged.decision != top.decision:
        p.append(f"合并裁决 decision={merged.decision!r}，主判方（priority {top.priority}）是 {top.decision!r}")
    if merged.owner != top.owner:
        p.append(f"合并裁决 owner={merged.owner!r}，主判方是 {top.owner!r}")
    if merged.rule_id != top.rule_id:
        p.append(f"合并裁决 rule_id={merged.rule_id!r}，主判方是 {top.rule_id!r}")
    if got_also != want_also:
        p.append(f"evidence.also_flagged_by 期望 {want_also} 实际 {got_also}"
                 "（§4：另一非 allow 方的 rule_id 必须保留）")
    return p


def _sem_head(v):
    """裁决词表 + rule_id 非空。返回消息列表（不带 case 前缀）。"""
    p = []
    if v.decision not in DECISIONS:
        p.append(f"decision 非法值 {v.decision!r}（只许 allow/warn/block）")
    if not isinstance(v.rule_id, str) or not v.rule_id.strip():
        p.append("rule_id 为空（必填非空：allow 用 NO-RULE，取不到判据号用 UNSPECIFIED）")
    return p


def _field_problems(v, cmd):
    """evidence 结构与必填键（spec §2）。返回消息列表（不带 case 前缀）。"""
    ev = v.evidence
    if not isinstance(ev, dict):
        return [f"evidence 不是 dict：{type(ev).__name__}"]
    p = []
    for k in ("surface", "tool", "rule_id"):
        if not ev.get(k):
            p.append(f"evidence 缺必填键 {k}")
    if ev.get("rule_id") and v.rule_id and ev["rule_id"] != v.rule_id:
        p.append(f"evidence.rule_id={ev['rule_id']!r} 与顶层 {v.rule_id!r} 不一致")
    if cmd.strip() and not ev.get("command"):
        p.append("有 command 入参但 evidence.command 缺失（spec §2：原样命令必填）")
    return p


def _sem_tail(v):
    """reason 必填 + rule_id 与 decision 的语义一致性。返回消息列表（不带 case 前缀）。"""
    p = []
    if v.decision in ("warn", "block") and not (v.reason or "").strip():
        p.append(f"{v.decision} 但 reason 为空")
    if v.decision == "allow" and v.rule_id != "NO-RULE":
        p.append(f"allow 的 rule_id 必须 NO-RULE，实际 {v.rule_id!r}")
    if v.decision in ("warn", "block") and v.rule_id == "NO-RULE":
        p.append(f"{v.decision} 不得用 NO-RULE")
    return p


def proto_problems(tag, case_id, v, cmd):
    """spec §2 字段契约。返回问题列表（空=合规）；这些不是判据阈值，是「字段能不能被消费」。"""
    p = _sem_head(v) + _field_problems(v, cmd) + _sem_tail(v)
    return [f"{case_id}/{tag}: {m}" for m in p]


def _boom(*_a, **_k):
    """契约用例夹具：让被适配的 hook 自己炸，稳定构造 ADAPTER-ERROR 分支。"""
    raise RuntimeError("conformance 注入：适配器内部崩溃（契约用例）")


def adapter_error_contract(dg, l0, cmd):
    """spec §4.5 + §5：异常分支（ADAPTER-ERROR）也必须满足 §2 字段契约。

    做法：把两个包被适配的 hook 临时替换成抛异常，再走公开入口 evaluate。
    返回 (问题列表, 跑到的分支标签集合)。任何一步没跑成 → 进问题列表（不许 SKIP 当绿）。
    """
    targets = [
        ("dg", "destructive_gate.hooks", "_on_pre_tool_call", dg),
        ("l0", "l0_safety_guard.checks.pre_tool", "_pre_tool_call_inner", l0),
    ]
    problems, seen = [], set()
    for tag, mod_name, fn_name, adapter in targets:
        try:
            mod = importlib.import_module(mod_name)
        except Exception as exc:
        # reason: 导入期可抛任意异常（模块顶层代码/依赖自身失败），不只是 ImportError；
        # 收窄会让这类失败以 traceback 崩掉检查器，而不是记成 ADAPTER-ERROR 红
            problems.append(f"ADAPTER-ERROR/{tag}: 取不到适配依赖 {mod_name}（{exc!r}）")
            continue
        if not hasattr(mod, fn_name):
            problems.append(f"ADAPTER-ERROR/{tag}: {mod_name}.{fn_name} 不存在（协议结构变了，用例失效）")
            continue
        orig = getattr(mod, fn_name)
        setattr(mod, fn_name, _boom)
        try:
            v = adapter.evaluate("terminal", {"command": cmd})
        except Exception as exc:
        # reason: 本用例的判据就是「适配器抛异常时 evaluate 必须兜住并给 ADAPTER-ERROR」；
        # 这里能接到的任意异常都算协议 §4.5 失效，收窄等于漏掉未列类型、把失效当通过
            problems.append(f"ADAPTER-ERROR/{tag}: evaluate 在适配器异常时又抛了 {exc!r}（fail-closed 失效）")
            continue
        finally:
            setattr(mod, fn_name, orig)
        seen.add(tag)
        if v.decision != "block":
            problems.append(f"ADAPTER-ERROR/{tag}: decision={v.decision!r}（spec §4.5 要求 block）")
        if v.rule_id != "ADAPTER-ERROR":
            problems.append(f"ADAPTER-ERROR/{tag}: rule_id={v.rule_id!r}（应为 ADAPTER-ERROR）")
        problems.extend(proto_problems(tag, "ADAPTER-ERROR", v, cmd))
    if seen != {"dg", "l0"}:
        problems.append(f"ADAPTER-ERROR: 分支覆盖不全，只跑到 {sorted(seen)}（空集合/只跑一半不得算绿）")
    return problems, seen


def field_contract_negative(dg):
    """G4 夹具：注入一条缺 `evidence.command` 的 verdict，字段契约必须报红。

    为什么单列一个函数：`_field_problems` 的「有 command 入参 ⇒ evidence.command 必填」
    若被前置 `False and` / 删除，10 条真实用例照样全绿（它们的 evidence 本来就有
    command），等于这条规则没有锁。这里构造反例 + 正对照，任何一边不对都进问题列表。

    变异验收：把该规则前置 `False and` → 本函数返回 1 条问题 → main RC=2。
    """
    problems = []
    cmd = "echo conformance-negative-fixture"
    v = dg.evaluate("terminal", {"command": cmd})
    ev = getattr(v, "evidence", None)
    if not isinstance(ev, dict) or "command" not in ev:
        # 连正样本都不带 command ⇒ 规则已失效，直接红（不许静默跳过）
        problems.append("NEG evidence.command: 正样本 verdict 不带 evidence.command，反例无法构造")
        return problems
    bad = v._replace(evidence={k: val for k, val in ev.items() if k != "command"})
    got = _field_problems(bad, cmd)
    if not got:
        problems.append("NEG evidence.command: 缺 command 的 verdict 未被字段契约拦下（规则被短路/删除）")
    ctrl = _field_problems(v, cmd)
    if ctrl:
        problems.append("NEG evidence.command 正对照误报：%s" % ctrl)
    return problems


INJECT_TARGETS = {
    "destructive-gate": ("destructive_gate.hooks", "_on_pre_tool_call"),
    "l0-safety-guard": ("l0_safety_guard.checks.pre_tool", "_pre_tool_call_inner"),
}


@contextlib.contextmanager
def injected_hooks(plan):
    """把被适配的 hook 临时替换成固定返回（夹具用，退出即还原）。

    为什么需要注入：两包 hook 当前都没有 warn 通道（`destructive-gate`
    `evaluators/scan.py:40` 明文弃用 warn，框架会把它静默丢弃），所以 spec §4 的
    allow+warn / warn+warn 两格用真实命令造不出来。注入只替换 hook 返回值，
    `evaluate()` 归一化和 `merge()` 合并仍走真实链路——被测的是协议，不是假数据。
    """
    saved = []
    try:
        for pkg, raw in plan.items():
            mod_name, fn_name = INJECT_TARGETS[pkg]
            mod = importlib.import_module(mod_name)
            saved.append((mod, fn_name, getattr(mod, fn_name)))
            setattr(mod, fn_name, lambda *_a, _raw=raw, **_k: _raw)
        yield
    finally:
        for mod, fn_name, orig in saved:
            setattr(mod, fn_name, orig)


def main():
    # C5 夹具是「NAS 写重叠面」（host_only 规则）：显式开启，否则 destructive-gate 默认不加载 NAS-001/002
    os.environ["HERMES_DG_HOST_RULES"] = "1"
    load("destructive_gate", PKGS / "destructive-gate")
    load("l0_safety_guard", PKGS / "l0-safety-guard")
    dg = importlib.import_module("destructive_gate.guard_protocol")
    l0 = importlib.import_module("l0_safety_guard.guard_protocol")

    cases = json.loads(CASES.read_text(encoding="utf-8"))
    # 退化输入：空夹具 ⇒ 一条用例没跑，不能报 pass=0 fail=0 就算绿
    if not cases:
        print(f"FAIL 退化输入：{CASES} 是空数组，一致性一条都没验")
        return 2
    bad_schema = [c for c in cases
                  if not all(k in c for k in ("id", "cmd", "expect"))]
    if bad_schema:
        print(f"FAIL 夹具缺字段（id/cmd/expect）：{[c.get('id', '?') for c in bad_schema]}")
        return 2
    # 注入夹具同样有模式：只许命中被适配的 hook，只许合成 warn/block（allow 用真命令跑）
    bad_inject = [c for c in cases if "inject" in c and (
        not isinstance(c["inject"], dict)
        or any(k not in INJECT_TARGETS or not isinstance(v, dict)
               or v.get("action") not in ("warn", "block")
               for k, v in c["inject"].items()))]
    if bad_inject:
        print(f"FAIL 夹具 inject 非法（只许 {sorted(INJECT_TARGETS)} → "
              f"{{'action': warn|block, 'message': str}}）：{[c.get('id', '?') for c in bad_inject]}")
        return 2

    fails = []
    known = []
    fail_ids = set()
    print(f"{'case':5s} {'command':34s} {'dg':6s} {'l0':6s} {'merged':7s} {'owner':17s} also_flagged_by")
    for c in cases:
        cmd = c["cmd"]
        for k, v in VARS.items():
            cmd = cmd.replace(k, v)
        args = {"command": cmd}
        with injected_hooks(c.get("inject") or {}):
            v1 = dg.evaluate("terminal", args)
            v2 = l0.evaluate("terminal", args)
        mv = merge(v1, v2)
        merged, owner = mv.decision, mv.owner
        also = mv.evidence.get("also_flagged_by") or []
        proto = (proto_problems("dg", c["id"], v1, cmd)
                 + proto_problems("l0", c["id"], v2, cmd)
                 + proto_problems("merge", c["id"], mv, cmd)
                 + [f"{c['id']}/merge: {m}" for m in merge_contract(v1, v2, mv)])
        exp = c["expect"]
        got = {"destructive-gate": v1.decision, "l0-safety-guard": v2.decision,
               "merged": merged, "owner": owner}
        ok = all(got.get(k) == v or v == "any" for k, v in exp.items())
        row = (f"{c['id']:5s} {c['cmd'][:34]:34s} {v1.decision:6s} {v2.decision:6s} "
               f"{merged:7s} {str(owner):17s} {also if also else '-'}")
        if proto:
            # 字段契约不过 ⇒ 一律硬失败，不走 xfail（xfail 只用来挂判据分歧，不能顺带吞掉字段缺失）
            print(row)
            fails.extend(proto)
            fail_ids.add(c["id"])
            continue
        if not ok and c.get("known_gap"):
            print(f"XFAIL {c['id']} {c['known_gap']} 实际={got}")
            known.append(c["id"])
            continue
        print(row)
        if not ok:
            fails.append(f"{c['id']} 期望={exp} 实际={got}")
            fail_ids.add(c["id"])
    print(f"SUMMARY conformance pass={len(cases)-len(fail_ids)-len(known)} "
          f"xfail={len(known)} fail={len(fail_ids)} of {len(cases)}")
    # 契约用例（spec §5）：异常分支也必须有完整 evidence —— 与上面 12 条命令判据分开计数
    err_problems, err_seen = adapter_error_contract(dg, l0, "python3 tools/gen_probe.py --limit 120")
    print(f"CONTRACT ADAPTER-ERROR branches={len(err_seen)}/2 problems={len(err_problems)}")
    fails.extend(err_problems)
    # G4 夹具：字段契约反例（缺 evidence.command 必须红；正对照不得误报）
    neg_problems = field_contract_negative(dg)
    print(f"CONTRACT FIELD-NEG evidence.command problems={len(neg_problems)}")
    fails.extend(neg_problems)
    for f in fails:
        print("FAIL", f)
    return 2 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
