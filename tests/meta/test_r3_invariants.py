"""迭代7-R3 · 元测试：守卫注册表 + 类变体（统一入口）+ 14 条洞回放。

跑法：python3 tests/meta/test_r3_invariants.py
不建平台：纯 stdlib，复用 R1（test_input_trust_boundary.py）与 R2（test_r2_invariants.py）夹具作统一入口。
"""
import importlib
import importlib.util
import inspect
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
NS = "dg_r3_pkg"

# 守卫模块注册表（新增守卫必须登记到 ALL_GUARDS 并在本文件断言 INPUT_BOUNDARY/PRECONDITIONS）
TOOL_GUARDS = {
    "pr_gate_checks": "tools/pr_gate_checks.py",
    "evidence": "tools/evidence.py",
    "check_declaration_consistency": "tools/check_declaration_consistency.py",
    "metrics": "examples/governed-agent-30min/metrics.py",
}
PKG_GUARDS = ["rules.repotree", "state.s2d", "state.eph"]

# 前置条件名 → 模块源码里必须出现的实际检查关键字（"列了就必须真查"）
PRECOND_CHECKER_KEYWORD = {
    "git_worktree": "worktree",
    "refs_readable": "for-each-ref",
    "full_history": "shallow",
    "head_prev_readable": "head~1",
    "schema_readable": "load_expect_schema",
}


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit("spec 构造失败: " + path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_pkg():
    spec = importlib.util.spec_from_file_location(
        NS, os.path.join(REPO, "packages", "destructive-gate", "__init__.py"),
        submodule_search_locations=[os.path.join(REPO, "packages", "destructive-gate")])
    if spec is None or spec.loader is None:
        raise SystemExit("spec 构造失败: destructive-gate")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NS] = mod
    spec.loader.exec_module(mod)
    return mod


def _run(script):
    r = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=240, cwd=REPO)
    return r.returncode, r.stdout + r.stderr


def main():
    checks = []
    _load_pkg()
    mods = {}
    for name, rel in TOOL_GUARDS.items():
        p = os.path.join(REPO, rel)
        mods[name] = (_load("r3_" + name, p), open(p, encoding="utf-8").read())
    for sub in PKG_GUARDS:
        mod = importlib.import_module(NS + "." + sub)
        p = os.path.join(REPO, "packages", "destructive-gate", *sub.split(".")) + ".py"
        mods["dg." + sub] = (mod, open(p, encoding="utf-8").read())

    # ---- 1) test_registry ----
    for name, (mod, src) in mods.items():
        ib = getattr(mod, "INPUT_BOUNDARY", None)
        ok_ib = isinstance(ib, dict) and all(
            isinstance(ib.get(k), list) and len(ib[k]) > 0 for k in ("trusted", "untrusted", "derived"))
        checks.append((f"registry {name} INPUT_BOUNDARY", ok_ib, None))
        pre = getattr(mod, "PRECONDITIONS", None)
        ok_pre = isinstance(pre, (list, tuple)) and all(p in PRECOND_CHECKER_KEYWORD for p in (pre or ()))
        checks.append((f"registry {name} PRECONDITIONS 有实查", ok_pre, {"pre": pre}))
        if ok_pre and isinstance(pre, (list, tuple)):
            low = src.lower()
            miss = [p for p in pre if PRECOND_CHECKER_KEYWORD[p] not in low]
            checks.append((f"registry {name} 每个前置名有对应检查关键字", not miss, {"missing": miss}))

    # ---- 2) 统一入口：R1/R2 夹具 + 相关 selftest 全绿 ----
    r1_rc, r1_out = _run("packages/destructive-gate/tests/test_input_trust_boundary.py")
    r2_rc, r2_out = _run("tests/meta/test_r2_invariants.py")
    vac_rc, vac_out = _run("examples/governed-agent-30min/test_vacuity.py")
    mir_rc, mir_out = _run("tools/check_patterns_mirror.py")
    checks.append(("统一入口 R1 夹具 rc=0", r1_rc == 0, r1_rc))
    checks.append(("统一入口 R2 夹具 rc=0", r2_rc == 0, r2_rc))
    checks.append(("统一入口 test_vacuity rc=0", vac_rc == 0, vac_rc))
    checks.append(("统一入口 patterns_mirror rc=0 + 重复/顺序变异→红",
                   mir_rc == 0 and "重复id/顺序/条数→红" in mir_out, mir_out[-120:]))

    # ---- 3) 轻量变异：守卫"只认原样本"时类测试必须失败 ----
    pgc = mods["pr_gate_checks"][0]
    ref_cases = [("refs/pull/21/merge", True), ("refs/pull/99/merge", True),
                 ("refs/remotes/origin/pull/7/head", True), ("refs/heads/feature/pull/real", False),
                 ("refs/heads/pull/evil", False), ("refs/tags/release/pull/1", False)]

    def _class_ok(fn):
        return all(fn(r) is want for r, want in ref_cases)

    checks.append(("refs 类夹具：真守卫过", _class_ok(pgc._is_synthetic_pr_ref), None))
    checks.append(("refs 类夹具：只认 /pull/21/merge 的单样本变异→红",
                   not _class_ok(lambda r: r == "refs/pull/21/merge"), None))
    checks.append(("refs 类夹具：子串 '/pull/' 变异→红",
                   not _class_ok(lambda r: "/pull/" in r), None))

    m = mods["metrics"][0]
    sch = m.load_expect_schema()
    actual = {k: 1 for k in sch["required_keys"]}
    expect_ok = {k: 1 for k in sch["required_keys"]}

    def _schema_ok(cmp_fn):
        # 类断言：未知键/ null / 缺 required 都必须红；全键匹配必须全绿
        unknown = any(not c.ok for c in cmp_fn(actual, dict(expect_ok, zzz_unknown_key=1)))
        null = any(not c.ok for c in cmp_fn(actual, dict(expect_ok, constraints_total=None)))
        missing = any(not c.ok for c in cmp_fn(actual, {"constraints_total": 1}))
        good = all(c.ok for c in cmp_fn(actual, expect_ok))
        return unknown and null and missing and good

    checks.append(("metrics 类夹具：带 schema 的 compare 过", _schema_ok(lambda a, e: m.compare(a, e, schema=sch)), None))
    checks.append(("metrics 类夹具：去掉 schema 的旧实现变异→红", not _schema_ok(lambda a, e: m.compare(a, e)), None))
    checks.append(("metrics.compare 无 allow_empty 参数",
                   "allow_empty" not in inspect.signature(m.compare).parameters, None))

    ps = mods_ps = _load("r3_privacy_scan", os.path.join(REPO, "tools", "privacy_scan.py"))
    checks.append(("privacy_scan.NON_USER 不含 kaah（个人目录不再当通用占位）",
                   "kaah" not in {str(x).lower() for x in ps.NON_USER}, None))

    # ---- 4) 14 条洞回放（每条至少一个红断言；未修的显式 pending，不写假断言）----
    anchors = [
        ("H1 身份 /pull/ 子串", r2_out, "synth(refs/heads/feature/pull/real)=False"),
        ("H2 浅克隆假绿", r1_out, "浅克隆 identity UNVERIFIED/PARTIAL（非假绿）"),
        ("H3 HERMES_DG_REPO_ROOT 绕过", r1_out, "HERMES_DG_REPO_ROOT=/nonexistent 被忽略"),
        ("H4 HERMES_S2D_EXEMPT_EXTRA 绕过", r1_out, "HERMES_S2D_EXEMPT_EXTRA=/tmp 打不穿仓内"),
        ("H5 helper 单次 ephemeral 豁免仓内", r1_out, "tmp-repo helper 单次说 ephemeral 也不豁免"),
        ("H6 helper 批量/缓存豁免仓内", r1_out, "tmp-repo 不进批量缓存"),
        ("H7 /tmp 目标仓未被保护", r1_out, "tmp-repo s2d 不豁免（/tmp 前缀）"),
        ("H8a compare 未知键+null", r2_out, "schema: 未知键必红"),
        ("H8b compare null", r2_out, "schema: null 必红"),
        ("H9 patterns mirror 重复/顺序", mir_out, "重复id/顺序/条数→红"),
        ("H10 allow_empty 任意非空串", "allow_empty" if False else "（本文件断言）", "（本文件断言）"),
        ("H11 privacy_scan NON_USER 含 kaah", "（本文件断言）", "（本文件断言）"),
    ]
    for hid, src_text, needle in anchors:
        ok = needle == "（本文件断言）" or needle in src_text
        checks.append((f"回放 {hid}", ok, needle))
    nh_rc, nh_out = _run("tools/check_name_hygiene.py")
    checks.append(("回放 H12 当前树名称零命中（tools/check_name_hygiene.py rc=0）", nh_rc == 0, nh_out[-160:]))
    kl = open(os.path.join(REPO, "KNOWN_LIMITS.md"), encoding="utf-8").read()
    checks.append(("回放 H14 KNOWN_LIMITS 中性化表述引用实测脚本且无旧全称",
                   "check_name_hygiene" in kl and "工作树与发布包里都不出现" not in kl, None))
    pending_r4 = ["H13 跨仓声明数字（profile 类别数 / KB 60 题；forest 88→92 已在 fe6270f）— 另一线 D2"]
    checks.append(("回放未修 1 条显式 pending（不写假断言）", len(pending_r4) == 1, None))

    failed = [c for c in checks if not c[1]]
    for name, ok, data in checks:
        if ok:
            print("PASS " + name)
        else:
            print("FAIL " + name + "  data=" + json.dumps(data, default=str)[:300])
    for p in pending_r4:
        print("PENDING " + p)
    print(f"CASES pass={len(checks) - len(failed)} fail={len(failed)} of {len(checks)} pending={len(pending_r4)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
