# -*- coding: utf-8 -*-
"""上游评审回归夹具：NousResearch/hermes-agent#171163 六条逐条锁。

上游（teknium1）2026-12-19 CHANGES_REQUESTED 的六条，逐条对应下面的 C1–C6；每条自成一个
`test_*` 用例（2026-12-20 按质量闸拆分：原 163 行 / ccn 16 的单个 main 无法定位失败项，
也过不了函数级上限）。包加载与环境隔离集中在 `_fx()` 夹具里，用例只做断言。

夹具只用 stdlib，且**先把 HOME/HERMES_HOME 指到临时目录**——不读生产令牌、override、
§2D 库：任何一条断言若依赖本机状态，就失去了回归价值。

跑法：python3 packages/destructive-gate/tests/test_upstream_review_171163.py
判据：全部 PASS 且退出码 0。
"""
import importlib.util
import os
import sys
import tempfile

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "dg_upstream_171163"

# 环境隔离必须在 load() 之前：_hermes_root()/s2d_bridge 都是按环境求值的
# 迭代10-T2：可信根以 passwd 锚定，$HERMES_HOME 只有在 passwd ~/.hermes 树内才作为 validated env 根采用
import pwd as _pwd
_TMP_BASE = os.path.join(_pwd.getpwuid(os.getuid()).pw_dir, ".hermes", "cache", "test-tmp")
os.makedirs(_TMP_BASE, exist_ok=True)
_SANDBOX = tempfile.mkdtemp(prefix="dg171163-", dir=_TMP_BASE)
os.environ["HERMES_HOME"] = _SANDBOX
os.environ.pop("HERMES_DG_S2D", None)
os.environ.pop("HERMES_DG_S2D_GATE", None)
os.environ.pop("HERMES_DG_NATIVE_APPROVAL", None)

_CHECKS = []          # [(label, ok, detail)]：用例只追加，main() 统一汇总
_FX = {}              # 夹具缓存：包本体 + 六个子模块（只加载一次）


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def ck(label, ok, detail=""):
    """登记一条断言（不抛：全部跑完再汇总，一次看全所有红项）。"""
    _CHECKS.append((label, bool(ok), detail))


def _fx():
    """共用夹具：包本体 + 各用例要打的子模块（首次调用时加载，之后复用同一批模块对象）。"""
    if not _FX:
        from importlib import import_module
        _FX.update(m=_load(), bridge=import_module(NAME + ".state.s2d_bridge"),
                   gate_bridge=import_module(NAME + ".state.approval_bridge"),
                   atq=import_module(NAME + ".state.atq"), scan=import_module(NAME + ".evaluators.scan"),
                   handoff=import_module(NAME + ".state.handoff"), store=import_module(NAME + ".state.store"),
                   patterns=import_module(NAME + ".rules.patterns"))
    return _FX


# ── C1 §2D 集成 opt-in：缺助手不许假装能判，也不许静默 ──────────────────
def test_c1_s2d_opt_in(fx):
    bridge, m = fx["bridge"], fx["m"]
    os.environ.pop("HERMES_DG_S2D", None)
    bridge._reset_for_tests()
    ck("C1 auto+助手缺失 ⇒ §2D 判据停用", bridge.s2d_enabled() is False,
       f"enabled={bridge.s2d_enabled()} why={bridge.s2d_disabled_note()}")
    _ok, _msg = m._s2d_ephemeral_check(os.path.join(_SANDBOX, "nope"))
    ck("C1 停用时留痕（SKIPPED 文案，不是静默放行）", "S2D-EXEMPT-CHECK-SKIPPED" in _msg, _msg[:120])

    os.environ["HERMES_DG_S2D"] = "on"
    bridge._reset_for_tests()
    ck("C1 =on+助手缺失 ⇒ 仍 fail-closed（判据参与）", bridge.s2d_enabled() is True,
       bridge.s2d_disabled_note())

    os.environ["HERMES_DG_S2D"] = "off"
    bridge._reset_for_tests()
    ck("C1 =off ⇒ 停用", bridge.s2d_enabled() is False, bridge.s2d_disabled_note())

    _stub = os.path.join(_SANDBOX, "s2d_gate_stub.py")
    open(_stub, "w", encoding="utf-8").write("import sys\nsys.exit(1)\n")
    os.environ.pop("HERMES_DG_S2D", None)
    os.environ["HERMES_DG_S2D_GATE"] = _stub
    bridge._reset_for_tests()
    ck("C1 显式 HERMES_DG_S2D_GATE 生效（助手在场）", bridge.s2d_enabled() is True,
       bridge.s2d_disabled_note())
    os.environ.pop("HERMES_DG_S2D_GATE", None)
    bridge._reset_for_tests()


# ── C2 state 根目录跟 profile 走（不再写死 ~/.hermes）────────────────────
def test_c2_state_root(fx):
    store, patterns = fx["store"], fx["patterns"]
    ck("C2 s2d 库根在 HERMES_HOME 下", store._S2D_STORE_ROOT.startswith(patterns._hermes_root()),
       f"root={store._S2D_STORE_ROOT} hermes={patterns._hermes_root()}")
    ck("C2 C2 确认路径在 HERMES_HOME 下",
       all(p.startswith(os.path.realpath(patterns._hermes_root())) for p in store._C2_CONFIRM_PATHS),
       str(store._C2_CONFIRM_PATHS))


# ── C3 _body_hit 不再 NameError / C4 文案不是嵌套 tuple ──────────────────
def test_c3_c4_body_hit(fx):
    scan = fx["scan"]
    pat = {"id": "DEV-001", "desc": "夹具规则", "guide": "引导 {date}"}
    _SENTINEL = "!FIXTURE-EXCEPTION!"   # 审计发现「假绿」：异常时置哨兵，让 C4 一起红
    try:
        msg = scan._body_hit_message("terminal", pat,
                                     {"body_hit": True, "body_src": "/tmp/fx.sh", "body_line": 7})
        ck("C3 命中脚本正文不再抛 NameError", True)
    except Exception as exc:  # noqa: BLE001  # reason: 夹具要证明“不抛”，任何异常都是失败信号
        msg = _SENTINEL
        ck("C3 命中脚本正文不再抛 NameError", False, f"{type(exc).__name__}: {exc}")
    ck("C4 文案是 str（不是 ('block', (...))）", isinstance(msg, str), f"type={type(msg).__name__}")
    ck("C4 文案可用（非空、含门禁抬头；防「空串照样算 str」的假绿）",
       isinstance(msg, str) and len(msg) > 80 and "破坏性操作门禁" in msg, str(msg)[:80])
    ck("C4 文案含定位行号", "第 7 行" in msg, msg[:160])


# C3 的同族缺陷：定位函数必须回真值，不能恒 (None, 0)
def test_c3b_locate_body_hit(fx):
    import re as _re
    scan = fx["scan"]
    _segs = [("/tmp/a.sh", "echo 1\nmkfs /dev/x\n")]
    _orig = scan._script_body_sources
    scan._script_body_sources = lambda _t: _segs
    _text = "echo 1\nmkfs /dev/x\n"
    try:
        _src, _line = scan._locate_body_hit(_re.search(r"mkfs", _text), _text)
    finally:
        scan._script_body_sources = _orig
    ck("C3b _locate_body_hit 返回真实脚本/行号", (_src, _line) == ("/tmp/a.sh", 2),
       f"got={(_src, _line)}")


# ── C4b 端到端：真拦截载荷（补审计指出的两个盲区：调用处包 tuple / 多段偏移）──
# 用合成规则而不是现网规则：正文扫描只对白名单规则生效（_BODY_SCAN_RULE_IDS），
# 依赖现网规则集会随 patterns.yaml 漂移，夹具就不稳定了。
def test_c4b_end_to_end(fx):
    import re as _re2
    scan = fx["scan"]
    _a = os.path.join(_SANDBOX, "seg_a.sh")
    _b = os.path.join(_SANDBOX, "seg_b.sh")
    with open(_a, "w", encoding="utf-8") as f:
        f.write("echo clean\n")
    with open(_b, "w", encoding="utf-8") as f:
        f.write("#!/bin/bash\n# 注释行\nsqlite3 /tmp/rq_results.db '" + "DROP" + " TABLE t'\n")
    _synth = {"id": "FX-BODY-001", "desc": "夹具：正文命中", "tools": ["terminal"],
              "compiled": _re2.compile(r"DROP\s+TABLE", _re2.I), "guide": "夹具引导", "block": True}
    _orig_pats = list(scan._patterns)
    _orig_ids = set(scan._BODY_SCAN_RULE_IDS)
    scan._patterns = [_synth]
    scan._BODY_SCAN_RULE_IDS = _orig_ids | {"FX-BODY-001"}
    try:
        _act2, _msg2 = scan._scan_tool_call("terminal", {"command": f"bash {_a}; bash {_b}"})
    except Exception as exc:  # noqa: BLE001  # reason: 夹具要证明“端到端不崩”，任何异常都是失败信号
        _act2, _msg2 = "EXC", f"{type(exc).__name__}: {exc}"
    finally:
        scan._patterns = _orig_pats
        scan._BODY_SCAN_RULE_IDS = _orig_ids
    ck("C4b 端到端多段脚本 ⇒ block 且文案是 str",
       _act2 == "block" and isinstance(_msg2, str), f"act={_act2} msg={str(_msg2)[:200]}")
    ck("C4b 文案定位到第二段脚本（偏移累加正确）", "seg_b.sh" in str(_msg2), str(_msg2)[:200])
    ck("C4b 文案写明行号口径（去注释后的正文行）", "正文第" in str(_msg2), str(_msg2)[:200])


# ── C5 取消必须等 atrm 真成功再报 ───────────────────────────────────────
def test_c5_atrm_waits(fx):
    atq = fx["atq"]
    _body = "echo x > /home/user/.hermes/state/restart-flag\n"
    _orig_atrm = atq._atrm_job
    atq._atrm_job = lambda _j: False
    try:
        _hit, _m2 = atq._at_queue_recheck("999", dump=lambda _j: _body)
    finally:
        atq._atrm_job = _orig_atrm
    ck("C5 atrm 失败 ⇒ 不报「已撤销」", _hit and "撤销失败" in _m2, _m2[:160])
    atq._atrm_job = lambda _j: True
    try:
        _hit3, _m3 = atq._at_queue_recheck("999", dump=lambda _j: _body)
    finally:
        atq._atrm_job = _orig_atrm
    ck("C5 atrm 成功 ⇒ 报已撤销", _hit3 and "已 atrm 撤销" in _m3, _m3[:160])


# ── C6 原生审批：有人可答才升级，无人上下文退回确认码 ───────────────────
def test_c6_native_approval(fx):
    gate_bridge = fx["gate_bridge"]
    gate_bridge._reset_for_tests()
    _orig_hca = gate_bridge.human_can_answer
    _orig_state = dict(gate_bridge._STATE)
    gate_bridge._STATE.update(resolved=True, available=True, why="夹具：假定宿主有原生审批")
    gate_bridge.human_can_answer = lambda: (False, "夹具：cron 上下文（宿主对插件升级一律硬 deny）")
    ck("C6 无人可答 ⇒ 不升级（保住脱手）", gate_bridge.should_escalate()[0] is False,
       gate_bridge.should_escalate()[1])
    gate_bridge.human_can_answer = lambda: (True, "夹具：网关会话")
    ck("C6 有人可答 ⇒ 升级", gate_bridge.should_escalate()[0] is True, gate_bridge.should_escalate()[1])
    gate_bridge.human_can_answer = _orig_hca
    # 宿主没有 approval 模块（旧版/精简安装）⇒ 必须退回确认码，不能抛错
    gate_bridge._STATE.update(resolved=True, available=False, why="夹具：无 approval 模块")
    ck("C6 宿主无原生审批 ⇒ 退回确认码", gate_bridge.should_escalate()[0] is False,
       gate_bridge.should_escalate()[1])
    gate_bridge._STATE.update(**_orig_state)
    _pl = gate_bridge.escalate_payload("待确认：rm -rf x", "terminal")
    ck("C6 升级载荷 = {action:approve, message}",
       _pl.get("action") == "approve" and isinstance(_pl.get("message"), str) and "terminal" in _pl["message"],
       str(_pl)[:160])

    os.environ["HERMES_DG_NATIVE_APPROVAL"] = "off"
    gate_bridge._reset_for_tests()
    ck("C6 =off ⇒ 显式要求走确认码", gate_bridge.should_escalate()[0] is False)
    os.environ.pop("HERMES_DG_NATIVE_APPROVAL", None)


# escalate 分支落到 _soft_confirm_gate：返回第三态 'escalate'，且不生成确认码
def test_c6_escalate_branch(fx):
    handoff = fx["handoff"]
    _orig_esc = handoff.approval_bridge.should_escalate
    handoff.approval_bridge.should_escalate = lambda: (True, "夹具：网关会话")
    try:
        _act, _msg = handoff._soft_confirm_gate("夹具软确认", "echo hi", None, "GW-002")
    finally:
        handoff.approval_bridge.should_escalate = _orig_esc
    ck("C6 有人可答 ⇒ 走 escalate 且文案不含确认码",
       _act == "escalate" and "@confirm:" not in _msg, f"act={_act} msg={_msg[:120]}")


_CASES = (test_c1_s2d_opt_in, test_c2_state_root, test_c3_c4_body_hit, test_c3b_locate_body_hit,
          test_c4b_end_to_end, test_c5_atrm_waits, test_c6_native_approval, test_c6_escalate_branch)


def main():
    """按 C1→C6 的叙述顺序跑全部用例（顺序有意义：C1 会重置 bridge 的环境态）。"""
    fx = _fx()
    for _case in _CASES:
        _case(fx)
    bad = [c for c in _CHECKS if not c[1]]
    for label, ok, detail in _CHECKS:
        print(("PASS " if ok else "FAIL ") + label + ("" if ok else ("  —— " + str(detail))))
    print("SUMMARY pass=%d fail=%d" % (len(_CHECKS) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
