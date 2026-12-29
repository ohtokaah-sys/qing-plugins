# -*- coding: utf-8 -*-
"""destructive-gate 批量豁免判定的夹具（E21，t_025c1a51，2026-11-14）。

事故：一次 terminal 调用拆出 22 个候选路径 → 逐路径起 `s2d_gate.py is-ephemeral`
（每次 0.56–0.90s，最坏卡 5s 上限）→ 单次 hook 实测 12.65s、最坏 110s ≫ 框架 30s
hook 上限 → 回调被放弃 → fail-closed 抑制窗把所有工具（read_file/kanban_heartbeat…）
一起秒拒。现场表现为「agent 不说话」。

本夹具锁住修法的四条契约：
  1. N 个候选路径 ⇒ **只起 1 次**子进程（`is-ephemeral-many`）；
  2. 预取结果被 `_s2d_exempt` 消费，循环里不再起进程；
  3. 批量判据失败 ⇒ **不逐个补跑**（有界），且未命中路径一律「不豁免」（fail-closed）；
  4. 单/零路径不启用批量协议（仍走原来的单次判定，行为零变化）。

跑法：python3 ~/.hermes/plugins/destructive-gate/tests/test_ephemeral_batch_20261114.py
判据：全部 PASS 且退出码 0。
"""
import importlib.util
import os
import subprocess
import sys

# 2026-12-20（hermes-agent#171163 第 1 条）：§2D 集成改成 opt-in —— 助手脚本不在包内时
#   ``HERMES_DG_S2D=auto``（默认）会停用整套 §2D 判据（含批量豁免协议，此时不该再起子进程）。
#   本夹具锁的是**批量协议本身**（N 路径 → 1 次子进程），不是 opt-in 的默认值，
#   所以这里钉住 on：无论跑在哪台机器上，§2D 判据都必须参与，四条契约才有意义。
#   默认值的降级行为由 packages/destructive-gate/tests/test_upstream_review_171163.py 覆盖。
os.environ.setdefault("HERMES_DG_S2D", "on")

GATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "packages", "destructive-gate", "__init__.py")


def load():
    spec = importlib.util.spec_from_file_location("dg_eph_batch_under_test", GATE)
    m = importlib.util.module_from_spec(spec)
    sys.modules["dg_eph_batch_under_test"] = m
    spec.loader.exec_module(m)
    return m


class _SpySubprocess:
    """替身：`subprocess.run` 换成可控实现，异常类型沿用真实模块。"""

    CalledProcessError = subprocess.CalledProcessError
    SubprocessError = subprocess.SubprocessError
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, run_fn):
        self.run = run_fn


class _Done:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


def main():
    m = load()
    fails = []

    def check(name, cond, detail=""):
        print(f"{'PASS' if cond else 'FAIL'}  {name}{('  —— ' + detail) if detail and not cond else ''}")
        if not cond:
            fails.append(name)

    real_subprocess = m.subprocess  # 仅用于还原参考
    # 2026-12-13 修：_s2d_prefetch_exempt 已挪进 state/s2d.py，它用的是**自己模块里的** subprocess 与
    # _EPH_STATE。原来只 patch 包级 m.subprocess ⇒ 函数根本不走假 subprocess，calls 一直是空列表
    # （四条断言全红）。改为打在实现函数的 globals 上，spy 装在它真正读取的地方。
    _g = m._s2d_prefetch_exempt.__globals__

    def reset():
        _g["_EPH_STATE"]["cache"].clear()
        _g["_EPH_STATE"]["batch_failed"] = False

    # ── 1) 批量协议：N 路径 1 次进程，结果按入参顺序落缓存 ──
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return _Done("S2D-EPHEMERAL-MANY begin 3\n"
                     "0\t/a\t静态根表 /a\t\n"
                     "1\t/b\t\t\n"
                     "0\t/c\tmark .s2d-ephemeral\tscripts/x.py::prune\n"
                     "S2D-EPHEMERAL-MANY end\n")

    reset()
    _g["subprocess"] = _SpySubprocess(fake_run)
    try:
        m._s2d_prefetch_exempt(["/a", "/b", "/c", "/b"])  # 重复项应被去重
    finally:
        _g["subprocess"] = real_subprocess
    check("批量判据只起 1 次子进程", len(calls) == 1, f"calls={calls}")
    check("批量判据用的是 is-ephemeral-many",
          bool(calls) and "is-ephemeral-many" in calls[0], f"argv={calls[0] if calls else None}")
    check("重复路径被去重（is-ephemeral-many 后只有 3 个目标）",
          bool(calls) and calls[0][calls[0].index("is-ephemeral-many") + 1:] == ["/a", "/b", "/c"],
          f"argv={calls[0] if calls else None}")

    # ── 2) 预取结果被消费，不再起进程 ──
    calls2 = []

    def boom_run(argv, **kw):  # 任何子进程调用都算失败信号
        calls2.append(argv)
        raise AssertionError(f"不应再起子进程: {argv}")

    _g["subprocess"] = _SpySubprocess(boom_run)
    try:
        got = [m._s2d_exempt("/a"), m._s2d_exempt("/b"), m._s2d_exempt("/c")]
    finally:
        _g["subprocess"] = real_subprocess
    check("缓存命中：豁免/不豁免判定与批量结果一致", got == [True, False, True], f"got={got}")
    check("缓存命中时零子进程", not calls2, f"calls={calls2}")

    # ── 3) 批量失败 ⇒ fail-closed 且不逐个补跑 ──
    calls3 = []

    def timeout_run(argv, **kw):
        calls3.append(argv)
        raise subprocess.TimeoutExpired(cmd=argv, timeout=m._S2D_EPH_BATCH_TIMEOUT)

    reset()
    _g["subprocess"] = _SpySubprocess(timeout_run)
    try:
        m._s2d_prefetch_exempt(["/x", "/y", "/z"])
        verdicts = [m._s2d_exempt("/x"), m._s2d_exempt("/y"), m._s2d_exempt("/z")]
    finally:
        _g["subprocess"] = real_subprocess
    check("批量超时后不豁免（fail-closed）", verdicts == [False, False, False], f"verdicts={verdicts}")
    check("批量超时后不再逐个补跑（子进程总数仍为 1）", len(calls3) == 1, f"calls={calls3}")
    check("batch_failed 已置位", m._EPH_STATE.get("batch_failed") is True)

    # ── 4) 单路径不启用批量协议（行为零变化） ──
    calls4 = []

    def single_run(argv, **kw):
        calls4.append(argv)
        if "is-ephemeral" in argv:
            return _Done("S2D-NOT-EPHEMERAL /solo\n", returncode=1)
        return _Done("", returncode=0)

    reset()
    _g["subprocess"] = _SpySubprocess(single_run)
    try:
        m._s2d_prefetch_exempt(["/solo"])
        no_proc = len(calls4)
        solo = m._s2d_exempt("/solo")
    finally:
        _g["subprocess"] = real_subprocess
    check("单路径预取不起进程", no_proc == 0, f"calls={calls4}")
    check("单路径走原单次判定（is-ephemeral，1 次）",
          len(calls4) == 1 and "is-ephemeral" in calls4[0], f"calls={calls4}")
    check("单路径未命中 ⇒ 不豁免", solo is False, f"solo={solo}")

    # ── 5) 批量预算必须远小于框架 hook 上限（30s），否则抑制窗仍会被打穿 ──
    check("批量预算 <= 20s（框架 hook 上限 30s 以内）", m._S2D_EPH_BATCH_TIMEOUT <= 20,
          f"timeout={m._S2D_EPH_BATCH_TIMEOUT}")

    print(f"\n{'ALL PASS' if not fails else 'FAILED: ' + ', '.join(fails)}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
