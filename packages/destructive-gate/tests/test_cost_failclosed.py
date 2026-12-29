"""KL-02 退化验收（2026-12-13）：支出闸「规则自身异常」必须 fail-closed，不许 fail-open。

被测包：destructive-gate（evaluators/cost_verify.py + rules/cost_table.py）
跑法：python3 packages/destructive-gate/tests/test_cost_failclosed.py   或   make pkgtest

四条口径（缺一条即不能算绿）：
  C1 规则文件损坏 + 付费命令  ⇒ 必须 block（判不了就别猜）
  C2 规则文件损坏 + 本地命令  ⇒ 必须放行且出声（否则闸故障会锁死修复入口）
  C3 闸代码自身抛异常 + 付费命令 ⇒ 必须 block（wrapper fail-closed）
  C4 规则健康 + 本地命令      ⇒ 必须放行（证明不是「恒拦」的纸门）
  C5 mode=off + 规则损坏      ⇒ 放行（人工一键停判），但必须留痕
  C6 以上任一被拦的路径都要有 degraded.jsonl 留痕（出声，不是静默）
不读生产状态：HERMES_HOME 指向临时目录，gate_lib / 价目表全是桩。
"""
import importlib
import importlib.util
import os
import sys
import tempfile
import traceback
import types

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "kl02_destructive_gate"

PAID_CMD = "python3 run.py --model pro-large --limit 200"
LOCAL_CMD = "ls -la packages/"


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


class _StubLib:
    """最小 gate_lib 桩：只实现 cost 链路会碰到的 6 个入口。"""

    def __init__(self, policy_error=None, mode=None):
        self.policy_error = policy_error
        self.mode = mode
        self.decisions = []

    def load_policy(self):
        if self.policy_error:
            raise RuntimeError(self.policy_error)
        pol = {"cost": {}, "gates": {}}
        if self.mode:
            pol["gates"] = {"spend-gate": {"mode": self.mode}}
        return pol

    def global_switch_off(self):
        return False

    def current_profile(self):
        return "default"

    def daily_block_count(self, *_a, **_k):
        return 0

    def append_dec(self, **kw):
        self.decisions.append(kw)

    def alert(self, *_a, **_k):
        return None


def _prepare():
    import pwd as _pwd
    _base = os.path.join(_pwd.getpwuid(os.getuid()).pw_dir, ".hermes", "cache", "test-tmp")
    os.makedirs(_base, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="kl02-", dir=_base)
    os.environ["HERMES_HOME"] = tmp          # degraded 留痕只落临时目录（T2：须在 passwd ~/.hermes 树内才是 validated env 根）
    _load()  # noqa: F841 — 包根只负责把子模块挂上 NAME 前缀
    cv = importlib.import_module(NAME + ".evaluators.cost_verify")
    ct = importlib.import_module(NAME + ".rules.cost_table")
    return tmp, cv, ct


def _install(cv, ct, stub):
    setattr(ct, "_cost_lib", lambda **_: stub)
    setattr(cv, "_cost_lib", lambda **_: stub)
    setattr(cv, "_COST_LAST_POL", None)


# C1 规则损坏 + 付费命令 ⇒ block
def _check_c1(cv, ct):
    _install(cv, ct, _StubLib(policy_error="policy.yaml 损坏：YAML parse error"))
    v = cv.cost_gate_check("terminal", {"command": PAID_CMD})
    return isinstance(v, dict) and v.get("action") == "block" and "判不了" in v.get("message", "")


# C2 规则损坏 + 本地命令 ⇒ None（不锁死修复入口）
def _check_c2(cv, ct):
    _install(cv, ct, _StubLib(policy_error="policy.yaml 损坏：YAML parse error"))
    return cv.cost_gate_check("terminal", {"command": LOCAL_CMD}) is None


# C3 闸代码异常（不是规则读失败）+ 付费命令 ⇒ block
def _check_c3(cv, ct):
    _install(cv, ct, _StubLib())
    orig = cv._cost_gate_check_inner
    cv._cost_gate_check_inner = lambda *_a, **_k: (_ for _ in ()).throw(ValueError("计价代码崩了"))
    try:
        v = cv.cost_gate_check("terminal", {"command": PAID_CMD})
    finally:
        cv._cost_gate_check_inner = orig
    return isinstance(v, dict) and v.get("action") == "block"


# C4 规则健康 + 本地命令 ⇒ None（反纸门：证明不是恒拦）
def _check_c4(cv, ct):
    _install(cv, ct, _StubLib())
    return cv.cost_gate_check("terminal", {"command": LOCAL_CMD}) is None


# C5 mode=off + 规则损坏 ⇒ 放行（人工停判），但必须留痕
def _check_c5(cv, ct):
    _install(cv, ct, _StubLib(policy_error="policy.yaml 损坏"))
    orig = cv._cost_policy
    setattr(cv, "_cost_policy", lambda: {"mode": "off",
                                         "_rule_error": "policy.yaml 损坏（仅 mode 可读）"})
    try:
        return cv.cost_gate_check("terminal", {"command": PAID_CMD}) is None
    finally:
        setattr(cv, "_cost_policy", orig)


# C6 留痕：跑过 C1/C3 后 degraded.jsonl 必须含 cost.rule_error
def _check_c6(tmp):
    p = os.path.join(tmp, "state", "degraded.jsonl")
    if not os.path.exists(p):
        return False
    body = open(p, encoding="utf-8").read()
    return "cost.rule_error" in body


def _collect_checks(tmp, cv, ct):
    checks = []

    def run(label, fn):
        try:
            checks.append((label, fn()))
        except Exception:
            # reason: 用例自身崩了必须记红继续跑其余用例（否则一条崩掉就整份绿）
            print("FAIL " + label + "（用例自身异常）")
            traceback.print_exc()
            checks.append((label, False))

    run("C1 规则损坏+付费命令 ⇒ block（fail-closed）", lambda: _check_c1(cv, ct))
    run("C2 规则损坏+本地命令 ⇒ 放行（不锁死修复入口）", lambda: _check_c2(cv, ct))
    run("C3 闸代码异常+付费命令 ⇒ block", lambda: _check_c3(cv, ct))
    run("C4 规则健康+本地命令 ⇒ 放行（非恒拦）", lambda: _check_c4(cv, ct))
    run("C5 mode=off 人工停判 ⇒ 放行", lambda: _check_c5(cv, ct))
    run("C6 被拦路径有 degraded.jsonl 留痕", lambda: _check_c6(tmp))

    # 空集合护栏：用例数被删（空集合/只跑一半）不得算绿
    cases_run = len(checks)
    checks.append(("C0 用例数=6（空集合/只跑一半不得算绿）", cases_run == 6))
    return checks


def _report(checks):
    bad = [l for l, ok in checks if not ok]
    for label, ok in checks:
        print(("PASS " if ok else "FAIL ") + label)
    print("SUMMARY pass=%d fail=%d" % (len(checks) - len(bad), len(bad)))
    return 1 if bad else 0


def main():
    tmp, cv, ct = _prepare()
    checks = _collect_checks(tmp, cv, ct)
    return _report(checks)


if __name__ == "__main__":
    sys.exit(main())
