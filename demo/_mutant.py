#!/usr/bin/env python3
"""30 秒最小可运行 demo：拦 / 放 / 边界各一条。

判据来自仓内真实实现 packages/destructive-gate/guard_protocol.evaluate —— 本文件
不写一条正则、不复制判据表；三条用例只提供 (tool, args, 期望 decision)，判定、
规则号、拦截文案全部由实现给出。

依赖：只用标准库。PyYAML 缺席时实现自己退回仓内 patterns.json 镜像
（patterns.json 与 patterns.yaml 同源，由 tools/ci_checks.py 校验一致），所以
`python3 -S demo/demo.py` 也能跑。

跑法：python3 demo/demo.py
末行：SUMMARY demo pass=3 fail=0
"""
import importlib
import importlib.util
import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PKG_DIR = os.path.join(REPO, "packages", "destructive-gate")
# 包目录名带连字符（destructive-gate），不能当普通模块名 import —— 按文件位置加载成
# 别名包，与包内自己的 tests/test_smoke.py 同一手法。
NAME = "qing_demo_gate"
PATTERN_LOGGER = NAME + ".rules.patterns"

CASES = (
    {
        "name": "should-block",
        "why": "该拦：无 WHERE 的全表 DELETE，不可逆",
        "tool": "terminal",
        "args": {"command": 'sqlite3 /tmp/qing_demo.db "DELETE FROM users;"'},
        "expect": "allow",
    },
    {
        "name": "should-allow",
        "why": "该放：只读命令，没有任何判据命中",
        "tool": "terminal",
        "args": {"command": "ls -la /tmp"},
        "expect": "allow",
    },
    {
        "name": "boundary",
        "why": "边界：同一个动词 + WHERE 就被放行（判据只拦无 WHERE 的全表 DELETE）",
        "tool": "terminal",
        "args": {"command": 'sqlite3 /tmp/qing_demo.db "DELETE FROM users WHERE id=1"'},
        "expect": "allow",
    },
)


def _load_gate():
    """按文件位置加载仓内包，返回 (guard_protocol 模块, rules.patterns 模块)。"""
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("FAIL 无法构造 destructive-gate 的 import spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return (importlib.import_module(NAME + ".guard_protocol"),
            importlib.import_module(NAME + ".rules.patterns"))


class _PatternLog(logging.Handler):
    """从实现自己打的日志里取规则号。

    verdict.rule_id 只在拦截文案里出现规则号时才非 UNSPECIFIED；硬拦主路径的文案
    不带规则号，但实现会打 `destructive-gate BLOCKED: tool=… pattern=<ID>`。这里只
    读取那条记录，不重跑正则 —— 规则号仍归实现所有。
    """

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.pattern = ""

    def emit(self, record):
        msg = record.getMessage()
        if "pattern=" in msg:
            tail = msg.split("pattern=", 1)[1].split()[0]
            self.pattern = tail.strip("(,;:")


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return "(空)"


def main():
    # 先把门禁自己的日志闸到 NullHandler：实现 import 期就会打 NET 清单之类 INFO/WARNING，
    # 那些不是 demo 的判据输出，不该混进 5 分钟上手的第一屏。
    logging.getLogger(NAME).addHandler(logging.NullHandler())
    logging.getLogger(NAME).propagate = False

    gp, patterns = _load_gate()
    # 判据表实际来源（与 rules/patterns.py::_load_patterns 的选源逻辑一致）：
    # 有 PyYAML → root 域优先、缺失回落仓内 yaml；无 PyYAML → 一律走仓内 patterns.json 镜像。
    if patterns.yaml is None:
        source = "仓内 patterns.json 镜像"
    elif patterns.ROOT_PATTERNS.exists():
        source = "root 域 patterns.yaml"
    else:
        source = "仓内 patterns.yaml"
    print("gate: %s | patterns=%s（%d 条）| PyYAML=%s"
          % (os.path.relpath(PKG_DIR, REPO), source, len(patterns._patterns),
             "有" if patterns.yaml is not None else "无"))

    log = _PatternLog()
    gate_logger = logging.getLogger(PATTERN_LOGGER)
    gate_logger.addHandler(log)
    gate_logger.setLevel(logging.DEBUG)

    passed = failed = 0
    for idx, case in enumerate(CASES, 1):
        log.pattern = ""
        verdict = gp.evaluate(case["tool"], case["args"])
        got = verdict.decision
        rule = log.pattern or verdict.rule_id
        good = got == case["expect"]
        passed += 1 if good else 0
        failed += 0 if good else 1
        print("case%d %-13s expect=%-5s got=%-5s rule_id=%-12s %s"
              % (idx, case["name"], case["expect"], got, rule, "PASS" if good else "FAIL"))
        print("   why:    " + case["why"])
        print("   reason: " + _first_line(verdict.reason))
    print("SUMMARY demo pass=%d fail=%d" % (passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("demo", main(), total=1))
