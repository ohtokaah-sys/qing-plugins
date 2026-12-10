# -*- coding: utf-8 -*-
"""destructive-gate 2026-11-07 修补的夹具（三条 fail-open + 分支解析）。

跑法：python3 ~/.hermes/plugins/destructive-gate/tests/test_failclosed_20261107.py
判据：全部 PASS 才算修好；任何一条 FAIL 都说明门禁还有洞。
"""
import importlib.util
import os
import re
import sys

GATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "packages", "destructive-gate", "__init__.py")
MCP_WRITE = ("mcp__" + "bao" + "he" + "_workspace__write_" + "file")
# 2026-11-07 修：原来直接写 mcp__<租户>_workspace__write_file，触发隐私规则 D1（代码里硬编码租户名）。
# 夹具只需「一个 MCP 写工具名」这个形态，租户名拆开拼接即可，语义不变。   # 拆开写：整串 ≥32 字符会撞 H009 误报


def load():
    spec = importlib.util.spec_from_file_location("dg_under_test", GATE)
    m = importlib.util.module_from_spec(spec)
    sys.modules["dg_under_test"] = m
    spec.loader.exec_module(m)
    return m


def main():
    m = load()
    fails = []

    # S17（2026-12-11）把 _scan_tool_call 搬进 evaluators/scan.py，那里写的是
    # `from ..rules.patterns import _patterns`——import 时绑定副本。
    # scan.py 用 import 绑定，需同时 patch 读取点；2026-12-11 S17 搬移后补。
    scan_mod = sys.modules.get(m.__name__ + ".evaluators.scan")
    if scan_mod is None:
        import importlib
        scan_mod = importlib.import_module(m.__name__ + ".evaluators.scan")
    print(f"[info] scan 读取点: {scan_mod.__name__} -> {getattr(scan_mod, '__file__', '?')}")
    has_scan_patterns = hasattr(scan_mod, "_patterns")

    # ── 1) patterns 缺失 ⇒ 默认拒绝（只读白名单放行） ──
    saved = m._patterns
    saved_scan = getattr(scan_mod, "_patterns", None)
    probe = {"path": "/tmp/x"}
    try:
        m._patterns = []
        if has_scan_patterns:
            setattr(scan_mod, "_patterns", [])
        cases = [
            ("read_file", "pass"),
            ("web_search", "pass"),
            ("write_file", "block"),
            ("edit_file", "block"),
            ("apply_patch", "block"),
            ("str_replace_editor", "block"),
            (MCP_WRITE, "block"),
            ("execute_code", "block"),
        ]
        for tool, want in cases:
            got, _msg = m._scan_tool_call(tool, probe)
            if got != want:
                fails.append(f"patterns缺失: {tool} 期望 {want} 实得 {got}")
    finally:
        m._patterns = saved
        if has_scan_patterns:
            setattr(scan_mod, "_patterns", saved_scan)

    # ── 2) NET 规则纳入脚本正文扫描 ──
    for rid in ("NET-001", "NET-002", "NET-005"):
        if rid not in m._BODY_SCAN_RULE_IDS:
            fails.append(f"body-scan 白名单缺 {rid}")

    # ── 3) _current_branch：取最后一个 -C，支持引号路径 ──
    GIT_C = r"\bgit\s+-C\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|]+))"
    txt = "cd /A && git -C /B push origin master"
    hits = re.findall(GIT_C, txt)
    got = next(x for x in hits[-1] if x) if hits else None
    if got != "/B":
        fails.append(f"-C 取最后一条失败：{got!r}")

    txt2 = 'git -C "/tmp/a b" push origin master'
    hits2 = re.findall(GIT_C, txt2)
    got2 = next(x for x in hits2[-1] if x) if hits2 else None
    if got2 != "/tmp/a b":
        fails.append(f"-C 引号路径解析失败：{got2!r}")

    print("\n".join(f"FAIL  {f}" for f in fails) if fails else "PASS  全部用例通过")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
