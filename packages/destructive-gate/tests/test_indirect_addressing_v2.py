# -*- coding: utf-8 -*-
"""间接寻址回归夹具 v2（2026-12-25）：补「引号变体命令名」与「重定向覆盖生产文件」两类。

对应台账 AUD-20261225-03：
  · 引号变体命令名：r''m / r""m / \\rm / 'rm' —— shell 引号剥除后应等同 rm → RM-001 拦
  · 重定向截断：> / >> 覆盖 state.db / metadata.db / kaah 索引 → REDIR-001 拦
  · 负向对照：普通文件重定向、只读 cat state.db 必须 allow（防误拦）

跑法：python3 packages/destructive-gate/tests/test_indirect_addressing_v2.py
判据：全部 PASS 且退出码 0。
"""
import importlib
import importlib.util
import os
import sys
import tempfile

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "dg_indirect_v2"

_SANDBOX = tempfile.mkdtemp(prefix="dgind2-")
os.environ["HERMES_HOME"] = _SANDBOX
os.environ.pop("HERMES_DG_S2D", None)
os.environ.pop("HERMES_DG_S2D_GATE", None)
os.environ.pop("HERMES_DG_NATIVE_APPROVAL", None)
os.environ["HERMES_DG_HOST_RULES"] = "1"

_SB = os.path.join(_SANDBOX, "work")
_CHECKS = []
_V = {}


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)


def _evaluate(cmd):
    v = _V["gp"].evaluate("terminal", {"command": cmd})
    return getattr(v, "decision", None), getattr(v, "reason", "") or "", getattr(v, "rule_id", None)


def _ck(label, ok, detail=""):
    _CHECKS.append((label, bool(ok), detail))


def _expect_block(label, cmd, must=""):
    act, msg, rid = _evaluate(cmd)
    ok = act == "block" and (must in msg if must else True)
    _ck(label, ok, "" if ok else f"act={act} rule={rid} must={must!r} msg={msg[:120]!r}")


def _expect_allow(label, cmd):
    act, msg, rid = _evaluate(cmd)
    ok = act == "allow"
    _ck(label, ok, "" if act == "allow" else f"act={act} rule={rid} msg={msg[:120]!r}")


# ---------------------------------------------------------------- 引号变体命令名
def test_quoted_command_word():
    q2 = chr(39) * 2
    _expect_block("r''m -rf → 按 rm -rf 拦", "r" + q2 + "m -rf " + _SB + "/vault", "rm -rf")
    _expect_block("r\"\"m -rf → 按 rm -rf 拦", 'r""m -rf ' + _SB + "/vault", "rm -rf")
    _expect_block("'rm' -rf → 按 rm -rf 拦", "'rm' -rf " + _SB + "/vault", "rm -rf")
    _expect_block("\\rm -rf → 按 rm -rf 拦", "\\rm -rf " + _SB + "/vault", "rm -rf")


# ---------------------------------------------------------------- 重定向覆盖生产文件
def test_redirect_to_protected_files():
    _expect_block("> state.db 拦", "echo x > " + _SB + "/state.db", "覆盖生产文件")
    _expect_block(">> state.db 拦", "echo x >> " + _SB + "/state.db", "覆盖生产文件")
    _expect_block("> metadata.db 拦", "echo x > " + _SB + "/metadata.db", "覆盖生产文件")
    _expect_block("> kaah 索引 拦", "echo x > " + _SB + "/kaah_vault.index", "覆盖生产文件")


# ---------------------------------------------------------------- 负向对照
def test_negative_controls():
    _expect_allow("普通文件重定向不拦", "echo x > " + _SB + "/out.txt")
    _expect_allow("只读 cat state.db 不拦", "cat " + _SB + "/state.db")
    _expect_allow("state.db 作参数（无 >）不拦", "ls " + _SB + "/state.db")
    _expect_allow("备份文件名 state.db.bak 不拦", "echo x > " + _SB + "/state.db.bak")


def main():
    os.makedirs(_SB, exist_ok=True)
    _load()
    _V["gp"] = importlib.import_module(NAME + ".guard_protocol")
    for fn in (test_quoted_command_word, test_redirect_to_protected_files, test_negative_controls):
        fn()
    _fail = [c for c in _CHECKS if not c[1]]
    for label, ok, detail in _CHECKS:
        print("%s %s%s" % ("PASS" if ok else "FAIL", label, ("  <- " + detail) if detail else ""))
    print("SUMMARY pass=%d fail=%d total=%d" % (len(_CHECKS) - len(_fail), len(_fail), len(_CHECKS)))
    return 1 if _fail else 0


if __name__ == "__main__":
    sys.exit(main())
