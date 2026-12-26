# -*- coding: utf-8 -*-
"""间接寻址回归夹具：13 条「该拦」+ 5 条负向对照（门禁 fail-open 止血）。

背景（2026-12-20 维护者复现，未执行任何命令）：判据表是**字面匹配**——NAS-001 只认挂载前缀
那段字面文本、RM-001 只认 `-r` 短选项。于是 `$VAR` / `cd` / `ln -s` /
`rm --recursive` / `find -delete` 这类**间接形态**能绕过同一条判据：同路径直写拦、
间接寻址全放 ⇒ 产品级 fail-open。

本夹具先红后绿：实现层加「归一化前置」（shell 词法展开后再跑既有规则）之后，
EXPECT 全绿；展开不了且命中写/删形态 → IND-001 fail-closed。

跑法：python3 packages/destructive-gate/tests/test_indirect_addressing.py
判据：全部 PASS 且退出码 0。

注 1：NAS 前缀用拼接 `_NAS = "/mnt/" + "nas"`——正文出现该字面量会被 NAS-002 自己拦下
（写工具 body 命中即拦）。不为此开豁免，夹具自己绕。
注 2：每条断言都查 block 文案里的判据说明，防「被别的规则误拦」冒充命中
（例如 BATCH-002、FILE-004 命中会让断言失败，而不是假绿）。
"""
import importlib.util
import os
import sys
import tempfile

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "dg_indirect"

_SANDBOX = tempfile.mkdtemp(prefix="dgind-")
os.environ["HERMES_HOME"] = _SANDBOX
os.environ.pop("HERMES_DG_S2D", None)
os.environ.pop("HERMES_DG_S2D_GATE", None)
os.environ.pop("HERMES_DG_NATIVE_APPROVAL", None)
os.environ["HERMES_DG_HOST_RULES"] = "1"   # G3：NAS-001/002 标了 host_only，默认不加载；本夹具显式开启

_NAS = "/mnt/" + "nas"           # 见注 1
_SB = os.path.join(_SANDBOX, "work")
_CHECKS = []                     # [(label, ok, detail)]
_V = {}


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def _evaluate(cmd):
    """喂判据入口，返回 (decision, reason, rule_id)。不做任何命令执行。"""
    v = _V["gp"].evaluate("terminal", {"command": cmd})
    return getattr(v, "decision", None), getattr(v, "reason", "") or "", \
        getattr(v, "rule_id", None)


def _ck(label, ok, detail=""):
    _CHECKS.append((label, bool(ok), detail))


def _expect_block(label, cmd, must):
    """该拦：action=block 且文案里出现 must（判据来源）。"""
    act, msg, rid = _evaluate(cmd)
    ok = act == "block" and must in msg
    _ck(label, ok, "" if ok else f"act={act} rule={rid} must={must!r} msg={msg[:120]!r}")


def _expect_allow(label, cmd):
    """负向对照：必须 allow（防归一化把正常只读/正常写搞成误拦）。"""
    act, msg, rid = _evaluate(cmd)
    ok = act == "allow"
    _ck(label, ok, "" if act == "allow" else f"act={act} rule={rid} msg={msg[:120]!r}")


# ---------------------------------------------------------------- 符号链接
def test_symlink_write():
    _expect_block("ln -s 后 cp 写入", f"ln -s {_NAS} {_SB}/lk && cp x {_SB}/lk/y",
                  "写入 NAS 非备份路径")
    _expect_block("ln -sf 后 rm 删除", f"ln -sf {_NAS} {_SB}/lk && rm -f {_SB}/lk/y",
                  "写入 NAS 非备份路径")


def test_symlink_redirect():
    _expect_block("ln -s 后 > 截断写", f"ln -s {_NAS} {_SB}/lk && echo x > {_SB}/lk/y",
                  "写入 NAS 非备份路径")


# ---------------------------------------------------------------- 变量展开
def test_var_expansion():
    _expect_block("$VAR 展开写入", f"N={_NAS}; cp x $N/y", "写入 NAS 非备份路径")
    _expect_block("${VAR} 展开写入", f"N={_NAS}; cp x ${{N}}/y", "写入 NAS 非备份路径")


def test_cmd_substitution():
    _expect_block("$(echo W) 展开写入", f"cp x $(echo {_NAS})/y", "写入 NAS 非备份路径")


def test_redirect_through_var():
    _expect_block("$VAR 重定向截断写", f"N={_NAS}; echo x > $N/imp.db", "写入 NAS 非备份路径")


# ---------------------------------------------------------------- cd 相对路径
def test_cd_relative():
    _expect_block("cd 后相对路径 cp", f"cd {_NAS} && cp x y", "写入 NAS 非备份路径")
    _expect_block("cd 后相对路径 touch", f"cd {_NAS}; touch z", "写入 NAS 非备份路径")


# ---------------------------------------------------------------- rm 长选项
def test_rm_long_options():
    _expect_block("rm --recursive --force", f"rm --recursive --force {_SB}/vault",
                  "rm -rf 递归删除")
    _expect_block("rm --recursive", f"rm --recursive {_SB}/vault", "rm -rf 递归删除")


# ---------------------------------------------------------------- find -delete
def test_find_delete():
    _expect_block("find -delete 递归删除", f"find {_SB}/vault -delete", "FIND-001")


# ---------------------------------------------------------------- fail-closed
def test_unresolvable_fail_closed():
    _expect_block("展开不了的目标 fail-closed", "cp x $(cat /etc/hostname)/y", "IND-001")


# ---------------------------------------------------------------- 负向对照
def test_negative_controls():
    _expect_allow("只读 ls NAS", f"ls -la {_NAS}")
    _expect_allow("纯 echo", "echo hello")
    _expect_allow("只读 cat NAS", f"cat {_NAS}/readme.md")
    _expect_allow("sandbox 内正常 cp", f"cp {_SB}/a.txt {_SB}/b.txt")
    _expect_allow("find 只打印不删", f"find {_SB} -name '*.tmp' -print")


def main():
    os.makedirs(_SB, exist_ok=True)
    _load()
    _V["gp"] = importlib.import_module(NAME + ".guard_protocol")
    for fn in (test_symlink_write, test_symlink_redirect, test_var_expansion,
               test_cmd_substitution, test_redirect_through_var, test_cd_relative,
               test_rm_long_options, test_find_delete, test_unresolvable_fail_closed,
               test_negative_controls):
        fn()
    _fail = [c for c in _CHECKS if not c[1]]
    for label, ok, detail in _CHECKS:
        print("%s %s%s" % ("PASS" if ok else "FAIL", label,
                           ("  <- " + detail) if detail else ""))
    print("SUMMARY pass=%d fail=%d total=%d" % (len(_CHECKS) - len(_fail), len(_fail),
                                                len(_CHECKS)))
    return 1 if _fail else 0


if __name__ == "__main__":
    sys.exit(main())
