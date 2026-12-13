#!/usr/bin/env python3
"""t_0108d665 回归夹具：GW-002「脚本正文」补扫不得把文档里的命令示例当成写意图。

跑法：python3 ~/.hermes/kanban/workspaces/t_0108d665/test_gw002_doc_mentions.py
判据：每条 CASE 打印 PASS/FAIL，末尾 FAIL=0 才算绿。
"""
import importlib.util
import os
import shutil
import sys
import tempfile

def _plugin_path(pkg: str) -> str:
    """定位被测包：HERMES_ROOT → 本仓 packages/ → 本机安装（~/.hermes/plugins）。

    隔离 HOME（HOME=/tmp/isolated_home make test）下不得依赖 ~/.hermes/plugins 真实路径；
    仓内 packages/<pkg> 已是自包含副本，默认跑它。位置可用 HERMES_ROOT 覆盖
    （变异验收：HERMES_ROOT=<改坏副本根> 跑本夹具必须 FAIL）。
    """
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    cands = []
    root = os.environ.get("HERMES_ROOT")
    if root:
        cands += [os.path.join(root, "packages", pkg, "__init__.py"),
                  os.path.join(root, "plugins", pkg, "__init__.py")]
    cands += [os.path.join(repo, "packages", pkg, "__init__.py"),
              os.path.expanduser(f"~/.hermes/plugins/{pkg}/__init__.py")]
    for c in cands:
        if os.path.isfile(c):
            return c
    raise SystemExit("找不到被测包 %s，试过：%s" % (pkg, cands))


PLUGIN = _plugin_path("destructive-gate")


def load_plugin():
    spec = importlib.util.spec_from_file_location("dg_under_test", PLUGIN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["dg_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


dg = load_plugin()
FAILS = []


def gw002_body_hit(command: str) -> bool:
    """复刻 GW-002 补扫的判定：取正文 → 剥文档提及 → 逐条 _FLAG_TEXT_RES 匹配。

    与插件内 `_on_pre_tool_call` 的 GW-002 分支同序（正文取自同一函数）。
    """
    body = dg._extra_script_bodies(command)
    return any(rx.search(body) for rx in dg._FLAG_TEXT_RES)


def gw002_full_hit(command: str) -> bool:
    """GW-002 全口径：命令文本 + 补扫正文（与插件 GW-002 分支一致）。

    注：`python3 -c "…"` 没有脚本文件 ⇒ 补扫正文为空，命中只可能来自命令文本层。
    """
    body = dg._extra_script_bodies(command)
    return any(rx.search(command) for rx in dg._FLAG_TEXT_RES) or \
           any(rx.search(body) for rx in dg._FLAG_TEXT_RES)


def check(name, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}  {name}: got={got} want={want}")
    if not ok:
        FAILS.append(name)


tmp = tempfile.mkdtemp(prefix="gw002-fixture-")
# 11-18 误报现场 move_blocks*.py 的正文形状（原样片段：文档字符串里嵌着 restart-flag 命令）
DOC_FRAGMENT = '''#!/usr/bin/env python3
ptr_b = """
**症状**：`touch ~/.hermes/state/restart-flag` 后日志刷 `PRECHECK FAILED`，
flag 还在原地、gateway 没重启。修法见 hermes-restart-oneshot.sh。
"""
def main():
    print(ptr_b)
if __name__ == "__main__":
    main()
'''
try:
    # ── CASE 1 · 本案真凶：文档字符串里引用命令（move_blocks_v2.py 原样片段）
    doc_py = os.path.join(tmp, "move_like.py")
    with open(doc_py, "w") as f:
        f.write(DOC_FRAGMENT)
    check("CASE1 文档字符串里的命令示例不算写意图", gw002_body_hit(f"python3 {doc_py}"), False)

    # ── CASE 2 · 反向控制：Python 真写（三引号之外）必须照旧命中
    real_py = os.path.join(tmp, "real_write.py")
    with open(real_py, "w") as f:
        f.write('''import os
H = os.path.expanduser("~/.hermes")
def go():
    open(os.path.join(H, "state", "restart-flag"), "w").write("1")
''')
    check("CASE2 真写(open ... restart-flag)仍命中", gw002_body_hit(f"python3 {real_py}"), True)

    # ── CASE 3 · 反向控制：shell 真 touch（生产写法）必须照旧命中
    real_sh = os.path.join(tmp, "real_touch.sh")
    with open(real_sh, "w") as f:
        f.write('#!/bin/bash\nH="$HOME/.hermes"\ntouch "$H/state/restart-flag"\n')
    check("CASE3 真 touch 仍命中", gw002_body_hit(f"bash {real_sh}"), True)

    # ── CASE 4 · 反向控制：python -c 里的真写（反引号无关）仍命中
    check("CASE4 python -c 真写仍命中",
          gw002_full_hit('python3 -c "open(\'/home/user/.hermes/state/restart-flag\',\'w\').write(1)"'),
          True)

    # ── CASE 5 · 已知残留（本修法不治，断言它仍报，防止有人误以为已全清）：
    #    沙箱夹具对测试路径的真写入 / 带 DRY 开关的链路脚本
    sandbox_sh = os.path.join(tmp, "fx_sandbox.sh")
    with open(sandbox_sh, "w") as f:
        f.write('#!/bin/bash\nSB=$(mktemp -d)\ntouch "$SB/.hermes/state/restart-flag"\n')
    check("CASE5 沙箱夹具真写仍报（已知残留）", gw002_body_hit(f"bash {sandbox_sh}"), True)

    # ── CASE 6 · 本案 22:29 那条：链路脚本 DRY 模式，静态仍含 touch ⇒ 仍报（已知残留）
    #    2026-12-13（迭代 2）：原版读 ~/.hermes/scripts/post_c1_restart_chain.sh，隔离 HOME
    #    （HOME=/tmp/isolated_home make test）下该文件不存在 ⇒ 这条 CASE 静默消失，两套 HOME
    #    覆盖度不同。改为按原脚本形状合成夹具：断言的是静态扫描口径，不该依赖生产文件在不在。
    chain = os.path.join(tmp, "post_c1_restart_chain_synth.sh")
    with open(chain, "w") as f:
        f.write('#!/bin/bash\nDRY="${DRY:-0}"\n'
                'touch "$HOME/.hermes/state/restart-flag"\n')
    check("CASE6 DRY 链路脚本仍报（静态判不了运行期开关）",
          gw002_body_hit(f"bash {chain}"), True)

    # ── CASE 7 · 端到端复核：11-18 00:02/00:03 那两条命令，现在应判干净
    #    同上：历史产物目录在隔离 HOME 下不存在，按记录的原样片段重建两份副本再判。
    for nm in ("move_blocks.py", "move_blocks_v2.py"):
        p = os.path.join(tmp, nm)
        with open(p, "w") as f:
            f.write(DOC_FRAGMENT)
        check(f"CASE7 原误报命令现已判干净: {nm}",
              gw002_body_hit(f"python3 {p}"), False)

    # ── CASE 8 · 剥离函数本身：三引号整段消失、单引号真代码留存
    s = 'a = """x\ntouch ~/.hermes/state/restart-flag\n"""\ntouch /tmp/ok\n'
    stripped = dg._strip_doc_mentions(s)
    check("CASE8 三引号块被剥离", "restart-flag" not in stripped, True)
    check("CASE8b 三引号外的代码保留", "/tmp/ok" in stripped, True)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print("FAIL 数 =", len(FAILS), FAILS if FAILS else "")
sys.exit(1 if FAILS else 0)
