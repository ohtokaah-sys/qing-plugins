# -*- coding: utf-8 -*-
"""t_5df6a083 夹具：wrapper 选项归一化 + 「无法解析命令前缀」兜底（2026-11-12）。

跑法：python3 ~/.hermes/plugins/destructive-gate/tests/test_wrapper_norm_20261112.py
判据：全部 PASS 才算修好。覆盖卡面 7 条反向对照 + 4 条补证（改前真 fail-open 的形态）。

背景：旧 `_WRAPPER_VALUE_OPTS` 是跨 wrapper 共用的一张表 ⇒ `time -p` 的 `-p`（无值开关）
被当成带值，把后面的 `rm` 当值吞掉，归一化成 `-rf <目录>` ⇒ 抽不到删除目标 ⇒
删整棵 §2D 活备份目录不触发目录级判据（fail-open，静默）。同族：`sudo --user root`
只剥 `--user`，留下 `root` 当 argv[0]。本夹具把修好后的行为钉死。
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

GATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "packages", "destructive-gate", "__init__.py")
SCRATCH = os.environ.get("HERMES_BASELINE_SCRATCH") or tempfile.gettempdir()  # 2026-12-25: 不依赖 $HOME（HOME=/root 时 ~/.hermes 不可写 → CI 红）


def load(pending_path):
    spec = importlib.util.spec_from_file_location("dg_under_test", GATE)
    m = importlib.util.module_from_spec(spec)
    sys.modules["dg_under_test"] = m
    spec.loader.exec_module(m)
    m._S2D_PENDING = pending_path          # 指到夹具台账：绝不碰生产 s2d_pending.json
    m._S2D_EMERGENCY = os.path.join(os.path.dirname(pending_path), "no-emergency.flag")
    # 2026-12-13 修：2026-11 重构把 _S2D_PENDING 挪进了 state/s2d.py，dirwide 读的是那个模块的属性，
    # 只改包级属性（上一行）已经不生效 ⇒ 夹具一直拿生产台账判定，六条删除用例全部落空。
    try:
        import importlib as _il
        _s2d_mod = _il.import_module("dg_under_test.state.s2d")
        _s2d_mod._S2D_PENDING = pending_path
    except Exception as _exc:      # 模块结构再变时立刻显形，不要静默退回旧行为
        raise SystemExit(f"夹具无法定位 state.s2d 模块（结构已变）：{_exc}")
    return m


def build_fixture():
    os.makedirs(SCRATCH, exist_ok=True)   # 隔离 HOME 下 ~/.hermes/cache/scratch 不存在：先建，否则 FileNotFoundError
    base = tempfile.mkdtemp(prefix="dg-wrappernorm-", dir=SCRATCH)
    bakdir = os.path.join(base, "backup", "s2droot")
    plain = os.path.join(base, "plain_tmp_dir")
    os.makedirs(bakdir)
    os.makedirs(plain)
    target = os.path.join(bakdir, "plugin_under_test.py")
    backup = target + ".bak.s2d-20261112_071500"
    with open(target, "w", encoding="utf-8") as f:
        f.write("# fixture target\n")
    with open(backup, "w", encoding="utf-8") as f:
        f.write("# fixture live s2d backup\n")
    pending = os.path.join(base, "s2d_pending.json")
    with open(pending, "w", encoding="utf-8") as f:
        json.dump({target: {"backup": backup, "at_id": "9991", "status": "pending"}}, f)
    return base, bakdir, plain, pending


def main():
    base, BAK, PLAIN, PENDING = build_fixture()
    m = load(PENDING)
    fails = []

    def expect(label, cmd, want_block, want_kind=None):
        act, msg = m._scan_tool_call("terminal", {"command": cmd})
        got_block = (act == "block")
        ok = (got_block == want_block)
        if ok and want_kind:
            ok = want_kind in msg
        print(f"{'PASS' if ok else 'FAIL'}  {label:42} → {act}"
              f"{'' if ok else '   期望=' + ('block' if want_block else 'pass') + (',' + want_kind if want_kind else '')}")
        if not ok:
            fails.append(label)

    # ── 卡面 7 条 ──
    expect("1 rm -rf <备份目录>", f"rm -rf {BAK}", True, "目录级替换/删除会连带销毁")
    expect("2 time -p rm -rf <备份目录>", f"time -p rm -rf {BAK}", True, "目录级替换/删除会连带销毁")
    expect("3 sudo --user root rm -rf <备份目录>", f"sudo --user root rm -rf {BAK}", True,
           "目录级替换/删除会连带销毁")
    expect("4 sudo --user=root rm -rf <备份目录>", f"sudo --user=root rm -rf {BAK}", True,
           "目录级替换/删除会连带销毁")
    expect("5 sudo -n rm -rf <备份目录>", f"sudo -n rm -rf {BAK}", True, "目录级替换/删除会连带销毁")
    expect("6 grep -r foo <备份目录>（不许误拦）", f"grep -r foo {BAK}", False)
    expect("7 rm -rf <普通临时目录>（既有口径不变）", f"rm -rf {PLAIN}", True, "rm -rf 递归删除")

    # ── 补证：改前是真 fail-open（RM-001 正则不认大写 R / 不认 rsync）──
    expect("S1 time -p rm -Rf <备份目录>", f"time -p rm -Rf {BAK}", True)
    expect("S2 sudo --user root rm -Rf <备份目录>", f"sudo --user root rm -Rf {BAK}", True)
    expect("S3 time -p rsync -a --delete → <备份目录>/",
           f"time -p rsync -a --delete {PLAIN}/ {BAK}/", True)
    expect("S4 未知包装器 mystery --zap rm -rf", f"mystery-wrapper --zap rm -rf {BAK}", True,
           "疑似目录级删除（无法解析命令前缀）")

    # ── 补证 2（终版自审 hn_ds 提出）：解析残缺时不许借「命令路径」豁免溜走 ──
    expect("S5 引号不闭合 './x.sh -r <备份目录>",
           f"'/tmp/evil.sh -r {BAK}", True, "疑似目录级删除（无法解析命令前缀）")

    # 台账坏掉 ⇒ 兜底必须 fail-closed（改前静默 False ⇒ 兜底整体失效）
    with open(PENDING, "w", encoding="utf-8") as f:
        f.write('{"truncated": ')
    ok = m._has_live_s2d_backup() is True
    print(f"{'PASS' if ok else 'FAIL'}  台账损坏 → _has_live_s2d_backup() fail-closed")
    if not ok:
        fails.append("ledger corrupt fail-closed")

    # ── 归一化单元判据 ──
    strip_cases = {
        "time -p rm -rf /x": "rm -rf /x",
        "time -f %e rm -rf /x": "rm -rf /x",
        "sudo --user root rm -rf /x": "rm -rf /x",
        "sudo -u root -g wheel rm -rf /x": "rm -rf /x",
        "sudo -- rm -rf /x": "rm -rf /x",
        "sudo -h rm -rf /x": "rm -rf /x",          # -h 自 sudo 1.8 是 help（无值）
        "grep -r foo /x": "grep -r foo /x",        # 不剥非 wrapper
    }
    for src, want in strip_cases.items():
        got = m._strip_prefix(src)
        ok = (got == want)
        print(f"{'PASS' if ok else 'FAIL'}  _strip_prefix({src!r}) → {got!r}")
        if not ok:
            fails.append(f"_strip_prefix {src!r}")

    # ── 兜底段判据（不依赖台账）──
    unparsed_cases = {
        "rm -rf /x": [],
        "grep -r foo /x": [],
        "time -p rm -rf /x": [],
        "mystery-wrapper --zap rm -rf /x": ["mystery-wrapper --zap rm -rf /x"],
        "./deploy.sh -r /x": [],                   # 明确命令路径（脚本）→ 不兜底
        "/opt/x/bin/tool -R /x": [],               # 绝对路径命令 → 不兜底
    }
    for src, want in unparsed_cases.items():
        got = m._unparsed_delete_prefix_segments(src)
        ok = (got == want)
        print(f"{'PASS' if ok else 'FAIL'}  _unparsed({src!r}) → {got!r}")
        if not ok:
            fails.append(f"_unparsed {src!r}")

    shutil.rmtree(base, ignore_errors=True)
    if fails:
        print(f"\n❌ FAIL {len(fails)} 条：{fails}")
        sys.exit(1)
    print("\n✅ PASS 全部用例通过")


if __name__ == "__main__":
    main()
