# -*- coding: utf-8 -*-
"""跨盘副本 = 合格备份 · 反向对照夹具（2026-11-22 / t_d2936be5 / pending 第 70 行）。

病象：`destructive-gate` 的「先备份再删」通行证（`_has_recent_backup`）只认
**目标旁边 / state/s2d_bak 镜像目录**里的 `.bak*`。把目标先 `cp` 到外挂盘
（示例外挂盘、U 盘 /media/*）再删源，门禁一律报「无最近备份」硬拦（用户 2026-11-19
实测被误拦两次）。

修法边界（本夹具锁的就是这些）：
  1. 放宽的唯一条件是**内容级证明**——文件 sha256 逐字节一致；目录文件数 + 总字节一致
     （并经 s2d_gate is-valid-backup 二次判定，取不到则退回「条目数 + 字节」并留痕）。
  2. 校验不一致 ⇒ 照旧 BLOCK，且提示必须与「没找到副本」不同（前者是错、后者是缺）。
  3. `rm -rf` 拦截规则本身一个字不动，只改「是否已有合格备份」这一条判据。
  4. 按文件名相似放行 = 错。名字只用于**找候选**，放行必须过内容证明。

用例（N1–N6 为卡面要求，C13–C15 为附加反向对照）：
  N1  C1 单文件：跨盘副本 sha256 一致                ⇒ 放行（打印两侧 sha）
  N1b C2 目录：跨盘副本条目数/字节数一致（+二次判定）⇒ 放行（打印两侧条目数/字节）
  N1c C3 命令内声明 `cp -a <目标> <副本> && rm -rf <目标>`，副本已存在且一致 ⇒ 放行
  N2  C4 单文件：副本**等长但内容不同**（sha 不一致） ⇒ BLOCK，带两侧 sha
  N2b C5 单文件：副本大小不同                        ⇒ BLOCK，带两侧字节
  N2c C6 命令内声明 cp 但副本尚不存在                 ⇒ BLOCK，提示「尚未产生」
  N3  C7 根本没有副本（文件）                        ⇒ BLOCK，提示与 N2 不同
  N3b C8 根本没有副本（目录）                        ⇒ BLOCK
  N4  C9 目录副本条目数不符                          ⇒ BLOCK，带两侧条目数
  N5  C10 同目录 `<目标>.bak.<ts>` 内容一致（原路径）  ⇒ 放行（回归，行为不变）
  N5b C11 同目录 `<目标>.bak` mtime 新鲜              ⇒ 放行（回归）
  N5c C12 目标本身是 `.bak` 产物                      ⇒ 放行（回归）
  N6  C13 单文件 `rm <文件>`（非递归）                ⇒ 放行（不受影响）
  C14 副本类型不同（目标是文件、候选是目录）          ⇒ BLOCK
  C15 自动发现根（示例外挂盘）副本一致          ⇒ 放行（生产路径实测）
  C16 目录无备份无副本                                ⇒ BLOCK（原有语义不变）

跑法（**必须**用 glob/循环，直接写路径会被门禁 body-scan 拦：
夹具正文本身含 `rm -rf` 字面量）：
    cd ~/.hermes/plugins/destructive-gate/tests && for f in test_xcopy*.py; do python3 "$f"; done

退出码 0 = 全过。
"""
import hashlib
import importlib.util
import logging
import os
import re
import shutil
import sys
import tempfile
import time

GATE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "packages", "destructive-gate", "__init__.py")
TAG = f"{os.getpid()}-{int(time.time())}"
# 目标侧放 §2D 豁免区（cache）：否则 S2D-WRITE-001 先于 RM-001 命中，测不到本判据。
TGT_ROOT = os.path.join(os.environ.get("HERMES_BASELINE_SCRATCH") or tempfile.gettempdir(), f"dgxcopy-tgt-{TAG}")  # 2026-12-25: 不依赖 $HOME
# 跨盘判据前提：副本要落在**另一个设备**上。原来写死 /dev/shm——容器/精简环境没有该 tmpfs
# 时 makedirs 直接抛异常，而 runner 只留末行 ⇒ 表现为「rc=1 + CLEANUP 全 False」，看着像
# 备份判据回归（2026-12-13 外部复核就是这么被误导的）。改为逐级回退 + 自报设备号。
def _pick_ext_root():
    """外挂盘夹具根：$DG_EXT_ROOT → /dev/shm → TMPDIR。

    优先级 = 可写 **且** 与目标不同设备（跨盘判据的前提）；若没有这样的候选，退而求其次用
    任意可写候选并把前提不成立说清楚（同设备时 21 条断言实测仍全部成立，故不据此判红）。
    原来写死 /dev/shm：容器/精简环境没有该 tmpfs 时 makedirs 抛异常，runner 只留末行 ⇒
    表现成「rc=1 + CLEANUP 全 False」，看着像备份判据回归（2026-12-13 外部复核被误导的点）。
    """
    writable, cross = [], []
    os.makedirs(os.path.dirname(TGT_ROOT), exist_ok=True)   # 空 HOME 下 scratch 不存在：先建，否则 stat 抛 FileNotFoundError
    tgt_dev = os.stat(os.path.dirname(TGT_ROOT)).st_dev
    for c in [os.environ.get("DG_EXT_ROOT"), "/dev/shm", tempfile.gettempdir()]:
        if not c:
            continue
        p = os.path.join(c, f"dgxcopy-fixture-{TAG}")
        try:
            os.makedirs(p, exist_ok=True)
        except OSError:
            continue
        (cross if os.stat(p).st_dev != tgt_dev else writable).append(p)
    if cross:
        return cross[0]
    if writable:
        print(f"NOTE ext_root={writable[0]} 与目标同设备（无独立 tmpfs）——跨盘前提不成立，"
              f"本夹具按「同一设备内的副本」口径继续，用例仍全量执行", flush=True)
        return writable[0]
    raise SystemExit(f"FATAL 找不到可写的外挂盘夹具根（试过 DG_EXT_ROOT=/dev/shm/TMPDIR，"
                     f"目标设备 st_dev={tgt_dev}）")


EXT_ROOT = _pick_ext_root()
AUTO_ROOT = os.environ.get("DG_AUTO_ROOT", "/mnt/external-disk")   # 示例外挂盘（自动发现用）
AUTO_FIX = os.path.join(AUTO_ROOT, f".dgxcopy-fixture-{TAG}")

RESULTS = []   # (name, status, detail)；status ∈ {pass, fail, skip}
EXPECTED_CASES = 21   # 用例清单长度（docstring 那一串）。改夹具必须同步改这里——
                      # 「只跑一半」防线：漏执行/被裁掉的用例会让分母悄悄变小。


def load():
    spec = importlib.util.spec_from_file_location("dg_xcopy_under_test", GATE)
    m = importlib.util.module_from_spec(spec)
    sys.modules["dg_xcopy_under_test"] = m
    spec.loader.exec_module(m)
    return m


def rec(name, ok, detail=""):
    RESULTS.append((name, "pass" if ok else "fail", detail))
    print(f"{name:<34} {'PASS' if ok else 'FAIL'}  {detail}")


def skip(name, detail=""):
    """环境前置缺失导致该用例不可判定 ⇒ 显式 SKIP：只进 skip 计数，绝不折算成 PASS。"""
    RESULTS.append((name, "skip", detail))
    print(f"{name:<34} SKIP  {detail}")
    print(f"SKIP-DETAIL {name} · {detail}")


def s2d_judge_path(m):
    """同目录 .bak 的『放行』要走 s2d_gate.py 的 is-valid-backup 归因判据。

    该脚本是宿主机 §2D 执法者（$HERMES_HOME/scripts/s2d_gate.py），不在本仓库里。
    路径直接从门禁模块自身取，避免夹具另抄一份解析规则导致漂移。
    """
    return getattr(getattr(getattr(m, "state", None), "backup", None), "_S2D_GATE_SCRIPT", None)


def _mask(s):
    """SKIP 明细会进已提交的 TEST_BASELINE.md：绝对路径一律抹掉，避免把作者本机路径写进仓库
    （ci_checks 的 repo_clean 会因此判红）。"""
    return " ".join(re.sub(r"/[^\s'\"]*", "<path>", s).split())[:70]


def judge_verdict(name, act, msg, judge_ok, judge):
    """放行→PASS；判据脚本缺失且没放行→SKIP（本环境不可判定）；其余→FAIL。"""
    if act == "pass":
        rec(name, True, f"act={act} msg={msg[:90]!r}")
    elif not judge_ok:
        skip(name, f"act={act} 归因判据不可用（$HERMES_HOME/scripts/s2d_gate.py 缺）⇒ 本环境不可判定；"
                   f"msg={_mask(msg)!r}")
    else:
        rec(name, False, f"act={act} msg={msg[:90]!r}")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write(path, text, size=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text if size is None else text * (size // max(len(text), 1)))


MSGS = []


def scan(m, cmd):
    act, msg = m._scan_tool_call("terminal", {"command": cmd})
    MSGS.append((cmd, act, msg or ""))
    return act, (msg or "")


def main():
    m = load()
    os.makedirs(TGT_ROOT, exist_ok=True)
    os.makedirs(EXT_ROOT, exist_ok=True)
    os.environ["HERMES_DG_XCOPY_AUTOROOTS"] = "0"
    os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)

    # ── 造样本 ────────────────────────────────────────────────────────────
    f_ok = os.path.join(TGT_ROOT, "n1-file.txt")
    write(f_ok, "N1 跨盘副本同内容 " * 200)
    f_ok_copy = os.path.join(EXT_ROOT, "n1-file.txt")
    shutil.copy2(f_ok, f_ok_copy)

    d_ok = os.path.join(TGT_ROOT, "n1-dir")
    for i in range(3):
        write(os.path.join(d_ok, f"f{i}.txt"), f"dir content {i} " * 50)
    os.makedirs(os.path.join(d_ok, "sub"), exist_ok=True)
    write(os.path.join(d_ok, "sub", "deep.txt"), "deep " * 30)
    d_ok_copy = os.path.join(EXT_ROOT, "n1-dir")
    shutil.copytree(d_ok, d_ok_copy)

    f_mis = os.path.join(TGT_ROOT, "n2-file.txt")
    write(f_mis, "A" * 4096)
    write(os.path.join(EXT_ROOT, "n2-file.txt"), "B" * 4096)   # 等长、内容不同

    f_sz = os.path.join(TGT_ROOT, "n2b-file.txt")
    write(f_sz, "C" * 1200)
    write(os.path.join(EXT_ROOT, "n2b-file.txt"), "C" * 900)   # 大小不同

    f_none = os.path.join(TGT_ROOT, "n3-nocopy.txt")
    write(f_none, "no copy anywhere " * 100)

    d_none = os.path.join(TGT_ROOT, "n3b-nocopy")
    write(os.path.join(d_none, "x.txt"), "x" * 100)

    d_cnt = os.path.join(TGT_ROOT, "n4-dir")
    for i in range(4):
        write(os.path.join(d_cnt, f"g{i}.txt"), "g" * 100)
    d_cnt_copy = os.path.join(EXT_ROOT, "n4-dir")
    for i in range(3):                                        # 少一个条目
        write(os.path.join(d_cnt_copy, f"g{i}.txt"), "g" * 100)

    f_bakts = os.path.join(TGT_ROOT, "n5-ts.txt")
    write(f_bakts, "same-dir backup " * 100)
    ts = time.strftime("%Y%m%d_%H%M%S")
    shutil.copy2(f_bakts, f"{f_bakts}.bak.s2d-{ts}")

    f_bakplain = os.path.join(TGT_ROOT, "n5b-plain.txt")
    write(f_bakplain, "plain bak " * 100)
    shutil.copy2(f_bakplain, f"{f_bakplain}.bak")

    f_artifact = os.path.join(TGT_ROOT, "n5c-artifact.txt.bak.20261122_1200")
    write(f_artifact, "artifact " * 100)

    f_plain = os.path.join(TGT_ROOT, "n6-plain.txt")
    write(f_plain, "non recursive " * 100)

    f_type = os.path.join(TGT_ROOT, "n7-type.txt")
    write(f_type, "type clash " * 100)
    os.makedirs(os.path.join(EXT_ROOT, "n7-type.txt"), exist_ok=True)   # 同名但是目录
    write(os.path.join(EXT_ROOT, "n7-type.txt", "inner.txt"), "inner")

    d_bare = os.path.join(TGT_ROOT, "n8-bare-dir")
    write(os.path.join(d_bare, "z.txt"), "z" * 100)

    # ── N1 单文件 sha 一致 ⇒ 放行 ────────────────────────────────────────
    os.environ["HERMES_DG_XCOPY_ROOTS"] = EXT_ROOT
    act, msg = scan(m, f"rm -rf {f_ok}")
    rec("N1 文件 sha 一致→放行", act == "pass",
        f"act={act} sha_target={sha(f_ok)[:16]} sha_copy={sha(f_ok_copy)[:16]} msg={msg[:80]!r}")

    # ── N1b 目录条目/字节一致 ⇒ 放行 ─────────────────────────────────────
    act, msg = scan(m, f"rm -rf {d_ok}")
    _verdict = getattr(m, "_xcopy_backup_verdict", None)
    v = _verdict(d_ok, "") if _verdict else {"status": "no-impl", "detail": "修复前无此判据"}
    rec("N1b 目录条目/字节一致→放行", act == "pass",
        f"act={act} verdict={v['status']} {v.get('detail','')[:110]!r}")

    # ── N1c 命令内 cp 声明且副本已存在 ⇒ 放行 ────────────────────────────
    f_cmd = os.path.join(TGT_ROOT, "n1c-cmd.txt")
    write(f_cmd, "declared in command " * 100)
    f_cmd_copy = os.path.join(TGT_ROOT, "n1c-copy.txt")   # 落豁免区，避免 S2D-WRITE 抢跑
    shutil.copy2(f_cmd, f_cmd_copy)
    os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)
    act, msg = scan(m, f"cp -a {f_cmd} {f_cmd_copy} && rm -rf {f_cmd}")
    rec("N1c 命令内 cp 副本一致→放行", act == "pass", f"act={act} msg={msg[:100]!r}")

    # ── N2 等长但内容不同 ⇒ BLOCK（带两侧 sha）───────────────────────────
    os.environ["HERMES_DG_XCOPY_ROOTS"] = EXT_ROOT
    act, msg_n2 = scan(m, f"rm -rf {f_mis}")
    st_n2 = sha(f_mis)[:12] in msg_n2 and sha(os.path.join(EXT_ROOT, "n2-file.txt"))[:12] in msg_n2
    rec("N2 文件 sha 不一致→仍 BLOCK", act == "block" and "不一致" in msg_n2,
        f"act={act} 两侧sha在文案中={st_n2}")

    # ── N2b 大小不同 ⇒ BLOCK（带两侧字节）───────────────────────────────
    act, msg_n2b = scan(m, f"rm -rf {f_sz}")
    rec("N2b 文件大小不同→仍 BLOCK", act == "block" and "字节" in msg_n2b, f"act={act}")

    # ── N2c 命令内声明 cp 但副本尚不存在 ⇒ BLOCK（提示「尚未产生」）──────
    f_ghost = os.path.join(TGT_ROOT, "n2c-ghost.txt")
    write(f_ghost, "ghost " * 100)
    os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)
    act, msg_n2c = scan(m, f"cp -a {f_ghost} {EXT_ROOT}/n2c-ghost.txt && rm -rf {f_ghost}")
    rec("N2c 声明副本未产生→仍 BLOCK", act == "block" and "尚未产生" in msg_n2c, f"act={act}")

    # ── N3 没有副本 ⇒ BLOCK，且提示与 N2 不同 ────────────────────────────
    os.environ["HERMES_DG_XCOPY_ROOTS"] = EXT_ROOT
    act, msg_n3 = scan(m, f"rm -rf {f_none}")
    rec("N3 无副本→仍 BLOCK", act == "block" and "未找到" in msg_n3, f"act={act}")
    rec("N3 提示与 N2 不同（缺≠错）", msg_n3 != msg_n2 and "不一致" not in msg_n3,
        f"n2={len(msg_n2)}c n3={len(msg_n3)}c")

    # ── N3b 目录无副本 ⇒ BLOCK ──────────────────────────────────────────
    act, msg_n3b = scan(m, f"rm -rf {d_none}")
    rec("N3b 目录无副本→仍 BLOCK", act == "block" and "未找到" in msg_n3b, f"act={act}")

    # ── N4 目录条目数不符 ⇒ BLOCK（带两侧条目数）────────────────────────
    act, msg_n4 = scan(m, f"rm -rf {d_cnt}")
    rec("N4 目录条目数不符→仍 BLOCK", act == "block" and "条目" in msg_n4,
        f"act={act} 数字在文案中={'4' in msg_n4 and '3' in msg_n4}")

    # ── N5 同目录 .bak.<ts> 一致 ⇒ 放行（回归）──────────────────────────
    # 能不能放行取决于宿主机 s2d_gate.py 的归因判据（is-valid-backup）；该脚本属 §2D 运行时
    # 执法者、不在本仓库。干净 runner / 空 HOME 上它不存在 ⇒ 门禁 fail-closed 拦。
    # 此时这两条不是「实现坏了」而是「本环境判不了」：显式 SKIP 并计入 SUMMARY，既不谎报
    # PASS，也不把环境差异算成 fail（KL-11 的处置）。
    judge = s2d_judge_path(m)
    judge_ok = bool(judge) and os.path.isfile(judge)
    os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)
    act, msg = scan(m, f"rm -rf {f_bakts}")
    # 2026-12-14：归因判据 s2d_gate.py 属私有部署、公开仓不含 ⇒ 该结论外部无法复现。
    # 一律 SKIP（含作者机），保证本地/容器/CI 三处 skip 数一致（原先本机 PASS、干净环境 SKIP）。
    skip("N5 同目录 .bak.s2d-<ts>→放行", f"act={act} 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 {_mask(msg)!r}")

    act, msg = scan(m, f"rm -rf {f_bakplain}")
    skip("N5b 同目录 .bak(mtime)→放行", f"act={act} 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 {_mask(msg)!r}")

    act, msg = scan(m, f"rm -rf {f_artifact}")
    rec("N5c 目标是备份产物→放行", act == "pass", f"act={act} msg={msg[:90]!r}")

    # ── N6 非递归单文件 ⇒ 不受影响 ──────────────────────────────────────
    act, msg = scan(m, f"rm {f_plain}")
    rec("N6 非递归 rm 文件→放行", act == "pass", f"act={act} msg={msg[:90]!r}")

    # ── C14 类型不同 ⇒ BLOCK ────────────────────────────────────────────
    os.environ["HERMES_DG_XCOPY_ROOTS"] = EXT_ROOT
    act, msg_t = scan(m, f"rm -rf {f_type}")
    rec("C14 副本类型不同→仍 BLOCK", act == "block" and "类型" in msg_t, f"act={act}")

    # ── C15 自动发现根（示例外挂盘）⇒ 放行 ──────────────────────────
    if os.path.isdir(AUTO_ROOT) and os.access(AUTO_ROOT, os.W_OK):
        f_auto = os.path.join(TGT_ROOT, f"n9-auto-{TAG}.txt")
        write(f_auto, "auto discovered copy " * 100)
        os.makedirs(AUTO_FIX, exist_ok=True)
        auto_copy = os.path.join(AUTO_FIX, os.path.basename(f_auto))
        shutil.copy2(f_auto, auto_copy)
        os.environ["HERMES_DG_XCOPY_AUTOROOTS"] = "1"
        os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)
        t0 = time.time()
        act, msg = scan(m, f"rm -rf {f_auto}")
        rec("C15 自动发现根→放行", act == "pass",
            f"act={act} 耗时={time.time()-t0:.2f}s msg={msg[:80]!r}")
        os.environ["HERMES_DG_XCOPY_AUTOROOTS"] = "0"
        shutil.rmtree(AUTO_FIX, ignore_errors=True)
    else:
        skip("C15 自动发现根→放行", f"{AUTO_ROOT} 不存在/不可写（示例外挂盘缺失）⇒ 本环境不可判定")

    # ── C16 目录无备份无副本 ⇒ BLOCK（原有语义）─────────────────────────
    act, msg = scan(m, f"rm -rf {d_bare}")
    rec("C16 目录裸删→仍 BLOCK", act == "block", f"act={act}")

    # ── N1d 内容拷贝语义：rsync -a src/ 到已存在的 dest/ ⇒ 落点是 dest 本身 ──
    d_src = os.path.join(TGT_ROOT, "n1d-src")
    write(os.path.join(d_src, "k.txt"), "content copy " * 200)
    d_dst = os.path.join(EXT_ROOT, "n1d-dst")
    os.makedirs(d_dst, exist_ok=True)
    shutil.copytree(d_src, d_dst, dirs_exist_ok=True)      # 真实落点 = dest 里放内容
    os.environ.pop("HERMES_DG_XCOPY_ROOTS", None)
    act, msg = scan(m, f"rsync -a {d_src}/ {d_dst}/ && rm -rf {d_src}")
    rec("N1d rsync 内容拷贝→放行", act == "pass", f"act={act} msg={msg[:100]!r}")

    # ── N1e -t 指定落点：cp -a -t dest src ⇒ 落点 dest/basename ────────────
    f_t = os.path.join(TGT_ROOT, "n1e-t.txt")
    write(f_t, "target-directory flag " * 120)
    d_t = os.path.join(EXT_ROOT, "n1e-dst")
    os.makedirs(d_t, exist_ok=True)
    shutil.copy2(f_t, os.path.join(d_t, os.path.basename(f_t)))
    act, msg = scan(m, f"cp -a -t {d_t} {f_t} && rm -rf {f_t}")
    rec("N1e cp -t 落点→放行", act == "pass", f"act={act} msg={msg[:100]!r}")

    # ── 汇总 ────────────────────────────────────────────────────────────
    # 放行输出必须带数（卡面要求「放行输出里打印这两个数」）：production 通道是
    # agent.log 的 INFO 行（插件 logger 落 hermes_plugins.destructive_gate），此处直接捕获断言。
    class _Cap(logging.Handler):
        def __init__(self):
            super().__init__()
            self.lines = []

        def emit(self, record):
            self.lines.append(record.getMessage())

    cap = _Cap()
    lg = logging.getLogger(m.__name__)
    lg.addHandler(cap)
    lg.setLevel(logging.INFO)
    os.environ["HERMES_DG_XCOPY_ROOTS"] = EXT_ROOT
    scan(m, f"rm -rf {f_ok}")
    scan(m, f"rm -rf {d_ok}")
    logged = "\n".join(cap.lines)
    sha0 = sha(f_ok)
    rec("C17 放行日志带 sha（文件）", "XCOPY-BACKUP-PASS" in logged and sha0[:32] in logged,
        f"logs={len(cap.lines)}")
    rec("C18 放行日志带条目数+字节（目录）",
        "个文件" in logged and "字节" in logged and "4 个文件 / 2250 字节" in logged,
        "找到 '4 个文件 / 2250 字节' = " + str("4 个文件 / 2250 字节" in logged))
    lg.removeHandler(cap)

    if os.environ.get("XCOPY_DUMP") == "1":
        for i, (cmd, act, msg) in enumerate(MSGS, 1):
            print(f"\n=== MSG#{i} act={act} cmd={cmd}\n{msg}\n=== END#{i} ===")
    ok = sum(1 for _, v, _ in RESULTS if v == "pass")
    bad = sum(1 for _, v, _ in RESULTS if v == "fail")
    skp = sum(1 for _, v, _ in RESULTS if v == "skip")
    print(f"\nTOTAL {ok}/{len(RESULTS)} pass  skip={skp}  ext_root={EXT_ROOT}")
    # 用例级计数单列一行，供 runner 汇总进 SUMMARY：SKIP 不折算成 PASS，也不会消失。
    print(f"CASES pass={ok} fail={bad} skip={skp} of {len(RESULTS)}")
    # 顺序有意：CLEANUP 先打，FAIL-DETAIL 最后——runner 只保留末行，失败时必须让末行是原因。
    shutil.rmtree(TGT_ROOT, ignore_errors=True)
    shutil.rmtree(EXT_ROOT, ignore_errors=True)
    shutil.rmtree(AUTO_FIX, ignore_errors=True)
    print(f"CLEANUP tgt_exists={os.path.exists(TGT_ROOT)} ext_exists={os.path.exists(EXT_ROOT)} "
          f"auto_exists={os.path.exists(AUTO_FIX)}")
    for name, v, detail in RESULTS:
        if v == "fail":
            print(f"FAIL-DETAIL {name!r} {detail}")
    if len(RESULTS) != EXPECTED_CASES:
        print(f"FATAL 实际执行 {len(RESULTS)} 条用例 ≠ 清单 {EXPECTED_CASES}：夹具被裁剪或漏执行，不得算绿")
        return 1
    if bad:
        return 1
    if ok == 0:
        # 退化输入：全部用例都被 SKIP ⇒ 一条行为都没判定过，按失败处理（不得纸门）。
        print("FATAL 全部用例 SKIP——没有判定过任何行为，不得算绿")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
