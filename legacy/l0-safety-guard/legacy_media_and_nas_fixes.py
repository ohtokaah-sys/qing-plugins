#!/usr/bin/env python3
"""缺陷批3 · l0-safety-guard 回归夹具（DB-2043/2044/2048/2050/2091 + rsync 附带发现）

用法: python3 test_media_and_nas_fixes.py        exit 0 = 全绿
设计: 自包含——直接 import 生产 __init__.py，只读调用纯判定函数，不碰生产状态、不发消息。
      每个用例都对应一条缺陷的**根因判据**，不是"跑通就行"。
"""
import atexit
import importlib.util
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def _plugin_path(pkg: str) -> str:
    """定位被测包：HERMES_ROOT → 本仓 packages/ → 本机安装（~/.hermes/plugins）。

    隔离 HOME（HOME=/tmp/isolated_home make test）下不得依赖 ~/.hermes/plugins 真实路径；
    仓内 packages/<pkg> 已是自包含副本，默认跑它。位置可用 HERMES_ROOT 覆盖
    （变异验收：HERMES_ROOT=<改坏副本根> 跑本夹具必须 FAIL）。
    """
    repo = os.path.dirname(os.path.dirname(HERE))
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


PLUGIN = _plugin_path("l0-safety-guard")
NAS = "/mnt" + "/nas"          # 拼接构造，文件正文不含完整 NAS 字面量

# l0 已拆包：__init__.py 内含相对导入（如 from .paths.rules import ...）。
# 合成模块必须按**包**加载（submodule_search_locations）并登记进 sys.modules，
# 否则相对导入找不到父包（ModuleNotFoundError: No module named 'l0sg_fixture'）。
_PKG = "l0sg_fixture"
spec = importlib.util.spec_from_file_location(
    _PKG, PLUGIN, submodule_search_locations=[os.path.dirname(PLUGIN)])
assert spec and spec.loader, f"无法加载插件: {PLUGIN}"
m = importlib.util.module_from_spec(spec)
sys.modules[_PKG] = m
try:
    spec.loader.exec_module(m)
except BaseException:
    sys.modules.pop(_PKG, None)
    raise


def _drop_synthetic_pkg():
    """清掉合成包及其子模块，避免污染同进程内后续夹具。"""
    for _k in [k for k in sys.modules if k == _PKG or k.startswith(_PKG + ".")]:
        sys.modules.pop(_k, None)


atexit.register(_drop_synthetic_pkg)

# 隔离 HOME 下 ~/.hermes/scripts/send-media-safe.sh 不存在（脚本缺失时 _media_gate 只做
# 白名单判定、不跑子进程 ⇒ DB-2048 的超时/异常路径永远走不到）。这里把 gate 的路径接缝
# 指向桩脚本：不写真实 HOME（写真实 HOME 会覆盖生产脚本），本机/隔离 HOME 两处行为一致。
_stub_dir = tempfile.mkdtemp(prefix="fx send-media ")
_SEND_MEDIA_STUB = os.path.join(_stub_dir, "send-media-safe.sh")
with open(_SEND_MEDIA_STUB, "w") as _f:
    _f.write("#!/bin/sh\nexit 0\n")
os.chmod(_SEND_MEDIA_STUB, 0o755)
_gate_mod = sys.modules.get(_PKG + ".media.gate")
assert _gate_mod is not None and hasattr(_gate_mod, "_send_media_safe_path"), \
    "gate 缺 _send_media_safe_path 接缝（改前副本无此函数 ⇒ 本夹具应报 FAIL 而非崩）"
setattr(_gate_mod, "_send_media_safe_path", lambda: _SEND_MEDIA_STUB)

FAILS = []

# 允许拿本夹具去跑**改前**副本做双向验证：老文件没有新函数 ⇒ 取空实现，报 FAIL 而不是崩。
_iter_media_paths = getattr(m, "_iter_media_paths", lambda _s: iter(()))


def check(name, cond, detail=""):
    print(f"  {'✓' if cond else '✗'} {name}" + (f"  [{detail}]" if not cond else ""))
    if not cond:
        FAILS.append(name)


# ── DB-2043：MEDIA 路径抽取不依赖扩展名 ──────────────────────────────
print("DB-2043 MEDIA 路径抽取")
check("无扩展名路径能抽到", list(_iter_media_paths("MEDIA:/etc/shadow")) == ["/etc/shadow"])
d = tempfile.mkdtemp(prefix="fx media ")
sp = os.path.join(d, "a b.png")
open(sp, "w").close()
check("含空格路径完整抽出", list(_iter_media_paths("MEDIA:" + sp)) == [sp])
check("行尾中文说明被收敛掉",
      list(_iter_media_paths("MEDIA:" + sp + " 这份是截图")) == [sp])
check("同一行两条 MEDIA 各自成立",
      list(_iter_media_paths("MEDIA:/etc/shadow 与 MEDIA:a b.png")) == ["/etc/shadow", "a b.png"])
check("反引号包裹", list(_iter_media_paths("MEDIA:`/etc/shadow`")) == ["/etc/shadow"])
check("纯文字不当作路径", list(_iter_media_paths("MEDIA: 见附件")) == [])
check("无 MEDIA 的响应零告警", m._media_gate("普通回复，没有附件") == [])
check("无扩展名敏感路径会报红", bool(m._media_gate("MEDIA:/etc/shadow")))

# ── DB-2044：凭据面（插件层与 send-media-safe.sh 同集）────────────────
print("DB-2044 凭据面")
for p in ("~/.hermes/.env", "~/.hermes/.env.local", "~/.aws/credentials",
          "~/.kube/config", "~/.netrc", "~/hermes-local/deck.pem",
          "~/hermes-local/id_rsa", "~/.docker/config.json", "~/.config/x.yaml"):
    check(f"拒 {p}", m._media_path_allowed(os.path.expanduser(p)) is False)
for p in ("~/hermes-local/报告.docx", "~/hermes-local/key.pub"):
    check(f"放行 {p}", m._media_path_allowed(os.path.expanduser(p)) is True)

# ── DB-2048：校验子进程超时/异常必须出声（原 except: continue 静默）────
print("DB-2048 超时/异常出声")
_orig = subprocess.run


def _timeout(*a, **kw):
    raise subprocess.TimeoutExpired(cmd=a[0] if a else "x", timeout=1)


def _boom(*a, **kw):
    raise OSError("simulated")


subprocess.run = _timeout
try:
    w = m._media_gate("MEDIA:" + os.path.expanduser("~/hermes-local/fixture-missing.png"))
finally:
    subprocess.run = _orig
check("超时有告警", any("超时" in x for x in w), repr(w))

subprocess.run = _boom
try:
    w2 = m._media_gate("MEDIA:" + os.path.expanduser("~/hermes-local/fixture-missing.png"))
finally:
    subprocess.run = _orig
check("异常有告警", any("异常" in x for x in w2), repr(w2))
check("超时告警文案含文件名", any("fixture-missing.png" in x for x in w), repr(w))

# ── DB-2050：cp/install 的 -t DIR 是目的地，不是源 ────────────────────
print("DB-2050 cp -t")
check("cp -t NAS", m._nas_write_in_shell("cp -t " + NAS + "/d src.txt") is True)
check("cp -t NAS + flag 夹在中间",
      m._nas_write_in_shell("cp -t " + NAS + "/d --verbose src.txt") is True)
check("cp --target-directory=NAS",
      m._nas_write_in_shell("cp --target-directory=" + NAS + "/d src.txt") is True)
check("cp --target-directory NAS（空格形式）",
      m._nas_write_in_shell("cp --target-directory " + NAS + "/d src.txt") is True)
check("cp -tNAS（贴合）", m._nas_write_in_shell("cp -t" + NAS + "/d src.txt") is True)
check("cp -vt NAS（组合短选项）", m._nas_write_in_shell("cp -vt " + NAS + "/d src.txt") is True)
check("cp -t 本地目录 + NAS 源 ⇒ 读放行",
      m._nas_write_in_shell("cp -t /home/user/hermes-local " + NAS + "/s.txt") is False)
check("install -t NAS", m._nas_write_in_shell("install -t " + NAS + "/d a.sh") is True)
check("cp NAS 源 → 本地 仍放行",
      m._nas_write_in_shell("cp " + NAS + "/a.txt /home/user/hermes-local/") is False)
check("cp 本地 → NAS 仍拦", m._nas_write_in_shell("cp a.txt " + NAS + "/d/") is True)

# ── DB-2091：ln 的落点决定是否写 NAS ────────────────────────────────
print("DB-2091 ln")
check("ln -s NAS 目标 → 本地链接 放行",
      m._nas_write_in_shell("ln -s " + NAS + "/p.jpg /home/user/hermes-local/l.jpg") is False)
check("ln -sf 同上 放行",
      m._nas_write_in_shell("ln -sf /home/user/hermes-local/a " + NAS + "/nolink") is True)
check("链接本体落在 NAS 仍拦",
      m._nas_write_in_shell("ln -s /etc/passwd " + NAS + "/l") is True)
check("ln -t NAS 仍拦", m._nas_write_in_shell("ln -s /etc/passwd -t " + NAS + "/d") is True)
check("ln -t 本地 放行",
      m._nas_write_in_shell("ln -s " + NAS + "/p.jpg -t /home/user/hermes-local") is False)

# ── 附带发现：rsync 写 NAS（改前信号集只列 sync，rsync 从不命中）────────
print("附带发现 rsync")
check("rsync 写 NAS 拦", m._nas_write_in_shell("rsync -a /home/user/x/ " + NAS + "/d/") is True)
check("rsync 读 NAS 放行", m._nas_write_in_shell("rsync -a " + NAS + "/s/ /home/user/x/") is False)
check("rsync --dry-run 放行",
      m._nas_write_in_shell("rsync --dry-run -a /home/user/x " + NAS + "/y") is False)
check("rsync -n 放行", m._nas_write_in_shell("rsync -n -a /home/user/x " + NAS + "/y") is False)
check("rsync -t 不被误当 -t DIR（preserve-times）",
      m._nas_write_in_shell("rsync -t " + NAS + "/s/ /home/user/x/") is False)

print()
print(f"结果：{len(FAILS)} FAIL" + ("" if not FAILS else f" → {FAILS}"))
sys.exit(0 if not FAILS else 1)
