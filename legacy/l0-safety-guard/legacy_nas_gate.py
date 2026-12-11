#!/usr/bin/env python3
"""NAS 闸门护栏 · 回归夹具（自包含：临时闸门 + 临时规则，不碰生产状态）

用法: python3 test_nas_gate.py      exit 0 = 全绿
设计: 不依赖生产闸门是否存在；monkeypatch NAS_GATE_RULES_PATH 指向临时规则。
"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(os.path.dirname(os.path.dirname(HERE)), "packages", "l0-safety-guard", "__init__.py")

TMP = tempfile.mkdtemp(prefix="nasgate-test-")
GATE = os.path.join(TMP, ".skip_nas_copy")
LOG = os.path.join(TMP, "hits.jsonl")
RULES = os.path.join(TMP, "rules.yaml")
EXEMPT_TARGET = os.path.join(TMP, "exempt_target.yaml")
FWD = "/" + "mnt" + "/" + "nas"          # 拆开构造，夹具自身不含字面量

RULES_TEXT = f"""mode: warn
gate_file: {GATE}
hit_log: {LOG}
nas_fragments: [mnt, nas, talkoo, "192.0.2.40", restic-daily-repo, restic-kaah-repo, mnt-nas.automount, cifs]
min_fragments: 2
write_signals: [restic, " cp ", "mv ", rsync, mount, umount, mkdir, touch, "dd if=", shutil, os.remove, os.rename, os.makedirs, open(, "'w'", '"w"', ">>", "tee "]
exempt_path_prefixes: ["{EXEMPT_TARGET}"]
"""

with open(RULES, "w", encoding="utf-8") as f:
    f.write(RULES_TEXT)
open(GATE, "w").write("test gate\n")


_PKG = "l0sg_nasgate_test"


def _drop_synthetic_pkg():
    """清掉合成包及其子模块，避免污染同进程内后续夹具。"""
    for _k in [k for k in sys.modules if k == _PKG or k.startswith(_PKG + ".")]:
        sys.modules.pop(_k, None)


def load_plugin():
    # l0 已拆包：__init__.py 内含相对导入，必须按**包**加载
    # （submodule_search_locations）并登记进 sys.modules，相对导入才能解析。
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
    # 拆包后规则路径与缓存住在子模块 checks.gate 里；__init__ 里的同名对象只是
    # from-import 快照，改它不会影响 _nas_gate_check 读的状态 ⇒ 必须改子模块。
    gate_mod = sys.modules[_PKG + ".checks.gate"]
    gate_mod.NAS_GATE_RULES_PATH = RULES
    gate_mod._nas_gate_cache.update({"mtime": 0.0, "rules": None})
    return m, gate_mod


mod, GATE_MOD = load_plugin()
RULES_MT = os.path.getmtime(RULES)
results = []


def n_log():
    return sum(1 for _ in open(LOG)) if os.path.exists(LOG) else 0


def case(name, tool, args, expect_hit, override=None):
    GATE_MOD.NAS_GATE_RULES_PATH = RULES
    GATE_MOD._nas_gate_cache.update({"mtime": 0.0, "rules": None})
    if override is not None:
        GATE_MOD._nas_gate_cache.update({"rules": override, "mtime": RULES_MT})
    b = n_log()
    r = mod._nas_gate_check(tool, args)
    hit = n_log() > b
    ok = hit == expect_hit
    print(f"{'✅' if ok else '❌'} {name:34} 期望命中={str(expect_hit):5} 实际={str(hit):5}"
          f"{'  拦截' if r else ''}")
    return ok


BASE = {"gate_file": GATE, "hit_log": LOG,
        "nas_fragments": ["mnt", "nas", "talkoo", "192.0.2.40", "restic-daily-repo",
                          "restic-kaah-repo", "mnt-nas.automount", "cifs"],
        "min_fragments": 2,
        "write_signals": ["restic", " cp ", "mv ", "rsync", "mount", "umount", "mkdir", "touch",
                          "dd if=", "shutil", "os.remove", "os.rename", "os.makedirs", "open(",
                          "'w'", '"w"', ">>", "tee "],
        "exempt_path_prefixes": [EXEMPT_TARGET], "mode": "warn"}

CODE_RESTIC = (f"NAS = '{FWD}/hermes/restic-daily-repo'\n"
               f"subprocess.run(['restic','-r',NAS,'copy','--from-repo','x'])\n")
CODE_OPENW = f"open('{FWD}/x','w').write('hi')\n"

print(f"夹具: 临时闸门={GATE}")
print("-" * 82)
results.append(case("① execute_code 拼接 + restic copy", "execute_code", {"code": CODE_RESTIC}, True))
results.append(case("② terminal 拼接 + cp", "terminal", {"command": f"D={FWD}; cp -a /tmp/x $D/h/"}, True))
results.append(case("③ execute_code 拼接 + open(,'w')", "execute_code", {"code": CODE_OPENW}, True))
results.append(case("④ 纯读 df（放行）", "terminal", {"command": f"df -h {FWD}"}, False))
results.append(case("⑤ 跑备份脚本（放行）", "terminal",
                    {"command": "bash /home/user/.hermes/scripts/restic_daily_backup.sh"}, False))
results.append(case("⑥ 跑恢复检测脚本（放行）", "terminal",
                    {"command": "python3 /home/user/.hermes/scripts/nas_recovery_check.py"}, False))
results.append(case("⑦ 普通命令（放行）", "terminal", {"command": "ls -la /home/user/hermes-local"}, False))
results.append(case("⑧ 写豁免路径（放行）", "write_file",
                    {"path": EXEMPT_TARGET, "content": f"# {FWD} cifs mount restic"}, False))
results.append(case("⑨ 命中数不足（只1片段，放行）", "terminal", {"command": f"cp -a /tmp/x {FWD}/"}, False,
                    dict(BASE, nas_fragments=["nas"], min_fragments=2)))
ov = dict(BASE); ov["gate_file"] = os.path.join(TMP, "NO_SUCH_GATE")
results.append(case("⑩ 闸门不存在 ⇒ 整体失效", "terminal", {"command": f"cp -a /tmp/x {FWD}/"}, False, ov))
ov2 = dict(BASE); ov2["mode"] = "block"
results.append(case("⑪ block 模式 ⇒ 真拦截", "execute_code", {"code": CODE_RESTIC}, True, ov2))
results.append(case("⑫ block 模式 + 纯读 ⇒ 放行", "terminal", {"command": f"ls {FWD}"}, False, ov2))
ov3 = dict(BASE); ov3["mode"] = "bogus"
results.append(case("⑬ mode 未知值 ⇒ 退化为 warn 放行", "execute_code", {"code": CODE_RESTIC}, True, ov3))

print("-" * 82)
ok = all(results)
print(f"结果: {sum(1 for x in results if x)}/{len(results)} 通过")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(0 if ok else 1)
