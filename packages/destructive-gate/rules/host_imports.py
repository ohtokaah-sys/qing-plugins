"""按文件路径加载宿主脚本模块（2026-12-13 清 sys.path 追加后的唯一入口）。

背景：`cost_table` 原用「向 sys.path 追加 <repo>/scripts 再 import」的方式取 gate_lib /
cost_ledger；评审要求零 sys.path 改动。改用 importlib 直接按文件路径加载，语义等价：
同名模块登记进 sys.modules（等价 import 缓存），加载失败原样抛出、不留半成品。
"""
import importlib.util
import os
import sys
from pathlib import Path

from .trustroot import hermes_home as _trustroot_home


def _scripts_dir() -> str:
    """宿主脚本目录解析顺序（2026-12-24 可移植性 G3）：
    1) 显式 env DG_SCRIPTS_DIR（跨机器/跨布局推荐，不依赖本机路径）
    2) <repo>/scripts（仓内开发/CI 布局：<repo>/packages/<pkg>/rules/ 上溯 3 层）
    3) $HERMES_HOME/scripts（缺省 ~/.hermes/scripts，host 安装布局）
    只取第一个确实含 gate_lib.py 的候选；都不含则返回最后一个（$HERMES_HOME 系），调用方报缺。
    """
    env = os.environ.get("DG_SCRIPTS_DIR", "").strip()
    if env:
        return env
    home = _trustroot_home()  # 迭代10-T2：唯一可信根（passwd 锚定，不读 HERMES_HOME/HOME）
    repo_scripts = os.path.join(str(Path(__file__).resolve().parents[3]), "scripts")  # repo-dev candidate (external exemption: portability_exemptions.yaml)
    cands = [repo_scripts, os.path.join(home, "scripts")]
    for c in cands:
        if os.path.isfile(os.path.join(c, "gate_lib.py")):
            return c
    return cands[-1]


def load_host_module(mod_name: str):
    """加载 <repo>/scripts/<mod_name>.py；不可定位/加载失败抛 ImportError 或原异常。"""
    path = os.path.join(_scripts_dir(), mod_name + ".py")
    if not os.path.isfile(path):
        raise ImportError("%s 不可定位: %s" % (mod_name, path))
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError("%s 不可定位: %s" % (mod_name, path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    ok = False
    try:
        spec.loader.exec_module(mod)
        ok = True
    finally:
        if not ok:
            sys.modules.pop(mod_name, None)
    return mod
