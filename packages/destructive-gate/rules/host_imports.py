"""按文件路径加载宿主脚本模块（2026-12-13 清 sys.path 追加后的唯一入口）。

背景：`cost_table` 原用「向 sys.path 追加 <repo>/scripts 再 import」的方式取 gate_lib /
cost_ledger；评审要求零 sys.path 改动。改用 importlib 直接按文件路径加载，语义等价：
同名模块登记进 sys.modules（等价 import 缓存），加载失败原样抛出、不留半成品。
"""
import importlib.util
import os
import sys
from pathlib import Path


def _scripts_dir() -> str:
    # 本文件在 <pkg>/rules/，与 cost_table._cost_scripts_dir 同深度
    return os.path.join(str(Path(__file__).resolve().parents[3]), "scripts")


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
