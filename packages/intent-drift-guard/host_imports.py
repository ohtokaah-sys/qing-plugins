"""按文件路径加载宿主脚本模块（2026-12-13 清 sys.path 追加；语义等价 import）。

原先用「向 sys.path 追加目录再 import」取宿主模块；评审要求零 sys.path 改动。
importlib 直接按文件加载，同名模块登记进 sys.modules（等价 import 缓存），失败原样抛出。
"""
import importlib.util
import os
import sys


def load_host_module(mod_name: str, scripts_dir: str):
    path = os.path.join(os.path.expanduser(scripts_dir), mod_name + ".py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError("%s 不可定位: %s" % (mod_name, path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)  # 加载失败原样抛出
    return mod
