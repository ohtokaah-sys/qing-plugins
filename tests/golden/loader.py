"""按 Hermes 插件 loader 的语义加载插件（供 golden 矩阵使用）。

为什么不用 ``spec_from_file_location`` 裸加载：真实 loader 先给插件目录注册
synthetic package（``submodule_search_locations``），再**预执行**目录下所有顶层
``*.py``，最后 exec ``__init__.py``。拆出子包后，裸加载会因相对导入没有父包而
失败；预执行顺序也会影响模块身份。这里逐步复刻，保证夹具跑的是线上同一条加载链。
"""
import importlib.machinery
import importlib.util
import sys


def _exec(module, name):
    try:
        module.__spec__.loader.exec_module(module)
        return True
    except BaseException:
        sys.modules.pop(name, None)
        raise


def load_plugin(plugin_dir, module_name):
    """加载 plugin_dir 下的插件包，返回根模块（等价于线上 loader 的返回值）。"""
    init_file = f"{plugin_dir}/__init__.py"
    spec = importlib.machinery.ModuleSpec(module_name, None, origin=init_file, is_package=True)
    spec.submodule_search_locations = [plugin_dir]
    mod = importlib.util.module_from_spec(spec)
    # 先占位，使子模块的相对导入能解析到父包
    sys.modules[module_name] = mod
    spec.loader = importlib.machinery.SourceFileLoader(module_name, init_file)
    mod.__spec__ = spec
    mod.__file__ = init_file

    loaded_submodules = []
    import glob
    import os
    for sub_file in sorted(glob.glob(os.path.join(plugin_dir, "*.py"))):
        if sub_file.endswith("__init__.py"):
            continue
        stem = os.path.basename(sub_file)[:-3]
        full = f"{module_name}.{stem}"
        if full in sys.modules:
            continue
        subspec = importlib.util.spec_from_file_location(full, sub_file)
        submod = importlib.util.module_from_spec(subspec)
        sys.modules[full] = submod
        _exec(submod, full)
        loaded_submodules.append((stem, submod))

    _exec(mod, module_name)
    for stem, submod in loaded_submodules:
        setattr(mod, stem, submod)
    return mod


def plugin_modules(module_name):
    """该插件已加载的全部模块（根 + 子模块 + 子包），用于 monkeypatch 定位。"""
    prefix = module_name + "."
    return [m for n, m in list(sys.modules.items())
            if (n == module_name or n.startswith(prefix)) and m is not None]