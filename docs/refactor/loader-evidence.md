# 加载链实测（loader 语义）：顶层 .py 会被预执行，子包不会

日期：2026-12-10　执行人：审计协作方　环境：<生产主机>，真实插件加载器（`[内部]` 私有部署路径 ~/.hermes/plugins/plugin_loader.py，未公开）

## 结论

1. **顶层 `*.py` 会被预执行一次，且在 `__init__.py` 之前**（trace 首行 `hooks:exec` 早于 `init:enter`）；之后 `from .hooks import ...` 复用同一模块对象，**不会二次执行、不会重复注册**。
2. **`hooks/` 子包不会被预执行**（loader 只 glob 顶层 `*.py`），执行顺序更直观（`init` 内按需 import）。
3. 两种形态的 `register()` 每次调用都只注册 1 个 hook；二次 `load_plugin_module` 复用缓存，不重复注册。
4. 模块实例无重复：`sys.modules` 中该插件共 5 个模块（包 + `_trace` + `hooks` + `rules` + `rules.patterns`）。

按用户「发现顶层 .py 被预执行就把 hooks 移进子包」的准入要求，**P1 采用 `hooks/` 子包**。

## 命令与回显

```
$ cd ~/.hermes/cache/scratch && python3 p1_driver_top.py     # 顶层 hooks.py 变体
module_id_same_on_reload: True
hook_registrations_per_call: 1 1
hook_name: pre_tool_call
hook_func_is_hooks_module_attr: True hermes_user_plugins.p1proto.hooks
hooks_module_in_sys_modules: True True
dup_instances: 5
--- import trace (执行顺序) ---
hooks:exec            <-- 顶层预执行，先于 init
rules:init
patterns:exec
init:enter
init:exit
hooks:register-called
hooks:register-called
```

```
$ python3 p1_driver.py                                       # hooks/ 子包变体
module_id_same_on_reload: True
hook_registrations_per_call: 1 1
hook_name: pre_tool_call
hook_func_is_hooks_module_attr: True hermes_user_plugins.p1proto.hooks
hooks_module_in_sys_modules: True True
dup_instances: 5
--- import trace (执行顺序) ---
init:enter
rules:init
patterns:exec
hooks:exec            <-- 子包按需 import，只执行一次
init:exit
hooks:register-called
hooks:register-called
```

driver 用生产同一条路径：`load_plugin_module(..., parents=("hermes_user_plugins",), synthetic_namespace="hermes_user_plugins")`。
原型目录：`~/.hermes/cache/scratch/p1proto/`（子包版）、`p1proto_toplevel/`（对照版）。

## 生产先例（旁证）

- `~/.hermes/plugins/weixin/`：顶层 4 个 `.py`（adapter/…），`__init__.py` 里 `from .adapter import register` —— 线上正常，属「预执行 + 复用」同款。
- `~/.hermes/plugins/output-orchestrator/phases/`：子包形态，加载正常。

## 设计约束（写入蓝图）

- `hooks/__init__.py` 只能 `from ..rules...` / `from ..evaluators...` 这类**子模块**导入，禁止 `from . import X`（根包属性此刻可能尚未就绪）。
- 任何新模块 import 期不得有副作用（不写文件、不起线程、不发网络）。
