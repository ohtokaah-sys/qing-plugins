# l0-safety-guard 拆分蓝图（P1 · 已完成切片回写版）

包名: l0-safety-guard
源文件: packages/l0-safety-guard/__init__.py

## 0 结论（切片已执行完，本版为回写重批）

原蓝图（2026-12-10 批准，源 2950 行）的 S1–S8 八片已全部执行完：逻辑已物理搬入子包，
入口 `__init__.py` 现为 305 行的 re-export + `register(ctx)` 兼容入口。
本版把「模块职责 / 切片清单」改写成**当前源文件（305 行）已执行形态**的行区间：
源文件 = 现在的 `__init__.py`，行区间 = 当前顶层语句边界（`ast` 校验起点）。
原 2950 行口径的切片留档于 §4.1（行号随切片漂移，仅作追溯）。
本轮重批触发：20261224 两周查账报告 §4 遗留（a 蓝图回写重批）。

原蓝图（2026-12-10）执行口径保留：按「确定性 AST 物理搬移 + 指定范围最小补丁」执行，不重写逻辑。
libcst 1.9.0 已装 dev venv（运行期零新增依赖）。
加载链实测见 `docs/refactor/loader-evidence.md`：顶层 `.py` 会被预执行，故入口采用 `hooks/` 子包。
golden 基线：`tools/golden/l0-safety-guard/`（manifest.json 每例 sha）；diff 必须 0。

## 1 模块职责

| 模块 | 职责 | 源行区间 |
|---|---|---|
| `__init__.py`（入口头部） | docstring + 标准库 import + PyYAML 可选降级 shim | 1-68 |
| `paths/rules.py` | 主机清单/路径归一/NAS/备份判定（经入口 re-export） | 69-121 |
| `paths/nas.py` | NAS 只读判据 + VPN 自动连接（含活状态 `_S2_LIVE_STATE`/`__getattr__`） | 122-167 |
| `__init__.py`（register） | 插件入口 `register(ctx)` | 168-180 |
| `checks/gate.py` | NAS gate 规则、post_tool、子代理落盘 | 181-200 |
| `checks/pre_tool.py` | pre_tool 判据步骤（高危/NAS/凭据/媒体） | 201-210 |
| `shell/targets.py` | 终端与代码里的远端目标解析 | 211-219 |
| `audit/model.py` | 审计/扫描模型调用 + 会话状态 | 220-248 |
| `output/post.py` | 回复后处理：合规扫描、记忆标记 | 249-279 |
| `media/gate.py` | MEDIA 白名单 + 规则19 + 记忆访问 | 280-305 |

覆盖：L1 到末行（305）、首尾相接、无缝、无重叠；每段起点均落在当前源文件的顶层语句边界。

## 2 接口签名

- 入口（冻结）：`register(ctx)`；`_on_pre_tool_call(tool_name='', args=None, **kwargs)`；`_on_post_tool_call(tool_name, args=None, result='', session_id='', **kwargs)`
- 公开面（冻结）：87 个模块级函数全部可 `from <plugin> import`（`tools/golden/api_manifest.json`）
- 跨模块白名单：`evaluators/scan.py` → `state/*`/`shell/*`/`rules/*`/`evaluators/(push_guard|messages|cost)`；`hooks/__init__.py` 只 import 子模块；`state/*` → `shell/*`、`rules/*`；`rules/*` 不 import 任何人
- 可变全局只归属一个模块，跨模块走访问器/模块对象，禁止 `from m import 可变名`

## 3 依赖方向

`rules` → `shell` → `state` → `evaluators` → `hooks`，单向无循环。

## 4 切片清单

| 切片 | 源行区间 | 产出模块 | 验证命令 |
|------|---------|---------|---------|
| S1 | 1-68 | `__init__.py`（入口头部） | `python3 tools/verify_slice.py l0-safety-guard` |
| S2 | 69-121 | `paths/rules.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S3 | 122-167 | `paths/nas.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S4 | 168-180 | `__init__.py`（register） | `python3 tools/verify_slice.py l0-safety-guard` |
| S5 | 181-200 | `checks/gate.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S6 | 201-210 | `checks/pre_tool.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S7 | 211-219 | `shell/targets.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S8 | 220-248 | `audit/model.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S9 | 249-279 | `output/post.py` | `python3 tools/verify_slice.py l0-safety-guard` |
| S10 | 280-305 | `media/gate.py` | `python3 tools/verify_slice.py l0-safety-guard` |

口径说明：S1–S10 是**切片执行完之后**对当前入口文件（305 行 re-export 分块）的重新编号，
每块对应入口里 `from .<subpkg> import ...` 的 re-export 段；原 2026-12-10 蓝图的 S1–S8
（2950 行源）已执行完，留档见 §4.1。每片一 commit；compile / golden diff=0 / 隔离 import 全过才提交。

## 4.1 历史切片留档（原 2950 行源，已执行完，行号仅参考）

| 切片 | 原源行区间 | 产出模块 |
|------|---------|---------|
| S1 | 1-385 | `paths/rules.py` |
| S2 | 386-773 | `paths/nas.py` |
| S3 | 774-1125 | `checks/gate.py` |
| S4 | 1126-1514 | `checks/pre_tool.py` |
| S5 | 1515-1864 | `shell/targets.py` |
| S6 | 1865-2224 | `audit/model.py` |
| S7 | 2225-2607 | `output/post.py` |
| S8 | 2608-2950 | `media/gate.py` |

## 5 批准

- 批准人: 小D（代负责人，2026-12-25）
- 批准日期: 2026-12-25
- 蓝图sha256: 5bc533b497c85f57aaa0e1db0cd5472a270e7c664347beb6ad22748d16c7fc7b
本轮重批说明（2026-12-25）：蓝图改写为「已完成切片」形态后重算 sha；批准人=小D（代负责人，2026-12-25），
经小D 独立核验后于 2026-12-25 代负责人确认，写者维护者不自签。原 2026-12-10 批准记录（审计协作方（代用户）代批，
sha=bd658f2c596f0fff73ed2d36b591e6c4d6e098d985b05d5e6d76eb6d735fd49c）随本版改写作废。

