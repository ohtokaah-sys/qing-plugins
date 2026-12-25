# destructive-gate 拆分蓝图（P1 · 已完成切片回写版）

包名: destructive-gate
源文件: packages/destructive-gate/__init__.py

## 0 结论（切片已执行完，本版为回写重批）

原蓝图（2026-12-10 批准，源 5157 行）的 S1–S21 已全部执行完：逻辑已物理搬入子包，
入口 `__init__.py` 现为 399 行的 re-export + hooks 入口。
本版把「模块职责 / 切片清单」改写成**当前源文件（399 行）已执行形态**的行区间：
源文件 = 现在的 `__init__.py`，行区间 = 当前顶层语句边界（`ast` 校验起点）。
原 5157 行口径的切片与符号清单留档于 §4.1（行号随切片漂移，仅作追溯）。
本轮重批触发：20261224 两周查账报告 §4 遗留（a 蓝图回写重批）。

原蓝图（2026-12-10）执行口径保留：按「确定性 AST 物理搬移 + 指定范围最小补丁」执行，不重写逻辑。
libcst 1.9.0 已装 dev venv（运行期零新增依赖）。
加载链实测见 `docs/refactor/loader-evidence.md`：顶层 `.py` 会被预执行，故入口采用 `hooks/` 子包。
golden 基线：`tools/golden/destructive-gate/`（manifest.json 每例 sha）；diff 必须 0。

## 1 模块职责

| 模块 | 职责 | 源行区间 |
|---|---|---|
| `__init__.py`（入口头部） | docstring + 标准库 import + PyYAML 可选导入 | 1-32 |
| `rules/patterns.py` + `shell/tokens.py` | 判据表/根目录解析 + `_shlex_tokens` re-export | 33-61 |
| `rules/net.py` | SSH/网络外联判据与豁免（纯函数） | 62-71 |
| `rules/cost_table.py` | 价目表/标记词/策略读取 | 72-91 |
| `evaluators/cost.py` | 支出闸运行时：命中/探测/记账 | 92-103 |
| `evaluators/cost_verify.py` | 支出闸：授权链与闸门主体 | 104-117 |
| `shell/tokens.py` | 命令行分词与剥离：引号/sudo/前缀/heredoc | 118-146 |
| `state/backup.py` | 备份归属判定、最近备份识别 | 147-157 |
| `state/s2d.py` + `rules/patterns.py` | §2D 判定主体 re-export + `_S2D_GATE_SCRIPT` | 158-182 |
| `state/reprepare.py` | 自动准备与历史取证 | 183-189 |
| `evaluators/push_guard.py` | 产出重定向 + 受保护仓库 push 拦截 | 190-211 |
| `shell/targets.py` | 写目标解析（tool 参数层） | 212-224 |
| `shell/bodies.py` | 脚本正文/批处理正文取证 | 225-256 |
| `state/store.py` | 状态存储 | 257-273 |
| `state/dirwide.py` | 目录级删除拦截 + C2 确认范围 | 274-309 |
| `state/override.py` | 确认码生成/存储/校验/日志 | 310-327 |
| `state/atq.py` | at 队列补偿、重启用意 | 328-345 |
| `state/handoff.py` | 交接全权、软确认握手 | 346-353 |
| `evaluators/messages.py` + `evaluators/scan.py` | 拦截文案拼装 + `_scan_tool_call` re-export | 354-368 |
| `state/xcopy.py` | 跨盘拷贝：形态/挂载/搜索 | 369-388 |
| `state/xcopy_verify.py` + `hooks/__init__.py` | 哈希核验 re-export + 插件入口 register | 389-399 |

覆盖：L1 到末行（399）、首尾相接、无缝、无重叠；每段起点均落在当前源文件的顶层语句边界。

## 2 接口签名

- 入口（冻结）：`register(ctx)`；`_on_pre_tool_call(tool_name='', args=None, **kwargs)`；`_on_post_tool_call(tool_name, args=None, result='', session_id='', **kwargs)`
- 公开面（冻结）：145 个模块级函数全部可 `from <plugin> import`（`tools/golden/api_manifest.json`）
- 跨模块白名单：`evaluators/scan.py` → `state/*`/`shell/*`/`rules/*`/`evaluators/(push_guard|messages|cost)`；`hooks/__init__.py` 只 import 子模块；`state/*` → `shell/*`、`rules/*`；`rules/*` 不 import 任何人
- 可变全局只归属一个模块，跨模块走访问器/模块对象，禁止 `from m import 可变名`

## 2.1 __file__ 相对路径风险清单（S1 实测踩中第 1 条）

| 位置 | 现状 | 风险 | 处置 |
|---|---|---|---|
| `rules/patterns.py:40` | `Path(__file__).parent / "patterns.yaml"` | 搬迁后指向的 rules/patterns.yaml 在仓内不存在；本机有 `/etc/hermes/...` 兜底所以没炸，公开仓无 root 域环境直接 fallback 断 | **已修**：`Path(__file__).resolve().parents[1] / "patterns.yaml"`（包根，符号链接仍可指向系统文件） |
| `__init__.py:4247`（支出闸 scripts 目录） | `Path(__file__).resolve().parents[2] / "scripts"` | 该段搬进 `evaluators/cost*.py` 后深度 +1，`parents[2]` 会从仓根变成包目录 → 找不到脚本 | S19/S20 搬移时改成 `parents[3]`，并加一条夹具断言目录存在 |
| `packages/claim-verify-gate/__init__.py:15` | `dirname(abspath(__file__))/scripts` | 非 P1 范围，单文件包无搬迁 | 记录在案，不动 |
| packages/destructive-gate/__init__.py.v1（已清理） | 旧版备份曾入库，含 `Path(__file__).parent` | 公开仓里曾像“第二份实现” | 2026-12-13 核对：移除于 commit 0f064f8（该提交已在 2026-12-16 历史重写后不可达；核对请按下方现读口径），`git ls-files` 已无此项 |

规则：任何搬移后 `__file__` 相对层级变化的模块，切片内必须同时改路径并在 commit 里写明「层级 2→3」。

## 3 依赖方向

`rules` → `shell` → `state` → `evaluators` → `hooks`，单向无循环。

## 4 切片清单

| 切片 | 源行区间 | 产出模块 | 验证命令 |
|------|---------|---------|---------|
| S1 | 1-32 | `__init__.py`（入口头部） | `python3 tools/verify_slice.py destructive-gate` |
| S2 | 33-61 | `rules/patterns.py` + `shell/tokens.py` | `python3 tools/verify_slice.py destructive-gate` |
| S3 | 62-71 | `rules/net.py` | `python3 tools/verify_slice.py destructive-gate` |
| S4 | 72-91 | `rules/cost_table.py` | `python3 tools/verify_slice.py destructive-gate` |
| S5 | 92-103 | `evaluators/cost.py` | `python3 tools/verify_slice.py destructive-gate` |
| S6 | 104-117 | `evaluators/cost_verify.py` | `python3 tools/verify_slice.py destructive-gate` |
| S7 | 118-146 | `shell/tokens.py` | `python3 tools/verify_slice.py destructive-gate` |
| S8 | 147-157 | `state/backup.py` | `python3 tools/verify_slice.py destructive-gate` |
| S9 | 158-182 | `state/s2d.py` + `rules/patterns.py` | `python3 tools/verify_slice.py destructive-gate` |
| S10 | 183-189 | `state/reprepare.py` | `python3 tools/verify_slice.py destructive-gate` |
| S11 | 190-211 | `evaluators/push_guard.py` | `python3 tools/verify_slice.py destructive-gate` |
| S12 | 212-224 | `shell/targets.py` | `python3 tools/verify_slice.py destructive-gate` |
| S13 | 225-256 | `shell/bodies.py` | `python3 tools/verify_slice.py destructive-gate` |
| S14 | 257-273 | `state/store.py` | `python3 tools/verify_slice.py destructive-gate` |
| S15 | 274-309 | `state/dirwide.py` | `python3 tools/verify_slice.py destructive-gate` |
| S16 | 310-327 | `state/override.py` | `python3 tools/verify_slice.py destructive-gate` |
| S17 | 328-345 | `state/atq.py` | `python3 tools/verify_slice.py destructive-gate` |
| S18 | 346-353 | `state/handoff.py` | `python3 tools/verify_slice.py destructive-gate` |
| S19 | 354-368 | `evaluators/messages.py` + `evaluators/scan.py` | `python3 tools/verify_slice.py destructive-gate` |
| S20 | 369-388 | `state/xcopy.py` | `python3 tools/verify_slice.py destructive-gate` |
| S21 | 389-399 | `state/xcopy_verify.py` + `hooks/__init__.py` | `python3 tools/verify_slice.py destructive-gate` |

口径说明：S1–S21 是**切片执行完之后**对当前入口文件（399 行 re-export 分块）的重新编号，
每块对应入口里 `from .<subpkg> import ...` 的 re-export 段；原 2026-12-10 蓝图的 S1–S21
（5157 行源）已执行完，留档见 §4.1。每片一 commit；compile / golden diff=0 / 隔离 import 全过才提交。

## 4.1 历史切片留档（原 5157 行源，已执行完，行号仅参考）

| 切片 | 原源行区间 | 产出模块 |
|------|---------|---------|
| S1 | 1-201 | `rules/patterns.py` |
| S2 | 202-438 | `rules/net.py` |
| S3 | 439-631 | `state/backup.py` |
| S4 | 632-973 | `state/s2d.py` |
| S5 | 974-1099 | `state/reprepare.py` |
| S6 | 1100-1404 | `evaluators/push_guard.py` |
| S7 | 1405-1679 | `shell/targets.py` |
| S8 | 1680-1999 | `shell/tokens.py` |
| S9 | 2000-2362 | `state/dirwide.py` |
| S10 | 2363-2714 | `shell/bodies.py` |
| S11 | 2715-2934 | `state/override.py` |
| S12 | 2935-3108 | `state/atq.py` |
| S13 | 3109-3283 | `state/handoff.py` |
| S14 | 3284-3674 | `evaluators/scan.py` |
| S15 | 3675-3897 | `state/xcopy.py` |
| S16 | 3898-4141 | `state/xcopy_verify.py` |
| S17 | 4142-4415 | `evaluators/messages.py` |
| S18 | 4416-4599 | `rules/cost_table.py` |
| S19 | 4600-4856 | `evaluators/cost.py` |
| S20 | 4857-5104 | `evaluators/cost_verify.py` |
| S21 | 5105-5157 | `hooks/__init__.py` |


### 4.1.1 切片符号清单（行号仅参考，按符号名搬移）

| 切片 | 符号名 | 产出模块 | 状态 |
|---|---|---|---|
| S1 | `_hermes_root` `_load_patterns` `_is_enabled` `get_patterns` `ROOT_PATTERNS` `LOCAL_PATTERNS` 等 24 个顶层名 | `rules/patterns.py` | ✅ 2a2325e + f5cbb8f（两提交已在 2026-12-16 历史重写后不可达；状态以本节表格为准） |
| S2 | `_net_positionals` `_net_jump_hosts` `_net_hosts` `_PROXY_CMD_NAMES` `_PROXY_NON_HOST_SUFFIX` `_net_proxy_hosts` `_net_offenders` `_net_exempt` + 先行迁出 `_shlex_tokens` | `rules/net.py`、`shell/tokens.py` | ✅ 本片 |

> S3 起逐片追加本表；行号会随切片漂移，以符号名为准。

## 5 批准

- 批准人: 小D（代负责人，2026-12-25）
- 批准日期: 2026-12-25
- 蓝图sha256: 6cbaaf7830e10dfd861456446c2d8a6bb6151aca58dc411e9f47eafae0df4f62
本轮重批说明（2026-12-25）：蓝图改写为「已完成切片」形态后重算 sha；批准人=小D（代负责人，2026-12-25），
经小D 独立核验后于 2026-12-25 代负责人确认，写者维护者不自签。原 2026-12-10 批准记录（审计协作方（代用户）代批，
sha=e53d8d2df18ad972f7d417b63ac36dad598d223aea3adcace54cab548e6e4731）随本版改写作废。

