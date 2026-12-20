# destructive-gate

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_tool_call` + `post_tool_call`
- `pre_tool_call`：唯一有拦截权的路径——命中模式即 block/deny。
- `post_tool_call`：**无拦截权**，只做 `atrm` 补偿——命令已进 `at` 队列后核对队列正文并撤销；撤销失败在日志里 error 出声（`hooks/__init__.py:102-104`）。

**一句话**：破坏性命令闸：SQL 全表删除、生产文件覆盖、批量脚本缺 checkpoint。

## 拦什么

- `DELETE FROM` 无 WHERE、`DROP TABLE/DATABASE`
- `truncate`、索引覆盖写
- 覆盖生产文件的 `>` 重定向与 `git checkout -- .`
- 批量脚本（循环/heredoc）未声明 `# @checkpoint:`
- 成本探针误判豁免（单次握手不按金额计）

## 为什么是机械的

破坏性操作一旦执行不可回滚。闸必须在命令执行前判定，事后审计没有意义。规则集来自历史命令回放标定。

## 配置

- 规则表在 `POLICY` 常量与可选 policy.yaml（用户自备，仓内不提供；包根另有随包发布的 patterns.yaml）
- 成本阈值：`COST_THRESHOLD`（默认 20）

## 保护边界（诚实口径，2026-12-20 按上游评审 hermes-agent#171163 修订）

- **§2D 备份执法是 opt-in，不是自带**。本包**不附带** s2d 助手脚本（`[内部] scripts/s2d_gate.py`，不在本仓）。
  - `HERMES_DG_S2D=auto`（默认）：助手在场就用；不在场 ⇒ **整套 §2D 判据停用**，并在首次调用时写一条 degraded 记录 + 一条 warning（不静默）。
  - `HERMES_DG_S2D=on`：强制要求助手在场，缺失时按 fail-closed 处理（保持拦截）。
  - `HERMES_DG_S2D=off`：显式停用（同样出声）。
  - `HERMES_DG_S2D_GATE=<path>`：显式指定助手路径，默认 `<HERMES_HOME>/scripts/s2d_gate.py`。
  - 想恢复「先备份再删」的强度，就装助手并把口径设成 `on`。
- **软确认（二次确认码）不等于人工确认**。确认码回给的是**同一个模型**，它自己就能抄回去重发；它只防误触/手滑。
  - 有人可答（本地交互 / 网关会话）⇒ 升级到宿主原生审批（`pre_tool_call` 返回 `{"action": "approve"}`，走 `approval.gate.request_tool_approval`，与 Tier-2 危险命令同一个闸、同一套 allowlist、超时 fail-closed）。
  - 无人可答（cron / 单查询 / 无人值守平台）⇒ **不升级**，退回确认码并在文案里写明它不构成人工确认（宿主对那些上下文里的插件升级一律硬 deny 且不可配置）。
  - `HERMES_DG_NATIVE_APPROVAL=off` 可整体关掉升级；`=on` 只影响日志口径，不会把无人上下文打成硬 deny。
- **状态目录跟 profile 走**：§2D 库、override 落盘、C2 确认路径一律在 `HERMES_HOME`（= `_hermes_root()`）之下，不再写死 `~/.hermes`。

## 测试

```bash
python3 packages/destructive-gate/tests/test_smoke.py   # 冒烟（本包两套用例文件；条数以 tools/run_pkg_tests.py 末行 pass=/of 为准）
python3 tests/golden/run_matrix.py destructive-gate     # 黄金矩阵（意图矩阵快照；例数以末行 OK N cases 为准）
make conformance                                        # 与 l0-safety-guard 的统一决策矩阵（条数/通过数以其末行 SUMMARY conformance … 为准）
make test                                               # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

原先那套 legacy 意图矩阵已并入 `tools/golden/destructive-gate/cases/` 逐例快照对比；
改判定逻辑后先跑 golden，红了就是语义变了。例数以 `run_matrix.py` 末行为准。

## 迁移

原先独立仓库 `hermes-plugin-destructive-gate`，现已并入 `qing-plugins/packages/destructive-gate`。旧仓仅作归档。
