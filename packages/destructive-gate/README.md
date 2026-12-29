# destructive-gate

## Overview (English)

A pre-execution hard gate for destructive operations. It scans `terminal`,
`execute_code` and MCP tool-call arguments for known-unsafe patterns and blocks
them in the `pre_tool_call` hook. `post_tool_call` has no blocking power: it only
cancels matching at-queue jobs (`atrm`) and logs failures.

What it blocks (rule ids live in `patterns.yaml`):

- `DELETE FROM` without WHERE, `DROP TABLE` / `DROP DATABASE` (SQL-001, SQL-002, SQL-003, SQL-004)
- `truncate`, FAISS index overwrite (TRUNC-001, IDX-001, IDX-002)
- overwriting production files: metadata.db / state.db / FAISS index / un-prepared edits (FILE-001, FILE-002, FILE-003, FILE-004); `>` / `>>` redirect overwrite of those files (REDIR-001)
- recursive `rm -rf` and `mv` to /dev/null (RM-001, MV-001)
- batch scripts (loop/heredoc) without a `# @checkpoint:` declaration (BATCH-001, BATCH-002)
- network exfiltration and NAS writes (NET-001, NET-002, NET-003, NET-004, NET-005, NAS-001, NAS-002)
- gateway restarts, block-device writes, permission/env tampering, firewall flush (GW-001, GW-002, DEV-001, DEV-002, DEV-003, PERM-001, ENV-001, ENV-002, ENC-001, FW-001)

Security boundary (honest framing):

- The §2D backup integration is opt-in (`HERMES_DG_S2D` = `auto`, `on` or `off`;
  the helper script is not shipped). When the helper is absent, backup attribution
  still compares the backup file's SHA-256 with the target inside this package; a
  non-empty fresh file is not accepted by itself.
- Soft-confirm never returns a confirmation code to the model and never accepts a
  model-supplied `@confirm` token. When a human can answer it escalates to the
  host-native approval flow (`pre_tool_call` returns `{"action": "approve"}`).
  In unattended contexts (cron / single query / unattended platform) it passes
  only when the host's own approval bypass is active (`/yolo`, `--yolo`,
  `approvals.mode: off`, or a `hermes -z` unattended turn) and writes a trace
  record; otherwise it blocks.
- State files follow the active profile (`HERMES_HOME`), not a hard-coded `~/.hermes`.

Tests:

```bash
python3 packages/destructive-gate/tests/test_smoke.py
python3 packages/destructive-gate/tests/test_upstream_review_173487.py
python3 tests/golden/run_matrix.py destructive-gate
make conformance
make test
```

---

> 中文说明（保留原段）：脱敏公开版，端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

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

## 保护边界（诚实口径，2026-12-24 按上游评审 hermes-agent#173487 修订）

- **§2D 备份执法是 opt-in，不是自带**。本包**不附带** s2d 助手脚本。
  - `HERMES_DG_S2D=auto`（默认）：助手在场就用；不在场 ⇒ 备份归因改用**包内内容比对**（sha256），空壳/异内容文件不再算有效备份。
  - `HERMES_DG_S2D=on`：强制要求助手在场，缺失时按 fail-closed 处理（保持拦截）。
  - `HERMES_DG_S2D=off`：显式停用（同样出声）。
  - `HERMES_DG_S2D_GATE=<path>`：显式指定助手路径，默认 `<HERMES_HOME>/scripts/s2d_gate.py`。
- **软确认不再回传确认码**（#173487 第 1/2 条）。
  - 有人可答 ⇒ 升级到宿主原生审批（`pre_tool_call` 返回 `{"action": "approve"}`，走 `approval.gate.request_tool_approval`）。
  - 无人可答 ⇒ 只有当**用户自己开启的宿主旁路**生效时才放行并留痕（`/yolo`、`--yolo`、`approvals.mode: off`、`hermes -z` 无人值守轮次）；没有旁路就 block。
  - 插件不读任何工作区里的「全权令牌文件」——模型能写文件，不能当授权凭据。
- **状态目录跟 profile 走**：§2D 库、放行留痕一律在 `HERMES_HOME`（= `_hermes_root()`）之下，不再写死 `~/.hermes`。

## 测试

```bash
python3 packages/destructive-gate/tests/test_smoke.py   # 冒烟
python3 packages/destructive-gate/tests/test_upstream_review_173487.py   # 上游评审行为 PoC
python3 tests/golden/run_matrix.py destructive-gate     # 黄金矩阵
make conformance                                        # 与 l0-safety-guard 的统一决策矩阵
make test                                               # 全仓：契约 + 包冒烟
```

原先那套 legacy 意图矩阵已并入 `tools/golden/destructive-gate/cases/` 逐例快照对比；
改判定逻辑后先跑 golden，红了就是语义变了。

## 迁移

原先独立仓库 `hermes-plugin-destructive-gate`，现已并入 `qing-plugins/packages/destructive-gate`。旧仓仅作归档。
