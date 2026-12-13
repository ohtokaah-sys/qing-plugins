# destructive-gate

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_tool_call`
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

## 测试

```bash
python3 packages/destructive-gate/tests/test_smoke.py   # 冒烟 2 例（pass=2）
python3 tests/golden/run_matrix.py destructive-gate     # 黄金矩阵 35 例（意图矩阵快照，OK 35 cases）
make conformance                                        # 与 l0-safety-guard 的统一决策矩阵 10 例（9 过 1 xfail）
make test                                               # 全仓：契约 9/9 + 9 包冒烟 18/18
```

原先那套 legacy 意图矩阵（35 例）已并入 `tools/golden/destructive-gate/cases/` 逐例快照对比；
改判定逻辑后先跑 golden，红了就是语义变了。计数为 2026-12-13 实测。

## 迁移

原先独立仓库 `hermes-plugin-destructive-gate`，现已并入 `qing-plugins/packages/destructive-gate`。旧仓仅作归档。
