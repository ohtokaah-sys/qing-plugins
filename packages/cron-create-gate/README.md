# cron-create-gate

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_tool_call`
**一句话**：定时任务创建闸：新建 cron 必须带失败告警与后置校验，否则拦。

## 拦什么

- 无 `notify` / 失败回调的 cron
- LLM 类 cron 未先手动跑一次
- 变更未同步清单文件

## 为什么是机械的

cron 静默失败是最贵的失败：跑了三个月没人知道。创建时就要求告警，比事后巡检便宜。

## 配置

- `CRON_MANIFEST`：清单文件路径（可选）
- `REQUIRE_NOTIFY`：默认 true

## 测试

```bash
python3 packages/cron-create-gate/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py cron-create-gate     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                               # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-cron-create-gate`，现已并入 `qing-plugins/packages/cron-create-gate`。旧仓仅作归档。
