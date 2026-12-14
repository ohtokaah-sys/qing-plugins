# conclusion-anchor

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `（异步侧，由脚本调用）`
**一句话**：结论锚定：新结论与长期记忆矛盾时拦截，要求复核或改写。

## 拦什么

- 与已确认事实冲突的结论
- 同一问题前后不一致的回答
- 无来源的强断言

## 为什么是机械的

结论漂移在长会话里不可见。锚定必须在写入长期记忆之前做。

## 配置

- `ANCHOR_DB`：记忆库路径
- `ANCHOR_THRESHOLD`：相似度阈值

## 测试

```bash
python3 packages/conclusion-anchor/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py conclusion-anchor     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                                # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-conclusion-anchor`，现已并入 `qing-plugins/packages/conclusion-anchor`。旧仓仅作归档。
