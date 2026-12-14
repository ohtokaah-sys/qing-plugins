# memory_summary_hook

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_llm_call`
**一句话**：记忆摘要注入：新会话首轮注入压缩后的长期记忆，控制上下文预算。

## 拦什么

- 陈旧摘要（超期未刷新）
- 摘要超预算时按白名单裁剪
- 与当前轮无关的记忆不注入

## 为什么是机械的

上下文预算有限，全量注入等于浪费。注入量必须可测量、可裁剪。

## 配置

- `MEMORY_SUMMARY`：摘要文件路径
- `BUDGET_CHARS`：注入字符上限（默认 3800）

## 测试

```bash
python3 packages/memory_summary_hook/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py memory_summary_hook     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                                  # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-memory-summary`，现已并入 `qing-plugins/packages/memory_summary_hook`。旧仓仅作归档。
