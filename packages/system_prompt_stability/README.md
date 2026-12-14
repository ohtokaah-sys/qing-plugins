# system_prompt_stability

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_llm_call`
**一句话**：系统提示稳定性：检测提示字节漂移，避免缓存整段击穿。

## 拦什么

- 同一会话内系统提示被改写
- 无意的空白/顺序变化导致 prompt 前缀不一致

## 为什么是机械的

缓存命中依赖前缀完全一致。一个空格就能让命中率掉档，而人眼看不出来。

## 配置

- `PROMPT_HASH_FILE`：基线哈希存放路径
- `STABILITY_MODE`：`warn` / `block`

## 测试

```bash
python3 packages/system_prompt_stability/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py system_prompt_stability     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                                      # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-system-prompt-stability`，现已并入 `qing-plugins/packages/system_prompt_stability`。旧仓仅作归档。
