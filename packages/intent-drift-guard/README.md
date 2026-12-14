# intent-drift-guard

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_llm_call`
**一句话**：意图漂移闸：新指令与刚完成的任务冲突时，先确认再执行。

## 拦什么

- 未声明范围的「继续 / 再来一次」
- 与前一轮目标相反的方向切换
- 隐式覆盖已完成产出

## 为什么是机械的

漂移不是模型犯错，是上下文里两个目标并存。闸的作用是把隐含冲突显式化。

## 配置

- `DRIFT_WINDOW`：回看轮数（默认 3）
- `DRIFT_MODE`：`ask` / `flag`

## 测试

```bash
python3 packages/intent-drift-guard/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py intent-drift-guard     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                                 # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-intent-drift-guard`，现已并入 `qing-plugins/packages/intent-drift-guard`。旧仓仅作归档。
