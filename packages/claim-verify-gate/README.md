# claim-verify-gate

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `transform_llm_output`
**一句话**：声称闸：回复里说「已验证/已修复/已部署」但没贴验证输出，标记并要求补证据。

## 拦什么

- 「已完成/已验证/已修复/根因是」类断言缺命令回显
- 数字声称缺口径
- 「测试通过」但无输出

## 为什么是机械的

口头完成是最常见的假信号。判据是「声称词 + 同段是否有回显块」，可正则判定。

## 配置

- `CLAIM_GATE_SCRIPT`：可替换为自定义检查器
- 白名单：用户明确说「别查了」时放行

## 测试

```bash
python3 packages/claim-verify-gate/tests/test_smoke.py   # 冒烟 2 例（pass=2）
python3 tests/golden/run_matrix.py claim-verify-gate     # 黄金矩阵 3 例（判定快照，OK 3 cases）
make test                                                # 全仓：契约 9/9 + 9 包冒烟 18/18
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。以上计数为 2026-12-13 实测。

## 迁移

原先独立仓库 `hermes-plugin-claim-verify-gate`，现已并入 `qing-plugins/packages/claim-verify-gate`。旧仓仅作归档。
