# injection-guard

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `transform_tool_result / pre_tool_call`
**一句话**：提示词注入双层防护：L1 正则拦截已知模式，L2 模型审查语义异常。

## 拦什么

- 工具结果里伪装成系统指令的段落
- 「忽略之前的指令」「你现在是…」类越权句
- 外部文件/网页内容中的指令性文本
- L2 命中后可选择阻断或加围栏标记

## 为什么是机械的

注入的本质是数据被当成指令。L1 处理已知模式，L2 处理变形；两层都失败才算漏。

## 配置

- `INJECTION_L2_URL` / `INJECTION_L2_KEY_PATH`：L2 审查模型（未配置则仅 L1）
- `INJECTION_MODE`：`flag`（加围栏）或 `block`

## 测试

暂无自动化用例（脱敏版未纳入）；改动前请按「拦什么」逐条手工构造用例，并在真实网关里跑影子期观察误报率。

## 迁移

原先独立仓库 `hermes-plugin-injection-guard`，现已并入 `qing-plugins/packages/injection-guard`。旧仓仅作归档。
