# injection-guard

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。
>
> **公开版边界（known-limitation，2026-12-25 裁定）**：公开仓含 L1 层 wrapper（`l1.py` 子进程调用外部扫描脚本），**不含私有 L1 检测器**（规则表与扫描脚本不在本仓、不可公开复现）；缺脚本时 fail-closed 报「不可用」。若后续发现可公开的安全子集，另行单报。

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

## 模块职责

| 模块 | 职责 | 关键入口 |
|------|------|----------|
| `__init__.py` | 包入口与注册：装配两个钩子。`transform_tool_result` 的**唯一**注册者（单点分派器——源码 `model_tools.py::_apply_transform_tool_result_hook` 只取第一个返回字符串的钩子，多注册会互相覆盖） | `register` |
| `config.py` | 路径、常量、送审白名单、角色标记正则、L1/L2 超时与窗口参数 | `SCREEN_CONTENT_TOOLS`、`_INJECTION_PATTERNS`、`SCREEN_WINDOW_CHARS` |
| `hooks.py` | 两个钩子的实现：`pre_tool_call` 角色标记检查（终端命令/写文件参数）、`transform_tool_result` 单点分派 | `_pre_tool_call`、`_transform_tool_result` |
| `l1.py` | L1 确定性层：送审窗口切片 + 子进程调用外部扫描脚本（仓外，缺脚本即 fail-closed），超时/隔离 | `_run_l1_scan`、`_clip` |
| `l2.py` | L2 语义层（仅 L1 命中 warn 时进入）：请求构造、verdict 解析、risk 抢救 | `_run_l2_screen`、`_parse_l2_verdict` |
| `screening.py` | 分派核心：白名单判定、L1→L2 升级、结构化结果序列化与加注 | `_screen_content`、`_screen_structured`、`_is_whitelisted` |
| `mode.py` | 模式折算：只读本闸 mode 并记账（`gate_lib` 惰性导入），不改判据 | `_decide_block` |
| `payloads.py` | 输出串构造：阻断串 / warn 标注 / 不可用串（不回灌被阻断的原文） | `_block_payload`、`_annotate_warn`、`_unavailable_payload` |
| `telemetry.py` | 落痕与心跳：hits/error JSONL 追加、probe 心跳，不静默失败 | `_log_hit`、`_log_error`、`_probe` |
| `url_scan.py` | `web_search` 预处理：URL 里 base64 段解码后送审（方案 E v1+v2） | `_sanitize_url_base64`、`_try_b64_decode` |

> 本表由 2026-12-13 的模块 docstring 与实际符号清单生成（`grep -E '^(def|class) '`），只写已实现的事实。

## 测试

```bash
python3 packages/injection-guard/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py injection-guard     # 黄金矩阵（例数以末行 OK N cases 为准）
make test                                              # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

冒烟覆盖装载与主判据正反例，黄金矩阵锁判定输出（改坏必须红）；完整拦截语义仍需在真实网关跑影子期观察误报率。条数/例数以命令末行为准，不在文档手抄。

## 迁移

原先独立仓库 `hermes-plugin-injection-guard`，现已并入 `qing-plugins/packages/injection-guard`。旧仓仅作归档。
