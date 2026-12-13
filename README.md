# qing-plugins — 网关层机械门禁插件集（脱敏公开版）

> **脱敏声明**：本仓库为脱敏公开版。部分能力与效果无法在此复现或验证；脱敏处理可能造成信息损失，以实际交付为准。端点、密钥、模型标识均为占位符，需按自己的环境回填。
>
> **Public edition notice** — This is a desensitized public edition. Some capabilities and results cannot be reproduced or verified here; desensitization may cause information loss. Endpoints, keys and model identifiers are placeholders.

> **路径均为示例值**：`NAS_ROOT`、`DG_AUTO_ROOT`、`SEND_GUARD_SCRIPT` 等指向本机路径的变量
> 一律从环境变量读取（见 `config.env.example`），仓库内出现的 `/mnt/data`、`/home/user` 是占位，按自己机器改。

> **本仓部分插件是 advisory，不阻断**：包索引的「类型」列写的是每个包**实际**做什么，不是设计意图——
> `拦截` 返回 block 阻止工具调用；`改写`/`提醒` 只改动注入给模型的内容或往回复末尾追加警告；`建议`/`观测` 只写日志，不阻止任何操作。
> 判断某个包能不能挡住某类操作，看这一列，不看包名。

## 测试分层

- `` `make ci` `` 是本仓**唯一权威门禁**：13 项检查含 `golden`、`conformance`、`except_reason`、`degradation`，
  绿＝全部绿（外部 `quality_selfcheck` 的 `wide_except` 是更严的外部视角，口径差异见 `KNOWN_LIMITS.md` KL-01）。
  实现是 `tools/ci_checks.py`，零第三方依赖：语法、包结构、hook 声明、隐私扫描、声明完整性。**CI 只跑这一层**。
- `make test`（= `tools/run_tests.py`）：`legacy/` 回归脚本 + `packages/*/tests` 契约与冒烟。干净隔离 HOME 下已实测全绿，
  唯一前提是先建 `$HOME/.hermes/cache/scratch`（部分脚本用它放临时产物），否则有 1 项脚手架失败——见下方双口径基线。

## 一句话

**文本存在 ≠ 被遵守。能机械化的规则，一律下沉到网关代码里执行。**

这一组插件装在一个真实运行的个人 Agent 网关（Hermes）上。它们不在提示词里，在 hook 里：模型读不到、改不了。每条插件对应一条已经出过事的规则，用代码而不是嘱咐来执法——能拦的直接拦；拦不了的那几条降级成改写/提醒/日志，并在包索引「类型」列写明，不留静默放行。

## 设计命题

| 做法 | 结果 |
|:--|:--|
| 规则写进系统提示词 | 模型读到、理解、然后照样违反（概率随上下文变长上升） |
| 规则写成 hook + 正则 + YAML 判据 | 违反被拦在工具调用之前，零 token，零幻觉 |
| 让模型自审 | 自审的准确率和被审对象正相关，不可用 |

三条推论，本仓库所有包都遵守：

1. **执法者外移**：规则的执行者不能是规则的遵守者。
2. **判据外部化**：模式/阈值/白名单放 YAML 或环境变量，改判据不改代码。
3. **fail-closed 要出声**：拦截时给可读理由；异常时倾向拦截，但必须留下告警，不能静默放行。

## 包索引

| 包 | hook | 类型 | 检查什么 | 出处 |
|:--|:--|:--|:--|:--|
| `l0-safety-guard` | pre_llm / pre_tool / post_tool | 拦截 | 唯一生产主机约束、禁止写外挂盘、文件名安全、备份目录只读、MEDIA 发送前校验 | 事故复盘 + 4 条 Iron Law |
| `destructive-gate` | pre_tool_call | 拦截 | `DELETE FROM` / `DROP TABLE` / 索引覆盖 / 生产文件覆盖 / 批量脚本缺 checkpoint | batch-gate 审计 |
| `injection-guard` | pre_tool_call / transform_tool_result | 拦截（L1）+ 改写（标注） | 提示词注入（L1 正则命中即 block，L2 语义审查在工具结果上加标注） | 外部网页/文件投毒 |
| `claim-verify-gate` | transform_llm_output | 改写（追加警告，不阻断） | 回复里声称「已验证/已修复」但没贴验证输出 → 在回复末尾追加 ⚠️ 提示 | 反复出现的口头完成 |
| `conclusion-anchor` | （已退役，不注册 hook） | 观测（当前未启用） | 结论与长期记忆矛盾（hook 注册行已注释，职责移交 output-orchestrator） | 结论漂移 |
| `cron-create-gate` | pre_tool_call | 建议（只记日志，不阻断） | 创建定时任务时不带失败告警/后置钩子 → 写一条 advisory 日志 | cron 静默失败 |
| `intent-drift-guard` | pre_llm_call | 提醒（注入上下文） | 新指令与刚完成任务冲突时的隐式覆盖 | 意图漂移 |
| `memory_summary_hook` | pre_llm_call | 改写（注入摘要） | 新会话首轮摘要陈旧 | 上下文预算 |
| `system_prompt_stability` | pre_llm_call | 观测（只写告警/事件日志） | 系统提示字节漂移导致缓存击穿 | 缓存命中率下降 |

## 架构

```mermaid
flowchart LR
  U[用户消息] --> P1[pre_llm_call]
  P1 --> L[模型]
  L --> T[工具调用]
  T --> P2[pre_tool_call]
  P2 -->|放行| X[执行]
  P2 -->|拦截| W[返回理由给模型]
  X --> P3[post_tool_call]
  P3 --> R[工具结果]
  R --> P4[transform_tool_result]
  P4 --> L
  L --> P5[transform_llm_output]
  P5 --> O[回复]
```

每个包都是独立的 Python 模块，只依赖标准库。装入方式见下。

## 快速开始

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins
cp -r qing-plugins/packages/l0-safety-guard ~/.hermes/plugins/
cp qing-plugins/config.env.example ~/.hermes/.env.plugins   # 填自己的端点与 key
```

**注意**：脱敏版不能开箱跑通。插件需要你自己的模型端点；未配置时，涉及模型的检查会退化（部分插件会明确告警，部分直接跳过该维度）。

## 配置

| 变量 | 用途 | 默认 |
|:--|:--|:--|
| `LLM_CHAT_URL` | 通用文本模型接口 | `https://llm.example.com/v1/chat/completions` |
| `LLM_API_KEY` | 上述接口的 key | 空 |
| `LLM_MODEL_FLASH` | 低价档模型标识 | `model-flash` |
| `LLM_AUDIT_URL` | 二审模型接口（可选，第二供应商） | 同 `LLM_CHAT_URL` |
| `AUDIT_KEY_PATH` | 二审 key 文件路径 | `~/.hermes/.llm_audit_key` |

## 测试

```bash
make ci            # 权威门禁（13 项）：语法/包结构/hook 声明/隐私扫描/声明完整性/宽 except 纪律/golden/conformance/降级留痕
make test          # 回归层：执行 legacy/*/*.py 全部脚本，任一非零即失败；一个都没找到也算失败
```

`make test` 的真实行为（此前文档写成「逐个跑 `packages/*/tests/*.py`」，与代码不符，已更正）：
`tools/run_tests.py` 递归执行 `legacy/` 下的**回归脚本**，再跑 `packages/*/tests` 的契约与冒烟；
测试形态是脚本 + fixture + 期望输出，不需要 mock 框架；涉及模型的用例在未配置环境变量时跳过。

实测基线（2026-12-13 11:23–11:33，两条口径都跑了同一个 HEAD）：

| 环境 | legacy 回归 | 包级契约 | 包冒烟 | `make` RC |
|:--|:--|:--|:--|:--|
| 本机 HOME（已部署的 `~/.hermes`） | `pass=9 fail=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9` | 0 |
| 隔离 HOME（`mktemp -d`，**预建** `$HOME/.hermes/cache/scratch`） | `pass=9 fail=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9` | 0 |
| 隔离 HOME，**未建** `~/.hermes/cache/scratch` | `pass=8 fail=1` | 未执行（legacy 失败即停） | 未执行 | 2 |

隔离 HOME 复现命令（第三行那 1 项失败是脚手架前提，不是判据回归）：

```bash
HOME=$(mktemp -d) bash -c 'mkdir -p "$HOME/.hermes/cache/scratch"; make test'
```

不建目录时的失败项是 `legacy_wrapper_norm_20261112.py`：`FileNotFoundError: .../.hermes/cache/scratch/dg-wrappernorm-*`，
该脚本拿 `$HOME/.hermes/cache/scratch` 放临时产物。判据本身无回归。

（历史对照：2026-12-12 曾为 `pass=6 fail=3`、`make` 退出码 2；当时三条失败项 `legacy_v7_intent_matrix.py`、
`legacy_wrapper_norm_20261112.py`、`legacy_ephemeral_batch_20261114.py` 均为测试脚手架 bug、非判据回归，已于 2026-12-13 修完。）

## 从旧仓库迁移

这 9 个插件原先各自一个仓库，现已合并到本仓库 `packages/` 下。原仓已设为**私有**（其中
`hermes-plugin-system-prompt-stability` 已删除），匿名访问一律 404，不再对外可访问；历史只能从
本仓库读取。

| 旧仓 | 新位置 |
|:--|:--|
| `hermes-plugin-l0-safety-guard` | `packages/l0-safety-guard` |
| `hermes-plugin-destructive-gate` | `packages/destructive-gate` |
| `hermes-plugin-injection-guard` | `packages/injection-guard` |
| `hermes-plugin-claim-verify-gate` | `packages/claim-verify-gate` |
| `hermes-plugin-conclusion-anchor` | `packages/conclusion-anchor` |
| `hermes-plugin-cron-create-gate` | `packages/cron-create-gate` |
| `hermes-plugin-intent-drift-guard` | `packages/intent-drift-guard` |
| `hermes-plugin-memory-summary` | `packages/memory_summary_hook` |
| `hermes-plugin-system-prompt-stability` | `packages/system_prompt_stability` |

## 限制与已知缺口

- 插件按 Hermes 的 hook 协议编写（`plugin.yaml` + `__init__.py` 里的注册函数）。换运行时需自己接一层适配。
- 规则判据是从一台具体生产机的事故里长出来的，换环境后大量规则会误报，**必须先跑影子期**：只告警不拦截，统计误报率，再决定启用。
- 部分能力依赖私有外部脚本（发送校验、备份校验），本仓库不包含；缺失时插件会降级并告警。
- 没有 CI 覆盖的路径：真实网关内的 hook 调度顺序、并发会话下的熔断行为。这两处只能在实际环境验证。

## 许可

见 `LICENSE-TODO.md`（尚未选型）。

每个包另有合成冒烟测试：`packages/<包名>/tests/test_smoke.py`（stdlib-only、无网络、不读生产状态），
由 `make pkgtest` 统一执行。
