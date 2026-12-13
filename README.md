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
  实现是 `tools/ci_checks.py`，零第三方依赖：语法、包结构、hook 声明、隐私扫描、声明完整性。**CI 不止这一层**：`.github/workflows/ci.yml` 同时跑 `make quality`（规模/复杂度/结构基线）与 gitleaks 密钥扫描，三项任一红都算 CI 红。
- `make test`（= `tools/run_tests.py`）：`legacy/` 回归脚本 + `packages/*/tests` 契约与冒烟。具体数字不写在这里，
  跑下方「复跑命令」看 SUMMARY 末行——文档里的 pass 数总会过期，以命令输出为准。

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
make test          # 回归层：legacy 回归脚本 + packages/*/tests 契约与冒烟，任一非零即失败；一个脚本都没找到也算失败
```

`make test` 的真实行为（此前文档写成「逐个跑 `packages/*/tests/*.py`」，与代码不符，已更正）：
`tools/run_tests.py` 递归执行 `legacy/` 下的**回归脚本**，再跑 `packages/*/tests` 的契约与冒烟；
测试形态是脚本 + fixture + 期望输出，不需要 mock 框架；涉及模型的用例在未配置环境变量时跳过。

实测基线（2026-12-13 13:10 复测，**本表实测 HEAD = `779c7d2`**，用它 `git archive` 导出的干净树跑，
不是本仓脏工作树）：

| 环境 | legacy 回归 | 包级契约 | 包冒烟 | `make` RC |
|:--|:--|:--|:--|:--|
| 本机 HOME（已部署的 `~/.hermes`） | `pass=9 fail=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9` | 0 |
| 空白 HOME（`HOME=$(mktemp -d)`）· **外部复核实测** | **`pass=8 fail=1`**（`legacy_xcopy_backup` 的 N5/N5b 被门禁判「无最近备份」→ block） | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9` | **2** |
| 空白 HOME（`HOME=$(mktemp -d)`）· 本机复核 | `pass=9 fail=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9` | 0 |

**这两行空白 HOME 不一致，按最差口径对外声明（8/1、RC=2）**：同一 HEAD 的导出树上，外部复核
（DSH）稳定复现 N5/N5b 被 block，本机 8 次复跑（`/tmp` 空目录与 `~/.hermes` 下空目录两种路径、
`HERMES_ROOT` 有/无、外挂盘根有/无）全部 21/21 通过。差异未定位，记录见 `KNOWN_LIMITS.md` KL-11。
复跑命令（两条都跑）：

```bash
D=$(mktemp -d) && git archive HEAD | tar -x -C "$D" && cd "$D" && make test   # 本机 HOME
T=$(mktemp -d) && HOME=$T make test                                          # 空白 HOME
```

公开边界（隔离口径的真实前提——不是缺陷，也不是「已全绿」的例外清单）：

- 夹具会在 `$HOME/.hermes/cache/scratch/` 下建临时树 ⇒ `$HOME` **必须可写**。实测：把 `HOME` 指到只读目录
  （`chmod 555`），`make test` RC=1。
- `legacy_xcopy_backup_20261122.py` 用绝对路径拼 shell 命令，**路径含空格**会被词法切开。实测
  `HOME="…/sp ace_xxx"` 时该脚本只有 4/21 例通过、rc=1；`mktemp -d` 不产空格，故常规隔离口径 21/21 通过。
- **已知差异（KL-11）**：`legacy_xcopy_backup_20261122.py` 的 `N5 同目录 .bak.s2d-<ts>→放行` 与
  `N5b 同目录 .bak(mtime)→放行` 两条，在外部复核环境（空 HOME）里门禁判「无最近备份」→ block，夹具期望 pass。
  本机同 HEAD 空 HOME 复跑为 pass（8 次，含 `/tmp` 与 `~/.hermes` 下两种路径、`HERMES_ROOT` 有/无），
  差异原因未定位。夹具确实自造 `.bak.s2d-<ts>` 与 s2d 中央库条目（`TGT_ROOT=~/.hermes/cache/scratch/dgxcopy-tgt-*`），
  所以问题在「门禁怎么认这份自造备份」，不在「夹具依赖了你的真实备份区」。
- 外挂盘夹具根：原来写死 `/dev/shm`，容器/精简环境没有该 tmpfs 时 `makedirs` 抛异常（早期外部复核报的
  `xcopy rc=1 0.2s` 是这一形态，而旧 runner 只留末行、把 `CLEANUP …` 当成了失败原因）。现为
  `DG_EXT_ROOT` → `/dev/shm` → `TMPDIR` 逐级回退，同设备时打 `NOTE` 继续跑；`tools/run_tests.py`
  失败时印 `FAIL-DETAIL / FATAL / Traceback` 首行而不是末行。
- **复现不一致的处理**：以最差口径对外声明；你那侧跑出 `fail=1` 时，把 `FAIL-DETAIL` 首行连同
  `echo $HOME; echo $TMPDIR; env | grep -E 'HERMES|DG_'` 一起贴出来即可定位。

sha 口径（2026-12-13 12:02 改）：**本表不再把 sha 写死成「基线」**——每提交一次 HEAD 就变，硬写的 sha
必在几分钟内过期，上一版就是这么写出「只在别的树成立」的假基线。改为：数字以**复跑命令 + 期望输出**为准，
最近一次核过的树写在下面，任何人都能在当前 HEAD 上 3 分钟复现。

- 已核通过的树与**口径**（同一 HEAD 上分别跑本机 HOME / 空白 HOME）：
  `253393c`、`1ea32f2`、`3bd514a`、`e6417d5`、`0d6142e`、`1ce44f1`、`c595854`、`af5162c` —— 这 8 棵在
  **本机两口径**均 `RC=0`、三条 SUMMARY 与上表一致；其中空白 HOME 口径为**本机实测** 9/0，
  外部复核同口径为 8/1（见 KL-11）。没有「只在有状态环境下核过」的树。
- 复核当前 HEAD：把上面两条命令里的 `253393c` 换成 `$(git rev-parse HEAD)` 再跑；输出与上表不符 ⇒ 本表过期，
  改表而不是改命令。
- 代码修复出处：`253393c`（wrapper_norm 自建 scratch 目录）。撤掉该行会立刻复现 `FileNotFoundError`（变异验证过）。

历史更正（2026-12-13 12:00）：11:39 版此表写的基线 HEAD `1851732` 属分支 release/iso-home-20261213，
**不在 main 线**（`git merge-base --is-ancestor 1851732 <当时 main>` 为假），当时 main 的 `ac68b62` 仍缺该
修复——对 `ac68b62` 做 `git archive` 后跑空白 HOME，实测 `pass=8 fail=1`、RC=2，唯一红是
`legacy_wrapper_norm_20261112.py` 的 `FileNotFoundError: .../.hermes/cache/scratch/dg-wrappernorm-*`
（脚本 `mkdtemp(dir=$HOME/.hermes/cache/scratch)` 却没自建目录，属脚手架前提，非判据回归）。
`253393c` 已把该修复落到 main 线并复测，上表即复测结果；把这一行修法撤掉会立刻复现同一条红（已做变异验证）。
另：外部复核报「`legacy_xcopy_backup_20261122.py` 在隔离 HOME 下 rc=1」本机多棵树未复现（本机该脚本
21/21 pass），差异按 KL-11 以最差口径声明——上表空白 HOME 行已改为外部复核的 `pass=8 fail=1` / RC=2。
再往前 2026-12-12 基线曾为 `pass=6 fail=3`、RC=2，三条失败项 `legacy_v7_intent_matrix.py`、
`legacy_wrapper_norm_20261112.py`、`legacy_ephemeral_batch_20261114.py` 也全属脚手架 bug、非判据回归。）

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

MIT，见 `LICENSE`（`Copyright (c) 2026 ohtokaah-sys`）。选型过程留档在 `LICENSE-TODO.md`。

每个包另有合成冒烟测试：`packages/<包名>/tests/test_smoke.py`（stdlib-only、无网络、不读生产状态），
由 `make pkgtest` 统一执行。
