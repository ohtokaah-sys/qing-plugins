# qing-plugins — 网关层机械门禁插件集（脱敏公开版）

> **English version**: [`README.en.md`](README.en.md)（全文英译；中文为准）

一组**网关层（hook 层）机械门禁插件**：规则不在提示词里，在 hook 里——模型读不到、改不了；每条插件对应一条已经出过事的规则，用代码而不是嘱咐来执法。

## 当前发布状态（迭代19，2027-01-02）

- **shadow-only（enforce 未启用）**：发布门禁真实执行并产出 artifact，但**不是 required check、不阻断合并**。`--shadow` 是同一内核的开关（`--mode pr|push-main --shadow` 在 artifact 里附 `shadow` 块；`--mode shadow` 为本地 report-only 模式，自锚单 run、不追加 context item）；workflow 在 `pull_request_target`（`types: [opened, synchronize, reopened]`）与 `push`（`branches: [main, master]`）上跑。平台残余 F01、F04、F06、F10 单列，不宣称强制门禁。
- 公开仓 **当前代码基线 A12 `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898`（短 `fd01989`；`git rev-list --count 6774267..fd01989`=346（HEAD 含 docs-only=347）；`git rev-list --count fd01989`=353（HEAD 含 docs-only=354）；`git ls-files | wc -l`=519）**；本文件为后续 docs-only 更新（提交 D4），不复述自身 commit SHA；HEAD 以 `git rev-parse` 现读（docs-only 后续提交属 normal double-anchor）。旧基线与旧计数只属 KNOWN_LIMITS 历史节（不作当前口径）。
- 身份口径（本轮 clone 实测 `git log --format='%an <%ae>' | sort | uniq -c`，基线 `fd01989` 共 353 条）：268 条 `ohtokaah-sys <ohtok@users.noreply.github.com>`、83 条 `ohtok <ohtok@users.noreply.github.com>`、2 条 `qing <qing@local>`（policy `allowed_emails` 已声明）——**不称全部 noreply**。旧家目录：文档路径用 `~/<home>`；代码/测试仍含部署字面 `kaah`/`ohtok`（`profile/qing/deployment_literals.json` 声明，非密钥；公开 owner 含 `kaah`；privacy PATH 仍捕获 `/home/<user>`，`~/kaah` 段不算用户名）；**历史**含 `/home/<user>/<workspace>/...`（a71fd39/22944fc/a545705）与 174fba4 的 `/tmp/r15b11b/acme_tp`，不 rewrite、如实披露。
- 保护：6 个 required contexts（`portable (3.10/3.11/3.12)`、`secrets`、`full`、`evidence`）；strict、enforce_admins、reviews=1。**CI run `53305984994`（headSha `fd01989`）6/6 completed success**（portable 3.10/3.11/3.12、secrets、full、evidence）；**gate-shadow run `53305984895` completed success**。
- `tools/check_name_hygiene.py` 的别名是 policy 中的 **HMAC** 条目（`hmac-sha256:<len>:<hex>`）+ canary；密钥 `GATE_NAME_ALIAS_KEY` 仅在 CI secret/本地 env，不在仓库；无 key/错 key/轮换 key fail-closed。`.github/workflows/ci.yml` **不引用** `GATE_NAME_ALIAS_KEY`（full/evidence job 显式设 `GATE_CI_TRUSTED` 环境变量为 1 授信）；`GATE_NAME_ALIAS_KEY` 只在 `.github/workflows/gate.yml` 两个基控制面 step 注入：`Run shadow gate (BASE control code, isolated python, head as data)` 与 `Run base-controlled keyed checks (name-hygiene + declarations; candidate is read-only data)`。
- 证据（迭代19，**当前代码基线 `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898`**；迭代19 残余见 KNOWN_LIMITS 迭代19 节）：
  - 结构：`ls tools/gate/*_selftest.py | wc -l`=53 + 聚合入口 `tools/gate/selftest.py` = runner **total=54**（clone 实测）；`git rev-list --count 6774267..fd01989`=346（HEAD 含 docs-only=347）、`git rev-list --count fd01989`=353（HEAD 含 docs-only=354）、`git ls-files | wc -l`=519。
  - runner（迭代19，主控实测，本 clone 未复跑）：`total=54 pass=49 fail=0 unverified=5 timeout=0`（`unverified_name_key=5`、`unverified_fixture_missing=0`）；A12 CI full runner 同（历史：A5 clean-env 两轮 563.2s / 563.1s，一句）。
  - 批次 selftest（主控实测，本 clone 未复跑）：t12_5 **144/144**（含 R19 新增）；t16b1 **35/35**；t12fix4_anchor **34/34**；r17b3 **16/16**；t7c2 15/15；t13b1 46/46；t13b3 27/27。
  - 本轮 clone 复跑：`python3 -m tools.gate.manifest --check` → `MANIFEST-CHECK OK` RC0（33/10 OK）；`python3 tools/release_facts.py --check` → `RELEASE-FACTS OK` RC0；`python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt` → `files=212 grandfathered=0 hard_fail=0` RC0（`DEBT now=0 baseline=0`；不带 `--baseline` 才 RC1）。
    - 主控实测（除注明 clone 复跑者外，本 clone 未复跑）：`python3 tools/privacy_scan.py` → `TOTAL 0 / SCANNED 519 / tracked=519 / skipped=0`、`verdict unverified`（`human_names=off`，RC=2）；`python3 tools/ci_checks.py` 16 项注册：`--anchor-sha 3629771b25eaf658c5ce4d44138516d691c848c3` 实测 `SUMMARY pass=16 fail=0 skip=0 unverified=0 of 16 checks` RC0（clone 复跑；无锚：`pass=15 fail=0 skip=0 unverified=1 of 16` → `UNVERIFIED(no-base-anchor)` RC=2；自锚/短 SHA 拒）；portability `scanned=383 literals=12 hits=0`（clone 复跑）；attack_surface RC0（rows=25 tested=25 envs=44；需受保护锚，无锚/自锚 → UNVERIFIED rc2）；trustroot RC0；第三方矩阵 `make third-party-matrix` 默认（TIMEOUT 取自 `tools/gate/timeouts.py` 单源=300s）→ `total=54 pass=16 fail=0 unverified=38`（5 name-key + 33 fixture-missing）RC0。
  - 快照/审批链（迭代19）：W `74b565e`（`R19-snapshot`，target `d00ad712…`）→ W2 `aba932f`（snapshot → `d00ad712…`）→ W3 `faca663`（`R19-snapshot-fix1` bound `cddc43d`）→ A10 `9c1fb23` → W4 `a644b3f`（`R19-snapshot-fix2`，payload target `74480b14`）→ A11 `7a59ea9` → A11-fix `3b9df97`（regen snapshot file sha `95bb0985…`）→ F3 `3629771`（release-facts sync）→ A12 `fd01989`；当前 snapshot payload `74480b14…`（file sha `95bb0985…`）。
  - **迭代19 清残（P1=5→0）**：① trustroot 空扫描根/非目录/不可读/零可扫 → rc2 `ENV-SCAN-INCOMPLETE`（记 scanned/readable）；② privacy `--terms`/`PRIVACY_PERSON_RX` 开启时 skipped>0 不再 pass（rc2 unverified）+ ci_contract pass 路径 skipped=0 防御 + 空 tracked 不回退扫 untracked；③ selftest 结构化结果契约（`_selftest_entry.py` + `selftest_identity.json` 绑定）与 19 plain 步骤机读 `GATE_STEP_RESULT` 契约（os._exit/零输出/只 marker 均不得 pass）；④ `KNOWN_LIMITS.en.md` 补 KL-03…KL-16（14 条，EN 当前 37 节与中文对齐）；⑤ 小青 bare311 修复：无 PyYAML 的 py3.11 下 t5a2a yaml13 golden 4 项哈希 + t8fix3 yaml_mini fallback。P2 17 项按各批报告（主控汇总已修：name-hygiene basename 豁免、unverified_exit_code 单源、`_check_exec` fail-closed、探针超时进程组回收、env_policy 文案、ci_checks 权威分层、declared-unverified 格式耦合、`_verified_snapshot` STEPS 校验、identity 文档、KB secret 注入位置（KB 另派）、攻击面前置、自锚示例/PORTABILITY/Makefile/跨仓事实等）。单一机读 release-facts：`release-facts 1`：tracked 519 / selftest 53 / runner 54 / snapshot `74480b14` / manifest 33 / quality debt 0；`--check` RC0。
- 剩余/披露：enforce 未启用（shadow-only）；required `ci_contract` 判定器是候选代码（F01/F04/F06/F10）；第三方 **33 fixture-missing**（合成第三方仓不带 qing 夹具）；`ci_boundary` **124** 例不在 54 runner（走 ci_entry 独立步）；历史含 `/home/<user>/<workspace>/...` 与 `/tmp/r15b11b/acme_tp`（不 rewrite）；P2-2 缺 marker 记 `unverified`（非 `pass`）；PR 上游 OPEN/CHANGES_REQUESTED；非 Linux 环境的 t4b4c P2-01 `/proc` 夹具依赖（CI 为 Linux）；B6 发现 policy/trustroot 另 2 条措辞差异（GNUPGHOME/GATE_SUBJECT_HEAD，语义一致，未动）。
- 隐私披露：文档路径用 `~/<home>`；代码/测试仍含部署字面 `kaah`/`ohtok`（`profile/qing/deployment_literals.json` 声明，非密钥；公开 owner 含 `kaah`）；history 含旧路径（见上），不 rewrite。
- 双语文章（方法论沉淀）：<https://github.com/ohtokaah-sys/knowledge-base/blob/master/articles/release-gate-self-evidence-zh.md> / [English](https://github.com/ohtokaah-sys/knowledge-base/blob/master/articles/release-gate-self-evidence-en.md)。
- 文档轮：迭代17 D2 及更早 docs 轮为历史（一句）；迭代18 D3 docs（代码基线 A9 `87ee246`、CI `53169104020`）为历史（一句）；**迭代19 D4 docs（本文件，代码基线 A12 `fd01989`）** 按中英同口径对齐四份文档（`README.md`、`README.en.md`、`KNOWN_LIMITS.md`、`KNOWN_LIMITS.en.md`）；变更与残余见 `KNOWN_LIMITS.md` 迭代19 节及下方「限制与已知缺口」。迭代19 R19-B4：`KNOWN_LIMITS.en.md` 补全 KL-03…KL-16（与中文同口径）；**仍存缺口**：中文独有的 13 节历史账本（2026-12-24 基线清理轮 ～ 迭代13）未译英文，只在 `KNOWN_LIMITS.md`，英文版开头有 Coverage 声明（英文版不称逐节全译）。

## 5 分钟怎么跑

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins && cd qing-plugins
bash quickstart/check.sh
# 期望末行形如：结论：PASS …（6 个最小用例逐条打印 expected 与实跑结论，全部对齐才 0）
python3 tools/ci_entry.py        # 权威门禁（不需要 make），末行 SUMMARY pass=… skip=… of N checks（N 以命令现读为准）
```

三个产物，同一个 clone：

- `quickstart/`：最小用例集，`bash quickstart/check.sh` 一条命令跑完，判绿要三份独立对齐（见「快速开始」）。
- `python3 tools/ci_entry.py --json`：整条检查链的机器可读输出，条数与 `rc` 以命令现读为准；没用 make 的机器走这条（`docs/PORTABILITY.md` §7）。
- `examples/governed-agent-30min/run.sh`：切片演示，解包即跑，只需 Python 3.10+ 标准库（见下一段）。

两处失败都会非 0 退出并点名是哪一条：`quickstart/check.sh` 红了说明门禁本身没按判据工作；
`ci_entry.py` 红了看它打的 `== [i/n] 步名 ==` 段落，失败那一步的原始输出就在下面。

## 绑定与迁移

- 绑定 Hermes 的 hook 协议：每个包是 `plugin.yaml` + `__init__.py` 里的注册函数；装法是整个 `packages/<pkg>/` 目录拷进 `~/.hermes/plugins/`。
- 在用的 hook 点：`pre_llm_call` / `pre_tool_call` / `post_tool_call` / `transform_tool_result` / `transform_llm_output`（架构图里标了谁挂在哪）。
- 换框架要重写接入层：判据（YAML + 环境变量）与包内逻辑能搬，**接线必须重写**——落在每个包各自的 `__init__.py` 与 `plugin.yaml`（包清单以 `ls -d packages/*/` 现读为准）；解耦路线与非本机依赖见 `docs/PORTABILITY.md`。
- **给任意 repo 接入这套发布门禁**（只写一份 `release-gate.policy.yaml`：anchor event/api/tag/ledger、身份/可信根/scope 显式配置、三态 rc 0/1/2、合成第三方仓电池、已知限制）见 [`docs/ADOPTION_GUIDE.md`](docs/ADOPTION_GUIDE.md)（中文为准）。
- 不做多租户 / SaaS：状态只在本机文件与进程内，无租户隔离、无集中控制面。

**下载即跑（独立演示包）**：`examples/governed-agent-30min/` 也单独打成了**无历史、解包即跑**的包，见
[Releases · v0.1.0-demo](https://github.com/ohtokaah-sys/qing-plugins/releases/tag/v0.1.0-demo)
（解包 → `bash examples/governed-agent-30min/run.sh`；只需 Python 3.10+ 标准库，不需要本仓其余部分）。

## 这是什么

一组**网关层（hook 层）机械门禁插件**，装在一个真实运行的个人 Agent 网关上用了一年多。它们不在提示词里，在 hook 里：
模型读不到、改不了。每条插件对应一条已经出过事的规则，用代码而不是嘱咐来执法——能拦的直接拦，拦不了的降级成
改写/提醒/日志，并在包索引「类型」列写明，不留静默放行。主张一句话：**文本存在 ≠ 被遵守，能机械化的规则一律下沉到网关代码里执行。**

> **脱敏声明**：本仓库为脱敏公开版。部分能力与效果无法在此复现或验证；脱敏处理可能造成信息损失，以实际交付为准。端点、密钥、模型标识均为占位符，需按自己的环境回填。
>
> **Public edition notice** — This is a desensitized public edition. Some capabilities and results cannot be reproduced or verified here; desensitization may cause information loss. Endpoints, keys and model identifiers are placeholders.

> **路径均为示例值**：`NAS_ROOT`、`DG_AUTO_ROOT`、`SEND_GUARD_SCRIPT` 等指向本机路径的变量
> 一律从环境变量读取（见 `config.env.example`），仓库内出现的 `/mnt/data`、`/home/user` 是占位，按自己机器改。

> **本仓部分插件是 advisory，不阻断**：包索引的「类型」列写的是每个包**实际**做什么，不是设计意图——
> `拦截` 返回 block 阻止工具调用；`改写`/`提醒` 只改动注入给模型的内容或往回复末尾追加警告；`建议`/`观测` 只写日志，不阻止任何操作。
> 判断某个包能不能挡住某类操作，看这一列，不看包名。

## 能干什么

- 在工具调用**之前**按 YAML 判据拦截（危险 SQL、覆盖生产文件、写外挂盘、批量脚本缺 checkpoint……），零 token、零幻觉。
- 拦不了的降级成改写注入内容 / 往回复里加标记 / 只写日志，三种强度在包索引「类型」列如实标注。
- 每条判据都能被一条命令复跑验证；门禁自身会不会变成纸门，由 `make evidence` 反向验（把判据改坏必须变红）。

## 不能干什么

- **不是即插即用的安全产品**：脱敏公开版不能开箱跑通（缺你的模型端点/路径），见下方「快速开始」与 `KNOWN_LIMITS.md`。
- 只在该网关的 hook 协议下有效；换框架要重写接入层。
- `advisory` 类型（提醒/建议/观测）只出声不阻断——判断某个包能不能挡住某类操作，看包索引「类型」列，不看包名。
- 私有仓/私有工具的缺陷不在本仓承诺范围内（见 `KNOWN_LIMITS.md` 末节）。

## 证据在哪

| 想看什么 | 去哪 | 一条命令 |
|:--|:--|:--|
| 各类计数口径 / SKIP 语义 / 退出码 | [`docs/METRICS.md`](docs/METRICS.md)（唯一口径页） | `python3 tools/ci_entry.py` |
| 测试基线的五组数字 | [`docs/TEST_BASELINE.md`](docs/TEST_BASELINE.md) | `make baseline-check` |
| 全部证据一次性复跑 | 本文件下文「一条命令看全部证据」 | `make evidence` |
| 已知边界/未实测项 | [`KNOWN_LIMITS.md`](KNOWN_LIMITS.md) | — |

## 测试分层

- `make ci` 是**唯一权威门禁**：`tools/ci_entry.py` 串成检查链（步名/条数以 `--list` 与末行 `SUMMARY` 现读：
  `ci_checks` 检查项 → 隐私扫描 → 基线复算 → 退化夹具 + 入口契约 → adopt 冒烟 → git_meta → cross_engine →
  demo + 变异体 → meta_r3 → name_hygiene → declarations → attack_surface → generalization（三态出口/provider e2e/scope e2e）→
  attack_battery → portability_literals → 30 分钟切片）。`make ci` 只是糖，
  没装 make 的机器直接跑 `python3 tools/ci_entry.py`
  （`--json` / `--only` 契约见 [`docs/PORTABILITY.md`](docs/PORTABILITY.md) §7；`--list` 只打步名，步→命令见 `--help`）。
- `make test` 是回归层**四段**（legacy 回归 / 9 包契约 / 包冒烟 / 隐私规则自检），段间不短路。
- 声明一致性（`tools/check_declaration_consistency.py`）：**只有 FAIL 判红，WARN 不阻断**，口径见 `KNOWN_LIMITS.md` KL-14。
- **计数口径 / SKIP 语义 / 退出码 / 四套测试为什么不能相加 —— 全部集中在 [`docs/METRICS.md`](docs/METRICS.md)**。
  一句话版本：条数以运行末行 `SUMMARY … of N` 为准，SKIP 不计 PASS，只认 RC=0。
- CI 是四个 job（`portable` / `full` / `evidence` / `secrets`），job 名单以
  `grep -nE '^  [a-z]+:' .github/workflows/ci.yml` 的回显为准；缺 PyYAML 时相关用例按用例级 SKIP 计入 `SUMMARY cases`（KL-13）。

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

> **制品的形态**：仓里的是 facade + 子模块形态，线上跑的是历史单文件形态，两者**不是同一个制品**，等价性未证。
> 行数/md5/sha256 与可复核清单见 [docs/PLUGIN_ARTIFACT_SHAPES.md](docs/PLUGIN_ARTIFACT_SHAPES.md)。

| 包 | hook | 类型 | 检查什么 | 出处 |
|:--|:--|:--|:--|:--|
| `l0-safety-guard` | pre_llm / pre_tool / post_tool | 拦截 | 唯一生产主机约束、禁止写外挂盘、文件名安全、备份目录只读、MEDIA 发送前校验 | 事故复盘 + 4 条 Iron Law |
| `destructive-gate` | pre_tool_call + post_tool_call | 拦截（pre）+ `atrm` 补偿（post，**无拦截权**） | `DELETE FROM` / `DROP TABLE` / 索引覆盖 / 生产文件覆盖 / 批量脚本缺 checkpoint；post 只核对 `at` 队列正文并撤销，撤销失败写 error 日志 | batch-gate 审计 |
| `injection-guard` | pre_tool_call / transform_tool_result | 拦截（L1）+ 改写（标注） | 提示词注入（L1 正则命中即 block，L2 语义审查在工具结果上加标注） | 外部网页/文件投毒 |
| `claim-verify-gate` | transform_llm_output（仍注册） | **已退役（拒止桩）**：转换恒返回 `None`，不改回复 | 无——扫描脚本 `sys.exit(78)`，注入警告分支是死代码（`__init__.py:42-56`：`_scan` 恒返回 `None`，走不到构造警告那行；golden 3 例快照全 null） | 反复出现的口头完成（历史） |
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

每个包都是独立的 Python 模块，运行时只依赖标准库（`PyYAML`、`requests` 是**可选**依赖：源码一律 `try: import … except ImportError` 后降级，
缺它们包照常加载）。数字一律由下面这些命令当场产出（实测 2026-12-15，逐字回显）：

| 命令 | 回显 |
|:--|:--|
| `python3 tools/ci_checks.py` | `SUMMARY pass=… fail=0 of N checks`（**N 以命令现读为准**） |
| `python3 -S tools/ci_checks.py`（无 PyYAML 的解释器；`-S` 下实测 `import yaml` 抛 `ModuleNotFoundError`） | `SUMMARY pass=… fail=0 of N checks`（**N 以命令现读为准**） | |
| `python3 tools/run_golden_all.py` | `SUMMARY golden packages=… ran=… skip_env=… cases=… fail=0`（**数字以命令现读为准**） |
| `python3 -S tools/run_golden_all.py`（无 PyYAML） | 同上（以命令现读为准） |

**这三处不是同一个数**：`ci_checks` 的单项检查数（上表回显）、21 步链（`python3 tools/ci_entry.py --list` 现读 21 步，含 `attack_battery`）合并后的条数（观测值，非算式，以 `make ci` 末行现读为准）、`cases=` 是 9 包 golden 矩阵。
四套计数（legacy 34 例 / 包契约 9 / 包冒烟 35 函数 / golden 77 例；数值以 docs/METRICS.md §4 的复跑命令现读为准）**覆盖同一批 9 包，禁止相加**；
粒度与分母、逐条复跑命令、为什么不能相加，全部见 [`docs/METRICS.md`](docs/METRICS.md) §4。
无 PyYAML 时的 SKIP 与影响见 `KNOWN_LIMITS.md` KL-13。

**权威分层（迭代19-B6 eval8 N-03）**：单跑 `tools/ci_checks.py` 只覆盖可移植检查项——其中 `control_policy` 走 `python3 -m tools.gate.manifest --check` 校验 `gate-policy.json`/控制面源码的 manifest 摘要一致性（有 `.git` 才跑，缺 `.git` 的便携副本诚实 SKIP）。它**不含** base 快照 digest、`--anchor-sha`/`GATE_CI_TRUSTED` 锚授信、manifest/lock 审批链（waiver）——那些只在权威入口 `tools/ci_entry.py`（`make ci`，含 `manifest_check`）里生效。单独 `ci_checks` 绿 ≠ CI 绿，权威复核只认 `make ci`。

## 快速开始

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins
cp -r qing-plugins/packages/l0-safety-guard ~/.hermes/plugins/
cp qing-plugins/config.env.example ~/.hermes/.env.plugins   # 填自己的端点与 key
```

**注意**：脱敏版不能开箱跑通。插件需要你自己的模型端点；未配置时，涉及模型的检查会退化（部分插件会明确告警，部分直接跳过该维度）。

**先看这套门禁是不是真的（约 5 分钟）**：[quickstart/](quickstart/) 有 6 个最小用例（`STALE` / `BLOCK` / `PASS` / `UNKNOWN` + 「有批次号但没有任何证据」+「来源齐但校验没过」），一条命令跑完：

```bash
bash quickstart/check.sh      # 或 make adopt：拷进空目录跑一遍，再故意退化一次（退化必须红）
```

判绿要三份独立对齐：用例的 `expected` 字段、[quickstart/golden.tsv](quickstart/golden.tsv) 里的基线结论、`run.py` 打印的 `结论：X`。任何一份对不上、或某个用例根本没有 `expected`，都直接非 0——「挑不出错」不等于「对了」。另外还会跑一次负向对照：把某个用例的 `expected` 故意改错，`run.py` 必须拒绝；这一步红了说明 `run.py` 自己的期望比对已经被架空。

**平台前提（只写跑过的）**：已实测的是 Linux + bash + python3 + make + PyYAML（`make test` 里有 3 条用例要读 `plugin.yaml`，缺 PyYAML 就按用例级 SKIP 计，所以它算前提）；没有 make 的机器直接 `python3 tools/ci_entry.py`，那条路本身只依赖标准库，跑的是同一条 21 步链。尚未实测：macOS 一次没跑过；Windows 只到单点——`packages/l0-safety-guard/_platform_lock.py` 的 `msvcrt` 分支、`tests/golden/run_matrix.py` 的符号链接→junction→目录副本三级退化，是按 Windows 11 + py3.13 的实跑报告落的分支（见两个文件自己的注释），但整条 `make ci` / `ci_entry` **没有**在 Windows 上跑过，所以这里写「未实测」，不写「已支持」。

**本仓不作为 Python 包分发**：`pip install .` 只会装入元数据（`qing_plugins-*.dist-info`），不会产生任何可导入模块——`import qing_plugins` 不存在，`pyproject.toml` 仅用于声明元数据。安装方式只有一个：把 `packages/<pkg>/` 整个目录拷进 `~/.hermes/plugins/`（如上面的 `cp -r`）。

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
make ci            # 权威门禁：ci_checks 全部检查项 + 隐私扫描 + 基线两口径 + 退化夹具 + adopt 冒烟（条数看末行 `of N checks`）
python3 tools/ci_entry.py   # 同一条链的纯 Python 入口（没装 make 时用它；--json / --only / --list 见 docs/PORTABILITY.md §7）
make test          # 回归层四段：legacy 回归 + 9 包契约 + 包冒烟 + 隐私规则自检，任一非零即失败
```

`make test` 的真实行为：`Makefile` 的 `test` 目标转发 `tools/ci_test_segments.py`，**四段各自独立执行**
（第一段红不阻断其余段），末尾一行 `SUMMARY make-test segments=4 rc1_legacy=… rc4_privacy=…` 说明各段跑了什么，并按汇总 RC 退出。
测试形态是脚本 + fixture + 期望输出，不需要 mock 框架；涉及模型的用例在未配置环境变量时跳过。

测试基线的数字**不手写**：`make baseline`（`tools/gen_baseline.py`）在本机 HOME 与空白 HOME 两个口径下各跑一次
`tools/ci_entry.py --only test`，写入 [docs/TEST_BASELINE.md](docs/TEST_BASELINE.md)；`make ci` 用 `gen_baseline.py --check`
重算并逐列比对，不符就红（禁手改）。比对哪些列、缺列为何按漂移处理、耗时为何不参与比对 —— 见
[`docs/METRICS.md`](docs/METRICS.md) §0。

## 一条命令看全部证据：`make evidence`

只说「测过了」不算核实——缺的往往不是测试，而是一条**能从零复现的判定命令**。这条命令就是它
（`tools/evidence.py`，仅标准库；等价于 `python3 tools/evidence.py`）：

```bash
make evidence            # 每项 PASS/FAIL + 一行证据，末尾 SUMMARY evidence pass=N fail=M；有 FAIL 即非 0
python3 tools/evidence.py --json   # 末行是机器可读 JSON（items + summary）
```

它把 `MIN_ITEMS` 项判定跑完（项数以下方末行 `items=N/M` 的 M 为准，不在文档里手抄），并且**连门禁自身会不会变成纸门一起验**：

- 目标真跑：`make ci` / `make test` / `make golden` / `make conformance` 各自 RC=0，且输出里必须有对应 `SUMMARY` 行（跑空、跑半、改了输出格式都算红）。
- 退化输入（仓内临时副本里做，不动工作树）：golden **全 SKIP**、**清单清空**（空集合）、**清单少一个**（只跑一半），三种都必须非 0。
- 隐私：`tools/privacy_scan.py` 必须 0 命中**且扫描数 > 0**；另做空树退化——只剩扫描器自己时判定必须为红（避免「扫 0 个文件」被当成干净）。
- git 元数据：`git log --all` 的**作者与提交者身份必须在 `release-gate.policy.yaml` 的 `identity` 白名单内**（`allowed_emails` = `ohtok@users.noreply.github.com`、`qing@local`；`allowed_bot_idents` = `GitHub <noreply@github.com>`；`allowed_sha_exceptions` 当前为空；没有 noreply 通配）；当前历史有三种作者身份（见上方「身份口径」计数），**不是「只允许一个身份」**；提交信息不得含本机路径/主机名/人名；两项都带 A/B 对照（临时仓植入违规，检查器必须判红）。
- 基线：`--check` 与实测一致；再在临时仓里把 skip 改成 99、把 cases 分母改错，两次都必须非 0，未篡改的对照必须为 0。

跑完会清掉临时副本；工作树只可能因为 `make baseline` 动 `docs/TEST_BASELINE.md`。

- 刷新基线：`make baseline`（然后提交生成出来的 `docs/TEST_BASELINE.md`）
- 独立复现（不依赖本仓工作树）：
  ```bash
  D=$(mktemp -d) && git archive HEAD | tar -x -C "$D" && cd "$D" && make test   # 本机 HOME
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) make test     # 空白 HOME（须清 HERMES_*/DG_*，只换 HOME 是假空白）
  ```
- 空白 HOME 口径：`make baseline` 的空白行用 `mktemp -d` 当 `HOME` **并清掉 `HERMES_*`/`DG_*` 部署指针**（≈干净 runner）；
  `gen_baseline.py --check` **两行都强制**。本环境判不了的用例显式 SKIP 并计入 `SUMMARY cases`，不折算 PASS——
  宿主机归因判据脚本（`[内部] $HERMES_HOME/scripts/s2d_gate.py`，不在本仓）缺失时 N5/N5b 即走这条（KL-11 已定位并关闭）。
- 数字来源与刷新：`make baseline` 重新生成 `docs/TEST_BASELINE.md`（数字由命令写，禁手改）。

公开边界（隔离口径的真实前提——不是缺陷，也不是「已全绿」的例外清单）：

- 夹具会在 `$HOME/.hermes/cache/scratch/` 下建临时树 ⇒ `$HOME` **必须可写**。实测：把 `HOME` 指到只读目录
  （`chmod 555`），`make test` RC=1。
- `legacy_xcopy_backup_20261122.py` 用绝对路径拼 shell 命令，**路径含空格**会被词法切开。实测
  `HOME="…/sp ace_xxx"` 时该脚本 rc=1、多数用例失败（通过数看 `FAIL-DETAIL` 与 `SUMMARY cases`，不在文档里手抄）；`mktemp -d` 不产空格，故常规隔离口径全部通过。
- **KL-11（已定位并关闭）**：`legacy_xcopy_backup_20261122.py` 的 `N5 同目录 .bak.s2d-<ts>→放行` 与
  `N5b 同目录 .bak(mtime)→放行` 的「放行」依赖宿主机 `[内部] $HERMES_HOME/scripts/s2d_gate.py` 的归因判据（不在本仓）；
  该脚本不在时门禁 fail-closed，外部环境只能 block。现在这两条**显式 SKIP**（`SKIP-DETAIL` + `SUMMARY cases skip=N`，
  判定语义见 [`docs/METRICS.md`](docs/METRICS.md) §2），
  判据本身不变（没有把 block 改成 pass）。细节见 `KNOWN_LIMITS.md` KL-11。
- 外挂盘夹具根：原来写死 `/dev/shm`，容器/精简环境没有该 tmpfs 时 `makedirs` 抛异常（早期外部复核报的
  `xcopy rc=1 0.2s` 是这一形态，而旧 runner 只留末行、把 `CLEANUP …` 当成了失败原因）。现为
  `DG_EXT_ROOT` → `/dev/shm` → `TMPDIR` 逐级回退，同设备时打 `NOTE` 继续跑；`tools/run_tests.py`
  失败时印 `FAIL-DETAIL / FATAL / Traceback` 首行而不是末行。
- **复现不一致的处理**：以最差口径对外声明；你那侧跑出 `fail=1` 时，把 `FAIL-DETAIL` 首行连同
  `echo $HOME; echo $TMPDIR; env | grep -E 'HERMES|DG_'` 一起贴出来即可定位。

sha 与历史口径：基线文件里的 sha / 工作树状态**由命令写入**，README 与其它文档一律不手抄 sha 或数字；
两次假基线（一次写的是分支提交的 sha、一次写「两口径均 RC=0」）根因都是手写数字，现由 `make baseline` 生成、
`make ci` 里的 `gen_baseline.py --check` 复算比对，改数字必须重新生成（原则见 [`docs/METRICS.md`](docs/METRICS.md) §0）。

## 隐私扫描

公开仓的文本残留门是 `tools/privacy_scan.py`（`make scan`）：命中即 RC=1。`make ci` 的
`repo_clean` 与 `scanner_alive` 两项对它做二次校验——输出必须带 `SCANNED` 行、扫过的文件数必须 > 0，
否则「0 命中」按假绿处理（扫 0 个文件时 `TOTAL 0` 毫无意义）。

扫描面与各自由谁兜住（避免「扫描器结构性看不见残留」这一类误读）：

| 面 | 由谁负责 | 具体覆盖 / 边界 |
|:--|:--|:--|
| 工作树文本 | `tools/privacy_scan.py` | **迭代16 起扫全部 `git ls-files` tracked 文件（不再按扩展名白名单；`setup.cfg` 等 8 类原白名单外的文件已纳入）**；不可解码/二进制显式 `SKIPPED` 并计数（与 `SCANNED` 对账到 `tracked=N`）。逐行正则：VENDOR（供应商与模型名）、SECRET（密钥形态）、PATH（绝对家目录、内网地址；`~/kaah` 段不算用户名）、PERSON（人名，见下）。`/home/user`、`example.com` 等占位符在 `ALLOW` 里放行 |
| `.pyc` 字节码 | `tools/privacy_scan.py` + `.gitignore` + CI | 扫描器**不按文本解码字节码**，改为「**git 跟踪文件**里出现 `.py[cod]` 即命中」；字节码本来就不该进仓——`.gitignore` 忽略 `__pycache__/` 与 `*.py[cod]`，CI full job 设 `PYTHONDONTWRITEBYTECODE=1`，`ci_checks` 的语法检查用 `cfile` 写临时目录。本地 `make syntax`（`compileall packages`）确实会在树里生成 `__pycache__`：未跟踪、扫描时跳过、不入库，故不构成残留 |
| git 元数据 | `tools/privacy_scan.py`（只读清单）+ CI secrets job | 扫描器只跑 `git ls-files` 取跟踪清单（`SCANNED` 行末的 `tracked=N` 即此；`n.a.` = 拿不到可信清单——不在 git 仓（如 `git archive` 解包），或本目录只是别的仓的子目录而 `git ls-files` 返回空集合；此时字节码维度改为扫工作树，不拿 0 条冒充「查过了」），**不扫历史与提交对象**；历史由 CI 的 gitleaks 作业（`fetch-depth: 0`）负责，而它只覆盖密钥形态——**人名、路径不在历史覆盖范围内**，见「限制与已知缺口」 |

`repo_hygiene` 另管备份物入库（`.v1/.bak/.orig/~` 后缀）与符号链接出仓，与文本扫描互补。

### 人名规则：默认不查，但会把「没查」说出来

`privacy_scan.py` 的 PERSON 维度不做机械扫描（人名规则表不放进公开仓；扫描器以 `person_rule=off` 明示「这一维没扫」）。
当前工作树里内部别名/真名为 0 命中由 `tools/check_name_hygiene.py` 独立核对（扫描 `git ls-files` 全部 tracked 文件，别名表为 policy 中的 HMAC 别名（密钥仅 CI secret/本地 env））；历史披露见 `KNOWN_LIMITS.md`（历史 commit 信息）。关键是它不装作查过：

```bash
$ python3 tools/privacy_scan.py
SCANNED <N> person_rule=off tracked=<M>
TOTAL 0
```

`person_rule=off` 的含义就是「这一维没扫」，不是「扫过且干净」。需要时从环境变量注入正则（不进仓）：

```bash
$ PRIVACY_PERSON_RX='<姓名1>|<姓名2>' python3 tools/privacy_scan.py
PERSON	tests/fixtures/privacy/person_positive.txt:3	<命中片段>
SCANNED <N> person_rule=on tracked=<M>
TOTAL 1
```

阳性证明留在树里，不靠口头承诺：

- `tests/fixtures/privacy/person_positive.txt` 是阳性夹具（占位姓名）：不注入规则 → 0 命中且 `person_rule=off`，但 `human_names` 维度未核 ⇒ `VERDICT unverified`、**RC=2**（不是 RC=0）；
  注入该占位姓名 → RC=1，命中行指向该文件。删掉它等于删掉这条证明。
- `python3 tools/privacy_scan.py --selftest` 在临时目录重建同一组对照：不注入 → 0 命中（判 unverified）；注入 → 命中 PERSON；
  非法正则 → 被识别。三行全 `PASS` 才返回 0。

退出码：`0` 干净（各维度均已核）｜`1` 有命中｜`2` 未核（`human_names=off` 等未核维度）或 `PRIVACY_PERSON_RX` 不是合法正则——fail closed 且出声，
不做「静默关掉人名检查、看起来一片干净」的降级。

## 从旧仓库迁移

这些插件（包数以 `ls -d packages/*/ | wc -l` 为准）原先各自一个仓库，现已合并到本仓库 `packages/` 下。原仓已设为**私有**（其中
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
- 隐私扫描的人名维度默认关闭（`SCANNED` 行里 `person_rule=off`），要靠 `PRIVACY_PERSON_RX` 注入才查；
  **git 历史里的人和路径没人扫**——gitleaks 只覆盖密钥形态。要查历史请单独跑一次注入版扫描配人工复核。
- **环境变量 `HERMES_S2D_EXEMPT_EXTRA` 是用户可配置的扩权开关**（`:` 分隔前缀列表）：它把路径追加进 s2d
  豁免前缀表，即这些路径不经 §2D 备份/回滚流程即可写。命中否决区（`~/<home>`、`~/.hermes/{memories,state}`、
  `/mnt/nas/`、restic 仓名）或否决区父目录的条目整条丢弃；默认不设置 = 不扩权。详见 KNOWN_LIMITS。
- 可信运行时根（临时目录放行）以 **passwd 锚定的账号 `~/.hermes`** 为基准，不读 `$HOME`/`$HERMES_HOME`；
  `$HERMES_HOME` 只在校验通过（落在账号 `~/.hermes` 树内且不是别的 git 仓）时作 env_derived 根，
  「根在仓树里 / 含仓树」一律拒绝。显式根只能走 `register_trusted_root()`（写日志），不经 env。
- `ENTRY_CAP` 只许下降的对照来自**外锚**：`release-gate.policy.yaml` 的 `anchor.provider = event|api|tag|ledger`
  （迭代10 起不再接受 `--base <rev>` / 本地 origin/* / merge 首父回退）；读不到锚、或被审方自选锚 →
  `UNVERIFIED(rc=2)`，不给绿。基线/棘轮上限只从 anchor commit 上的文件读（`git show <anchor>:path`）。

- **YAML-only（B9 后部分修）**：`env_policy` / `attack_surface_check` 已走统一 policy 入口（`checkpolicy.resolve`，缺 JSON 回退 `release-gate.policy.yaml`），纯 YAML-only 无 JSON 端到端 rc0、坏/缺 YAML fail-closed rc2；**其它 YAML-only/profile 消费方未逐一验证（残余）**。
- **`ci_entry --profile DIR`（C5）**：runner 清 ambient `GATE_POLICY_OVERRIDE`，`--profile` 端到端生效（t13b3 27/27）；缺失/非法 profile rc2；`generalization`/`attack_battery` 为非 policy runner，不适用。
- **第三方 selftest 矩阵（迭代19）**：`make third-party-matrix` 默认（TIMEOUT 取自 `tools/gate/timeouts.py` 单源=300s）→ `total=54 pass=16 fail=0 unverified=38`（5 name-key + 33 fixture-missing）RC0；33 个 fixture-missing 依赖接入方仓库级夹具（合成第三方仓不带 qing 夹具），结构化 unverified，不装 pass/fail。
- **base 快照权威（迭代19）**：快照/审批链 W `74b565e`（`R19-snapshot`，target `d00ad712…`）→ W2 `aba932f`（`d00ad712…`）→ W3 `faca663`（`R19-snapshot-fix1` bound `cddc43d`）→ A10 `9c1fb23` → W4 `a644b3f`（`R19-snapshot-fix2`，payload target `74480b14`）→ A11 `7a59ea9` → A11-fix `3b9df97`（snapshot file sha `95bb0985…`）→ F3 `3629771`（release-facts sync）→ A12 `fd01989`；当前 snapshot digest `74480b14…`（file sha `95bb0985…`）；v1→v2 升级/兼容分支也必须 base ledger 精确 `target_digest` 绑定（不得 schema 升级豁免）；base 锚必须 40-hex、非 HEAD、且为 HEAD 的严格祖先（`GATE_ANCHOR_SHA=HEAD` 必拒）。
- **runner / fail-closed（迭代19）**：进程级 `os._exit(0)`/零输出 fail-closed——registry discovery 隔离子进程 + manifest_check 要求 `MANIFEST-CHECK OK` 完成标记；CI 可信路径（`GATE_CI_TRUSTED=1`/`--ci-trusted`）：`tools/ci_contract.py` 的 `_no_base_allowed()` 恒 False（本地豁免禁用），`_run_env()` 仅对 `ci_contract` 自身子进程（`_run_kind`）剔除 `GATE_ALLOW_NO_BASE_SNAPSHOT` 单个变量——不是全量 env 白名单重写；profile-unconsumed 守卫从 consumer 声明派生（gate_selftests 移出），不再恒真；**P2-2 口径：rc=0 但缺 marker 记 `unverified`（非 `pass`）**。
- **隐私扫描面（迭代19）**：扫全部 tracked；二进制/`skipped>0` 不得被 human-only UNVERIFIED 接收（`--terms`/`PRIVACY_PERSON_RX` 开启时 `skipped>0` → rc2 unverified；`ci_contract` pass 路径要求 skipped=0；空 tracked 不回退扫 untracked）；`TOTAL 0 / SCANNED 519 / tracked=519 / skipped=0`、`verdict unverified`（`human_names=off`，RC=2）；portability `@local` 精确 token；`scanned=383 literals=12 hits=0`。
- **`attack_surface --root`（迭代19）**：policy/HEAD/表/git show 全部用被审根（双根回归）；attack_surface RC0（rows=25 tested=25 envs=44；需受保护锚，无锚/自锚 → UNVERIFIED rc2）；trustroot `scan_roots` 参数化（RC0）。
- **全量 runner 54 套**不含 `tests/ci/test_t12_5_ci_boundary.py`（t12_5 的 **124** 例由 `ci_entry` 的 ci_boundary 独立步跑，P2-3）。
- **runner TMPDIR（迭代18 实测）**：clean-env 两轮（A5 上，无 key）：scratch 默认 TMPDIR `total=54 pass=49 fail=0 unverified=5 timeout=0` elapsed 563.2s / `TMPDIR=/tmp` 563.1s（`unverified_name_key=5`、`unverified_fixture_missing=0`）；A6/A7/A9 CI full runner 同为 54/49/0/5。
- **required 判定器是候选代码（eval8 F-03，P2-3 发布面披露）**：`tools/ci_contract.py` 本身属候选代码——required 判定器与被审对象同源，无法自证；平台残余 F01/F04（及 F06/F10）不可消除，enforce 未启用（shadow-only），列 backlog。
- **gitleaks 白名单（迭代18 已窄化）**：`.gitleaks.toml` 不再用整文件 path allowlist，改为两条精确 regex（`t12-5-synthetic-fixture-key`、`NEVER_PRESENT_ALIAS_16S3`）；gitleaks 8.30.1 全历史 no leaks；负控制会报 finding。
- **单一机读 release-facts（迭代19）**：`tools/release_facts.py` + `release-facts.json` + `make release-facts-check`；`release-facts 1`：tracked 519 / selftest 53 / runner 54 / snapshot `74480b14` / manifest 33 / quality debt 0；`python3 tools/release_facts.py --check` → `RELEASE-FACTS OK` RC0。
- **TEST_BASELINE / CI artifact（迭代18）**：`docs/TEST_BASELINE.md` 已复跑刷新（`make baseline` RC0，`SUMMARY pass=1 fail=0 unverified=0 skip=20 of 21 checks`；`gen_baseline --check` RC0）；CI artifact 字节已回读（D2 run 仅 `gitleaks-results.sarif` 45825B / SHA256 `f1cc1fc5…`，无 gate artifact）。
- **其他残余**：历史含 `/home/<user>/<workspace>/...` 与 `/tmp/r15b11b/acme_tp`（不 rewrite）；PR 上游状态。
- **KB 路由文章**：KB `knowledge-base@7643c33` 的 intent-routing 文章提交锚属 KB 侧历史记录；KB 新 master 变化不在 qing docs 复述。

## 许可

MIT，见 `LICENSE`（`Copyright (c) 2026 ohtokaah-sys`）。选型过程留档在 `LICENSE-CHOICE.md`（**不是待办**：许可证已定为 MIT）。

每个包另有合成冒烟测试：`packages/<包名>/tests/test_smoke.py`（stdlib-only、无网络、不读生产状态），
由 `make pkgtest` 统一执行。
