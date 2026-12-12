# KNOWN_LIMITS

> 显式债务清单：每条写「现状 / 风险 / 为什么暂不拆 / 将来怎么拆」。
> 原则：**能被机械证明的才准写**；这里列的都不是「已知风险，已记录」式免责，而是有编号、有复跑方式的债。
> 最近更新：2026-12-13

## KL-01 `wide_except` 与 Q2 纪律的口径冲突（工具层）

- **现状**：`quality_selfcheck` 把任何 `except Exception:` 记违规（要求 0）；而 `make ci` 的 `except_reason` 检查允许「带 `# reason:` 的宽 except」。同一批代码在两把尺子下结论相反，本仓当前 `wide_except=3>0`（均在 `evaluators/cost.py`）。
- **风险**：外部评审若只看 `quality_selfcheck`，会把「逐处写了原因」的 3 处读成裸吞异常。
- **暂不拆的理由**：这 3 处是 I/O 与解析兜底（读账本、授权判定外层），改窄后会漏掉 `OSError` 之外的真实异常类型，反而降低鲁棒性；而 `# reason:` 已逐处写明失败语义。
- **将来怎么拆**：给 `quality_selfcheck` 增加 `--except-policy=reasoned` 开关（读 `# reason:`），或在两个工具间统一口径后一次性对齐。

## KL-02 `cost_verify.py` 规则自身异常时本次放行（fail-open）

- **现状**：`_cost_gate_check_inner` 的 COST-001 规则若自身抛异常，走 `logger.warning` + 本次放行，避免计价故障误伤用户。
- **风险**：计价模块坏掉时，成本闸静默失效（有日志但无拦截）。
- **暂不拆**：改成 fail-closed 会让计价抖动直接阻断生产任务，误伤面大于收益；且已有日志可被巡检发现。
- **将来怎么拆**：接入「degraded 状态」上报（与 KL-03 同一套），连续 N 次降级升级为硬阻断。

## KL-03 3 处吞异常仅记 `# reason:`，未升级为「显式降级 + 告警」

- **现状**：`intent-drift-guard` 的 `chmod 600` 失败、`l0-safety-guard/media/gate.py` 的 `flock` 解锁失败、`cost_verify` 的成本上限告警发送失败——三处都有 `# reason:` 说明，但没有真正发出告警。
- **风险**：权限降级/锁异常/告警失败都是「静默退化」（silent-degradation-audit 的典型）。
- **暂不拆**：三包的告警通道不统一，贸然 `print` 等于「告警到 nowhere」，比不告警更糟。
- **将来怎么拆**：先统一 `degraded()` 通道（写 状态目录下的 degraded.jsonl（计划中，尚未创建） + 在 `make ci` 里可见），再逐处接入。

## KL-04 `legacy_xcopy_backup.main` 223 行 / CCN 23

- **现状**：`legacy/` 下的回归脚本 `main` 单体 223 行，CCN 23。
- **风险**：夹具难改、难定位；但它不在生产判据路径上。
- **暂不拆**：legacy 夹具的价值是「冻结历史行为」，大改会让回归基线失去可比性；且不影响运行时。
- **将来怎么拆**：只把「造夹具 / 断言 / 汇报」三段拆开，不动断言内容（可先在新分支跑一轮确认 9/9 不变）。

## KL-05 `tools/refactor_admission.py::check` 96 行 / CCN 38

- **现状**：准入检查的规则串联在一个函数里。
- **风险**：新增一条规则就要动这个函数，容易误伤已有规则。
- **暂不拆**：它只被 `make ci` 调用，改动收益低于风险（本轮已把更危险的成本闸拆完）。
- **将来怎么拆**：按 A1–A8 检查项拆成 `_check_aN()` 列表驱动，规则表外置到 yaml。

## KL-06 `claim-verify-gate` golden 0/3 非空

- **现状**：入口 `_scan` 需要外部 `GATE_SCRIPT`，本机路径下扫不到 ⇒ 基线冻结的是「扫描不可用→None」的降级路径。
- **风险**：该包 golden 只证明「不崩」，不证明判据。
- **暂不拆**：造一个假 GATE_SCRIPT 需要先定义其输出契约，属新工作量。
- **将来怎么拆**：写 仓内 tests/fixtures/ 下的假 GATE_SCRIPT（计划中），把 golden 打到 `_scan` 的真实解析分支上。

## KL-07 无第三方包环境下 legacy 3 条红

- **现状**：`legacy_gw002_doc_mentions`（直接用 yaml）、`legacy_v8_log_sanitize` / `legacy_nas_gate`（读本机 Hermes 插件安装目录，即 `<HERMES_HOME>/plugins`，非仓内路径）。
- **风险**：干净机器上 `make test` 会有 3 红，看起来像仓库坏了。
- **暂不拆**：这 3 条本质是「生产环境观测」夹具，不是产品判据。
- **将来怎么拆**：改成读 `HERMES_PLUGINS_DIR` 环境变量（默认跳过并打印 SKIP），用 rc=77 走 skip 计数。

## KL-08 `fixture_transcribe_retry` 反例 2 仍红

- **现状**：`merge` 写入把 `decision='no_text'` 行覆盖（`raw='SHOULD-NOT-LAND'`），RC=1；私有工具 transcribe 的 L889-917 那条 UPDATE 带 `AND decision='error'`，说明该写入走的是另一条路径。
- **风险**：重试可能覆盖已成功识别的记录，丢正文。
- **暂不拆**：属 `~/hermes-local/yangyang/journey/tools` 的私有工具，不在本仓；且需先读清 merge 全链。
- **将来怎么拆**：定位真正写入点（疑似 `INSERT OR REPLACE`），改成「仅覆盖 decision='error' 的行」，夹具转绿。

## KL-09 mode-gate R2 簇 9 条未定位

- **现状**：`~/.hermes/scripts/fixtures/mode_gate/` 只有 外部夹具 verify_auth_words（位于本机脚本目录，不在本仓）（20/20 pass、rc=0），R2 簇不在该目录。
- **风险**：9 条红/绿状态不明。
- **暂不拆**：缺夹具路径，无法判定环境还是回归。
- **将来怎么拆**：由小D 提供夹具名/复跑命令后逐条判定。

## KL-10 私有工具 `transcribe` 与本仓的边界

- **现状**：本仓只发「能公开的部分」，`~/hermes-local/yangyang/journey/tools` 属私有部署。
- **风险**：评审会把私有工具的缺陷算到公开仓头上，或反过来以为公开仓包含它。
- **处置**：README「公开边界」四段式待补（Q7-2），其中明确写「本仓不含私有部署工具」。
