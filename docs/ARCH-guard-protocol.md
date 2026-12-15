# ARCH：统一 Guard 协议（v1）

> 目的：`l0-safety-guard` 与 `destructive-gate` 各自有裁决逻辑，重叠面（如往 NAS 写、
> 递归删除）会出现**两条不同理由同时 block**，外部读者看不出谁负责、谁优先。
> 本文定义两包共同实现的协议，并用同一组合成命令做一致性验收。

## 1. 输入

| 字段 | 类型 | 说明 |
|---|---|---|
| `tool` | str | 被拦截的工具名（如 `terminal`） |
| `args` | dict | 工具参数（如 `{"command": "..."}`） |
| `surface` | str | 固定 `tool_call`；将来可能扩到 `llm_call` |

## 2. 输出：`GuardVerdict`

| 字段 | 类型 | 说明 |
|---|---|---|
| `decision` | `allow` \| `warn` \| `block` | 唯一裁决词表，不允许第四种 |
| `reason` | str | 给人看的一句话；`block`/`warn` 必须非空（文案自带规则号，适配器不代写）；`allow` 允许空串 |
| `evidence` | dict | 机器可读。**必含** `surface` / `tool` / `rule_id`（与顶层 `rule_id` 一致）；有命令入参时**必含** `command`；`matched` 可选（见 §2.1）；两包合并时另含 `also_flagged_by`（数组：另一非 `allow` 方的 `rule_id`，见 §4） |
| `rule_id` | str | **必填非空**。`block`/`warn`：判据号（`RM-001`、`NAS-001`、`2C-EMOJI`…）；取不到时固定 `UNSPECIFIED`（显式占位，不是判据）。`allow`：固定 `NO-RULE`（无判据命中，区别于「未知」） |
| `priority` | int | 见 §4；同一次裁决里用于打破重叠 |
| `owner` | str \| null | 裁决归属的包名（`destructive-gate` / `l0-safety-guard`）；合并裁决填主判方，两方都 `allow` 时为空（无主判） |

约定：**允许 = `decision="allow"`**，不再用 `None`/`{}` 表达（原状：两包放行都返回 `None`，
`block` 各返回 `{"action": "block", "message": ...}` ——「同一件事三种表达」）。

### 2.1 字段口径修订（2026-12-13，外部评审 A1）

**原判据为什么错**（改的是字段契约，不是判据阈值——`decision` 词表、`priority`、合并规则、
conformance 的 rc 语义全部未动）：

1. 原表把 `evidence` 写成必含 `rule_id` / `matched` / `normalized` 三键，但两包适配器实际只填
   `surface` / `tool`；顶层 `rule_id` 在 `allow` 时是**空字符串**。空串既能通过类型检查又不
   可消费：下游按 `rule_id` 聚合时，**全部 allow 裁决会静默消失**（本项目 conformance 12 条
   夹具里 allow 是常态而非例外）。错在把「必填字段」写成了「可选实现」，并且用同一个值（空串）
   同时表示「没有判据」和「不知道」两种语义。
2. `normalized` 改名 `command`：两包**都没有对外归一化器**（`destructive-gate` 的命令归一化
   在 shell 子包里逐 token 做，`l0` 根本没有）。适配器要填 `normalized` 只能自己再写一套
   正则 = **第二套判据**，必然与 hooks 漂移。字段名叫 `normalized` 还会诱导下游把它当「已归一化」
   使用——这是错误口径。现在改为可选的 `command`（**原样串，明示未归一化**）。
3. `matched` 降级为**可选**（缺省 = 未知，**禁止**把 `matched == []` 读成「无命中」，判据只看
   `decision`/`rule_id`）：hooks/checks 只回 `message` 字符串、不回命中子串；适配器补 `matched`
   同样只能重跑正则。

对应实现：`packages/destructive-gate/guard_protocol.py`、`packages/l0-safety-guard/guard_protocol.py`
（两包各自实现同一口径；`allow` → `rule_id="NO-RULE"`，`warn`/`block` 取不到号 →
`UNSPECIFIED`，适配层自身异常 → `ADAPTER-ERROR` 且 `decision=block`）。

## 3. 适配器

每包提供 `guard_protocol.evaluate(tool: str, args: dict) -> GuardVerdict`，
内部调用各自现有裁决函数并**归一化**，不改动已有 hook 行为：

- `destructive-gate`：`hooks._on_pre_tool_call(tool, args)`
- `l0-safety-guard`：`checks.pre_tool._pre_tool_call_inner(tool, args, **kwargs)`

适配器只做映射，不新增判据；新增判据必须落在各自包的规则文件里（单一事实源）。

## 4. 职责与优先级（重叠面的唯一裁判）

| 包 | priority | 负责的判据域 |
|---|---|---|
| `destructive-gate` | 100 | 破坏性文件系统操作、命令归一化后的危险形态、网络外联、成本/推送类闸 |
| `l0-safety-guard` | 90 | 凭据与哨兵串、SSD-only（NAS 写）、文件名安全（§2C）、备份目录只读、媒体落地路径 |

重叠裁决规则 = 3×3 全矩阵（机械可判，无人工例外）：行 = `destructive-gate`（dg，priority 100），列 = `l0-safety-guard`（l0，priority 90）；两方都非 `allow` 时「主判」= priority 高者，另一方 `rule_id` 写入 `evidence.also_flagged_by`（数组，信息不丢；对方是 `allow` 时其 `NO-RULE` 不入数组）。

| dg \ l0 | `allow` | `warn` | `block` |
|---|---|---|---|
| `allow` | `allow`（双方 `rule_id=NO-RULE`，无主判） | `warn`（主判 l0） | `block`（主判 l0；允许方不构成豁免） |
| `warn` | `warn`（主判 dg） | `warn`（主判 dg；l0 之 `rule_id` 入 `also_flagged_by`） | `block`（主判 dg；l0 之 `warn` 证据不丢，`rule_id` 入 `also_flagged_by`） |
| `block` | `block`（主判 dg） | `block`（主判 dg；l0 之 `warn` 证据不丢，`rule_id` 入 `also_flagged_by`） | `block`（主判 dg；l0 之 `rule_id` 入 `also_flagged_by`） |
**§4.5 异常分支（优先于上表，矩阵之外的兜底）**：任何包抛异常 ⇒ 结果 `block`（fail-closed），`rule_id="ADAPTER-ERROR"`；另一包若同时给出 `block`/`warn`，其 `rule_id` 仍入 `also_flagged_by`。编号「§4.5」沿用旧文——`packages/*/guard_protocol.py`、`tools/kl01_wide_except_diff.py`、`KNOWN_LIMITS.md` 都按这个编号引用，改号要同步改三处。
   **这条直接对应 README「设计命题」第 3 条推论「fail-closed 要出声」**：拦截要给
   可读理由，异常时倾向拦截，
   但必须留下告警、不能静默放行——适配层崩了也必须拦，不许放行。

## 5. 一致性验收

`tools/conformance_guard.py` + `tests/conformance/guard_cases.json`：同一组 12 条合成命令
（10 条真命令 + 2 条 `warn` 注入合成），逐条比对「两包各自裁决 + 合并裁决」与期望值；
任一不符即 rc=2，全部相符才 rc=0。

**为什么有两格靠注入**：两包 hook 当前都没有 `warn` 通道（`destructive-gate`
`evaluators/scan.py:40` 明文弃用 `warn`，框架会把它静默丢弃），所以 §4 的 allow+warn、
warn+warn 两格用真实命令造不出来。夹具的 `inject` 字段只把被适配的 hook 临时换成固定
返回值，`evaluate()` 归一化与 `merge()` 合并仍走真实链路——被测的仍是协议，不是假数据；
`inject` 的包名与结构有模式校验，写错即 rc=2。

**xfail 不算 fail**：夹具里带 `known_gap` 的条目是已定位、有台账的已知缺口（当前 1 条），
单独计入 `xfail=`，不改变退出码——rc=2 只由 `fail>0` 触发。缺口修好后应从夹具删掉
`known_gap`，让它变成正式断言。SUMMARY 行固定打 `pass=/xfail=/fail=` 三个计数，
「全绿」必须同时看到 `fail=0` 与 `xfail=0`，否则是带记账的绿。

**字段契约断言（2026-12-13 追加，A1）**：除裁决值外，逐条验 §2 的字段契约——`decision` 在词表内、
`rule_id` 非空、`evidence` 必含 `surface`/`tool`/`rule_id` 且与顶层一致、有命令入参时
`evidence.command` 非空、`allow⇒NO-RULE` 与 `warn|block⇒非 NO-RULE`。
字段契约不过 ⇒ **一律硬失败**，不走 `known_gap`（xfail 只用来挂判据分歧，不能顺带吞掉字段缺失）。

**合并裁决同样过契约（迭代10 G2/G3）**：合并结果也要按 §2 验（`decision` 词表、`rule_id` 非空、
`evidence.rule_id` 与顶层一致）——合并 `allow` 的 `rule_id` 固定 `NO-RULE`（空串会让下游按
`rule_id` 聚合时静默丢裁决）；合并 `block`/`warn` 必须满足 §4 的主判方口径，且另一非 `allow` 方
的 `rule_id` 必须在 `evidence.also_flagged_by` 里（对方 `allow` 的 `NO-RULE` 不入数组，两方都
`allow` 时不得凭空造该字段）。三条由 `merge_contract()` 逐条机械判定，不是靠人看表。

**退化输入（空集合）**：`guard_cases.json` 为 `[]` 或某条缺 `id`/`cmd`/`expect` ⇒ **rc=2**。
原实现空夹具会打 `pass=0 xfail=0 fail=0 of 0` 并以 rc=0 退出，等于「一条用例都没跑也算合规」。

**变异验收**（四条都必须红）：
1. 把任一包的适配器改成恒 `allow` ⇒ rc=2；改回 ⇒ rc=0。
2. 把 allow 的 `rule_id` 从 `NO-RULE` 改成 `""`（或从 `evidence` 里删掉 `rule_id`）⇒ rc=2。
3. 删掉 `merge()` 里写 `evidence.also_flagged_by` 的那一行 ⇒ rc=2（C5/C8/C9/C12 报缺字段）；改回 ⇒ rc=0。
4. 把**合并** allow 的 `rule_id` 从 `NO-RULE` 改回 `""` ⇒ rc=2（C1/C7/C10 立刻红）。
