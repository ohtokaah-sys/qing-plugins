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
| `reason` | str | 给人看的一句话，必须含规则号（如 `RM-001`） |
| `evidence` | dict | 机器可读：`rule_id` / `matched`（命中的子串） / `normalized`（归一化后的命令） |
| `rule_id` | str | 判据来源，如 `RM-001`、`NAS-001`、`2C-EMOJI` |
| `priority` | int | 见 §4；同一次裁决里用于打破重叠 |

约定：**允许 = `decision="allow"`**，不再用 `None`/`{}` 表达（现状是两包各用一套，
`l0` 放行返回 `None`，`destructive-gate` 放行返回 `None`，`block` 返回
`{"action": "block", "message": ...}` —— 这正是「同一件事三种表达」）。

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

重叠裁决规则（机械可判，无人工例外）：

1. 两包都 `block` ⇒ 结果 `block`，`reason`/`rule_id` 取 **priority 高者**，
   `evidence.also_flagged_by` 记录另一包的 `rule_id`（信息不丢）。
2. 一 `block` 一 `allow` ⇒ 结果 `block`（严格优先；允许方不构成豁免）。
3. 一 `block` 一 `warn` ⇒ 结果 `block`。
4. 两包都 `allow` ⇒ `allow`。
5. 任何包抛异常 ⇒ 结果 `block`（fail-closed），`rule_id="ADAPTER-ERROR"`。
   **这条直接对应 README「设计命题」第 3 条推论「fail-closed 要出声」**：拦截要给可读理由，异常时倾向拦截，
   但必须留下告警、不能静默放行——适配层崩了也必须拦，不许放行。

## 5. 一致性验收

`tools/conformance_guard.py` + `tests/conformance/guard_cases.json`：同一组 10 条合成命令，
逐条比对「两包各自裁决 + 合并裁决」与期望值；任一不符即 rc=2，全部相符才 rc=0。

**xfail 不算 fail**：夹具里带 `known_gap` 的条目是已定位、有台账的已知缺口（当前 1 条），
单独计入 `xfail=`，不改变退出码——rc=2 只由 `fail>0` 触发。缺口修好后应从夹具删掉
`known_gap`，让它变成正式断言。SUMMARY 行固定打 `pass=/xfail=/fail=` 三个计数，
「全绿」必须同时看到 `fail=0` 与 `xfail=0`，否则是带记账的绿。

变异验收：把任一包的适配器改成恒 `allow`，一致性检查必须变红（rc=2）；改回必须变绿（rc=0）。
