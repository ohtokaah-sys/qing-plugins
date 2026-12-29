# claim-verify-gate

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**状态：已退役（2026-10-08）——本包现在是拒止桩，不是门禁。**
**hook**: `transform_llm_output`（仍注册，但**转换恒返回 `None`**，不修改任何回复）

## 实测行为（2026-12-13 只读核实）

- `scripts/claim_verify_gate.py:20-21`：脚本只把退役说明打到 stderr，然后 `sys.exit(78)`（EX_CONFIG）；**不做任何扫描**。
- `__init__.py:27-30` 的 `_scan()` 只认 `returncode == 1`；桩返回 78 ⇒ 一律 `return None`。
- `__init__.py:42-44`：`_scan()` 为 `None` ⇒ `_transform_llm_output` 直接 `return None` ⇒ 回复原样放行。
- `__init__.py:46-55`：拼 `[⚠️ 机械门禁]` 警告的分支仍在源码里，但上面第 44 行先返回了，**永远执行不到**。
- `__init__.py:58-60`：`register()` 仍把 `_transform_llm_output` 挂到 `transform_llm_output` 钩子上——钩子在跑，只是恒不改回复。
- `tools/golden/claim-verify-gate/baseline.json`：判定快照**全为 `null`**（用例数以 `run_matrix.py` 末行 `OK N cases` 为准，不手抄）——黄金矩阵锁定的就是「恒 None」。

结论：早期版本文档写「无对应 grep/ls 验证块时注入 [⚠️ 未验证地面] 警告」——与实现不符，注入分支永远走不到。
本文件按实现改写。`__init__.py:1-5` 的顶部 docstring 仍是旧表述（「注入 [⚠️ 未验证地面] 警告」），属包内代码，
本线不动代码，交 A 线同步；在此之前**以 `__init__.py:27-44` 的实际分支为准**。

## 为什么退役

① 全仓零引用（config/hooks/插件/cron 里没有调用者）；② 判据是「正文里有没有 grep/ls 形态」的**文本自证**，与「真验证过没有」无关——
「我说我验证过」与「我真验证过」在它眼里同形，这正是它当年没拦住事故的原因。

职能已由两条在跑的链路覆盖：

- 文件/代码状态域 → 仓外钩子 claims_verify_write.py（写时）+ `rule12a-verify-gate`（pre_verify）
- 对话域（数字/时间/动作声称）→ `output-orchestrator` 的 `p10_claims` + 仓外脚本 action_claim_reconcile.py

## 配置

- `CLAIM_GATE_SCRIPT`：可替换为自定义检查器（⚠️ 换进来之前先读上面「为什么退役」——根因是证据取自文本而非事实源）
- 白名单：用户明确说「别查了」时放行

## 测试与它的局限

```bash
python3 packages/claim-verify-gate/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准；只断言「不炸」）
python3 tests/golden/run_matrix.py claim-verify-gate     # 黄金矩阵（例数以末行 OK N cases 为准）
```

冒烟两例分别断言空文本 / 短文本 `_scan()` 不抛异常且返回 `list|None`——在桩状态下恒 PASS，**不能证明判据正确**；
黄金矩阵锁的是 `null` 快照（例数以末行为准），改回「注入警告」会立刻红，这是它的唯一作用：防止有人悄悄复活旧判据。

## 迁移

原先独立仓库 `hermes-plugin-claim-verify-gate`，现已并入 `qing-plugins/packages/claim-verify-gate`。旧仓仅作归档。
