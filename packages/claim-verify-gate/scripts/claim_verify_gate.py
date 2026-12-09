#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""claim_verify_gate.py —— **已退役**（2026-10-08）

原为「扫描回复中的代码状态声称」的文本门禁。2026-10-08 审计确认两点：
  1. **全仓库零引用** —— config / hooks / 插件 / cron 里没有任何调用者，是死代码；
  2. 其判据是「正文里有没有 grep/ls 形态」的**文本自证**，与「真验证过没有」无关 ——
     于是「我说我验证过」与「我真验证过」在它眼里同形（这正是它当年没拦住事故的原因）。

职能已被两条在跑的链路覆盖：
  · 文件/代码状态域 → hooks/claims_verify_write.py（写时）+ rule12a-verify-gate（pre_verify）
  · 对话域（数字/时间/动作声称） → output-orchestrator p10_claims +
    action_claim_reconcile.py（动作声称离线对账，cron 62aa68d97a74，每日 21:45）

本文件保留为**拒止桩**：谁想重新接线它，会立刻拿到 exit 78 与上面的指引。
不要复活它；要复活，先解决「证据取自文本而非事实源」这个根因。
"""
import sys

print(__doc__.strip(), file=sys.stderr)
sys.exit(78)  # EX_CONFIG —— 用途已退役
