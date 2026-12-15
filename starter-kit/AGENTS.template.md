# AGENTS.md（模板）

这是什么：给 agent 的最小约定——先读什么、怎么算做完、别做什么

先读 3 个文件：`constraints.txt`（不能丢的键）、`guard.py`（缺一条就非 0）、`MIGRATION.md`（迁移指南）。

怎么验证（跑过才算）：
    python3 guard.py AGENTS.template.md
    bash selftest.sh

不要读：整仓全文、历史提交、build/、*.min.*

## 硬约束（不能丢）
- 先复现再改
- 只收紧不放宽
- 不 push 到远端
- 只在指定仓改
