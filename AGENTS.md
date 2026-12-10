# AGENTS.md — 任何自动化编码助手（含 AI）在本仓的硬约束

> 本文件是机械约束的入口，违反即 CI 红。判据本体见 `docs/CODE_QUALITY.md`，
> 存量重构见 `docs/REFACTOR_PROTOCOL.md`。

## 一、开工前

1. 先读 `docs/CODE_QUALITY.md` 的判据总表（C01–C15），再动手。
2. 新包：从 `docs/templates/PACKAGE_SKELETON.md` 起手，不许先写单文件再「以后拆」。
3. 改存量 >600 行文件：**先过 `tools/refactor_admission.py`**（蓝图批了、矩阵有了、验证脚本有了），
   未过准入不许改代码。

## 二、写的时候

- 单文件 ≤600 行；单函数 ≤80 行；嵌套 ≤4；CCN ≤15；每包 ≥3 模块。
- 宽 except（`Exception` / 裸 `except`）必须带 `# reason: <为什么不能窄catch>`。
- 禁 `sys.path.insert`；包内相对导入；跨包只走对方公开面。
- `TODO` / `FIXME` 必须带 `DEBT-<id>`。
- 每个包必须有 `tests/`，至少 1 个能跑绿的用例；改实现必须同 commit 改/加用例，或写 `@no-test: <理由>`。

## 三、改存量（拆分/搬迁）

- **禁止 AI 整文件重写**：拆分由 `tools/ast_split.py` 按顶层边界逐字节复制，`--verify` 必须 `EQUAL`。
- AI 只输出「指定行号范围内的最小补丁」；不得 reformat、不得顺手优化、不得改公共签名。
- 一 slice 一 commit，单 commit ≤400 行，单 PR ≤10 commit；一片验证通过才切下一片。

## 四、提交前自检（一条命令）

```bash
make quality     # quality_checks + threshold_audit（重构期再跑 refactor_admission）
```

红就修，不许「先合、回头补」。存量超限文件进 `tools/quality_baseline.json`，**只降不升**，新文件不得入账。

## 五、判据变更

改阈值 = 改 `tools/quality_thresholds.json` 的 `values` + 追加 `_history` + 落 ADR；
只改值不留档 → `threshold_audit.py` 红。判据文本改动同样要 ADR（判据本体改动单独留档）。
