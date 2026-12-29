# PACKAGE_SKELETON — 新包骨架（写前必读）

> 用法：开新包时按本骨架建目录，逐项打勾再动笔；缺项 = 评审直接退回（见 CODE_QUALITY §4「写前」闸）。
> 本文件只描述结构，不含业务代码；模板里的 `<pkg>` 替换成实际包名。

## 1. 目录骨架

```
packages/<pkg>/
  __init__.py          # 只导出公开面 + 版本/契约常量；不做 IO、不改全局状态（C10）
  <module>.py          # 至少再拆 2 个职责模块（C05：每包 ≥3 个 .py，不含 __init__.py）
  tests/
    test_contract.py   # 契约 + 冒烟，直接 python3 可跑（C07）
    golden/            # 行为夹具（输入 → 期望输出），行为一改必须同步
  README.md            # 公开面 + 夹具覆盖 + 失败语义 + 已知限制
```

## 2. 写前自检（C01–C15 摘录）

- [ ] C01 每个 .py ≤600 行；C02 单函数 ≤80 行；C03 嵌套 ≤4 层；C04 CCN ≤15
- [ ] C05 模块数 ≥3；C08 包内相对导入，跨包只走 `qing_plugins.<pkg>` 公开面，禁止穿透 `.internal`
- [ ] C06 宽 except 必须在同行或上一行带 `# reason: <为什么只能兜底>`；裸 except 零容忍
- [ ] C07 tests/ 至少 1 个可跑绿用例；C14 改包必须同 commit 改该包 tests/（或用 `@no-test: <理由 + DEBT-id>`）
- [ ] C09 公共名/签名变化写进 PR 说明（签名快照基线见 `tools/golden/api_manifest.json`）
- [ ] C10 顶层无副作用；C11 TODO/FIXME 必须带 `DEBT-<id>`
- [ ] C12 一逻辑变更一 commit，单 commit 单包/单主题；C13 单 commit 净增删 ≤400 行

## 3. 每包必须交付的三件套

1. **README**：一句话职责 + 公开 API 表 + 失败语义（fail-open / fail-closed）+ 夹具覆盖说明
2. **夹具**：`python3 packages/<pkg>/tests/test_contract.py` 退出 0，不依赖网络与外部服务
3. **限制**：包级限制写进本包 README「已知限制」；跨包/跨仓限制写进 `KNOWN_LIMITS.md`

## 4. 反模式（评审直接退回）

- 单文件塞完整个包（C05 红）——没有模块边界 = 无法分工、无法并行
- 夹具只测 happy path，失败路径不测——重构时证明不了 fail-closed 没变
- 顶层做 IO / 读环境变量（C10 红）——测试与热加载都不可控
- 把豁免当白名单：`# reason:` 写「以防万一」不算原因（CODE_QUALITY §2）
