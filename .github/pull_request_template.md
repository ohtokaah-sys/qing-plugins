## 这个 PR 做了什么（一句话）

<!-- 一句话说清「一逻辑变更」，多主题请拆 PR -->

## 提交粒度自检（一行清单，全部打勾才可提交评审）

- [ ] 一个逻辑变更一个 commit（`git log --oneline main..HEAD` 里每条都能独立解释）
- [ ] 单 commit 净增删 ≤400 行；单 PR ≤10 commit
- [ ] 每个 commit 只碰一个包（或纯 tools/docs）
- [ ] 改实现 = 同 commit 带用例（或 `@no-test: <理由>`）
- [ ] `make quality` 本地绿（贴最后一行 `SUMMARY ... hard_fail=0`）
- [ ] 若改了公共 API：对照 `tools/golden/api_manifest.json`（2026-12-10 冻结签名快照），在下方列出签名变化
- [ ] 若是重构：已过 `tools/refactor_admission.py`，贴 `ADMISSION-OK`；贴 `ast_split --verify` 的 `REASSEMBLY ... EQUAL`
- [ ] 回滚命令（重构 PR 必填）

## 公共 API 变化 / 破坏性影响

<!-- 无则写「无」 -->

## 验证证据（命令 + 关键输出行）

```text
# 例： python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json
#      SUMMARY files=10 grandfathered=9 hard_fail=0
```
