# 迭代15 R15-b8 报告 — B8 B6 base 快照无锚（无 base anchor 时快照可自改）

- base: `233441e`；branch `iter15/b8`；worktree `/home/ohtok/DSH_kaah/workspace/qing-plugins-r15-b8`
- commit: `46f3584`（本报告另一次提交）
- 改动文件：`tools/ci_contract.py`、`tools/gate/t12fix4f_selftest.py`、`gate-manifest.json`、`gate-manifest.lock.json`（未改 `expected_ci_snapshot.json`、未改 t12_5 夹具、未 push）

## 修前复现（RC）

命令（临时副本，删 1 个 `ci_names` + 重算 `sha256`，无锚 clean-env 跑 `ci_contract.py ci`）：

- 修前：`RC 0` / `CI-CONTRACT OK ci: PASS rc=0 (proc_rc=0 key=unset snap=10c1f20a31be)` —— 候选自改快照被接受（假绿）。
- 修前基线：`python3 tests/ci/test_t12_5_ci_boundary.py` → `SUMMARY t12_5 pass=82 fail=0 total=82` rc=0；`python3 -m tools.gate.manifest --check` → `MANIFEST-CHECK OK`；`python3 tests/ci/test_ci_entry_contract.py` → `SUMMARY pass=5 fail=0 total=5` rc=0。

## 设计（最小 fail-closed）

1. `_base_anchor()` 补齐 push 锚：`GATE_ANCHOR_SHA` > `GITHUB_EVENT_PATH.pull_request.base.sha` > `GITHUB_EVENT_PATH.before`（40hex 且非全 0）。此前 push 事件无锚（CI push 的 full/evidence job 因此跳过 base 校验）。
2. `base_snapshot_problem()` 无锚不再静默返回 `base-anchor-absent`：
   - 无锚且无显式豁免 → 返回 note `base-anchor-absent-UNVERIFIED`（不是可验证绿灯）；
   - 显式 `GATE_ALLOW_NO_BASE_SNAPSHOT=1`（truthy）或 CLI `--local-dev` → note `base-anchor-absent(local-dev-skip)`（自担风险，输出 `CI-CONTRACT BASE-SKIP(local-dev)`）。
3. `validate_ci` / `validate_evidence` 成功 detail 追加 ` base-anchor=UNVERIFIED(no-anchor)` 或 ` base-anchor=UNVERIFIED(local-dev-skip)`；CLI 额外打印 `CI-CONTRACT BASE-UNVERIFIED: ...（不构成已验证绿灯...）`。
4. 有锚路径不变：base digest 不一致 → `CI-CONTRACT FAIL ... 候选自改控制面快照被拒` rc=1（fail-closed）。
5. 取舍：不把无锚默认改成 rc=1，因为现有 t12_5 的 82 夹具（`_clean_env` 无锚、期望 rc=0 + `CI-CONTRACT OK`）依赖该路径，而改 t12_5 必须重算 snapshot → 会与锚定 base 快照不一致（正常 PR/CI 会红）。因此无锚输出显式 UNVERIFIED 标注而非静默 PASS，同时保持 82/82 与 CI 6/6。

## 修后 RC（实测回显）

- 复现（无锚篡改）：输出含 `base-anchor=UNVERIFIED(no-anchor)` + `CI-CONTRACT BASE-UNVERIFIED: 无 base 锚（本地/非 CI）——候选快照仅自摘要，来源不可校验（不构成已验证绿灯...）`（夹具 `b8_no_anchor_tamper_marked_unverified` PASS）。
- 锚定未改（base=打底 commit，快照未改）：`RC 0` / `CI-CONTRACT OK`，无 `UNVERIFIED`（`b8_anchored_unchanged_green` PASS）。
- 锚定篡改（删 ci_name+重算 sha）：`RC 1` / `CI-CONTRACT FAIL ci: 期望集合快照失效（fail-closed）：RuntimeError('候选快照与 base 不一致（候选自改控制面快照被拒）：base=a9baf94a307d cand=10c1f20a31be')`（`b8_anchored_tamper_rejected` PASS）。
- push `before` 锚：`b8_push_event_before_is_base_anchor PASS ('b89ae5ca', 'GITHUB_EVENT_PATH.before')`。
- `python3 tools/gate/t12fix4f_selftest.py` → `T12FIX4F_SELFTEST total=22 pass=22 fail=0`（新增 6 项 b8 反例/正例）。
- `python3 tests/ci/test_t12_5_ci_boundary.py` → `SUMMARY t12_5 pass=82 fail=0 total=82` rc=0。
- `python3 tests/ci/test_ci_entry_contract.py` → `SUMMARY pass=5 fail=0 total=5` rc=0。
- `python3 tools/ci_checks.py --anchor-sha $(git rev-parse HEAD)` → `SUMMARY pass=14 fail=0 skip=0 unverified=1 of 15 checks` rc=2；唯一 UNVERIFIED 为既存的 `declaration_consistency: UNVERIFIED(no-base-anchor)`（需 release-gate.policy 锚，本仓本地无 policy；修前同现）。
- `make quality` → rc=0，`SUMMARY files=205 grandfathered=0 hard_fail=0`，`THRESHOLD-OK`。
- `python3 -m tools.gate.manifest --check` → `MANIFEST-CHECK OK`。

## 残余

1. 无锚本地默认仍 rc=0（带显式 `BASE-UNVERIFIED` 标注与 detail `base-anchor=UNVERIFIED`）；若要求无锚硬红，需同步更新 t12_5 夹具并重算 snapshot（本轮为避免 snapshot 变更导致锚定 base 比对红而未做）。
2. manifest 重生成复用 base 账本既有 waiver `R15-b3-ci-plan`（`--local-dev --base HEAD~1`），未新增独立 ledger 条目。
3. `base-snapshot-absent`（base 版本尚无快照，快照首次引入窗口）仍跳过，本轮未改。
4. 若某次提交合法修改 `expected_ci_snapshot.json`，锚定（push before / PR base）会判 base 不一致而红；快照变更的批准路径未实现。
5. `§2D` 自动备份 `*.bak.*` 留在 worktree（untracked，未提交）；授权闸拦截 mv/删除，未移 `/tmp`。
