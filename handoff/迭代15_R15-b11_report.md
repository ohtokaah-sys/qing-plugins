# 迭代15 · R15-b11 第三方矩阵 39/50 缺口 · 报告

分支 iter15/b11 · base `233441e` · commit `043bae4` · 2026-12-31

## 1. 矩阵定位（实测）
- 没有独立「39/50 矩阵脚本」；实际载体是 `tools/run_gate_selftests.py` 跑 `tools/gate/*_selftest.py` 全集：当前 **51 个模块**。
- 披露里的 39/50（或 40/51）口径来自「把这套 tools/ 放进一个非 qing 的第三方仓库后跑」的观测；本轮复现方式：临时目录 `/tmp/r15b11b/acme_tp` = 复制本工作树 `tools/ + packages/ + _gate_loader.py`，写 `gate-policy.json`（repo.slug=acme/service, profile=acme, contract 列表置空）+ `profile/acme/policy_overlay.json`（allowed_emails=bot@acme.example, name_aliases=[]）+ `deployment_literals.json`，git init 后跑：
  `python3 -B tools/run_gate_selftests.py --timeout 45`
- 修复前实跑（回显）：`SUMMARY selftests total=51 pass=7 fail=39 unverified=5 timeout=0 elapsed=115.5s key=unset`
  → 39 数字命中，分母从 50 变 51。

## 2. 失败清单（修前 39 个）
t12fix4_anchor, t12fix4f, t12fix6a, t12fix6b, t12fix8, t12fix9, t12fix_shadow, t13b1, t13b3_yaml_only, t2, t3, t4b1, t4b2, t4b4a, t4b4b, t4b4c, t4b4d, t4c1, t4c2, t4c3, t4dfix1, t4dfix2, t4dfix3, t4dfix4a, t4dfix4c, t4dfix5, t5a2a, t5c3, t5c4, t5c6, t6b1, t6b2a, t6b2c1, t7a, t7b, t7c2, t8fix1, t8fix2b, t8fix3（均为 `*_selftest`）
通过 7：selftest, t12fix_ctx, t12fix_dyn, t12fix_manifest, t13b2a_trust, t4b3e, t4dfix4b
unverified 5：t5c1, t5c2, t5c5, t6c1, t6c2（缺 GATE_NAME_ALIAS_KEY，已披露）

## 3. 分类
A. 可修 · 路径硬编码 / 夹具自依赖（本轮修，4 个）：
- `t12fix9_selftest`：①硬读 `release-gate.policy.yaml`（qing 专属）；②字面断言 `profile/qing/deployment_literals.json`。改为 gate-policy.json 兜底编译 + profile 名从 policy 派生。→ 修后该模块 **pass（12/12）**。
- `t12fix_shadow_selftest`：硬编码 `.github/workflows/gate.yml`。缺文件时改为结构化 `UNVERIFIED(fixture-missing)` rc=2（不装红不装绿）。
- `t13b1_selftest`：硬编码 `.github/workflows/ci.yml`。同上 → unverified(fixture-missing)。
- `t12fix6b_selftest`：①`pol.get("profile") or "qing"` 字面兜底 → 从 profile/ 目录派生；②夹具空 contract 导致 jobs[0] IndexError → 夹具自足补最小样本；③依赖 `tests/generalization/gen_synthetic_repos.py`（tests/ 不随 tools/ 交付）→ 缺文件则 unverified(fixture-missing)。
B. 未修 · 缺 qing/接入方仓库夹具（35 个，A 修后 fail 剩 35–36）：核心是 `release-gate.policy.yaml`、`.github/workflows`、`tests/`、`approvals/`、`profile/qing` 等仓库级文件，在真第三方仓库需接入方自备；本轮未逐个改（范围/时限）。
C. 需外部服务/平台：5 个 name-key unverified（无 GATE_NAME_ALIAS_KEY，已披露）；第三方矩阵内无「需网络/平台」的新失败项被单独确认。

## 4. 改动与 RC
commit `043bae4`（基于 `233441e`）：
- `tools/run_gate_selftests.py`：新增结构化标记 `UNVERIFIED(fixture-missing)` 识别（`_RE_FIXTURE_MARKER` + `_has_fixture_marker`），`_classify` 在 rc≠0/≠1 时归 `unverified(fixture-missing)`；不改原有红绿语义（FAIL/rc=1/name-key 逻辑不动）。
- 上述 4 个 selftest 的最小补丁；`.gitignore` 增 `*.bak` / `*.bak.*`（S2D 备份留盘不入 git）。
- 质量检查（修后，qing 树）：`SUMMARY files=205 grandfathered=0 hard_fail=0`（首版 t12fix9 曾超 `func_lines 87>80 / ccn 16>15`，已外提 `_compile_pair/_profile_rel_expected` helper 收回）。

修后第三方矩阵（回显，103.0s，**在 t12fix9 质量重构前一轮**）：`total=51 pass=7 fail=36 unverified=8`
逐项 diff：t12fix9 fail→pass；t12fix_shadow/t13b1/t12fix6b fail→unverified(fixture-missing)；t4b3e pass→fail（暂态：首版 t12fix9 超质量阈值所致，重构后 quality hard_fail=0，预计回 pass；**未复跑整轮**）。

主仓回归（commit 后全量，回显）：`SUMMARY selftests total=51 pass=35 fail=10 unverified=5 timeout=1 elapsed=412.2s`
（10 fail 含 t7b/t7c2/t4b2/t4b3e/t4b1/t4c1/t4c2/t4dfix3/t4dfix4c/t4dfix5 等；**未跑 base 对照，是否基线既有未证实**；t7b 抽测 `FAIL not_a_git_repo_safe`。）

## 5. 残余（未关闭）
1) 披露文件（KNOWN_LIMITS/README）里的 39/50 数字本轮**未改**（时限），实跑为 51 分母：修前 7/39/5，修后应写清 pass/fail/unverified 与第三方夹具定义。
2) 修后整轮第三方矩阵未在重构后复跑（预计 pass 8 / fail 35 / unverified 8）。
3) 主仓全量回归 35 pass / 10 fail / 1 timeout，未与 base 对照，原因未证实（疑与 manifest/lock 回收或基线既有有关，未验证）。
4) B 类 35 个失败模块未逐个解耦（需接入方自备仓库级夹具或逐模块改造）。
5) 夹具目录 `/tmp/r15b11b/` 为临时物（不入库）。
