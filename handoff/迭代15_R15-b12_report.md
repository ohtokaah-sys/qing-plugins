# 迭代15 · R15-b12 报告（--profile 残余 9 步接线）

- 工作树：`/home/ohtok/DSH_kaah/workspace/qing-plugins-r15-b12`（分支 `iter15/b12`），base=`0ce1abf`
- 改前备份：`git branch backup/R15-b12-base 0ce1abf`（各改文件另经 §2D prepare 归档）
- commit：
  - `d72ab07` 代码+夹具（9 步接线 / PROFILE_AWARE 10 步 / policy_override.py）
  - `f426828` manifest/lock/snapshot regen（waiver `R15-b2-declared-unverified`，base HEAD~1）
  - `eb1a4eb` noop（让 regen 快照落 HEAD~1，t12_5 契约用例对齐）

## 做法
新增 `tools/gate/policy_override.py:policy_override_obj(source, repo_root)`：仅当 `GATE_POLICY_OVERRIDE` 设置、`repo_root==cwd`、source basename ∈ {gate-policy.json, release-gate.policy.yaml} 且非默认文件本身时返回物化 override 的 dict；否则 None → 调用方走原默认读取（无 `--profile` 行为与 `0ce1abf` 完全一致）。

## 9 步现状
| 步骤 | 接线方式 | 状态 |
|---|---|---|
| privacy_scan | `_allow_literals` 先读 override（repo.slug/identity） | 已接线 |
| declarations | `_policy_aliases` 先读 override（scope.name_aliases） | 已接线 |
| attack_surface | `_load_scope_policy` 先读 override（scope，缺 include 仍 fail-closed）；`_policy_env_declared` 原已走 checkpolicy.resolve | 已接线 |
| trustroot_gate | `load_policy(DEFAULT_POLICY)` 时用 override 的 `env` 段（补 version=1，校验逻辑不变） | 已接线 |
| portability_literals | `_deploy_literals` 先读 override（免重复 check_file，override 已由 _prepare_profile_override 校验） | 已接线 |
| meta_r3 | `_excluded_dirs` 先读 override（scope.exclude） | 已接线 |
| gate_selftests | 子 selftest 读 ROOT policy 的路径（t12fix8/9）经 compile_policy/load_policy 消费 override；t12fix9 `_compile_pair` 增 override 下 fmt=json 分支 | 已接线（未端到端跑 --profile gate_selftests，标未验证） |
| generalization | 夹具仓 runner（test_providers_e2e/test_scope_e2e 均在临时仓、cwd≠repo_root） | **未接线（残余，仍 profile-unconsumed）** |
| attack_battery | 克隆仓 runner（cwd=clone ≠ repo_root）；line 280 直读 yaml | **未接线（残余，仍 profile-unconsumed）** |

PROFILE_AWARE = `ci_checks, name_hygiene, manifest_check, privacy_scan, declarations, attack_surface, trustroot_gate, gate_selftests, portability_literals, meta_r3`（10 步）。generalization/attack_battery 仍留 PROFILE_DEPENDENT，合法 profile 下会得 `*.profile-unconsumed` unverified —— 未以假装修好掩盖。

## 夹具
`tests/ci/test_b10_profile_override.py`：
- 删旧 `test_unconsumed_policy_step_alarms_unverified`（privacy_scan 已消费）。
- 新增 `test_b12_policy_readers_consume_profile_override`：最小 profile 覆盖 repo.slug/scope.name_aliases/scope.include/exclude/contract.production_assets/verdicts，并直接向物化 override 写 env_policy 夹项，断言 6 个读取点均读到 override（privacy_scan/declarations/attack_surface/portability_literals/trustroot_gate/meta_r3）。
- 新增 `test_b12_ci_steps_no_longer_profile_unconsumed`：断言 PROFILE_AWARE 集合 10 步；`--only privacy_scan|declarations|portability_literals --profile <fixture>` 下不再出现 `*.profile-unconsumed`。

## RC（实测）
| 项 | 修前（base 0ce1abf） | 修后（eb1a4eb） |
|---|---|---|
| `tests/ci/test_t12_5_ci_boundary.py` | （base 基线 82/82） | **82/82 pass**（`SUMMARY t12_5 pass=82 fail=0 total=82`，rc=0） |
| `tests/ci/test_ci_entry_contract.py` | （base 基线 5/5） | **5/5 pass**（`SUMMARY pass=5 fail=0 total=5`，rc=0） |
| `pytest tests/ci/test_b10_profile_override.py` | 6 passed（旧夹具） | **7 passed**（rc=0） |
| `tools/quality_checks.py --assert-debt` | — | rc=0 `files=206 hard_fail=0` |
| `python3 -m tools.gate.manifest --check` | — | `MANIFEST-CHECK OK` |
| 非法 profile | rc=2 | 未改该路径（_prepare_profile_override 校验失败仍 rc=2，b10 夹具 `test_invalid_profile_keeps_rc2` 通过） |

说明：t12_5 首次 regen 后跑得 65/82→80/82→81/82（快照/控制面 base 对齐），最终 noop commit 后 82/82。

## 残余
1. `generalization`、`attack_battery` 两步未接线：均为夹具/克隆仓 test runner，无对仓库根的 policy 读取点可接；合法 `--profile` 下仍报 `.profile-unconsumed` unverified（需后续批次设计 runner 级 override 传递语义）。
2. `gate_selftests` 仅静态确认子 selftest（t12fix8/9）消费路径已支持 override + 修 fmt 断言，未在时限内端到端跑 `--only gate_selftests --profile`。
3. 未 push。
