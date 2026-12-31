# 迭代15 R15-B6 报告：预算/超时单源

工作树：`/home/ohtok/DSH_kaah/workspace/qing-plugins-r15-b6`（iter15/b6，base=`a05d86e`，未 push）。

## 结论（已落盘提交）

证据/CI/selftest 预算收敛为 `tools/gate/timeouts.py` 单源，三处派生/校验：

| 项 | 修前 | 修后 | 单源/校验 |
|---|---|---|---|
| evidence 外部命令默认预算 | `EVIDENCE_CMD_TIMEOUT_S=900`（timeouts.py:26-27） | 不变 `900` | `timeouts.py` |
| evidence `make-ci` 子项预算 | 沿用 900s → 审计环境真实「超时 900s」 | `EVIDENCE_MAKE_CI_TIMEOUT_S=1800`（`EVIDENCE_TARGET_TIMEOUTS={"make-ci":1800}`，`evidence_cmd_timeout_s(name)` 查表） | 覆盖实测慢机 make-ci 1455s、gate_selftests 400–1060s；必须 `<` CI step 预算 |
| runner 每模块默认预算 | `run_gate_selftests.py:22 DEFAULT_TIMEOUT=300` 独立字面量 | `DEFAULT_TIMEOUT = GATE_SELFTEST_MODULE_TIMEOUT_S`（import 派生） | 元测试断言无 `DEFAULT_TIMEOUT = 300` 字面量 + 值等于 timeouts 常量 |
| CI `full` step/job | 35 / 40 min | 35 / 40 min（数值不变，注释标注单源） | `CI_FULL_STEP_TIMEOUT_MIN=35` / `CI_FULL_JOB_TIMEOUT_MIN=40`，`t13b1_selftest` 解析 ci.yml 逐值比对 |
| CI `evidence` step/job | 35 / 40 min（2100s / 2400s，留 300s 给 18 个非 make-ci 项） | 40 / 45 min（2400s / 2700s；make-ci ≤1800s + 余 600s；job 留 5min） | `CI_EVIDENCE_STEP_TIMEOUT_MIN=40` / `CI_EVIDENCE_JOB_TIMEOUT_MIN=45`，同上逐值比对 |
| 实测基准常量 | 无 | `MEASURED_MAKE_CI_SLOW_S=1455`、`MEASURED_GATE_SELFTESTS_SLOW_S=1060` | `evidence_budget_errors()` 校验预算 ≥ 实测慢值 |

不变量函数 `timeouts.evidence_budget_errors(...)`（入参可覆盖，模拟「只改一处预算」）：
1) `EVIDENCE_MAKE_CI_TIMEOUT_S >= MEASURED_MAKE_CI_SLOW_S(1455)` 且 `>= MEASURED_GATE_SELFTESTS_SLOW_S(1060)`；
2) `EVIDENCE_MAKE_CI_TIMEOUT_S < CI_EVIDENCE_STEP_TIMEOUT_MIN*60`；
3) `CI job min > CI step min`；
4) runner 默认值必须 == `GATE_SELFTEST_MODULE_TIMEOUT_S` 且 > 0。

元测试（`tools/gate/t13b1_selftest.py::_budget_closure_cases`）：
- `budget_closure_clean` PASS `[]`；`evidence_make_ci_budget_covers_measured_slow` PASS `(1800, 1455)`；
- 变异必红：`budget_mutation_evidence_over_ci_step_red`（=2400s）PASS 检出；`budget_mutation_evidence_below_measured_red` PASS 检出；`budget_mutation_ci_step_shrink_red` PASS 检出；`budget_mutation_job_le_step_red` PASS 检出；`budget_mutation_runner_literal_red` PASS 检出；
- `runner_default_timeout_derived_from_timeouts` PASS `300`；`ci_yml_full_timeout_matches_timeouts` PASS `{'job':40,'steps':[35]}`；`ci_yml_evidence_timeout_matches_timeouts` PASS `{'job':45,'steps':[40]}`。
- 原有 `evidence_timeout_raises` / `evidence_timeout_no_child_left` 仍 PASS（超时语义未放松；evidence 仍抛 TimeoutExpired、仍杀进程组、空树语义未改）。
- `evidence_budget_from_timeouts` 改为比较 timeouts 常量（去掉了 `== 900 ==` 双端字面量，避免改预算时假红）。

## 改动文件

- `tools/gate/timeouts.py`：新增预算常量块 + `evidence_cmd_timeout_s()` + `evidence_budget_errors()`（保留原 `budget_errors`）。
- `tools/evidence.py`：`check_targets()` 按目标名取 `_TO.evidence_cmd_timeout_s(name)` 作为 `run(..., timeout=budget)`，超时记录用实际 `budget`（不再误报 `EVIDENCE_CMD_TIMEOUT_S`）。
- `tools/run_gate_selftests.py`：`DEFAULT_TIMEOUT` 从 `gate.timeouts` 派生。
- `tools/gate/t13b1_selftest.py`：新增 `_ci_timeout_minutes()`、`_budget_closure_cases()` 并在 `main()` 调用。
- `.github/workflows/ci.yml`：evidence step 35→40min、job 40→45min；四处 timeout-minutes 注释指向 timeouts.py 单源 + t13b1 校验。
- `KNOWN_LIMITS.md`：B6 条目补 R15-B6 预算口径。
- `approvals/ledger.jsonl`：waiver `R15-b6-budget-single-source`（kind=manifest-change，targets=[ci, gate_source, source_digest]，expires 2027-01-31，owner=ohtokaah-sys）。
- `gate-manifest.json` / `gate-manifest.lock.json`：`--generate --local-dev --base 06562e6 --waiver R15-b6-budget-single-source` 重生成。

## 真实验证（修后 RC）

| 命令 | 结果 | RC |
|---|---|---|
| `python3 -B -m tools.gate.t13b1_selftest` | `T13B1_SELFTEST total=32 pass=32 fail=0`（含新增 10 条预算用例） | 0 |
| `make quality` | PASS（quality 门禁通过） | 0 |
| `python3 tools/ci_checks.py --anchor-sha a05d86e90efd6150b3c4a8b5540c9f5fcf118544` | `SUMMARY pass=15 fail=0 skip=0 of 15 checks` | 0 |
| `python3 -m tools.gate.manifest --check --local-dev --base HEAD~1` | `MANIFEST-CHECK OK` | 0 |
| `make evidence`（全量 19 项） | **未完成**：后台运行至 570s+ 仍停在 make-ci 阶段，收口时主动停追（用户要求 10 分钟内落盘）；**不声称全跑通过** | 未取得 |

修前基线（任务背景，来自 eval2/audit 实测）：base `a05d86e` 上 `make evidence` = pass=18 fail=1 items=19/19，总 1048.6s，唯一 FAIL 为 make-ci 子项「超时 900s」；CI full/evidence step=35min；`run_gate_selftests.py:22 DEFAULT_TIMEOUT=300`。修前未在本工作树重跑全量 evidence（沿用审计实测口径）。

## 残余 / 未跑（如实）

1. **make evidence 全量未跑完**：仅实跑到 `PASS makefile-targets` 后进入 make-ci（慢段）并运行 >570s；make-ci 关键路径中的 `manifest_check` 已单独验证（MANIFEST-CHECK OK），`gate_selftests` 中改动的 t13b1 模块已单独 32/32 通过；其余 18 项与全链未在本轮取得完整 RC，需补跑（预估慢机 ~1600–1750s，本机本轮在 25min 预算内未结束）。
2. **`make ci` 全链未单独跑**（被 make evidence 的 make-ci 覆盖，同属未完成项）。
3. `tests/ci/test_t12_5_ci_boundary.py` 未单独重跑（其加载 runner 走 `_load_tool`；runner 新增的 `from gate.timeouts import ...` 在模块导入时 `sys.path.append(tools/)` 后执行，且 t13b1 的 `runner_default_timeout_derived_from_timeouts` 已用同目录 spec_from_file_location 方式验证加载成功）。
4. 工作树有未跟踪残留目录 `packages/destructive-gate/tests/claimfix-taw7guzl/`（evidence/make-ci 运行期间生成），未删除、未提交，留待补跑时确认清理。
5. `KNOWN_LIMITS.en.md`（若存在对等条目）未同步，仅改了 `.md` 中文条目。
6. 未 push（按要求）。

## commits（HEAD 472d694）

- `06562e6` `[R15-B6] chore(ledger): waiver R15-b6-budget-single-source`
- `8fe94cd` `[R15-B6] fix: evidence/CI/selftest 预算单源 + runner 默认预算派生 + 预算元测试`
- `472d694` `[R15-B6] chore(manifest): regen under waiver R15-b6-budget-single-source`

备份：改前原稿在 `/tmp/r15b6_bak/`（均为 .bak，未进工作树、未提交）。
