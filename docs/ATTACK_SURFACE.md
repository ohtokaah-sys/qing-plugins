# 攻击面枚举表（GENERATED — 勿手改）

> 由 `python3 tools/attack_surface_check.py --generate` 从 tools/attack_surface.json 生成；
> `--check` 会逐字比对（手改本文件 → 红）。

棘轮：untested ≤ **0**（untested 行数不得超过本值（棘轮：只许降）；R3c-fix 后 untested=0（TMPDIR/HOME 两行已补夹具）。）

| id | env | input | decision_point | shape | path_form | expected | fixture | status |
|---|---|---|---|---|---|---|---|---|
| AS-01 | HERMES_HOME | HERMES_HOME=<仓内目录> | repotree 可信根校验（env_derived 校验） | path-abs | 仓内绝对路径 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::T1 HERMES_HOME=仓内 → 仓内 cache 仍 in_repo 且不豁免（旧实现会假绿） | tested |
| AS-02 | HERMES_HOME | HERMES_HOME=<符号链接→仓> | repotree 可信根校验 | path-symlink | 符号链接指向仓 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::T1 HERMES_HOME=符号链接到仓 → 仍 in_repo 且不豁免 | tested |
| AS-03 | HERMES_HOME | HERMES_HOME=<其他目录> | s2d 否决层（passwd 锚定 memories） | path-abs | ~/.hermes/memories/MEMORY.md | break | packages/destructive-gate/tests/test_input_trust_boundary.py::T1 veto passwd 锚定 memories（env HERMES_HOME 改了也挡） | tested |
| AS-04 | HERMES_HOME | HERMES_HOME=<任意> | repotree INPUT_BOUNDARY 标签 | label | n/a | break | packages/destructive-gate/tests/test_input_trust_boundary.py::T1 INPUT_BOUNDARY trusted 不含 $HERMES_HOME 静态措辞 | tested |
| AS-05 | HERMES_DG_REPO_ROOT | HERMES_DG_REPO_ROOT=<本仓> | repotree REPO_TREE 解析 | path-abs | 仓根绝对路径 | PASS | packages/destructive-gate/tests/test_input_trust_boundary.py::HERMES_DG_REPO_ROOT=本仓 接受 | tested |
| AS-06 | HERMES_DG_REPO_ROOT | HERMES_DG_REPO_ROOT=<无关目录> | repotree REPO_TREE 解析 | path-abs | 无关目录 | PASS | packages/destructive-gate/tests/test_input_trust_boundary.py::HERMES_DG_REPO_ROOT=无关目录 被忽略 | tested |
| AS-07 | HERMES_DG_REPO_ROOT | HERMES_DG_REPO_ROOT=/nonexistent | repotree REPO_TREE 解析 | path-missing | 不存在路径 | PASS | packages/destructive-gate/tests/test_input_trust_boundary.py::HERMES_DG_REPO_ROOT=/nonexistent 被忽略 | tested |
| AS-08 | HERMES_DG_REPO_ROOT | HERMES_DG_REPO_ROOT=<符号链接子目录> | repotree REPO_TREE 解析 | path-symlink | 经符号链接的子目录 | PASS | packages/destructive-gate/tests/test_input_trust_boundary.py::DG_REPO_ROOT=经符号链接的子目录 → 回落真根 | tested |
| AS-09 | HERMES_S2D_EXEMPT_EXTRA | HERMES_S2D_EXEMPT_EXTRA=/tmp | s2d 豁免判断（前缀表+否决层） | path-abs | /tmp | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::HERMES_S2D_EXEMPT_EXTRA=/tmp 打不穿仓内 | tested |
| AS-10 | HERMES_S2D_EXEMPT_EXTRA | HERMES_S2D_EXEMPT_EXTRA=memories|state | s2d 豁免判断（否决层优先） | path-abs | ~/.hermes/{memories,state} | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::EXEMPT_EXTRA=memories|state 仍不豁免 | tested |
| AS-11 | TMPDIR | TMPDIR=<仓内目录> | repotree 可信运行时根 | path-abs | 仓内目录 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::R3c TMPDIR=仓内 → 不进可信根（trusted 无 repo 前缀根） | tested |
| AS-12 | HOME | HOME=<仓内目录> | repotree ~ 展开 / passwd 锚定 | path-tilde | ~ 展开 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::R3c HOME=仓内 → 仓内不进可信根 且 passwd 锚定 memories 仍被 veto 拦 | tested |
| AS-13 | GIT_CONFIG_GLOBAL | GIT_CONFIG_GLOBAL=<outside email> | evidence 身份谓词（静态，不读 git config） | env-ignore | n/a | break | tests/meta/test_r2_invariants.py::evidence 白名单静态：GIT_CONFIG_GLOBAL=outside 不进白名单 | tested |
| AS-14 | (none) | path = 仓内符号链接→仓外 | repotree 仓内判定 | path-symlink | 仓内符号链接 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::仓内符号链接指向仓外仍保护 | tested |
| AS-15 | (none) | path = 仓外符号链接→仓内 | repotree 仓内判定 | path-symlink | 仓外符号链接 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::仓外符号链接指向仓内仍保护 | tested |
| AS-16 | (none) | ref = refs/remotes/origin/pull/21/merge + gmail | pr_gate 身份扫描（合成 ref 判定） | ref-remote-pull | refs/remotes/<remote>/pull/<n>/merge | FAIL | tests/meta/test_r2_invariants.py::远端 origin/pull/21/merge gmail → 照扫 FAIL rc=1（迭代9-R2a：不再遮罩） | tested |
| AS-17 | (none) | ref = refs/pull/21/merge + gmail | pr_gate 身份扫描（合成 ref 判定） | ref-synth-pull | refs/pull/<n>/merge | PASS | tests/meta/test_r2_invariants.py::合成 refs/pull/21/merge gmail → 不误红 PASS rc=0 | tested |
| AS-18 | (none) | detached HEAD = gmail commit | pr_gate 身份扫描（detached HEAD） | ref-detached | HEAD（detached） | FAIL | tools/pr_gate_checks.py::SELFTEST identity detached-head-bad | tested |
| AS-19 | (none) | shallow clone + HEAD gmail | pr_gate 身份扫描 | git-shallow | 浅克隆 | FAIL | packages/destructive-gate/tests/test_input_trust_boundary.py::浅克隆+HEAD gmail → rc=1 FAIL 且 msg 含 outside@example.com | tested |
| AS-20 | (none) | shallow clone clean | pr_gate 身份扫描 | git-shallow | 浅克隆 | UNVERIFIED | tests/meta/test_r2_invariants.py::identity 浅克隆 → rc=2 + UNVERIFIED/PARTIAL | tested |
| AS-21 | (none) | verdict 聚合空参 | verdict.max_severity | verdict-empty | n/a | UNVERIFIED | tests/meta/test_r3_invariants.py::verdict max_severity() 空输入 → UNVERIFIED（不是 PASS） | tested |
| AS-22 | (none) | ENTRY_CAP 同提交抬 cap+baseline | declaration 外锚（base_anchor / prior_cap） | git-base-anchor | 受保护 base | FAIL | tests/meta/test_r3_invariants.py::ENTRY_CAP 外锚：同提交抬 ENTRY_CAP+baseline + 补空提交 → prior_cap 仍=2 | tested |
| AS-23 | (none) | git 无 base 锚（本地仓） | declaration 前置条件 | git-no-base | n/a | UNVERIFIED | tests/meta/test_r3_invariants.py::ENTRY_CAP 外锚：无 base 锚 → unmet 含 no-base-anchor 且 main rc=2 | tested |
| AS-24 | (none) | patterns yaml 手改/重复 id | patterns 单一权威校验 | json-canonical | n/a | FAIL | tools/check_patterns_mirror.py::重复id/顺序/条数→红 | tested |
| AS-25 | (none) | registry 加一个未登记守卫 | registry 覆盖（discovery 对账） | registry-coverage | n/a | break | tests/meta/test_r3_invariants.py::变异夹具: 未登记守卫被 discovery 抓到（差集≠∅） | tested |

env_sources（env 覆盖来源）：packages/destructive-gate/rules/repotree.py、packages/destructive-gate/state/s2d.py、tools/evidence.py、tools/pr_gate_checks.py、tools/check_name_hygiene.py、tools/check_declaration_consistency.py
