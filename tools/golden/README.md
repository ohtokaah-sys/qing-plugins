# tools/golden — golden 矩阵的覆盖口径与可移植性登记

本目录是 `make golden`（`tools/run_golden_all.py` → `tests/golden/run_matrix.py`）的数据面：
每个包一个目录，`manifest.json` 声明用例清单与哈希，`baseline.json` 冻结逐字期望输出。

## 1. 记数口径（2026-12-13 起）

- `SUMMARY golden packages=9 ran=9 skip_env=0 cases=77 fail=0`：**cases 只count 真正执行过的用例**。
  包级 `env_restricted` 已全部删除——不再存在「整包永久 SKIP、但用例仍计入总数」的口径。
- 若将来确有整包不可跑，做法是：把该包用例从 `cases` 里移出，写进 `manifest.json` 的
  `deferred_cases`（含 id + 原因 + 复跑判据），SUMMARY 的 `cases` 自然只含已执行项。
  `env_restricted` 字段不再被任何包使用；重新引入须在此处登记并与 `run_golden_all` 同步改口径。
- 用例级环境依赖写在 `cases[].env_deps` / `env_dep_reason`，包级汇总写在 `manifest.portability`。
  这两个字段不参与比对，只做登记；判据与实测见下文第 3 节。

## 2. 当前覆盖

| 包 | 用例 | 已执行 | 环境依赖 |
|:--|--:|--:|:--|
| claim-verify-gate / conclusion-anchor / cron-create-gate / injection-guard / intent-drift-guard / memory_summary_hook / system_prompt_stability | 各 3 | 21 | 无 |
| destructive-gate | 36 | 36 | N1_foreign_ssh（判据库文案）、S3_tmp_output（HOME 单段） |
| l0-safety-guard | 20 | 20 | 无（已实测空白 HOME 亦 0 diff） |
| **合计** | **77** | **77** | — |

## 3. 可移植性登记（含可执行判据）

### l0-safety-guard —— 无环境依赖（2026-12-13 实测）

原 `env_reason` 写「依赖私有配置 `~/.hermes/l0_hosts.yaml`，公开环境不可复现」，实测该说法不成立。

该包确实**会读** `~/.hermes/l0_hosts.yaml`（`packages/l0-safety-guard/paths/rules.py:108`
`_L0_HOSTS_FILE`，用于取生产主机 IP/主机名），但 20 条用例的期望输出里不含这些取值：
用例走 `203.0.113.x` 这类中性地址，消息里的「生产主机」是源码字面量 `<生产主机>`。
因此**文件在不在，golden 结果都一样**（实测见下）。

```
$ python3 tests/golden/run_matrix.py l0-safety-guard        → OK 20 cases, 0 diff   RC=0
$ CH=$(mktemp -d); env HOME=$CH python3 tests/golden/run_matrix.py l0-safety-guard
                                                            → OK 20 cases, 0 diff   RC=0
```

唯一曾经的隐性依赖是 `L18_norm` 用 `~/kaah/../x`，输出随 `$HOME` 布局变化（空白 HOME 下实测
`DIFF 1/20 / L18_norm`）。已把该用例入参改为绝对路径 `/home/user/kaah/../x`：归一化语义
（`..` 折叠 + 家目录归一）不变，期望仍是 `<HOME>/x`，但不再依赖 runner 的 `$HOME`。
代价：不再逐字冻结 `~` 展开后的字面量——该行为由生产使用覆盖，不进逐字基线。

### destructive-gate —— 全部执行，1 例绑定部署判据库（已登记，非豁免）

```
$ python3 tests/golden/run_matrix.py destructive-gate       → OK 36 cases, 0 diff   RC=0   （gem12 生产机）
```

`N1_foreign_ssh` 断言的是 NET-001 的**逐字文案**，而该文案由部署判据库
`/etc/hermes/destructive-gate/patterns.yaml` 提供（本机定制为「禁止 SSH 外联（<HOST> 唯一主机约束）」，
其中主机名由 `~/.hermes/l0_hosts.yaml` 归一化成 `<HOST>`）。干净主机落到仓内 `patterns.json` 文案。

**干净口径实测**（`cp -a` 副本 + 把 `packages/destructive-gate/rules/patterns.py` 的 `ROOT_DIR`
改指 `/nonexistent`，模拟无部署判据库）：

```
$ python3 tests/golden/run_matrix.py destructive-gate
DIFF 1/36
 - N1_foreign_ssh
   base: ["block", "…禁止 SSH 外联（<HOST> 唯一主机约束）。"]
   now : ["block", "…禁止 SSH 外联。内部主机如需放行，登记到 /etc/hermes/net_allow_hosts.txt…"]
```

两侧判定同为 `block`，差异只有引导句。据此，长期判据是**可执行**的：

- 干净口径下 diff 集合必须**恰为** `{N1_foreign_ssh}`（`manifest.portability.clean_env_expected_diff`）；
- 出现任何其它 id、或 `N1_foreign_ssh` 的判定从 `block` 变成 `allow`/异常 ⇒ 真回归，红。
- 生产机口径必须 `0 diff`（部署判据库在位时逐字比对）。

为不把「外部 SSH 目标识别」这层覆盖全押在部署配置上，新增 `N1b_net_offenders`
（`fn=_net_offenders`，纯函数、只读清单文件路径由 fixture 的 `HERMES_HOME` 决定）——
干净口径下同样 0 diff，两个口径都跑。

`S3_tmp_output` 的期望含 `<HOME>/hermes-local/产出区/…`：runner 的行内归一化只吃 `/home/<单段>`，
嵌套 HOME（如 `/home/u/x/y`）会残留。属 runner 归一化局限，已登记 `env_deps`，不改用例。

## 4. 用例维护约定

1. 新用例先写到**副本**里用 `--record` 录基线，再只把新增那一条 splice 进 `baseline.json`——
   不要整体重录像，否则任何漂移会被静默吸收。
2. 改用例文件必须同步 `manifest.json` 里该条的 `sha256`；改 `baseline.json` 必须同步
   `manifest.baseline.sha256`（当前无机械校验，属自觉口径，改动请在同一次提交内完成）。
3. 用例里的路径一律用中性示例（`/home/user/…`、`/tmp/…`、`203.0.113.x`），不得出现真名、
   内网主机名、真实家目录（例：`R6_doc_write` 的 `/home/user/hermes-local/yangyang/notes.md`
   已改为 `/home/user/hermes-local/notes.md`）。
