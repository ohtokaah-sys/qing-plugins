# tools/golden — golden 矩阵的覆盖口径与可移植性登记

> 脱敏声明：本目录随仓公开，属**公开版 / desensitized public edition**——用例路径一律中性
> 示例（`/home/user/…`、`/tmp/…`、`203.0.113.x`），不含真实姓名、内网主机名、真实家目录、
> 真实私网地址；基线里的 `<HOME>`/`<TMP>`/`<HOST>` 是沙箱占位，不是录制机的真实值。

本目录是 `make golden`（`tools/run_golden_all.py` → `tests/golden/run_matrix.py`）的数据面：
每个包一个目录，`manifest.json` 声明用例清单与哈希，`baseline.json` 冻结逐字期望输出。

## 1. 记数口径（2026-12-14 修订）

- `SUMMARY golden packages=9 ran=9 skip_env=0 cases=77 fail=0`：**cases = 真正执行过的用例数**，
  精确含义是「Σ 未被整包 SKIP 的包的 manifest 用例数」。
- 2026-12-14 修正：原实现把 SKIP 包的用例也计进 `cases`，于是 `GOLDEN_FORCE_SKIP=1` 全 SKIP
  时 SUMMARY 仍是 `cases=77`——77 条一条没跑却写成 77，与本节口径自相矛盾（评审 5 指出）。
  现在 SKIP 包返回 0，全 SKIP 演练实测 `cases=0` 并直接命中退化判据（`ran==0` / `cases==0`）：
  ```
  $ GOLDEN_FORCE_SKIP=1 make golden
    → SUMMARY golden packages=9 ran=0 skip_env=9 cases=0 fail=0
    → FAIL 退化输入：全部包被 SKIP …   RC≠0
  ```
  SKIP 掉多少包由 `skip_env` 报，不再混进 `cases`。
- 若将来确有整包不可跑，做法是：把该包用例从 `cases` 里移出，写进 `manifest.json` 的
  `deferred_cases`（含 id + 原因 + 复跑判据）。`env_restricted` 字段当前无包使用；
  重新引入须在此处登记并与 `run_golden_all` 同步改口径。
- 用例级环境依赖写在 `cases[].env_deps` / `env_dep_reason`，包级汇总写在 `manifest.portability`。
  这两个字段不参与比对，只做登记；判据与实测见下文第 3 节。
- **矩阵自体密闭**：`run_matrix.py` 在跑任何用例前把环境钉成一套可复现值（临时 HOME、沙箱内
  TMPDIR、部署指针清零、根域判据库指到沙箱空目录）。基线里的 `<TMP>` / `<HOME>` / `<HOST>`
  三个占位就来自这套值 ⇒ 基线不再绑定录制机的家目录、主机名、`/etc` 部署状态。
  逐字节验收见第 5 节；钉法的改动等于改了**全部**基线的前提，按第 4 节第 4 条处理。

## 2. 当前覆盖

| 包 | 用例 | 已执行 | 环境依赖 |
|:--|--:|--:|:--|
| claim-verify-gate / conclusion-anchor / cron-create-gate / injection-guard / intent-drift-guard / memory_summary_hook / system_prompt_stability | 各 3 | 21 | 无 |
| destructive-gate | 36 | 36 | 无（2026-12-13 密闭化，见 §3） |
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

唯一曾经的隐性依赖是 `L18_norm` 用 `$HOME/proj/../x`，输出随 `$HOME` 布局变化（空白 HOME 下实测
`DIFF 1/20 / L18_norm`）。已把该用例入参改为绝对路径 `/home/user/proj/../x`：归一化语义
（`..` 折叠 + 家目录归一）不变，期望仍是 `<HOME>/x`，但不再依赖 runner 的 `$HOME`。
代价：不再逐字冻结 `~` 展开后的字面量——该行为由生产使用覆盖，不进逐字基线。

### destructive-gate —— 36 例全部执行，0 环境依赖（2026-12-13 密闭化）

```
$ python3 tests/golden/run_matrix.py destructive-gate   → OK 36 cases, 0 diff   RC=0   （本机）
$ docker run --rm -u $(id -u):$(id -g) -v "$PWD":/w -w /w -e HOME=/tmp/h python:3.11-slim \
    bash -lc 'mkdir -p /tmp/h; python3 -m pip install -q --user pyyaml; \
              python3 tests/golden/run_matrix.py destructive-gate'
                                                        → OK 36 cases, 0 diff   RC=0   （容器）
```

容器命令一律带 `-u $(id -u):$(id -g)`：以 root 跑会把 `__pycache__` 以 root 属主写进挂载的仓，
之后非 root 的本机跑会被那份不可写缓存绊到。

两条命令的 **stdout 逐字节相同**（`SANDBOX hermetic: …` + `OK 36 cases, 0 diff`），
sha256 见同次提交的交付说明（I4-G）。

历史（同日 CI 红，PR #13）：容器里 `HOME=/tmp/h` ⇒ 沙箱建在 `/tmp` 下 ⇒
`_TMP_PREFIXES` 命中「临时目录产出重定向」⇒ `S1_existing_file` / `S2_new_file` /
`S3_tmp_output` 判定整体翻转；`N1_foreign_ssh` 文案随部署库变。四条根因：

1. 沙箱父目录取 `~/.hermes/cache`，HOME 一变就整个掉进 `/tmp`；
2. 重定向目标用 `expanduser("~")` 展开，基线里固化的是**录制机**的真实家目录；
3. 行内归一化只认单段家目录字面量，嵌套 HOME 残留；
4. `N1` 的 NET-001 文案来自部署判据库 `/etc/…`，主机名还经 `~/.hermes/l0_hosts.yaml` 归一。

修法（`tests/golden/run_matrix.py`）：`_sandbox_base()` 显式排除 `/tmp`（`/var/tmp` 优先）+
`HOME=<TMP>/home` + `TMPDIR=<TMP>/tmp` + `HERMES_*/DG_*/DESTRUCTIVE_GATE_*` 清零 +
显式 `HERMES_OUTPUT_SLUG=golden`（钉住 `_output_slug()` 的第①条解析路径——否则产出区 slug
靠「沙箱目录名恰好叫 hermes_home」这种巧合成立）+ `pin_deployment_pointers()` 把三个根域指针
（ROOT_DIR、ROOT_PATTERNS、ROOT_FLAG）指到沙箱空目录**并刷新 `_patterns` 缓存**
（`rules/patterns.py` 在 import 时就缓存了判据，且各模块是值拷贝，只改指针不刷新缓存等于白改）
+ 归一化改为 HOME→`<HOME>` 先替、TMP→`<TMP>` 后替。

代价（明说）：**部署判据库的逐字文案退出 golden**——`N1` 现在断言仓内 `patterns.yaml` 的文案。
要人工比对「部署库在位」口径：

```
$ GOLDEN_DEPLOYMENT=1 python3 tests/golden/run_matrix.py destructive-gate
  → 预期只剩 N1_foreign_ssh 一条 diff（部署文案 vs 仓内文案），判定仍同为 block
```

`N1b_net_offenders`（纯函数，清单文件位置由 fixture 的 `HERMES_HOME` 决定）覆盖同一判定逻辑，
两个口径都不依赖文案。两次重录基线各只 splice 一条：判据源固定时改了 `N1_foreign_ssh`，
slug 钉死后改了 `S3_tmp_output`（`产出区/hermes_home/…` → `产出区/golden/…`）。每次重录前都把
旧基线复制到仓库外留档、逐条比对确认其余条目逐字未变（`fail=0` 是重录后的结果，不是把 diff 抹平）。

## 4. 用例维护约定

1. 新用例先写到**副本**里用 `--record` 录基线，再只把新增那一条 splice 进 `baseline.json`——
   不要整体重录覆盖，否则任何漂移会被静默吸收。
2. 改用例文件必须同步 `manifest.json` 里该条的 `sha256`；改 `baseline.json` 必须同步
   `manifest.baseline.sha256`（当前无机械校验，属自觉口径，改动请在同一次提交内完成）。
3. 用例里的路径一律用中性示例（`/home/user/…`、`/tmp/…`、`203.0.113.x`），不得出现真名、
   内网主机名、真实家目录。例：`R6_doc_write` 的入参原带一层本机用户名目录段
   （`/home/user/hermes-local/<用户名>/notes.md`），已改为 `/home/user/hermes-local/notes.md`。
4. 改 `run_matrix.py` 的**环境钉法**（沙箱父目录、HOME/TMPDIR、部署指针、归一化顺序）= 改了
   全部基线的前提：必须重跑本机 + 容器两条命令、确认 stdout 逐字节一致、并只 splice 真正变了
   的条目（本次只有 `N1_foreign_ssh`）。只在本机绿就提交，等于把环境依赖重新种回去。

## 5. 复跑与验收（逐字节口径）

```
# ① 本机
$ make golden            → SUMMARY golden packages=9 ran=9 skip_env=0 cases=77 fail=0   RC=0
$ make ci                → pass=14 fail=0                                              RC=0
# ② 容器（干净环境，HOME 故意指到 /tmp 制造最坏情况；-u 防 root 写 __pycache__ 进仓）
$ docker run --rm -u $(id -u):$(id -g) -v "$PWD":/w -v <scratch>:/out -w /w -e HOME=/tmp/h python:3.11-slim \
    bash -lc 'mkdir -p /tmp/h; python3 -m pip install -q --user pyyaml >/dev/null; \
              python3 tests/golden/run_matrix.py destructive-gate > /out/container.stdout 2>/dev/null'
$ diff -u <本机 stdout> /out/container.stdout        → 空（逐字节一致）
```

`deferred_cases`：无——36 条全部真实执行，未下沉任何用例。本仓没有「本质依赖真实部署」的用例：
`N1` 的文案依赖已用「判据源固定」解决，仍留在 `cases` 内计数。
