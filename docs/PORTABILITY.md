# 可移植性自证（clone 下来就能跑）

> 目的：让**另一个 agent 或另一台机器**拿到**本仓（`qing-plugins`）**之后，能用一条命令判断「它是不是只在我这台机器上能跑」。
> 这份声明**只给本仓背书**：同级仓（`progressive-disclosure` / `capability-forest` / `hq` 等）的状态由它们自己的副本各自出证，本文件不替它们打分。
>
> 本版起，文内所有数字都由 `scripts/portability_check.sh` **现读打印**——你粘命令得到的回显，就是下面表格的来源。表与实测漂移时，`--verify-doc` 会直接红（见 §3），不靠人记。

## 0. 上一版为什么是假绿（先看这个）

上一版第 23 行那条命令，照抄跑出来是这样：

```
$ grep -rn '/home/[a-z]\+/\|主机名正则' --include=*.py --include=*.sh --include=Makefile --include=*.yml . | grep -v '\.git/'
（共 23 行命中）
```

命中全是 `/home/user/` 这类**占位**路径，以及 `tools/privacy_scan.py` 里那条规则自己的字面量「主机名正则」。而上一版表里写的是「0 处 / RC=0」。

根因两条：

1. 命令是手写的正则，与仓内真正的口径（`tools/privacy_scan.py`：认占位白名单、认 vendor/密钥/主机名/IP 分类）不是一回事 —— **口径不一致，照抄即假绿**。
2. `grep ... | grep -v ...` 的 `RC` 取的是管道最后一个 `grep` 的退出码，恒为 0，`echo RC=$?` 什么也没证明。

修法：命令不再由人写。静态口径**直接复用** `tools/privacy_scan.py`（不另写正则），动态口径固定为「`cp -a` 到临时目录 + 空 `HOME` + 最小 `PATH` 跑 `make ci`」，两者收进一个脚本，表格由脚本打印。

## 1. 怎么跑（一条命令）

```bash
bash scripts/portability_check.sh
```

脚本现读输出（本机 2026-12-15 实测，下面这段是原样粘贴，未手改）：

```
<!-- portability:matrix -->
| 仓 | 路径/主机名/IP/密钥命中 | 干净环境 ci_rc | 结论 |
|---|---:|---|---|
| `qing-plugins` | 0 | 0 | PASS |
<!-- /portability:matrix -->
SUMMARY portability rows=1 pass=1 fail=0 skip=0 口径=privacy_scan 规则 + 空 HOME make ci
```

> **机器比对块里只放本仓**。同级仓（progressive-disclosure / capability-forest / ohtokaah-sys / qing）的行**不进标记块**：它们各自的改动能随时让这些数字变，把别人的仓写进"必须逐字匹配"的表里，等于给自己造一个随时会红的假红闸。同级仓的写法只是脚本用法（`bash scripts/portability_check.sh ../某仓`），跑出来的行照实看，不进本文件的验收口径。历史上这张表写过五仓全绿，其中四行是别的仓的状态，本版不再替它们背书。

表格的读法：

- 「路径/主机名/IP/密钥命中」= `PATH`、`HOST`、`IP`、`SECRET` 四类命中之和，必须为 **0**。分类名取自 `tools/privacy_scan.py` 实际发出的值；这里曾写成 `KEY`，而扫描器从不发这个分类 —— 于是密钥命中一律算不进这一列，扫描器红、矩阵绿。
- 「干净环境 ci_rc」= 空 `HOME`、`PATH=/usr/bin:/bin` 下 `make ci` 的退出码，必须为 **0**；仓里没有 `Makefile:ci` 目标的记 `n.a.`（不是绿也不是红，靠 §4 的依赖表兜住）。
- 「结论」只有三值：`PASS` / `FAIL` / `SKIP(n.a.)`。`SKIP(n.a.)` = 这一行的 ci 那一维根本没验：不进 `pass=`、进 `skip=`。把它写成 `PASS` 就是假绿——「没验」和「验过且干净」是两件事。
- 「未测量」 ≠ PASS：同级目录没有那个仓的 clone 时，脚本不替它背书，也不沿用旧数字。

同级仓的行是可选的：`bash scripts/portability_check.sh ../some-clone` 会把参数里的仓也测一遍（按 `git remote` 认仓名，不看目录叫什么）。只测本仓时表里就只有一行。

## 2. 两条口径在脚本里长什么样

| 口径 | 实现 | 判据 |
|---|---|---|
| ① 静态 | `python3 tools/privacy_scan.py --root <仓>`，只做分类聚合，不另写正则 | `PATH`/`HOST`/`IP`/`SECRET` 命中数 = 0（分类名必须与扫描器实际输出的一致，否则命中数恒为 0） |
| ② 动态 | `cp -a <仓>/. <临时目录>`，再 `env HOME=<临时目录>/emptyhome PATH=/usr/bin:/bin make ci` | `RC=0`（无 `ci` 目标 → `n.a.`，结论记 `SKIP(n.a.)`，不记 `PASS`） |

② 的红是有意义的红：换掉 `HOME` 与 `PATH`，本机私有环境（venv、用户级配置、`~/.local/bin`）就进不去；缺 `git`/`make`/`python3` 会先红在依赖检查上——那也是对的信号，本仓不静默降级。

## 3. 防手抄漂移：`--verify-doc`

```bash
bash scripts/portability_check.sh --verify-doc
```

它把本文 `portability:matrix` 标记块里的表逐行与实测比一遍：按仓名在同级目录找 clone（`PORTABILITY_CLONES="仓名=/路径,..."` 可显式指定），任何一行数字不符 → `RC=1`；找不到 clone 的行打印 `SKIP`，**不计绿**。

## 4. 已知的「非本机依赖」与处理方式

| 依赖 | 谁需要 | 缺了会怎样 | 怎么补 |
|---|---|---|---|
| `git` | 基线/元数据检查 | 显式报缺并 `RC!=0` | 装 git |
| `make` | 仅 `make xxx` 这层糖 | 用等价 Python 入口即可（见 §7），**不是**不可用 | 想用 make 就装；Windows 不必 |
| `python3 ≥3.10` | 全部 | 语法/标准库差异 | 升级 python |
| 质量自检工具（vendor 进各仓 `tools/` 目录） | `pd` / `forest` / `hq`（本仓不持有） | **已改为仓内 vendored**，不依赖外部路径 | 无需动作；各仓副本旁另有来源声明 |
| 跨仓锚点（`anchors`） | `forest` / `hq` | **不一样，分开记**：`forest` 单独 clone 时显式 `SKIP`（**不计 PASS**）；`hq` 单独 clone 是**快照 PASS**——hq 仓自带一份跨仓索引快照（**该文件在 hq 仓内，不在本仓**），含 `qing-plugins` 的 9 个包；快照指向上游某历史提交，**该 SHA 在 2026-12-16 重写后不可达**，要复跑以 hq 仓内那份快照文件的当前值为准 | 各自末行 `skip=` | 不影响 RC |

## 5. 两个坑（我们踩过，别人会再踩）

1. **`SKIP` 不是 `PASS`**：早期版本把跳过的检查也计入通过数（`pass=3` 与 `pass=4` 之争就是这么来的）。现在每个检查项只产生 `PASS / FAIL / SKIP / UNVERIFIED` 之一（`UNVERIFIED` = 环境不满足/缺受保护锚，无法核，fail-closed），`SKIP` 不进 `pass=`。
2. **生成器写进被提交文件的东西，按生成器分开说**：本仓 `tools/gen_baseline.py` 重跑后，只允许 `生成时间` 与 `生成时 HEAD` 两行变化（`docs/TEST_BASELINE.md` 表头已去掉耗时列——本机速度不是仓库事实，`--check` 会点名拒绝加回）；别仓的质量基线生成器（不在本仓，名字即各仓自己的 gen_quality_baseline，故此处不写成路径）只允许 recorded_at 一行变化。看到别的数字变了，说明基线与实测脱钩了，不是「重跑的正常噪声」。

## 6. 口径边界（不越界判定）

- **vendor 名（供应商/模型名）属发布口径，不是可移植性**。脚本把它单列在明细里、不计入命中数：所以 `hermes-capability-forest` 的明细会看到 `vendor=2`（它的能力文档正常提厂商名），而可移植性命中仍是 0。发布口径由各仓自己的 `privacy_scan` 门禁负责，本脚本不改判。
- **同级仓的行只是本机样本**，不构成对他仓的验收；他仓的可移植性由他仓自己的 `make ci` 说。
- 本脚本不跑 `git history` 维度（历史 blob 里的旧路径见 `KNOWN_LIMITS.md` KL-15），只看**当前工作树**。

### 工作树里还有 `/tmp` 字面量（如实口径，2026-12-16 实测）

本仓**不是**「已无 `/tmp` 引用」——工作树仍有写死的临时路径，多为 demo/fixture/示例与沙箱默认值：

```bash
grep -rn --binary-files=without-match "/tmp" . --exclude-dir=.git --exclude-dir=__pycache__ | wc -l   # 实测 116
grep -rl --binary-files=without-match "/tmp" . --exclude-dir=.git --exclude-dir=__pycache__ | wc -l   # 实测 40 个文件
# 按目录：packages 35 / tools 30 / legacy 19 / tests 17 / docs 7 / demo 6 / 根目录 2
```

**部署依赖只看 `TMPDIR`**（未设回落到 `/tmp`，见 `KNOWN_LIMITS.md` 的实测段），不看这些字面量；
运行期真正取临时目录的两处（`quickstart/check.sh`、`scripts/adopt_smoke.py`）已改用 `tempfile`。数字变了 = 有人新增了写死路径，先确认它是不是 fixture。

## 7. 没有 make、或者在 Windows 上跑什么

`make ci` 现在只是糖：真身是纯标准库单入口 `tools/ci_entry.py`。退出码三值：**0** = 无 fail 且无 unverified（全绿，可含 skip）｜**1** = 有 fail｜**2** = 无 fail 但有 unverified（fail-closed：缺受保护锚/key 等环境不满足，不许当成功）。

| 场景 | 命令 | 验证状态 |
|---|---|---|
| 有 make | `make ci` | 本机实测 `RC=0`（前提：受保护锚可解析且 key/环境齐备；无锚/无 key 的 fresh clone 实测 `RC=2`，unverified>0） |
| 有 python、没 make（Linux/macOS） | `python3 tools/ci_entry.py` | 本机实测 `RC=0`（同上前提），末行 `SUMMARY pass=… skip=… of N checks`（**N 以命令现读为准**，N 是 records 数含锚记录，不抄旧数） |
| Windows PowerShell | `python tools\ci_entry.py` | **未实测**（本机无 pwsh）。入口只用标准库；`python tools/ci_entry.py --list` 这半截在本机实测 `RC=0`，与 Windows 的差别只在路径分隔符 |

机器读用 `--json`：stdout **整份**是 `{"checks":[…],"summary":{…},"rc":N,"partial":bool}`，可直接 `json.load`。
成功的 `--json` 路径 stderr **必须是 0 字节**（只有错误才走 stderr）：`python3 tools/ci_entry.py --json 2>/tmp/e.out >/dev/null` 之后 `wc -c </tmp/e.out` 应为 0。

**`status` 只有小写四态 `pass` / `fail` / `skip` / `unverified`**（三条共用契约之一：JSON 单对象 / 小写四态 / 非法值→非零）。子检查器若吐出集合外的值（含大写 `"PASS"`），
入口会往 stderr 报「非法 status」、点名是哪一步并让进程 `rc=2`、**不输出 JSON** —— 不认识的状态不许原样进 JSON，
否则下游按 status 计数会把它静默吞掉。（契约用例：`tests/ci/test_ci_entry_contract.py`，含大写 `PASS` 的变异体。）

**`--list` 只打步名**：一行一个、无装饰、无缩进，可直接喂 `--only`（`--only $(python3 tools/ci_entry.py --list | tr '\n' ',')`）；
步名到命令的对应说明在 `--help` 的 epilog 里。`--only <步骤名>`（逗号分隔可多选）的语义：未选的步骤各记一条 `skip`，
`rc` 按三值出口：有 `fail` → 1；否则有 `unverified` → 2（例：`--only privacy_scan` 在 person 规则未注入的环境 → `unverified=1`、`rc=2`，实测 2027-01-02）；否则 0（未选步的 skip 本身不让 rc 非 0）。JSON 带 `"partial": true`。

```bash
python3 tools/ci_entry.py --list
python3 tools/ci_entry.py --only privacy_scan --json     # → partial:true, 未选步骤 skip；rc 随该步：无 person 规则时 unverified=1 → rc=2（2027-01-02 本机实测）
```

> JSON 模式**不**打末行 `SUMMARY`：`cmd > f 2>&1` 会把那行尾巴混进同一份文件，`json.load` 当场 `Extra data`。
> 计数不因此漂移——两种模式从同一份记录渲染（文本模式的末行 `SUMMARY pass=… fail=… skip=… of N checks` 只是渲染结果）。

文档闸本身也有红法：`--verify-doc` 遇到「表里的仓在本地找不到 clone」时**判红**（`SKIP` 不许当通过——
核不了就是没证），并把缺的仓名列出来、提示用 `PORTABILITY_CLONES="仓名=/路径"` 指定。改这道闸后先跑
`bash scripts/portability_check.sh --selftest`：它假造一行「不存在的仓」，必须非 0，否则说明闸被改成了纸糊。

跨平台细节：`quickstart/check.sh` 与 `scripts/adopt_smoke.py` 里取临时目录已改成 `tempfile.mkdtemp`（不再用 `mktemp` / 固定 `/tmp`）；
`scripts/adopt_smoke.py` 用 `pathlib` 拼路径。`quickstart/check.sh` 本身仍是 bash（它是「拿到仓的人」的 30 秒入口），
Windows 侧需要 Git-Bash 或 WSL 才能跑 —— 缺 bash 时 `adopt_smoke` 直接 `RC=2` 报缺，不静默跳过。
