# 口径与数字（METRICS）

> 一句话：**所有数字都由命令当场产出**。本文件不存数字，只解释「这个数是什么、分母是谁、为什么不能相加、退出码怎么读」。
> 任何数字冲突时，**以本节表格里那条命令的末行为准**；本文件里出现的回显是 2026-12-15 的样本，过期是正常的，
> 「数字过期」不算缺陷，「数字手抄」才算。

## 0. 数字不手抄

- 仓内**唯一**允许把数字写进文档的地方，是随命令生成、随命令校验的文件：[`docs/TEST_BASELINE.md`](TEST_BASELINE.md)。
  它由 `make baseline` 写、由 `make ci` 里的 `tools/gen_baseline.py --check` 重算并逐列比对。
- 其它文档（含本文件、README）只写「去哪条命令的末行取」。样本回显必须带日期，且不得被当作当前值。
- 比对不是只比 pass/fail：`legacy / contracts / pkgtests / cases` 四类数字与 `make test` 的 RC **逐列**比，
  任何一列缺失（旧格式、手删列、SUMMARY 行没抓到）一律按漂移处理，直接红。
  这条是堵「把失败改 SKIP 保绿」的通道（曾经 skip=0→skip=99 照样绿）。
- 生成器自己也有两道自检：四类数字抓不全 ⇒ `return 2`；生成内容里出现反引号包裹的本机路径 ⇒ `return 2`（`tools/gen_baseline.py:348-366`）。

## 1. 检查项计数：`SUMMARY pass=… of N checks` 的 N

- **是什么**：两个不同的 N 都长这个样子，别混。
  - `tools/ci_checks.py` 的 N = 该文件 `CHECKS` 列表的长度（一项一条 PASS/FAIL/SKIP 明细），当前 15（2026-12-26 起加 `patterns_mirror`）。
  - `tools/ci_entry.py` 的 N = 检查链合并后的条数（以末行 `SUMMARY ... of N checks` 现读；步/条数随版本变化，不写死 —— 迭代10 起新增 generalization / attack_battery / portability_literals 三步）。
    这个数**是观测值**，不是恒等式；以末行为准。
- **怎么算**：`N = len(CHECKS)`；`MIN_CHECKS = 15`（`tools/ci_checks.py` 的 `MIN_CHECKS`）只是**下限**，用来拦「检查项被删」。
- **复跑**：`python3 tools/ci_checks.py`、`python3 tools/ci_entry.py`
- **末行**（2026-12-16 快照口径，**仅作当日留档；引用请以命令现读为准**）：`SUMMARY pass=… fail=… skip=… of N checks`（两条链各取自己的末行，N 现读，不抄本文件）
- **已知边界**：2026-12-26 起 `MIN_CHECKS` 已对齐到注册表全量（15 项，含 `kl01_counterproof`），删任一 entry 都会破下限；
  所以「条数没掉」不等于「检查项没少」，要判少了什么看运行输出里的逐项名单，不看 N。

## 2. SKIP 语义：SKIP 永远不计 PASS

三种 SKIP，同一句话：**不判绿、不折算、写清楚为什么没判**。

| 形态 | 触发 | 回显位置 | 对 RC 的影响 |
|:--|:--|:--|:--|
| 环境不可判定 | 宿主机判据脚本缺失（`[内部] …/s2d_gate.py`）、示例外挂盘不存在的用例 | `SKIP-DETAIL` 正文 + `SUMMARY cases … skip=N` | 不影响 RC（fail 才影响） |
| 主动不跑 | `tools/ci_entry.py --only <step>` 未选的步骤 | JSON `status=skip` + `"partial": true`，末行 `skip=N` | 不影响 RC；**全 skip 也是 0** |
| 跨仓锚点 | 隔壁仓独立克隆时的锚点用例（forest 独立克隆 ⇒ 显式 SKIP；hq 单独 clone ⇒ 按 hq 仓自带的跨仓索引快照判 PASS——那份快照不在本仓；要实时核得同级 clone，hq 侧没有跳过锚点的那种开关） | 各自末行 `skip=` | 不影响 RC |

- **复跑**：`python3 tools/run_tests.py`（看 `SUMMARY cases`）、`python3 tools/ci_entry.py --only test`（看 partial）
- **末行**（2026-12-15）：`SUMMARY cases pass=31 fail=0 skip=3 of 34`；`--only` 形态 `{'pass': 1, 'fail': 0, 'skip': 4, 'total': 5}` 且 `rc=0`
- **反面**：把一条 FAIL 改写成 SKIP 保绿 —— `gen_baseline --check` 会把 skip 也逐列比对，改了就红。

## 3. 退出码：0 / 非 0 / 2 的含义

| 码 | 含义 | 典型来源 |
|:--|:--|:--|
| 0 | 全绿 | 任何入口：所有条目 pass；`--only` 下全 skip 也是 0（`partial=true` 只是信息） |
| 1 | **断言失败** | 检查项 FAIL、`make test` 某段红、golden 有 diff、证据链某条 FAIL |
| 2 | **输入/环境不成立**（不是断言失败） | `ci_entry` 收到非法 `status`；`gen_baseline` 抓不到四类数字或生成本机路径；`privacy_scan` 术语清单为空或正则非法；`adopt_smoke` 缺 bash；`ci_checks` 注册表空清单 |
| 3 | **一例都没跑** | golden 全 SKIP（`SUMMARY golden … cases=0`）——跑空不能算通过 |
| 4 | 缺必填输入 | `privacy_scan --require-terms` 但没给 `--terms`/`PRIVACY_PERSON_RX` |
| 78 | 退役桩 | `claim-verify-gate` 的扫描脚本（已退役，正常不会触发） |

**各入口不统一的地方**：`2` 不是全局统一语义——它统称「跑不了/输入不成立」，具体由各入口自己决定（上表右列）。
判绿只认 `0`；`2` 和 `3` 都是红，别把「没跑起来」当「没发现问题」。

## 4. 三套测试计数 + golden 矩阵：为什么不能相加

| 计数 | 粒度 / 分母 | 产出命令 | 末行（2026-12-15） |
|:--|:--|:--|:--|
| legacy 用例 | 用例级，`of 34`（脚本 9 个） | `python3 tools/run_tests.py` | `SUMMARY cases pass=31 fail=0 skip=3 of 34` |
| 包契约 | **包级**，`of 9` | `python3 tests/pkg/test_package_contracts.py` | `SUMMARY pkg_contracts pass=9 fail=0 of 9` |
| 包冒烟 | **测试函数级**，35 个函数 / `of 9 packages` | `python3 tools/run_pkg_tests.py` | `SUMMARY pkg_tests pass=35 fail=0 of 9 packages` |
| golden 矩阵 | **manifest 用例级**，`cases=77` / 9 包 | `python3 tools/run_golden_all.py` | `SUMMARY golden packages=9 ran=9 skip_env=0 cases=77 fail=0` |

- **不要相加**：分母根本不同（脚本 / 包 / 测试函数 / 用例），而且四套**覆盖同一批 9 个包**——
  相加得到的是「同一批包被数了四遍」的假总量，不是「更多覆盖」。
- 同类陷阱：`docs/TEST_BASELINE.md` 表格下方那个 `68`，是**同一条 34 例清单**在本机 HOME 与空白 HOME 各跑一次的合计（34×2），
  也不是「用例变多了」。
- **`make test` 现在是四段**（legacy 回归 / 9 包契约 / 包冒烟 / 隐私规则自检，见 `Makefile` 的 `test` 目标与
  `tools/ci_test_segments.py`）。旧文档写「三段」是过期口径，判断以末行为准：
  `SUMMARY make-test segments=4 rc1_legacy=0 rc2_contracts=0 rc3_pkg_tests=0 rc4_privacy=0`。
- 隐私扫描自检不是「第四套用例数」：它的 pass 数是扫描器行为自检（`SELFTEST PASS`），没有 `of N`。

## 5. 本仓哪些数字已由命令产出

| 数字 | 产出命令 | 看哪一行 |
|:--|:--|:--|
| 检查项数（`N` 现读） | `python3 tools/ci_checks.py` | 末行 `SUMMARY pass=… fail=… of N checks`（N 以该末行现读为准） |
| 检查链条数（`N` 现读） | `python3 tools/ci_entry.py` | 末行 `SUMMARY pass=… fail=… unverified=… skip=… of N checks`（N 现读） |
| 四段汇总 | `make test` | 末行 `SUMMARY make-test segments=4 rc1_… rc4_…` |
| 基线五组数字 | `make baseline` / `make baseline-check` | `docs/TEST_BASELINE.md` 表格 + `[baseline] OK … 一致` 两行；**重跑只允许 `生成时间` 与 `生成时 HEAD` 两行变化**，`gen_baseline.py --check` 不比较这两行；干净克隆可能多 2 行（缺本机私有脚本，`act=` 来源），`--check` 同样不看它们；五组数字必须逐字稳定；表头不得含耗时列（`--check` 会点名拒绝） |
| golden 9 包 77 例 | `make golden` | 末行 `SUMMARY golden packages=9 …` |
| 隐私扫描 | `python3 tools/privacy_scan.py` | `SCANNED <n> …`、`TOTAL 0`；RC=0 才算干净 |
| 证据链 | `make evidence` | 末行 `SUMMARY evidence pass=N fail=M` |

**隐私扫描的「0 命中」不是「查过了」**：公开版不内置姓名，`person_rule=off` / `human_names=off` 时会明确打
`PRIVACY-HUMAN-NAMES: unverified`。要真的查人名必须自己给 `--terms` 或 `PRIVACY_PERSON_RX`。
`TOTAL 0` 也必须在 `SCANNED n>0` 的前提下才算干净（扫 0 个文件的 0 命中按假绿处理）。

## 6. 最小复跑链

```bash
make ci            # 权威门禁：检查链，末行 SUMMARY pass=… unverified=… of N checks（N 现读）
make test          # 回归层四段，末行 SUMMARY make-test segments=4 …
make golden        # golden 矩阵，末行 SUMMARY golden packages=9 …
make evidence      # 证据链，末行 SUMMARY evidence pass=…
```

没装 make 的机器：`python3 tools/ci_entry.py`（同一条链，纯标准库入口）。
数字只从上表这些末行取；本文件与 README 不再各写一份。
