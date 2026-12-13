# KNOWN_LIMITS

> 显式债务清单：每条写「现状 / 风险 / 为什么暂不拆 / 将来怎么拆」。
> 原则：**能被机械证明的才准写**；这里列的都不是「已知风险，已记录」式免责，而是有编号、有复跑方式的债。
> 最近更新：2026-12-13

## KL-01 `wide_except` 两套口径：权威是谁（外部评审 B-新-1）

- **权威口径＝`make ci` 的 `except_reason`**（`tools/check_except_reason.py`）：规则是「宽 except 必须带 `# reason:` 说明为什么可以吞」；
  条数以脚本末行为准（2026-12-13 实测：`宽 except 无 reason 合计 0 处，覆盖 0 个文件（扫过 87 个 .py）；grandfather 记账 0 处`，
  `--strict` 通过）。总数不在文档里手抄，跑命令看。
- 外部工具 `quality_selfcheck` 用另一套口径（`wide_except` 必须为 0），本仓**不采纳为阻断项**，原因：把全部
  兜底 except 收窄成具体异常类型，会让「非预期异常类型」直接冒到 hook 外层——那是更差的工程实践
  （等于用更脆的代码换一个更好看的数字）。
- **判定**：两者不一致时不改代码迎合数字；`make ci` 绿＝本仓口径达标，`quality_selfcheck` 的 wide_except
  计数只作外部视角参考，已在此登记差异与理由。
- 口径一致性由 `make ci` 的 `except_policy` 检查守住（下方 marker 被删即红）。

AUTHORITY-MARKER: except_reason=authoritative; quality_selfcheck.wide_except=advisory
## KL-02 `cost_verify.py` 规则自身异常时本次放行（fail-open）

- **现状**：`_cost_gate_check_inner` 的 COST-001 规则若自身抛异常，走 `logger.warning` + 本次放行，避免计价故障误伤用户。
- **风险**：计价模块坏掉时，成本闸静默失效（有日志但无拦截）。
- **暂不拆**：改成 fail-closed 会让计价抖动直接阻断生产任务，误伤面大于收益；且已有日志可被巡检发现。
- **将来怎么拆**：接入「degraded 状态」上报（与 KL-03 同一套），连续 N 次降级升级为硬阻断。

## KL-03 三处降级已接线留痕（原「只写 reason 未发告警」已修）

- **现状（2026-12-13 修）**：`intent-drift-guard` 的 `chmod 600` 失败、`l0-safety-guard/media/gate.py` 的
  `flock` 解锁失败、`cost_verify` 的成本上限告警发送失败——三处现在都调 `degraded()`，
  写 `$HERMES_HOME/state/degraded.jsonl`（ts/where/detail），不再静默。
- **机械守**：`make ci` 的 `degraded_channel` 检查三件事（三份助手逐字节相同、真调用会写留痕、三个站点确实接线）；
  变异验收：改坏任一份助手 → rc=2；把 `degraded("cost.alert_failed"` 改名 → rc=2。
- **残留**：留痕文件本身没有消费者（没人定期读它）——下一步要么接巡检 cron，要么在 E6 里纳入台账；
  在此之前「留痕 ≠ 有人看」，别把它当成已闭环的告警通道。

## KL-04 `legacy_xcopy_backup.main` 223 行 / CCN 23

- **现状**：`legacy/` 下的回归脚本 `main` 单体 223 行，CCN 23。
- **风险**：夹具难改、难定位；但它不在生产判据路径上。
- **暂不拆**：legacy 夹具的价值是「冻结历史行为」，大改会让回归基线失去可比性；且不影响运行时。
- **将来怎么拆**：只把「造夹具 / 断言 / 汇报」三段拆开，不动断言内容（可先在新分支跑一轮确认 9/9 不变）。

## KL-05 `tools/refactor_admission.py::check` 96 行 / CCN 38

- **现状**：准入检查的规则串联在一个函数里。
- **风险**：新增一条规则就要动这个函数，容易误伤已有规则。
- **暂不拆**：它只被 `make ci` 调用，改动收益低于风险（本轮已把更危险的成本闸拆完）。
- **将来怎么拆**：按 A1–A8 检查项拆成 `_check_aN()` 列表驱动，规则表外置到 yaml。

## KL-06 `claim-verify-gate` golden 3/3 全 null（包已退役）

- **现状**：扫描脚本 `scripts/claim_verify_gate.py` 自 2026-10-08 起是拒止桩（`sys.exit(78)`），
  `__init__.py:27-30` 只认 `returncode == 1` ⇒ `_scan()` 恒 `None` ⇒ 转换恒 `None`；
  golden 3 例锁定的正是这条「恒 None」路径（`tools/golden/claim-verify-gate/baseline.json` 全 `null`）。
- **风险**：该包 golden 只证明「不崩、不改回复」，不证明判据；`tests/test_smoke.py` 2 例同理（桩状态下恒 PASS）。
- **处置**：不拆。判据本身是「正文里有没有 grep/ls 形态」的文本自证，复活它无意义（见包内 README「为什么退役」）。
- **将来若真要恢复**：先把判据改成读事实源（文件 stat / 命令回显），再撤桩并在 `_scan` 接受 78 之外的真实退出码。

## KL-07 legacy 夹具的模块定位（2026-12-13 迭代 2 已修，双 HOME 实测同基线）

- **现状**：9 条 legacy 夹具统一按 `HERMES_ROOT/` → 仓内 `packages/` → 本机 `~/.hermes/plugins/`
  顺序定位被测包；`legacy_media_and_nas_fixes` 另有 `_send_media_safe_path()` 接缝，把本机安装的
  send-media-safe.sh（不在本仓）指向临时桩脚本（不写真实 HOME）。
- **实测**（2026-12-13 12:00，验证树 `253393c`，用 `git archive` 导出到 /tmp 的干净树，不是脏工作树）：
  本机 HOME 与 `HOME=$(mktemp -d)` 两处 `make test` 均为 `SUMMARY pass=9 fail=0 skip=0` /
  `pkg_contracts pass=9 fail=0 of 9` / `pkg_tests pass=18 fail=0 of 9 packages` / `rc=0`。
- **前置条件**：`legacy_wrapper_norm_20261112.py` 会 `mkdtemp` 在 `$HOME/.hermes/cache/scratch` 下，
  空 HOME 时自己 `makedirs` 建目录（撤掉这行会立刻 `FileNotFoundError`，已做变异验证）；其余夹具的临时树
  走系统 `TMPDIR`（未设则 `/tmp`）⇒ 需 `$HOME` 与 `TMPDIR` 可写。
- **残留边界**：夹具仍会在 `$HOME` 下建临时目录（实测：`legacy_nas_gate` 的临时闸门落在
  `$HOME/.hermes/cache/scratch/nasgate-test-*`）⇒ 需 HOME 可写；只读 HOME 未测。
- **覆盖度**：`legacy_gw002_doc_mentions` 的 CASE6/CASE7 原读生产文件与历史产物目录，隔离 HOME
  下会静默少跑 2 条；已改为按记录形状合成夹具，两套 HOME 都跑满 10 条 PASS、断言口径不变。

## KL-08 `fixture_transcribe_retry` 反例 2 仍红

- **现状**：`merge` 写入把 `decision='no_text'` 行覆盖（`raw='SHOULD-NOT-LAND'`），RC=1；私有工具 transcribe 的 L889-917 那条 UPDATE 带 `AND decision='error'`，说明该写入走的是另一条路径。
- **风险**：重试可能覆盖已成功识别的记录，丢正文。
- **暂不拆**：属 `~/hermes-local/yangyang/journey/tools` 的私有工具，不在本仓；且需先读清 merge 全链。
- **将来怎么拆**：定位真正写入点（疑似 `INSERT OR REPLACE`），改成「仅覆盖 decision='error' 的行」，夹具转绿。

## KL-09 mode-gate R2 簇 9 条未定位

- **现状**：`~/.hermes/scripts/fixtures/mode_gate/` 只有 外部夹具 verify_auth_words（位于本机脚本目录，不在本仓）（20/20 pass、rc=0），R2 簇不在该目录。
- **风险**：9 条红/绿状态不明。
- **暂不拆**：缺夹具路径，无法判定环境还是回归。
- **将来怎么拆**：由小D 提供夹具名/复跑命令后逐条判定。

## KL-10 私有工具 `transcribe` 与本仓的边界

- **现状**：本仓只发「能公开的部分」，`~/hermes-local/yangyang/journey/tools` 属私有部署。
- **风险**：评审会把私有工具的缺陷算到公开仓头上，或反过来以为公开仓包含它。
- **处置**：README「公开边界」四段式待补（Q7-2），其中明确写「本仓不含私有部署工具」。

## KL-11 空白 HOME 下 xcopy 的 N5/N5b 与门禁分歧（2026-12-13 已定位并关闭）

- **现象**：`legacy_xcopy_backup_20261122.py` 的 `N5 同目录 .bak.s2d-<ts>→放行` 与 `N5b 同目录 .bak(mtime)→放行`
  两条，在外部复核的空 HOME 环境里得到 `act=block`，门禁理由「🚫 破坏性操作门禁 · rm -rf 递归删除 … 无最近备份」，
  夹具期望 `pass` ⇒ 脚本 rc=1，整仓 `pass=8 fail=1`、RC=2。
- **根因（2026-12-13 定位）**：这两条的「放行」走 `_backup_attributable` → 宿主机 `[内部] $HERMES_HOME/scripts/s2d_gate.py`
  的 `is-valid-backup` 归因判据。该脚本是 §2D 运行时执法者、**不在本仓库**；它不存在时门禁 fail-closed，
  任何实现都给不出「放行」。外部环境的 HOME 里没有这个脚本，两条只能 block。
- **为什么本机 8 次复跑都 21/21 全过**：复跑只换了 `HOME`、没清 `HERMES_HOME`（本机 export 了它）——
  门禁按 `HERMES_HOME` 解析判据脚本，仍然找到本机那份。`HOME=$(mktemp -d)` 不是干净环境；
  真正干净的复现是 `env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) make ci`（实测 rc=1，失败项即本条目）。
- **处置**：判据脚本缺失时这两条**显式 SKIP**（`SKIP-DETAIL` 行 + `CASES ... skip=N` + `SUMMARY cases`），
  不折算成 PASS、也不记 fail；`tools/gen_baseline.py` 的空白口径同步清掉 `HERMES_*`/`DG_*` 部署指针，
  `--check` 收紧为「本机 HOME 与空白 HOME 两行都必须与实测一致」。修后
  `env -i … make ci` 实测 RC=0（用例级 pass=18 / skip=3，skip = C15 外挂盘缺失 + N5/N5b 判据缺失）。
- **判据态度不变**：没有把 block 改成 pass，也没有为凑绿改断言——本环境判不了就显式判不了。

## KL-12 quality 棘轮按单指标比较，正向重构会误红（未改判据）

- **现象**：`tools/quality_checks.py` 的红线是逐指标比的——`:220-227` 里 `file_lines` 或 `func_max` 任一大于基线就记 `WORSE`。拆分长函数会让 `func_max` 下降、`file_lines` 上升，整体变好的改动照样判红；合并小函数则反向误红。
- **风险**：把「拆函数 / 合并函数」这类正确重构挡在门外，诱发「为了过闸不改」的反向激励。
- **已有缓冲**：`:248` / `:272` 记录 `debt_totals`（全仓违规总量），`--assert-debt`（`:312`）按总量是否上升判定；但 `make quality` 仍先跑单指标红线，所以缓冲不消红。
- **处置**：本轮不改判据（红绿语义＝须先问）。遇到这类误红，在 PR 里贴 `make quality` 原文与两个指标的前后值，按 KNOWN_LIMITS 记账（基线 `tools/quality_baseline.json` 只在人工确认后由 `python3 tools/quality_checks.py --write-baseline tools/quality_baseline.json` 重生成，不手改）；判据改成复合债分属独立提案，须配夹具验收。

## KL-13 缺 PyYAML 时 NAS 闸门静默回落兜底规则（2026-12-13 定位）

- **现象**：`packages/l0-safety-guard/checks/gate.py` 的 NAS 闸门规则从 YAML 文件读；`yaml` 导入失败时它不报错，只记一条 `degraded("l0.yaml_absent")`，然后**回落内置兜底规则**（`mode=block` + 默认 `hit_log`）。于是「按规则文件构造的期望」全部落空，表现为闸门不命中。
- **怎么暴露的**：PR #9 的 `full` job（GitHub `ubuntu-latest` + py3.11）上 `make test` 是 `pass=8 fail=1 rc=2`，本机干净 HOME 是 `pass=9 fail=0`。逐条对比定位到 `legacy/l0-safety-guard/legacy_nas_gate.py`：无 PyYAML 时 ①②③（走规则文件路径）必然判「不命中」，另 10 条走「显式传规则 dict」，照样过——这个分布本身就是判据：不是实现回归，是环境缺依赖。
- **处置**：① `.github/workflows/ci.yml` 的 `full` job 显式 `pip install pyyaml`（有则全跑，真修）；② 夹具把依赖做成**可见 SKIP**——检测到 `yaml` 缺席（或规则文件未被采纳）时，那 3 条打 `SKIP-DETAIL … 环境缺 PyYAML` 并计入 `CASES … skip=3 of 13` 与 `SUMMARY cases`，不伪装成断言失败；③ 兜底规则本身仍是 `mode=block`（安全侧），未改判据。
- **实测**：容器（`python:3.11-slim` + 非 root `runner` 用户、HOME 指向 runner 家目录，`at`/`git`/`make` 均缺席）无 PyYAML → `CASES pass=10 fail=0 skip=3 of 13`、rc=0；装 PyYAML → `pass=13 fail=0 of 13`、rc=0；同容器跑整仓 `tools/run_tests.py` → `SUMMARY pass=9 fail=0 skip=0`、`SUMMARY cases pass=31 fail=0 skip=3 of 34`（skip = xcopy 的 N5/N5b/C15）。
- **未验证**：真 Actions runner 回显（本地用容器等价模拟；push 后以 `full` job 日志为准）。
## KL-14 声明一致性检查：WARN 只报告不阻断（口径与条数来源）

- **口径**：`python3 tools/check_declaration_consistency.py` 跑三类检查——A「包索引引用的包必须存在」、B「文档反引号路径必须被 `git ls-files` 命中」，A/B 违规 → 退出码 2；C「`packages/` 下的实现文件是否被任一 md 提到」只打 WARN，**不影响退出码**。`make ci` 里的 `declaration_consistency` 项因此不会被 WARN 判红。
- **条数来源**：文档不写死条数，每次以命令末行 `OK 声明与实际一致（FAIL 0，WARN n）` 为准。2026-12-13 实测快照：FAIL 0 / WARN 18 / RC 0（这 18 条是拆分后新增模块尚未回填文档的覆盖率提示，随回填下降；快照只作记录，不作判据）。
- **为什么只有 FAIL 判红**：FAIL 是口径错误——文档写了不存在的路径，读者按图索骥会扑空；WARN 是覆盖率问题——文档没写到某个内部实现文件。前者会误导，后者只会漏写。
- **退化输入实测（2026-12-13）**：正常输入 RC 0；注入幽灵引用（`tools/` 下不存在的文件）→ RC 2，证明 B 路径真会红、不是恒绿。
- **已知残限（实测同一轮）**：① 全仓 md 清空 → 直接跑本脚本 RC 0（WARN 68）；② 删掉 `README.md` → 直接跑本脚本 RC 0（A 路径静默空跑，WARN 仍 18）；③ 同场景走 `make ci` 时并不由本脚本判红，而是先在 `declarations` 检查处崩（读不到 `README.md` → Traceback，RC 1，实测 2026-12-13）——那是另一道检查的偶然兜底，不是本脚本的覆盖保证。所以本检查只能证明「写了的话有对应物」，不能证明「每个包/实现都被文档覆盖」；后者要靠 WARN 条数与人工回填，不能当成已覆盖。
