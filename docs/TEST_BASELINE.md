# 测试基线（自动生成，勿手改）

> **本文件随每次 `make baseline` 更新；引用方以 `--check` 为准**（`make ci` 会跑
> `python3 tools/gen_baseline.py --check`，数字与实测对不上即红）。
>
> 由 `make baseline`（`tools/gen_baseline.py`）生成：分别在本机 HOME 与空白 HOME（清空
> `HERMES_*`/`DG_*` 部署指针的干净口径）下跑一次 `make test`，数字直接取自 SUMMARY 行。
> README 只链接本文件，不再手写 pass/fail/RC。

- 生成时间：2026-12-16 00:15:31 CST
- 生成时 HEAD：`4b80229`（重写历史后可能不可达；核对请跑 `python3 tools/gen_baseline.py --check`，不要 `git checkout` 此 SHA），工作树：有未提交改动（本文件除外）
  （本文件自身提交后 HEAD 会前移一次，故 sha 可能落后一格；数字与代码同源，--check 只比数字）
- 命令：`make baseline`；单口径超时 900s

> **重跑的合理差异只有两行**：`生成时间` 与 `生成时 HEAD`。五组数字（legacy / 契约 / 冒烟 /
> 用例级 / RC）必须逐字稳定 —— 它们动了就是代码或夹具变了，不是「重跑一下」。
> 耗时**不写进本文件**：本机速度不是仓库事实，写进来只会让每次重跑都脏一行。

| 环境 | legacy 回归 | 包级契约 | 包冒烟 | 用例级（含 SKIP） | `make test` RC |
|:--|:--|:--|:--|:--|:--|
| 本机 HOME（继承 $HOME） | `pass=9 fail=0 skip=0` | `pass=9 fail=0 of 9` | `pass=35 fail=0 of 9 packages` | `pass=31 fail=0 skip=3 of 34` | **0** |
| 空白 HOME（mktemp -d + 清空部署指针） | `pass=9 fail=0 skip=0` | `pass=9 fail=0 of 9` | `pass=35 fail=0 of 9 packages` | `pass=31 fail=0 skip=3 of 34` | **0** |

**用例级合计（两口径）**：68 条 case 被枚举（SKIP 单列，不折算成 PASS）。


**门禁口径**：`--check` 同时强制 **本机 HOME** 与 **空白 HOME** 两行，逐列比对 **legacy pass/fail/skip**、**包级契约 pass/fail/of**、**包冒烟 pass/fail/of**、**用例级 pass/fail/skip/of**、**RC**。任何一列缺失（旧格式、手删列、SUMMARY 行没抓到）一律按漂移处理 ⇒ 非 0。耗时不再写进文件，也不参与比对（本机速度不是仓库事实）。
两行都绿才算绿。用例级 SKIP（例如宿主机归因判据脚本 `[内部] $HERMES_HOME/scripts/s2d_gate.py` 不存在——不在本仓库，故这里不写仓内相对路径，只标 `[内部]` 前缀；检查器按「仓外引用」跳过它，不会误判成仓内文件）单列在表格「用例级」列并进 `SUMMARY cases`，不折算成 PASS；但该列数字必须与实测一致。

**GitHub Actions（ubuntu-latest + py3.11）口径**：runner 上没有作者本机的 `[内部] ~/.hermes` 部署，所以「本机 HOME」行在 runner 上等价于「空白 HOME」行，脚本级数字与上表空白行一致（9/0/0、rc=0）。runner 需要 **PyYAML**（`l0-safety-guard` 的规则文件是 YAML）：缺它时 `checks/gate.py` 不报错而是静默回落内置兜底规则，`legacy_nas_gate` 里走规则文件路径的 ①②③ 会因此「不命中」——这不是实现回归，故 `ci.yml` 的 `full` job 显式 `pip install pyyaml`；万一环境还是缺 PyYAML，那 3 条按用例级 SKIP 计（`SKIP-DETAIL` 写明「环境缺 PyYAML」），不伪装成断言失败。

## 历史差异（已关闭）

2026-12-13 外部复核（干净 runner 口径）曾观测到 `legacy_xcopy_backup_20261122.py` 的
`N5 同目录 .bak.s2d-<ts>→放行` / `N5b 同目录 .bak(mtime)→放行` 判 `act=block`、`make test` RC=2。
根因已定位：这两条的放行依赖宿主机 `[内部] $HERMES_HOME/scripts/s2d_gate.py`（§2D 归因判据，不在本仓库），
干净环境里该脚本不存在、门禁按 fail-closed 拦——不是实现坏了，是那个环境判不了这两条。
现在判据脚本缺失时这两条**显式 SKIP**（`SKIP-DETAIL` 行 + `SUMMARY cases ... skip=N`），
`make ci` 在 `env -i`（无 `HERMES_HOME`）下实测 RC=0；原登记的外部观测行随之撤销。

处置记录见 `KNOWN_LIMITS.md` KL-11。

## 失败明细

两个口径均无 `FAIL ` 行。

## 两口径不一致时怎么办

不一致 = 夹具读了某个口径下不存在的东西（状态/路径/权限），按**差的那个口径**对外声明，
并在 `KNOWN_LIMITS.md` 建/更新条目；不要改断言凑绿，也不要手改本文件。

## 原始 SUMMARY（可核对）

> **两块的 `SKIP-DETAIL … act=` 为何不同（不是口径漂移）**：`act=` 记录的是**该环境下门禁的实际动作**。
> 「本机 HOME」有 §2D 归因脚本（`[内部] $HERMES_HOME/scripts/s2d_gate.py`）⇒ 判不了的条按可归因处理，写作 `act=pass`；
> 「空白 HOME」没有该脚本 ⇒ 门禁按 fail-closed 拦下，写作 `act=block` 并附拦截文案。
> 同一用例两块 act 不同正好说明「两个环境各自诚实」，**判据只看 `SUMMARY cases … skip=N` 与上方表格**，
> `--check` 也只比对那两个数字；`act=` 不参与判红。

**本机 HOME（继承 $HOME）** rc=0

```
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: N5 同目录 .bak.s2d-<ts>→放行 · act=pass 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 ''
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: N5b 同目录 .bak(mtime)→放行 · act=pass 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 ''
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: C15 自动发现根→放行 · /mnt/external-disk 不存在/不可写（示例外挂盘缺失）⇒ 本环境不可判定
SUMMARY pass=9 fail=0 skip=0
SUMMARY cases pass=31 fail=0 skip=3 of 34
SUMMARY pkg_contracts pass=9 fail=0 of 9
SUMMARY pkg_tests pass=35 fail=0 of 9 packages
SUMMARY make-test segments=4 rc1_legacy=0 rc2_contracts=0 rc3_pkg_tests=0 rc4_privacy=0
SUMMARY make-test PASS（四段全部 rc=0）
```

**空白 HOME（mktemp -d + 清空部署指针）** rc=0

```
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: N5 同目录 .bak.s2d-<ts>→放行 · act=block 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 '🚫 破坏性操作门禁 · rm -rf 递归删除 n5-ts.txt 无最近备份。先执行： cp -a <path> <path> 然后重新执'
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: N5b 同目录 .bak(mtime)→放行 · act=block 归因判据属私有部署（公开仓不含）⇒ 本环境不可判定 '🚫 破坏性操作门禁 · rm -rf 递归删除 n5b-plain.txt 无最近备份。先执行： cp -a <path> <path> 然'
SKIP-DETAIL legacy_xcopy_backup_20261122.py :: C15 自动发现根→放行 · /mnt/external-disk 不存在/不可写（示例外挂盘缺失）⇒ 本环境不可判定
SUMMARY pass=9 fail=0 skip=0
SUMMARY cases pass=31 fail=0 skip=3 of 34
SUMMARY pkg_contracts pass=9 fail=0 of 9
SUMMARY pkg_tests pass=35 fail=0 of 9 packages
SUMMARY make-test segments=4 rc1_legacy=0 rc2_contracts=0 rc3_pkg_tests=0 rc4_privacy=0
SUMMARY make-test PASS（四段全部 rc=0）
```
