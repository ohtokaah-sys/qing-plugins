# 测试基线（自动生成，勿手改）

> 由 `make baseline`（`tools/gen_baseline.py`）生成：分别在本机 HOME 与空白 HOME 下跑一次
> `make test`，数字直接取自 SUMMARY 行。README 只链接本文件，不再手写 pass/fail/RC。
> `make ci` 会跑 `gen_baseline.py --check` 重算并比对下表，对不上就红。

- 生成时间：2026-12-13 13:33:20 CST
- 生成时 HEAD：`1f7d100`（`1f7d1000917920ab685754362cffcc2404c8b60b`），工作树：有未提交改动
  （本文件自身提交后 HEAD 会前移一次，故 sha 可能落后一格；数字与代码同源，--check 只比数字）
- 命令：`make baseline`；单口径超时 900s

| 环境 | legacy 回归 | 包级契约 | 包冒烟 | `make test` RC | 耗时 |
|:--|:--|:--|:--|:--|:--|
| 本机 HOME（继承 $HOME） | `pass=9 fail=0 skip=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9 packages` | **0** | 38.7s |
| 空白 HOME（mktemp -d，无预置） | `pass=9 fail=0 skip=0` | `pass=9 fail=0 of 9` | `pass=18 fail=0 of 9 packages` | **0** | 36.6s |

## 失败明细

两个口径均无 `FAIL ` 行。

## 两口径不一致时怎么办

不一致 = 夹具读了某个口径下不存在的东西（状态/路径/权限），按**差的那个口径**对外声明，
并在 `KNOWN_LIMITS.md` 建/更新条目；不要改断言凑绿，也不要手改本文件。

## 原始 SUMMARY（可核对）

**本机 HOME（继承 $HOME）** rc=0

```
SUMMARY pass=9 fail=0 skip=0
SUMMARY pkg_contracts pass=9 fail=0 of 9
SUMMARY pkg_tests pass=18 fail=0 of 9 packages
```

**空白 HOME（mktemp -d，无预置）** rc=0

```
SUMMARY pass=9 fail=0 skip=0
SUMMARY pkg_contracts pass=9 fail=0 of 9
SUMMARY pkg_tests pass=18 fail=0 of 9 packages
```
