# 可移植性自证（clone 下来就能跑）

> 目的：让**另一个 agent 或另一台机器**在拿到这些仓之后，能用一条命令判断「它是不是只在我这台机器上能跑」。
> 本文所有数字都来自 2026-12-15 00:14 的实测（命令见文末），不是估算。

## 1. 结论（五仓）

| 仓 | 可执行物里有本机路径/主机名 | 干净环境 `make ci` |
|---|---:|---|
| `qing-plugins` | 0 处 | **RC=0** |
| `hermes-progressive-disclosure`（pd） | 0 处 | **RC=0** |
| `hermes-capability-forest` | 0 处 | **RC=0** |
| `hermes-qing` | 0 处 | **RC=0** |
| `ohtokaah-sys`（profile） | 0 处 | 不适用（README 仓，无 `Makefile:ci`） |

- 「本机路径/主机名」口径：`grep -rn '/home/<user>\|主机名 模式' --include=*.py --include=*.sh --include=Makefile --include=*.yml`，排除 `.git/`。
- 「干净环境」口径：`cp -a` 到 `/tmp`，再 `env HOME=/tmp/emptyhome PATH=/usr/bin:/bin make ci`。

## 2. 自己复跑（复制即用）

```bash
# ① 静态：可执行物里不许有本机绝对路径 / 用户名 / 主机名
grep -rn '/home/[a-z]\+/\|主机名正则' --include=*.py --include=*.sh --include=Makefile --include=*.yml . \
  | grep -v '\.git/' ; echo "RC=$?（RC=1 表示 0 命中，是期望结果）"

# ② 动态：换一个空 HOME 再跑一遍本仓的 ci
rm -rf /tmp/portcheck && cp -a . /tmp/portcheck && cd /tmp/portcheck
env HOME=/tmp/emptyhome PATH=/usr/bin:/bin make ci ; echo "RC=$?"
```

② 的判据是 **RC=0**；若你的机器缺 `git`/`make`/`python3`，会先红在依赖检查上——那也是对的信号（本仓不静默降级）。

## 3. 已知的「非本机依赖」与处理方式

| 依赖 | 谁需要 | 缺了会怎样 | 怎么补 |
|---|---|---|---|
| `git` | 基线/元数据检查 | 显式报缺并 `RC!=0` | 装 git |
| `make` | 所有 `ci` 目标 | 直接不可用 | 装 make |
| `python3 ≥3.10` | 全部 | 语法/标准库差异 | 升级 python |
| 质量自检工具（vendor 进各仓 tools/ 目录） | `pd` / `forest` / `hq`（本仓不持有） | **已改为仓内 vendored**，不依赖外部路径 | 无需动作；各仓副本旁另有来源声明 |
| 跨仓锚点（`anchors`） | `forest` / `hq` | 单独 clone 时显式 `SKIP`（**不计 PASS**） | 想核就同级 clone `qing-plugins` |

## 4. 两个坑（我们踩过，别人会再踩）

1. **`SKIP` 不是 `PASS`**：早期版本把跳过的检查也计入通过数（`pass=3` 与 `pass=4` 之争就是这么来的）。现在每个检查项只产生 `PASS / FAIL / SKIP` 之一，`SKIP` 不进 `pass=`。
2. **生成器的时间戳会让 `git diff` 非空**：跑质量基线生成器后，只有 `recorded_at` 一行会变，其余数字必须稳定；若你看到别的数字变了，说明基线与实测脱钩了。

## 5. 复跑记录（可审计）

- 时间：2026-12-15 00:14 CST
- 执行者：DSH 主控会话（非产出方自述）
- 原始输出：`/tmp/xq/port_matrix.out`（每仓一行 `ci_rc=<n>`）、`/tmp/xq/pm_<仓>.log`
