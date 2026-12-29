# CODE_QUALITY — 新代码的硬约束与旧代码的还债账本

> 本文是**判据本体**，不是建议书。每条判据都有执法者（脚本 / CI 作业；标 `[内部]` 的跑在私有部署，
> 公开仓不提供对应脚本），判据变了必须改
> `tools/quality_thresholds.json` 并追加一条 `_history` + ADR，否则 `tools/threshold_audit.py` 让 CI 红。

## 0. 这份文档解决什么问题

一个包长成 5,157 行、145 个顶层函数、最长函数 369 行、124 处宽 except 没有原因的单体文件时，
代价不是「不好看」，而是：

- **review 失效**：没人一次读得完 5,157 行，评审退化成看 diff 头尾 + 信任作者；
- **并行失效**：任何人动这个包都在同一文件上产生冲突，团队退化成串行；
- **接手失效**：新人无法建立局部心智模型，只能整文件重读；
- **修复昂贵**：每次审计都要「洗一遍」，缺陷靠事后补，成本按轮次复利。

所以这里立三条铁律：**有上限、有执法者、有留档**。上限不是目标，是拒绝上线的理由。

## 1. 判据总表（C01–C15）

档位：**B** = CI 阻断（红，不许合并）；**W** = 漂移报告里报红，不阻断合并；**O** = 观察项，暂不进闸。

| ID | 判据 | 阈值 / 形式 | 理由 | 档 | 执法者 |
|---|---|---|---|---|---|
| C01 | 单文件行数 | ≤600 | 一次完整审查的可读上限 | B | quality_checks |
| C02 | 单函数行数 | ≤80 | 两层屏幕内读完 | B | quality_checks |
| C03 | 控制流嵌套深度 | ≤4 | 5 层以上必须靠栈回溯读 | B | quality_checks |
| C04 | 圈复杂度 CCN | ≤15 | 覆盖该函数需要 ≥15 个用例 | B | quality_checks |
| C05 | 每包模块数 | ≥3 个 .py（不含 `__init__.py`） | 单文件包 = 没有模块边界 = 无法分工 | B | quality_checks |
| C06 | 宽 except | `except Exception/BaseException/裸 except` 必须同行或上一行带 `# reason: <为什么只能兜底>`；裸 except 一律红 | 没有原因的宽兜底 = 把错误变成静默 | B | quality_checks |
| C07 | 每包 golden 夹具 | `packages/<pkg>/tests/` 至少 1 个可 `python3` 跑绿的用例 | 没有夹具的包 = 重构时无法证明「行为没变」 | B | quality_checks + CI |
| C08 | 导入纪律 | 禁 `sys.path.insert`；包内用相对导入；跨包只许 `qing_plugins.<pkg>` 一级，禁止穿透到 `.internal` | 破坏导入栈 = 同一模块被加载两份，状态分裂 | B | quality_checks |
| C09 | 公共 API 快照 | `tools/golden/api_manifest.json`（2026-12-10 冻结快照）记录每包顶层公开名与签名；签名或删除属破坏性变更，PR 必须写明 | 没有快照就没人发现「悄悄改了签名」 | B | `[内部]` api_snapshot（私有部署，未公开） |
| C10 | 顶层无副作用 | import 时不做 IO / 不改全局状态（注册钩子除外，需注释） | 顶层副作用让测试与热加载都不可控 | W | quality_checks（warn） |
| C11 | 债务标注 | `TODO` / `FIXME` 必须带 `DEBT-<id>` | 无主的 TODO 等于永久债 | B | quality_checks |
| C12 | 提交粒度 | 一逻辑变更一 commit；单 commit 只碰一个包（或纯 tools/docs）；禁 squash 多主题 | 一个 commit 混多主题 = 无法回滚、无法二分定位 | 部分 B：只查「单包/单主题」+ commit message 格式；主题合并靠 PR 模板自检 | `[内部]` commit_lint（私有部署，未公开） |
| C13 | 提交体量 | 单 commit 净增删 ≤400 行 | 超过 400 行的 diff 审查命中率骤降 | W | `[内部]` commit_lint（私有部署，未公开） |
| C14 | 测试同 commit | `packages/<pkg>/` 有改动 ⇒ 该包 `tests/` 必须同 commit 有改动，或提交信息带 `@no-test: <理由>` | 夹具滞后一次，就永久滞后 | B | `[内部]` commit_lint（私有部署，未公开） |
| C15 | 重复代码 | ≥30 行完全相同的块 | 复制粘贴是「洗一遍」的源头 | O（先统计不拦） | 月度漂移报告 |

> `[内部]` 口径：执法者只跑在私有部署，公开仓的 `tools/` 与 `.github/workflows/ci.yml` 里查不到对应脚本/作业。
> 公开仓内 C09/C12–C14 靠 PR 模板自检，不是 CI 阻断——写在这里是为了别把「私有部署有闸」误读成「公开仓已拦」。

**为什么不止行数**：600 行里塞 40 个 15 行函数照样读不动 —— 所以 C03/C04 与 C01/C02 必须同时成立。
**为什么不设 import 深度上限为「2 层目录」**：判据应是「依赖方向」，不是「目录长度」；
包内相对导入不设深度限制，跨包只允许通过对方公开面，这才是可拆的前提。

## 2. 豁免：只允许「写清原因」的豁免，不允许静默豁免

| 场景 | 写法 | 谁审 |
|---|---|---|
| 宽 except 必须兜底 | `except Exception:  # reason: 第三方 SDK 抛裸 Exception，上层已 fail-closed` | 评审人 |
| 暂时不写夹具 | commit message 带 `@no-test: <理由 + 补测 DEBT-id>` | 评审人 |
| 存量超限 | 进 `tools/quality_baseline.json`（grandfathered），**只降不升** | 无需审，机器判 |

豁免不是白名单：C06 的 `# reason:` 必须回答「为什么不能窄catch」，写「以防万一」不算。

## 3. 旧代码：账本 + 棘轮，不许「等大扫除」

- `tools/quality_baseline.json` 记每个超限文件的三个指标快照 + 债号（如 `P1-REFACTOR`）。
- 闸的判定：文件在账本里 ⇒ 只比对「有没有变差」（任一指标变大 = 红）；不在账本里 ⇒ 任何违规 = 红。
- 指标变小 ⇒ 打印 `INFO debt-reduced`，让人把账本数字改小（账本只许往小改）。
- **新增文件永远不许入账本**（`--write-baseline` 只用于首次接管存量）。
- 还债节奏 P1–P4 见 REFACTOR_PROTOCOL.md；账本条目 90 天不动会让月度漂移报告点名。

## 4. 三道闸

| 闸 | 时机 | 内容 | 失败后果 |
|---|---|---|---|
| 写前 | 开新包 / 新任务开工 | `docs/templates/PACKAGE_SKELETON.md` 骨架 + 本文件 C01–C15 清单 + skill `code-maintainability` | 骨架缺项 → 评审直接退回 |
| 写中 | pre-push + CI | `make quality` = quality_checks + threshold_audit（+ 重构期 refactor_admission） | 红 → 不许合并 |
| 写后 | 每月 1 次 | 漂移报告：超限文件清单 / 账本未降条目 / 新增 TODO 无 id / 各包夹具覆盖率 | 只报红，产出债条目进台账 |

## 5. 命令

```bash
make quality                 # 全部闸（CI 与本地同一条）
python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json \
        --thresholds tools/quality_thresholds.json
python3 tools/threshold_audit.py --file tools/quality_thresholds.json --root .
python3 tools/quality_checks.py --root . --no-baseline   # 看全量，用于评估还债进度
```

## 6. 反例（历史案例，脱敏）

| 事实 | 数值（实测口径：AST 扫 packages/*.py，2026-12-10） | 代价 |
|---|---|---|
| 单文件 | 5,157 行 | 一次 review 读不完 ⇒ 评审退化为信任 |
| 顶层函数 | 145 个 | 无模块边界 ⇒ 任何改动要重建全文件上下文 |
| 最长函数 | 369 行 | 单函数 12 个分支 ⇒ 修改点靠 grep 猜 |
| 宽 except 无原因 | 124 处（其中静默吞 60 处） | 失败被吞 ⇒ 现场只剩「没反应」 |
| 同批 9 个包 | 全部单文件、7 个无夹具 | 重构时无行为基线 ⇒ 只能靠人肉回归 |

结论一句话：**个人跑得快、团队接不动**。写得快省下的时间，会在第一次「洗一遍」时全额还回去，
并附利息（评审信任损失 + 无法并行）。

## 7. 判据自身的维护

- 阈值是数据（`tools/quality_thresholds.json`），不是散在代码里的常量。
- 谁能改：仓库 owner 或 owner 指定的维护者；CI 与机器人不得自动改。
- 改法：改 `values` + 追加 `_history`（version/date/by/reason/values 快照/adr）+ 落 ADR。
- 执法者：`threshold_audit.py`（T4 防「只改值不留账」，T2 查 ADR 是否存在）。
- 复审：每季度一次，两个信号任一出现就开一次修订讨论（见 ADR-0001「复审节奏」）。
