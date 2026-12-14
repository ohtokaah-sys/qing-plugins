# l0-safety-guard

> 脱敏公开版：端点/密钥/模型标识均为占位符，需自行配置。部分行为依赖私有脚本，缺失时降级并告警。

**hook**: `pre_llm_call / pre_tool_call / post_tool_call`
**一句话**：最外层安全闸：主机角色约束、外挂盘禁写、文件名安全、备份只读、MEDIA 发送前校验。

## 拦什么

- 唯一生产主机以外的 SSH/scp/远程执行
- 写外挂盘（网络盘/NAS 挂载点）的路径
- 文件名含控制字符、Windows 保留字符、前导横线
- 备份目录的 rm/mv/truncate/chattr
- 未过校验脚本的 MEDIA 发送

## 为什么是机械的

这些是事故复盘直接长出来的规则：任何一条靠模型自觉都会复发。判据全部是路径/字符串匹配，零 token。

## 配置

- `NOTEBOOK_ALLOWED`：允许的受管主机白名单
- `HERMES_*` 目录：从环境读取，不硬编码
- 发送校验脚本路径：`SEND_GUARD_SCRIPT`（缺失时降级告警）

## 测试

```bash
python3 packages/l0-safety-guard/tests/test_smoke.py   # 冒烟（条数以末行 pass=/rc= 为准）
python3 tests/golden/run_matrix.py l0-safety-guard     # 黄金矩阵（NAS/软链/rsync/发送校验快照；例数以末行 OK N cases 为准）
make conformance                                       # 与 destructive-gate 的统一决策矩阵（条数/通过数以其末行 SUMMARY conformance … 为准）
make test                                              # 全仓：契约 + 包冒烟（各段条数以末行 SUMMARY … of N 为准）
```

原先那两个 legacy 脚本（媒体/NAS 与 NAS 软链）已并入 `tools/golden/l0-safety-guard/cases/`
（覆盖 NAS 读写、软链、rsync 变体、发送校验超时与异常分支）。例数以末行 `OK N cases` 为准，不在正文手抄。

## 迁移

原先独立仓库 `hermes-plugin-l0-safety-guard`，现已并入 `qing-plugins/packages/l0-safety-guard`。旧仓仅作归档。
