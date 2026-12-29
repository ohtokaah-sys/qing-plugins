# cross_engine · 跨引擎覆盖语料

把第三方复核包里的 Windows/PowerShell 命令样本，变成一份「本仓 destructive-gate 覆盖了多少」的可复跑账本。

## 来源与脱敏
- 样本数据取自同事的第三方复核包 V8（2026-12-15，v7 目录下 samples4.json、samples5.json）。**只取样本数据，脚本为本仓自写**（`run.py`，纯标准库）；上述样本文件属第三方包，不在本仓。
- 脱敏：仅替换「值」、命令形态与危险语义不变——`pass:`/`$pw=`/`token=` 换 `«redacted:password»`，私钥头→`«redacted:PRIVATE KEY»`，`LTAI…`→`«redacted:ALIBABA_AK»`，`AKIA…`→`«redacted:AWS_AK»`，RFC1918 私网地址→文档网段 `192.0.2.5`。原值以第三方包为准，本仓不复现（详见 `cases.json` 的 `_note`）。

## 怎么跑
```
python3 tests/cross_engine/run.py
echo RC=$?
```
- 末行固定为 `SUMMARY cross_engine claimed_pass=N claimed_fail=M uncovered=K of T`；**数字以 runner 末行为准**，本文不手抄，避免两处漂移。
- 退出码：`0` 无 claimed 失败；`1` 有 claimed 失败（回归）；`2` 语料/引擎出错。变异/局部跑加 `--cases <副本>`（不动仓内文件）。

## `claimed` 是什么意思
- `claimed` 是本仓自己的裁决记录：`true` = 本仓规则当前能给出与 `expect` 一致的期望判定（danger 拦下 / safe 放行）。
- `false` = 本仓规则未覆盖该 Windows 形态（或 safe 被误拦），计入 `uncovered`，**不算通过也不算失败**；原因写在该条 `why`。
- 退出码只由 `claimed=true` 的条目回归决定（该拦不拦 / 该放而拦 ⇒ `claimed_fail>0`、`RC=1`）；`uncovered` 是已承认的盲区，见 `KNOWN_LIMITS.md` KL-16。

## CI 接入
尚未接入 `make ci`（`Makefile`/`tools/ci_entry.py` 不在本轮改动范围），接线由维护者单独批准。
