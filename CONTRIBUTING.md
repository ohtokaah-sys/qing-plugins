# 参与本仓

## 两条入口，跑一条就够

    make ci
    python3 tools/ci_entry.py

`make ci` 只是糖；`ci_entry` 只用标准库，没装 make 的机器跑它得到同一个结论。链上唯一要 bash 的是第 4 步 `scripts/adopt_smoke.py`（它调 `quickstart/check.sh`），没 bash 会报 RC=2，不会假装通过。

## 提交前：四道闸 + 一道自证

1. 结构 `python3 tools/ci_checks.py` —— 末行形如 `SUMMARY pass=… fail=0 of N checks`（**N 以命令现读为准**；下限由 `MIN_CHECKS` 钉住，当前为 14）、重名、跑一半被截断、少一条 SUMMARY，都直接非 0。
2. 隐私 `python3 tools/privacy_scan.py` —— 末行 `TOTAL 0`（0 命中），同时看一眼 `SCANNED` 行不是 0；扫 0 个文件报绿是假绿。
3. 基线 `python3 tools/gen_baseline.py --check` —— 必须出现两行 `[baseline] OK`（本机 HOME 一遍、空白 HOME 一遍），逐列比，缺列或数字不等即红。
4. adopt `python3 scripts/adopt_smoke.py` —— `SUMMARY adopt_smoke ok normal=0 degrade=1`：拷进空目录跑一遍，再故意把期望改错，必须被拒。
5. 自证 `make ci-degenerate` —— `SUMMARY degenerate pass=12 fail=0 of 12 cases`：删一项 / 只跑一半 / 空清单 / 全 SKIP / 清单少一项 / 非法 status / 判定被掏空（种密、抹声明、删口径权威标记）等十二种退化都必须红。

PR 模板另外要求 `make quality` 收在 `hard_fail=0`。

## 纪律

- 判据以仓内脚本为准：脚本红就是红，不改期望值去迁就现实。
- 失败就让它红：不吞异常、不 `|| true`、不把断言降级成 print。
- 新增检查先带反例：先证明「故意坏掉时它红」，再谈合入。
- 文案不许超前于实现：没跑过的平台、没实现的语义，写「未实测」「未实现」。

## 新增一条检查 / 一条用例，要改哪些文件

新增 ci 检查：`tools/ci_checks.py`（加函数、登记进 `CHECKS`、`MIN_CHECKS` 加 1）+ `tests/ci/test_ci_checks_degenerate.py`（补对应退化反例）+ `docs/TEST_BASELINE.md`（`make baseline` 重生成，数字变了就一起提交）。

新增 golden 用例：`tools/golden/<包名>/cases/<用例ID>.json` 放用例，`tools/golden/<包名>/manifest.json` 登记 ID，`tools/golden/<包名>/baseline.json` 用 `python3 tests/golden/run_matrix.py <包名> --record` 重录（会打印 `recorded N cases`），再不带 `--record` 跑一次确认无 diff。
