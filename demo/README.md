# demo：30 秒最小可运行子集

```bash
python3 demo/demo.py
```

期望末行（RC=0）：

```
SUMMARY demo pass=3 fail=0
```

它只跑三条：一条**该拦**（无 WHERE 的全表 `DELETE`）、一条**该放**（`ls`）、一条**边界**
（同一个动词加了 `WHERE` 就放行 —— 判据拦的是「无 WHERE 全表删」，不是「含 DELETE 字样」）。
每条打印 `decision / rule_id / reason`，第一行说明这轮判据表用的是哪份、多少条。

**这就是最小可运行子集，判据来自 `packages/destructive-gate/`，不是另写一套。**
demo 里没有一条正则、没有一份判据表副本：三条用例只提供 `(tool, args, 期望 decision)`，
匹配、拦截文案、规则号全部由仓内 `guard_protocol.evaluate` 给出。

几点实现说明（读代码时容易误会的地方）：

- `rule_id` 取自实现自己打的 `destructive-gate BLOCKED: … pattern=<ID>` 日志。
  `verdict.rule_id` 在硬拦主路径上是 `UNSPECIFIED` 占位（拦截文案里不带规则号），demo 没有自己猜规则号，
  也没有重跑正则，只是把实现日志里的那个 ID 显示出来。
- 包目录名带连字符（`destructive-gate`），不能当普通模块名 `import`；demo 按文件位置加载成别名包，
  与包内自己的 `tests/test_smoke.py` 同一手法。
- 依赖：**只有 Python 3 标准库**。不需要 PyYAML、不需要 make、不需要 bash，不碰网络 / symlink / fcntl。
  PyYAML 缺席时实现自己退回仓内 `patterns.json` 镜像（与 `patterns.yaml` 同源，由 `tools/ci_checks.py` 校验一致），
  所以 `python3 -S demo/demo.py` 结果相同。

## 环境无关性

```bash
env -i PATH=/usr/bin:/bin HOME=$(mktemp -d) python3 demo/demo.py; echo RC=$?
```

同样是 `pass=3 fail=0` / `RC=0`：不读用户的 `~/.hermes` 状态，也不依赖任何部署指针。

## 变异自检（不改仓库、不留文件）

demo 的断言必须真的在判，不能恒绿。把「该拦」那条改成「该放」，它必须红：

```bash
python3 - <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("demo", "demo/demo.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.CASES[0]["expect"] = "allow"      # 变异：把「该拦」改成「该放」
sys.exit(m.main())
PY
```

期望末行 `SUMMARY demo pass=2 fail=1`、`RC=1`。这是内存里的变异，不写盘、跑完不留文件。

## 它不证明什么

三条用例是最小可运行子集，不是判据覆盖率：它证明「这套判据在本机、在干净环境下能跑、会拦也会放」，
不证明判据表本身完备或正确。规则表与回归矩阵在 `packages/destructive-gate/`、`make test`、`make golden`，
计数口径见 [`docs/METRICS.md`](../docs/METRICS.md)。
