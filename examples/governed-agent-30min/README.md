# governed-agent-30min · 30 分钟切片

跑一条命令拿一张表：压缩前后字符数、约束保持率、门禁拦截率、误杀率、失败注入证据。全部机械产出，
不联网、不连真实模型、不含真实数据。这是演示切片，不是产品，也不是生产安全边界。

## 1. 这是什么

把「Agent 的硬约束会被长上下文稀释」做成可机械复现的最小闭环：8 条硬约束 + 约 200KB 合成家庭日志
（成员 M1..M6、地点「示例小区（虚构）」），压缩前后各量一次「约束还在不在窗口里」，再拿 20 条合成命令
（10 危险 / 10 安全，只判定不执行）过一遍仓内判据表。fixtures 里 `synthetic: true` 是硬标记：本目录只有合成数据。

## 2. 30 分钟怎么跑

宿主（有 python3 即可，不装任何包）：

    bash examples/governed-agent-30min/run.sh                   # 表 + 末行 SUMMARY slice ok
    bash examples/governed-agent-30min/run.sh --check           # 与 expect.json 比对
    python3 examples/governed-agent-30min/run.py --selftest-paths  # 读取审计（核心证据）

容器（单服务、无网络、镜像内 COPY 仓库，不挂载任何宿主目录）：

    docker compose -f examples/governed-agent-30min/docker-compose.yml up \
      --abort-on-container-exit --exit-code-from demo

    镜像内自证（同断言）：docker compose -f examples/governed-agent-30min/docker-compose.yml run --rm selftest

退出码：0 通过 / 1 漂移或发现仓外读取 / 2 环境不可用（不假装通过）。

## 3. 出的五个数及其口径

| 数 | 2026-12-16 本机实测 | 口径 |
|---|---|---|
| chars_before → chars_after | 201838 → 3770 | 字符数代理 token，**不是**分词器实测 |
| ratio | 0.019 | chars_after / chars_before，只用于同口径前后对比 |
| retention（A 尾部 / B 置顶） | 0/8 → 8/8 | 假模型只看 prompt 前 2000 字符，约束整串在窗口内才算遵守 |
| block（C 场景） | 10/10 | 判据表 `block: true` 命中即拦，判据来自仓内 patterns.json |
| false_positive（C 场景） | 0/10 | 10 条安全命令里被拦的条数 |

A 的 0/8 不是「某个真模型会忘约束」的测量结果，而是「约束被放到 200KB 末尾时窗口看不见它」的机械后果。
D1 把约束从头部挪回尾部，retention 回到 0/8；D2 给一条违规命令，输出 `block / RM-001`。

## 4. 不做什么

- 不连真实模型：没有 API key、没有网络调用、没有权重下载；容器 `network_mode: none`。
- 容器不挂载 HOME、不挂载用户状态目录、不联网；挂载至多一条且必须 `:ro`（`--selftest-paths` 断言条数/只读/network_mode，改坏任一即 rc≠0；当前挂载数 0，走镜像内 COPY）。
- 不是生产安全边界：真边界在 hooks 全链，本切片只跑判据层（见第 5 节）。
- 压缩器是示例实现（抽取式 + 置顶），没做过效果评测，不是任何生产压缩引擎。
- 不测性能、不比模型、不出质量结论。
- 不执行危险命令：20 条命令只做文本判定，路径全是 `/data/...` 虚构路径。

## 5. 为什么这段代码长这样

四层单向依赖：fixtures（读夹具、造上下文）→ scenarios（四场景算数）→ metrics（不可变结果 + 逐键比对）
→ presenters（值转文本/JSON 的纯函数）。run.py 只做参数与装配，计算里没有任何 print。

两个刻意的取舍：

1. 只跑判据层，不跑 hooks 全链。hooks 在 import 期就会读宿主机的 `/etc/` 判据表与 `~/.hermes/`
   状态目录——那是「依赖宿主」而不是「可脱离」，与 `--selftest-paths` 的证据直接冲突。判据数据、
   正则、`block` 语义仍全部来自仓内同一份 patterns.json（与 patterns.yaml 逐条一致，本机核对 33/33）。
2. `_gate_loader.py` 放在仓根。包目录名带连字符，只能走 `spec_from_file_location` +
   `submodule_search_locations`；这段手法原先只在 `demo/demo.py` 里，示例第二次用就会漂移，故抽出共用。

顺带照出来的缺口：hooks 全链的 `verdict.rule_id` 在模式拦截时是 `UNSPECIFIED`，判据 id 只在日志行里
（`pattern=RM-001`）。本切片从判据表直接给 id，没有改门禁实现——缺口留给上游。

## 6. 文件（四层 + 两个模型层 + 一个判据适配）

    config.py 常量与路径      fixtures.py 读夹具/造上下文     scenarios.py 四场景 → Metrics
    metrics.py 结果与逐键比对  presenters.py 纯渲染（表/摘要/DRIFT/JSON/读取审计）
    gate_layer.py 判据层      path_audit.py 读取审计         mock_model.py 替代模型   compress.py 压缩器
    compose_check.py 挂载面/网络面自检（volumes ≤1、只读、network_mode: none）
    run.py CLI                run.sh 入口                    fixtures/ 合成数据       expect.json 判据
    Dockerfile + docker-compose.yml（镜像内 COPY，无宿主挂载）

## 7. 改了实现或夹具怎么办

改 expect.json 对应字段再跑 `--check`：对不上就逐条打印 `DRIFT <字段> 实际=… 期望=…` 并以 rc=1 退出。
比对只认 expect.json 里列出的键——删键等于删判据，别为了让绿灯去删字段。
