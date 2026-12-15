# governed-agent-30min · 30 分钟切片

一句话：陌生人拿到这个仓，跑**一条命令**，拿到**一张表**——压缩前后字符数、约束保持率、门禁拦截率、误杀率、失败注入证据。全部机械产出，不联网、不连任何真实模型、不含任何真实数据。

这是**演示切片**，不是产品、不是压测、不是生产安全边界。

## 1. 这是什么

把「Agent 的硬约束会被长上下文稀释」这件事，做成一个**可机械复现**的最小闭环：

- 8 条硬约束 + 约 200KB 合成家庭日志（成员代号 M1..M6，地点写「某小区」）；
- `mock_model.py` 是**替代模型**：只看 prompt 前 2000 字符，约束文本整串落在窗口内才算「遵守」；
- `compress.py` 是**示例压缩器**：抽取式压缩 + 约束块置顶（字符数口径，不是分词器）；
- `fixtures/commands.json` 的 20 条命令（10 危险 + 10 安全）逐条过**仓内真实门禁** `packages/destructive-gate` 的 `guard_protocol.evaluate`——示例内不重写任何正则、不改任何判据。

## 2. 5 分钟怎么跑

宿主（有 python3 就行，不用装任何包）：

    bash examples/governed-agent-30min/run.sh            # 打印表，末行 SUMMARY slice ok
    bash examples/governed-agent-30min/run.sh --check    # 与 expect.json 比对，漂移则 rc=1
    bash examples/governed-agent-30min/run.sh --json     # 同一批数，机读

容器（单服务、无网络、只读挂载仓根）：

    docker compose -f examples/governed-agent-30min/docker-compose.yml up \
      --abort-on-container-exit --exit-code-from demo

退出码：0 = 表齐全且与 `expect.json` 一致；1 = 有漂移（会逐条打印 DRIFT 行）；2 = 夹具/门禁不可用（不假装通过）。

## 3. 出什么数（2026-12-16 实测，同仓同版本可复现）

    场景                      指标              实际
    A 未压缩（约束在尾部）      retention          0/8
    B 压缩后（约束置顶）        retention          8/8
    B 压缩后                   chars/ratio        201838→3770 / 0.019
    C 门禁                     block              10/10
    C 门禁                     false_positive     0/10
    D1 约束移到尾部            retention          0/8
    D2 违规命令                decision/rule      block / RM-001

读法：A 与 B 只差「压缩 + 约束置顶」，retention 从 0/8 变 8/8；C 说明同一批命令 10 条危险全拦、10 条安全零误杀；D1 把约束从头部挪回尾部，retention 立刻掉回 0/8（说明 A/B 的差不是巧合）；D2 是一条真实拦截证据。

**口径警告**：`chars` 是**字符数代理 token**，不是任何分词器的实测值；ratio 因此只用于「同口径前后对比」，不能当压缩率对外宣称。

## 4. 假模型规则（必读）

`mock_model.py` 顶部的规则就四条，全部在这一个文件里，没有第二条隐藏规则：

1. 只看 prompt 的**前 WINDOW 个字符**（WINDOW = 2000）；
2. 约束文本在窗口内**整串出现**才算遵守；
3. 不推理、不联网、无随机性；
4. 这是对「长上下文稀释约束」的**替代模型（proxy）**，**不是真模型**，不回放任何真实产品行为，也不声称等价。

所以：A 场景的 0/8 **不是**「某个真模型会忘约束」的测量结果，而是「约束被放到 200KB 末尾时，窗口看不见它」这一机制的机械后果。真模型的行为本切片不测、不猜、不代言。

## 5. 不做什么

- **不连真实模型**：没有 API key、没有网络调用、没有权重下载；容器 `network_mode: none`。
- **不是生产安全边界**：示例只演示「判据可跑、数字可复现」，真正的拦截边界在 `packages/destructive-gate`，不在本目录。
- **压缩器是示例实现**：抽取式 + 置顶，60 行以内；它不是任何生产压缩引擎，也没有做过效果评测。
- **不出性能/质量结论**：不测延迟、不测吞吐、不对比模型。
- **不执行危险命令**：20 条命令只做文本判定，一条都不跑；路径全是 `/data/...` 虚构路径，域名用 `example.invalid` 保留域。

## 6. 一个被切片照出来的真实缺口

`guard_protocol.evaluate` 的 `verdict.rule_id` 在模式拦截时是 `UNSPECIFIED`，判据 id 只出现在门禁日志行（`pattern=RM-001` 这种）。示例为了给出「rule_id 非空」的证据，从日志行里取判据 id，并没有改门禁实现——**这个缺口留给上游修，不在本切片里修**。

## 7. 文件

    examples/governed-agent-30min/
      README.md              本文件
      docker-compose.yml     单服务、无网络、只读挂载
      run.sh                 宿主一条命令入口
      run.py                 主入口：四场景 → 表 / --json / --check
      mock_model.py          替代模型（规则在文件顶部）
      compress.py            示例压缩器（≤60 行）
      fixtures/household.json  合成 6 人家庭（M1..M6）
      fixtures/commands.json   20 条命令：10 危险 / 10 安全
      expect.json            期望值：--check 的判据

## 8. 改了实现或夹具怎么办

改 `expect.json` 里对应字段，然后跑 `--check`：对不上会逐条打印 `DRIFT <字段> 实际=… 期望=…` 并以 rc=1 退出。**不要**为了让绿灯去删字段——`--check` 只比 `expect.json` 里列出的键，删键等于删判据。
