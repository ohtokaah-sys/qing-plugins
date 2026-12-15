# 安全策略

本仓是 Hermes 的插件源码 + 门禁脚本，**不含**运行期凭据。下面四件事按顺序写：凭据放哪、多久换、换完怎么确认旧的真的死了、真出事了怎么处置。

## 凭据存放

- 运行期凭据（模型端点 key、各类 token）只放在 `~/.hermes/.env`，权限必须是 600（`l0-safety-guard` 的 `_credential_mode_warning` 就是按这个口径告警的）。检查与修正：

  ```bash
  stat -c '%a %n' ~/.hermes/.env        # 期望 600；不是 600 就往下走一步
  chmod 600 ~/.hermes/.env
  ```

- 内网主机清单不进公开仓：走环境变量 `DG_INTERNAL_HOSTS`（逗号或空白分隔），或本地文件 `~/.hermes/config/intranet_hosts.txt`（每行一个主机名/裸 IP）。两者都没有时，相关规则按「未知主机」处理，不按「内网」放行。
- 本仓里只允许出现**变量名与占位符**：`config.env.example` 是唯一模板，值一律留空或写 `CHANGE_ME`。

## 轮换

- 周期：默认 **90 天**一轮。不等到期、立即轮换的三种情况：凭据出现在任何提交/日志/截图/工单里；承载凭据的机器或备份介质丢失、外借；协作者离场。
- 轮换后必须重启的组件：`hermes-gateway.service`。插件在进程启动时读一次 env，热改文件不会重读——不重启等于没换。两个入口任选：

  ```bash
  systemctl restart hermes-gateway.service          # 直接重启
  touch ~/.hermes/state/restart-flag                # 或走本机约定的重启信号
  ```

- 怎么确认旧值已失效（不是「我换过了」，是「服务端拒绝了它」）：

  ```bash
  # 旧 key 打一次最小请求，期望 401/403；返回 200 说明旧值还活着，轮换没生效
  curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $OLD_KEY" "$ENDPOINT"
  # 再拿新值打同一条，期望 2xx —— 两条都符合才算换完
  curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $NEW_KEY" "$ENDPOINT"
  ```

## 泄密处置

顺序不能反，先止血再善后：

1. **先轮换**（上一节），让旧值当场作废。删提交不解决任何问题——它可能已经被 clone 走了。
2. **公开历史保持不变**：已经推出去的提交不改写、不 `force push`、不 `filter-branch`。这件事的代价写进 `KNOWN_LIMITS.md`——新开一条 KL 编号（按现有编号递增），写清「哪个仓、哪类凭据、何时已轮换、为何不改历史」。留着这一条，比留一个「历史很干净」的假象有用。
3. **再评估工作树残留**：当前分支和工作树里如果还有明文，用一次普通提交移除，提交信息写明「移除残留，该凭据已于 YYYY-MM-DD 作废」；如果工作树本来就干净，就不必为了「清理历史」再造一个提交。
4. **最后才是通知与复盘**：影响面（谁能读到这段历史）、下游 token 是否要一并吊销、要不要换机器/换账号。复盘结论进 `docs/AUDIT_RESPONSE_LEDGER.md`，不散落在 issue 里。

## 报告渠道

本仓目前**没有**可确认的专用安全邮箱，所以这里不写邮箱（写一个查不到地址比不写更糟）。只有一条渠道：

- 开 issue，标题以 `[security]` 开头：<https://github.com/ohtokaah-sys/qing-plugins/issues/new?title=%5Bsecurity%5D%20>
- 正文只写「哪个文件 / 哪类问题 / 影响面（谁能利用、需要什么前提）」；**不要贴**可用凭据、内网地址、可执行利用代码。维护者回复后再商量如何交换细节。

已知限制（历史里确实留过什么、哪些还没修）集中在 `KNOWN_LIMITS.md`，这里不重复登记。
