# 接入指南：把泛用发布门禁接到任意 repo（release-gate adoption guide）

> 目标：换一个 GitHub 仓 / GitLab / Gitea / 本地 git 仓，**只写一份 `release-gate.policy.yaml`**，
> 不改门禁代码。本指南描述的是代码里**已经实现并被合成仓夹具验证**的行为；未验证的“任何仓库都支持”
> 不在此声称（限制见 §7）。

## 0) 五分钟接入

1. 在目标 repo 根放一份 `release-gate.policy.yaml`（从 `tools/release_gate_policy.example.yaml` 抄，
   示例值是合成组织 `acme-a`，替换为本仓真实值）。
2. 用严格加载器体检（缺文件/未知键/危险值 → rc=2 UNVERIFIED，不会静默放行）：
   ```bash
   python3 tools/release_gate_policy.py check release-gate.policy.yaml --repo-root . --json
   ```
3. 跑门禁（本地无 CI 事件时 anchor 用 `api` 或 `tag`；CI 里推荐 `event`，见 §3）：
   ```bash
   python3 tools/ci_entry.py --json
   ```
   末行/JSON `summary` 三态计数：`pass / fail / skip / unverified`，出口 rc：**有 fail→1；否则有 unverified→2；全 pass→0**。

## 1) `release-gate.policy.yaml` 字段（严格 schema，缺必填/未知键即 rc=2）

| 段 | 必填键 | 说明 |
|---|---|---|
| `version` | `1` | 政策版本 |
| `repo` | `provider`（`github`/`gitlab`/`gitea`/`local-git`）、`slug`（owner 与 repo 名）、`protected_refs`（如 `[refs/heads/main]`）、`remote_url`（可选） | 受保护 ref 的“服务端”来源 |
| `anchor` | `provider`（`event`/`api`/`tag`/`ledger`）、`ref`、`tag_prefix`、`ledger_path`、`bootstrap_tag` | 外锚（被判定方不可自选） |
| `identity` | `default`（`deny`/`allow` 建议 `deny`）、`allowed_emails`、`allowed_email_domains`、`allowed_bot_idents`、`allowed_sha_exceptions[{sha,reason,expires}]`、`signed_commits`（`"off"`/`if-present`/`required`，**YAML 1.1 里 `off` 必须加引号**）、`allowed_signing_keys` | 身份谓词唯一来源 |
| `trusted_roots` | 列表 `{id, source: passwd|policy-explicit, path, require_non_repo}` | 可信根（passwd 账号 home 锚定；显式根须绝对/realpath 干净/仓外） |
| `scope` | `auto_discover`（true）、`include`（glob，如 `["**/*.py"]`）、`exclude[{glob,reason}]`、`name_aliases`（名称卫生别名表：`hmac-sha256:<len>:<hex>` + canary；密钥 `GATE_NAME_ALIAS_KEY` 仅在 CI secret/本地 env，不在仓库；无/错 key fail-closed） | 覆盖自动发现，不手选模块 |
| `ratchet` | `source`（`anchor`/`base`；迭代10 起只认 anchor） | 棘轮上限只从 anchor commit 读 |
| `verdicts` | `unverified_exit_code`（2） | 三态出口码 |

**危险值会被拒（rc=2）**：`allowed_emails` 含 `*` / 非邮箱形状；`allowed_email_domains` 含 noreply 域
（域名=全量授权，禁止）；`allowed_sha_exceptions[].expires` 必须 `YYYY-MM-DD`；空 `protected_refs`/空 `include`/空
`trusted_roots`；空/缺失 anchor provider。精确 noreply 地址/精确 bot ident 可显式登记（仅此一笔，不是通配）。

## 2) 三态语义（贯穿到最外层）

- 子检查 rc：`0=PASS`、`1=FAIL`、`2=UNVERIFIED`（无法核）。
- `ci_entry`：每个 step rc 0/1/2 分别记 `pass`/`fail`/`unverified`；`unverified` **不折成 fail 或 skip**；
  `summary` 含 `unverified` 计数（保留旧字段 `pass`、`fail`、`skip`、`total`）；出口 rc 规则见 §0。
- `--base <rev>` / 本地 远端 origin 的 main 分支（不加反引号，非文件）/ merge 首父回退**已废弃**：显式 `--base` 直接 UNVERIFIED(rc=2)；
  子检查只有在顶层 `ci_entry` 解析出 anchor 后才接受显式 `--anchor-sha <40hex>`（且对象库必须有该 commit）。
- 缺 policy / 缺 anchor / anchor 不可达 / HEAD=空 / 覆盖率不足 → 一律 rc=2，不给绿。

## 3) anchor provider 怎么选（被判定方不可自选）

| provider | 锚来源 | 适用 |
|---|---|---|
| `event` | CI 服务端事件负载（如 `GITHUB_EVENT_PATH` 的 `pull_request.base.sha` / `before`；全 0/缺 → 无锚 rc2） | **CI 推荐**；零网络 |
| `api` | 受保护 ref 服务端值：GitHub、GitLab 先 HTTP API（`repo.slug` 推导），失败回退 `git ls-remote <remote_url> <ref>` | 本地/无事件 CI；需网络（不可达→rc2） |
| `tag` | `tag_prefix` + `git verify-tag` + key ∈ `identity.allowed_signing_keys` | 发布打签名 tag 的 repo（未签名/无 key→rc2） |
| `ledger` | append-only 账本（`ledger_path` 文件，逐行 `{prev, sha}` 链校验取末条） | 无 tag/无 API 的内部仓 |

`git replace`/grafts 被禁止（`GIT_NO_REPLACE_OBJECTS=1`，存在 `refs/replace/*` 或 grafts → rc2）。

## 4) 身份 / 可信根 / scope 都是显式配置（不是代码特判）

- **身份**：`evidence.identity_allowed()` 单一谓词读 `policy.identity`；`pr_gate_checks` 同谓词（不另写表）。
  任意 `*@users.noreply.github.com` 不再放行；历史例外只走 policy `allowed_sha_exceptions`（带 reason + expires；当前干净新历史为空）。
- **可信根**：`packages/destructive-gate/rules/trustroot.py` 唯一 accessor（passwd `pwd.getpwuid(getuid()).pw_dir`
  锚定）；`HERMES_HOME` 只有落在账号 `~/.hermes` 树内且非被审仓才接受为 `env-derived-validated`；AST 闸
  `tools/trustroot_gate.py` 禁止其他文件裸读 env/HOME/expanduser、getpwuid（读点须在
  `tools/trustroot_env_policy.yaml` 登记，reason/validation 必填）。
- **scope 自动发现**：`attack_surface_check` 按 policy `scope.include` 与 `scope.exclude` AST 扫全仓 env 读取点
  （含 import 别名、动态名为 `<dynamic>`）与 `expanduser、getpwuid、Path.home` 读取点；
  `DISCOVERED ⊆ 表 rows ∪ env_extra_with_reason ∪ trustroot_env_policy(env_policy + expanduser_policy + allow_dynamic)`，
  未登记 → FAIL；空 needle fixture → rc=2。registry 守卫发现用 AST 全形态（walrus/setattr/globals/import 别名/class 属性）+ 坏语法走 runtime/UNVERIFIED。

## 5) 合成第三方仓电池（证明泛化，而不是只测本仓树）

```bash
python3 tests/generalization/gen_synthetic_repos.py --seed 202 --out /tmp/synth
python3 tests/generalization/test_scope_e2e.py /tmp/synth        # scope 发现 + 名称卫生（HEAD/编码）
python3 tests/generalization/test_providers_e2e.py               # 4 provider 端到端
python3 tests/generalization/attack_battery.py --tree . --gate    # 攻击电池：T12-3 D 起 VULN_REPRODUCED>0 默认 rc=1（--gate 兼容）；无 GATE_NAME_ALIAS_KEY 时 clean control 接受 UNVERIFIED(name-key)
```
电池按“族”参数化（自选锚/假 env 根/身份 noreply/声明形态/编码混淆/scope 棘轮/三态折叠…），每个族有 clean
control；夹具用合成身份（acme/globex…）与合成路径，不含部署字面。`tools/check_portability_literals.py`
静态校验“部署字面只在 policy 里”（代码/默认配置 0 命中）。

## 6) 接入方需要自己提供的（不能从本仓继承的）

- 你的 `identity` 名单（邮箱/域名/bot ident/历史例外）与你自己的 `scope.name_aliases`。
- 你的受保护分支名与 anchor 方式；CI 里把事件负载/只读 API 凭证接上（`event` 推荐）。
- 你的可信根（默认 passwd 账号 home；容器无 passwd 时的显式根要写 `trusted_roots` 并经 realpath 校验）。
- 首次发布（无锚）会得到 UNVERIFIED rc=2：这是 fail-closed 预期，不是 bug——按 `bootstrap_tag`/首批 tag 或 ledger 首条建立锚。

## 7) 已知限制（如实）

- 只对 **Python** 文件做 AST 发现（include 默认 `**/*.py`）；其它语言需扩展解析器（目前只有文本级名称卫生/隐私扫描）。
- `expanduser、getpwuid、Path.home` 的全仓对账只要求“文件登记 + reason/validation”，不是逐站点语义验证；
  未登记必红，但已登记文件的新增调用不会单独报警（同文件内新增）。
- `attack_surface` 发现基于静态 AST：`exec`/`getattr` 之类动态构造的 env 名不会得到真实名字（只能靠 `<dynamic>` 规则）；
  运行时注入路径未见得全被覆盖。
- 本仓 CI 现在默认跑 `attack_battery`（约 +2 分钟，总 ~3 分钟）；如需裁剪请显式改 `ci_entry` 步骤表，不要静默跳过。
- 没有多租户/集中控制面；policy 是本仓文件，改 policy 本身应受你的代码评审/受保护分支约束。

（本指南只描述已实测行为；合成仓覆盖 github/local-git 等 provider 策略与多语言编码夹具，但不代表已在外部真实仓库上线验证。）


## 8) 迭代11（shadow-only）接入口径

- 本仓门禁当前是 **shadow-only**：真实执行并产出 artifact，但不是 required check、不阻断合并；enforce 需单独平台决策（同名 required check 伪造、候选可改 required contexts、solo-owner 窗口、首次 push 行为仍是平台残余）。
- 保护 required contexts：`portable (3.10/3.11/3.12)`、`secrets`、`full`、`evidence`；`gate-shadow` 不在其中。
- 名称卫生密钥 `GATE_NAME_ALIAS_KEY` 由 CI secret/本地 env 注入；**只在基控制面** `gate.yml` 的 `gate-shadow`/`gate-keyed` 步骤可见；`ci.yml` 的候选 checkout/执行面（`pull_request`）完全不注入密钥，无 key 时按 T12-3 契约 `rc=2 / fail=0 / unverified>0` 由 `tools/ci_contract.py` 显式校验，keyed 检查由基控制面 `gate-keyed`（不执行候选代码、真实 fail 非零）承担。不要放到 workflow/job 顶层给第三方 action。
- T12-5 新增的 `gate-keyed` job 目前**不自动加入 required contexts**（保护变更由主控决定）；它可单独通过、也可在 name-hygiene/declarations 真实违规时红。
- 公开历史按最干净处理：旧历史只保留在 private archive；当前 public 历史是干净 noreply 提交；无个人 gmail/旧 sha 例外/旧码点提示。
- 复跑见 README「当前发布状态」与 `docs/TEST_BASELINE.md`；没有 key 时 `check_name_hygiene`/部分 evidence 会 UNVERIFIED(rc2)，不当作 PASS。


## T12-6a：contract 与 profile 参数化（最小对齐）
- 仓位形状（必需 CI jobs/make 目标/生产资产）不再由核心硬编码：写在 `policy.contract`（`required_ci_jobs`/`required_make_targets`/`production_assets`，缺省空=不强制任何形状）。
- profile 名来自 `policy.profile`（overlay 位于 `profile/<name>/`）；`--profile DIR` 可直接指向含 `policy_overlay.json` 的目录。
- 陌生仓只需 `release-gate.policy.yaml` 即可被读取（无 `gate-policy.json`/profile 时按自包含策略处理）；未实现 provider（gitlab/gitea/local-git）明确报 `provider-unsupported`（支持：github、local）。
