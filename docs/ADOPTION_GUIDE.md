# 接入指南：把泛用发布门禁接到任意 repo（release-gate adoption guide）

> 目标：换一个仓时**只写一份 policy 文件、不改门禁代码**。当前存在两种策略形态，本指南以新 gate 的
> 单一 schema `tools/gate/schema/policy-1.0.json`（`schema: policy-1.0`）为准：
> 部署态用 `gate-policy.json`；陌生仓/接入可用同内容的 `release-gate.policy.yaml`（YAML 合法 JSON 即可）。
> 旧的无 `schema` 键 `release-gate.policy.yaml` 形态仅由 `tools/release_gate_policy.py` 兼容保留，不代表
> 新 gate 支持其旧字段。未验证的“任何仓库都支持”不在此声称（限制见 §7）。

## 0) 五分钟接入

1. 在目标 repo 根放一份 `release-gate.policy.yaml`（`schema: policy-1.0`，字段以
   `tools/gate/schema/policy-1.0.json` 为准；可从 `tests/generalization/gen_synthetic_repos.py` 生成物参考）。
   旧 `tools/release_gate_policy.example.yaml` 是 legacy 无 `schema` 形态，不要拿它的 `identity.default`/
   `signed_commits`/`scope.auto_discover` 当成新 gate 字段。
2. 用严格加载器体检（`schema: policy-1.0` 会走 gate schema；缺文件/未知键/危险值 → rc=2 UNVERIFIED）：
   ```bash
   python3 tools/release_gate_policy.py check release-gate.policy.yaml --repo-root . --json
   ```
3. 跑门禁（本地无 CI 事件时 anchor 用 `api` 或 `tag`；CI 里推荐 `event`，见 §3）：
   ```bash
   python3 tools/ci_entry.py --json
   ```
   末行/JSON `summary` 三态计数：`pass / fail / skip / unverified`，出口 rc：**有 fail→1；否则有 unverified→2；全 pass→0**。

## 1) 新 gate 策略字段（`schema: policy-1.0`，严格 schema，未知键即 rc=2）

| 段 | 必填/可选 | 说明 |
|---|---|---|
| `schema` / `version` | 必填 | `schema` 必须为 `"policy-1.0"`；`version` 必须为 `1` |
| `repo` | 必填 | `provider` 枚举 `github`/`gitlab`/`local`；`slug`（`<owner>/<name>`）；`protected_refs`（如 `[refs/heads/main]`，至少 1 项）；`remote_url`（url 字符串或 `null`） |
| `anchor` | 必填 | `provider` 枚举 `event`/`api`/`tag`/`ledger`；`ref`（必须在 `protected_refs` 内）；可选 `tag_prefix`/`ledger_path`/`bootstrap_tag`（字符串或 `null`；provider=tag/ledger 时对应项必填） |
| `identity` | 必填 | `allowed_emails`、`allowed_email_domains`、`allowed_bot_idents`、`allowed_sha_exceptions[{sha,reason,expires}]`；可选 `allowed_signing_keys`。**没有** `default`/`signed_commits` 字段；不存在 `identity.default: allow`（旧校验器也只接受 `deny`/`unverified`） |
| `scope` | 必填 | `include`（glob 列表，非空）、`exclude[{glob,reason,owner,expiry?}]`、`name_aliases`（HMAC 或 plain；HMAC 需 `GATE_NAME_ALIAS_KEY`，无/错 key fail-closed）。**没有** `auto_discover`；运行时 coverage/reconcile 要求 exclude 带 `expiry`，缺 expiry → UNVERIFIED |
| `env` | 必填 | `allow_passwd_files[{file,reason,validation}]`、`allow_dynamic{reason,validation,files}`、`env_policy[{name,reason,validation}]`、`expanduser_policy[{file,reason,validation}]`；可选 `allow_no_env_reads{reason,owner,expiry}`。`env_policy.name` 必须 `[A-Z][A-Z0-9_]*` |
| `ratchet` | 必填 | `source` 枚举 `anchor`/`local`（**没有** `base`；当前门禁以 `anchor` 为发布口径） |
| `verdicts` | 必填 | `unverified_exit_code` 必须为 `2`（schema `const: 2`；代码单源 `timeouts.UNVERIFIED_EXIT_CODE = 2`，顶层 rc 仅 0/1/2） |
| `governance` | 可选 | `{owners: [非空字符串, ...]}` |
| `contract` | 可选 | `required_ci_jobs` / `required_make_targets` / `production_assets`（string 列表，缺省空=不强制仓形状）；`external_contexts`（make 项→外部 CI context 名映射） |
| `profile` | 可选 | profile 名（overlay 位于 `profile/<name>/policy_overlay.json`；`--profile DIR` 可显式指定） |

**明确不支持/已移除的旧字段**：`trusted_roots`（未知键 → rc=2；可信根见 §4）、`identity.default: allow`、
`scope.auto_discover`、`ratchet.source: base`、`repo.provider` 的 `gitea`/`local-git`/`generic-git`
（gate schema 只允许 `github`/`gitlab`/`local`，且 blackbox 只实现 `github`/`local`，`gitlab` 明确
`provider-unsupported` rc=2）。危险值仍拒：`allowed_emails` 含 `*`/非邮箱、noreply 域、
`allowed_sha_exceptions[].expires` 非 `YYYY-MM-DD`、空 `protected_refs`/`include` 等。

**legacy 形态说明**：无 `schema` 键的 `release-gate.policy.yaml` 仍能被 `tools/release_gate_policy.py`
（旧字段 `identity.default`/`signed_commits`/`scope.auto_discover`/`ratchet.source anchor|none`）以及
依赖它的旧工具读取；这不是新 gate 的字段集合。两种形态并存期间，新接入与 stranger 验收请用
`schema: policy-1.0`。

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

运行时约束（`gate.env_policy` 实际消费）：`repo.provider=local` 时必须 `anchor.provider=event`；
`ratchet.source=anchor` 需要合法 anchor provider；`env.allow_dynamic.files` 运行时要求非空且文件存在；
`env_policy.name` 需匹配 `^[A-Z][A-Z0-9_]*$` 且不得重复。

## 4) 身份 / 可信根 / scope 都是显式配置（不是代码特判）

- **身份**：`evidence.identity_allowed()` 单一谓词读 `policy.identity`；`pr_gate_checks` 同谓词（不另写表）。
  任意 `*@users.noreply.github.com` 不再放行；历史例外只走 policy `allowed_sha_exceptions`（带 reason + expires；当前干净新历史为空）。
- **可信根**：`packages/destructive-gate/rules/trustroot.py` 唯一 accessor（passwd `pwd.getpwuid(getuid()).pw_dir`
  锚定）；`HERMES_HOME` 只有落在账号 `~/.hermes` 树内且非被审仓才接受为 `env-derived-validated`；AST 闸
  `tools/trustroot_gate.py` 禁止其他文件裸读 env/HOME/expanduser、getpwuid（读点须在
  `tools/trustroot_env_policy.yaml` 登记，reason/validation 必填）。**显式可信根不是 policy 字段**
  （`trusted_roots` 是未知键）：运行时只从 `~/.hermes/state/trusted_roots.json` 读取并逐条 realpath/非仓内校验。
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
- 你的可信根（默认 passwd 账号 home；容器/显式根经 `~/.hermes/state/trusted_roots.json` 登记并过 realpath/非仓内校验，
  不是写在 policy 的 `trusted_roots` 字段）。
- 首次发布（无锚）会得到 UNVERIFIED rc=2：这是 fail-closed 预期，不是 bug——按 `bootstrap_tag`/首批 tag 或 ledger 首条建立锚。

## 7) 已知限制（如实）

- 只对 **Python** 文件做 AST 发现（include 默认 `**/*.py`）；其它语言需扩展解析器（目前只有文本级名称卫生/隐私扫描）。
- `expanduser、getpwuid、Path.home` 的全仓对账只要求“文件登记 + reason/validation”，不是逐站点语义验证；
  未登记必红，但已登记文件的新增调用不会单独报警（同文件内新增）。
- `attack_surface` 发现基于静态 AST：`exec`/`getattr` 之类动态构造的 env 名不会得到真实名字（只能靠 `<dynamic>` 规则）；
  运行时注入路径未见得全被覆盖。
- provider 能力矩阵：新 gate 黑盒/整链只实现 `github` 与 `local`；`gitlab` 通过 schema 但在黑盒入口明确
  `provider-unsupported`（rc=2 UNVERIFIED）；`gitea`/`local-git` 只属 legacy 形态，不在新 schema 枚举内。
- 本仓 CI 现在默认跑 `attack_battery`（约 +2 分钟，总 ~3 分钟）；如需裁剪请显式改 `ci_entry` 步骤表，不要静默跳过。
- 没有多租户/集中控制面；policy 是本仓文件，改 policy 本身应受你的代码评审/受保护分支约束。

（本指南只描述已实测行为；合成仓覆盖 `github`/`gitlab`/`local`（请求 provider 含 gitea/local-git 归一）与多语言编码夹具，`repo.provider` 归一后仅 github/gitlab/local；不代表已在外部真实仓库上线验证。）


## 8) 迭代12（shadow-only）接入口径

- 本仓门禁当前是 **shadow-only（enforce 未启用）**：真实执行并产出 artifact，但不是 required check、不阻断合并；enforce 需单独平台决策（同名 required check 伪造、候选可改 required contexts、solo-owner 窗口、首次 push 行为仍是平台残余 F01/F04/F06/F10）。
- 保护 required contexts（6 个）：`portable (3.10/3.11/3.12)`、`secrets`、`full`、`evidence`；`gate-shadow` 不在其中。
- 名称卫生密钥 `GATE_NAME_ALIAS_KEY` 由 CI secret/本地 env 注入；**只在基控制面** `gate.yml` 的 `gate-shadow`/`gate-keyed` 步骤可见；`ci.yml` 的候选 checkout/执行面（`pull_request`）完全不注入密钥，无 key 时按 T12-3 契约 `rc=2 / fail=0 / unverified>0` 由 `tools/ci_contract.py` 显式校验，keyed 检查由基控制面 `gate-keyed`（不执行候选代码、真实 fail 非零）承担。不要放到 workflow/job 顶层给第三方 action。
- T12-5 新增的 `gate-keyed` job 目前**不自动加入 required contexts**（保护变更由主控决定）；它可单独通过、也可在 name-hygiene/declarations 真实违规时红。
- **shadow 产物契约（T12-8 / R12-P1-08）**：`gate-shadow` workflow 实际以锚定上下文模式 `--mode pr|push-main --shadow` 调用内核；产物恒为 `"shadow": true`（含 push-new-branch 早退 JSON），常规路径 `context` 非空、`anchor_sha`/`target_sha` 合法、`anchor_ok=true`。`shadow=true` 仅表示 report-only（非 required、不阻断、成功 ≠ PASS）；`--mode shadow` 为本地开发模式，仍建立 `context` 元数据（有可信 event/base 时记录真实锚，否则 HEAD 自锚 `anchor_ok=false`/`local_only=true`），不追加上下文 item、不切锚 policy。
- 公开历史按最干净处理：旧历史只保留在 private archive；当前 public 历史的作者/提交者身份都在 `policy.identity` 白名单内（`allowed_emails` = `ohtok@users.noreply.github.com`、`qing@local`；`allowed_bot_idents` = `GitHub <noreply@github.com>`；当前历史三种作者身份 244/83/2 条，**不称全部 noreply**）；无个人 gmail/旧 sha 例外（`allowed_sha_exceptions` 当前为空）/旧码点提示。
- 复跑见 README「当前发布状态」与 `docs/TEST_BASELINE.md`；没有 key 时 `check_name_hygiene`/部分 evidence 会 UNVERIFIED(rc2)，不当作 PASS。


## T12-6a：contract 与 profile 参数化（最小对齐）
- 仓位形状（必需 CI jobs/make 目标/生产资产）不再由核心硬编码：写在 `policy.contract`（`required_ci_jobs`/`required_make_targets`/`production_assets`，缺省空=不强制任何形状）。
- profile 名来自 `policy.profile`（overlay 位于 `profile/<name>/`）；`--profile DIR` 可直接指向含 `policy_overlay.json` 的目录。
- 陌生仓只需 `release-gate.policy.yaml` 即可被读取（无 `gate-policy.json`/profile 时按自包含策略处理；推荐 `schema: policy-1.0`）；未实现 provider（gitlab；legacy 的 gitea/local-git 不在新 schema）明确报 `provider-unsupported`（支持：github、local）。
- `tests/generalization/gen_synthetic_repos.py` 产出 `schema: policy-1.0` 策略（provider 归一为 github/gitlab/local，补 `env`/`governance`/`contract`），同时过 `release_gate_policy.py check`（按 schema 分派到 gate schema）与 gate schema 校验；合成仓 `release-gate.policy.yaml` 可被 `tools/ci_entry.py --repo <repo> --json` 读取（github/local rc0，gitlab rc2 provider-unsupported，不报 policy-unreadable）。
- **T12-9 单一 policy 编译层**：`tools/gate/compiled_policy.py`（`compile_policy` / `CompiledPolicy`）是唯一编译入口。`release-gate.policy.yaml` 与 `gate-policy.json`（+ `profile/<name>/policy_overlay.json`）两格式都适配成同一规范化对象（顶层 schema/version/profile/repo/anchor/identity/scope/ratchet/verdicts/env/governance/contract；可选子键默认值唯一来源 `DEFAULTS`，不静默补 schema 必需缺键）。部署态 `gate-policy.json` 仍是 split 格式读入兼容；`release-gate.policy.yaml` 现为同语义全量自包含（缺 `gate-policy.json` 时自动回退读它）。消费者 `gate.context`（anchored 内编译）、`gate.manifest.load_contract`、`gate.profile.load_merged_policy`、`checks.deployment_literals`、`tools/ci_checks.py` 经编译对象读；`gate.anchor`/各 checks 继续从 context 产出的规范化 policy 读。
- **ci_checks 契约化**：包清单路径来自 `policy.contract.ci_packages`（schema 新字段，缺省空串 → 两项检查 SKIP 或 UNVERIFIED）；不再有 `profile/qing/packages.json` 字面，也不再假定固定 profile 目录。`ci_entry --profile` 缺省由 policy.profile 决定，显式 `--profile DIR` 仍可用。
- **kernel.shape_neutral 扫描范围（T12-9）**：`tools/**`（含根级 `tools/*.py`）+ `packages/**` 的非 test/selftest/fixture 文件；清掉根级 qing/ohtokaah/生产路径字面。显式排除 `tools/ci_contract.py`/`tools/conformance_guard.py`/`tools/evidence.py` 三个 CI 编排文件（其领域词汇即 CI job 名，不是部署形状硬编码；其余照扫，job 字面仍按裸名或 `ci:<job>`/`gha:<job>` 结构化命中）。

- **push 事件 bootstrap/信任（T12-11）**：`gate.yml` 的 `pull_request_target` 仍 checkout `base.sha`（防 PR 候选），`push` 事件（合并后主分支自检）checkout `event.after`——被推 commit 属 main 已信任提交，避免首推升级时 `event.before` 为旧 commit 缺新工具导致 bootstrap 失败；候选 head 仍仅作数据 fetch，不 checkout 不执行。
