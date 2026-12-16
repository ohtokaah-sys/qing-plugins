# 插件制品形态：公开仓形态 ≠ 线上运行形态

> 本文只**声明事实**，不声称两版等价——**等价性未证**，别把这里的行数差当成「同一份代码换个摆法」。

同一份 `destructive-gate` 插件在本仓和线上机器上**不是同一个制品**，两种形态并存：

| 形态 | 位置 | 结构 | 现读数字（2026-12-16 复跑；命令见文末，**以现读为准，不承诺跨提交不变**） |
|---|---|---|---|
| ① 公开仓形态 | `packages/destructive-gate/` | facade `__init__.py` + `state/`、`rules/`、`evaluators/`、`shell/`、`hooks/` 子模块 | `__init__.py` 402 行 / md5 `2e22f016` / sha256 `6ed36727…`（**以命令现读为准**：`wc -l` / `md5sum` / `sha256sum`）；包内 .py（不含 tests）**31** 个文件 / **7256** 行（合计同样以文末 `find … while` 现读） |
| ② 线上运行形态 | 本机插件目录（单文件，不进本仓） | 单个 `__init__.py`，无子模块 | 5654 行 / md5 `2fcb6b69` / sha256 `2a14d3a2…`（以命令现读为准） |

差异原因：线上跑的是历史单文件版（Hermes 插件加载器直接加载单文件），本仓是重构后的 facade + 子模块形态。
**两者行数差 5252 行不是删减证据**：重构拆分了职责，也可能包含尚未回流线上的改动；哪边多、多了什么，需要逐函数比对才能说，本仓没做过这个比对。

## 对外声明的边界（重要）

- 外部模型对「插件修了 32 条」的判定，其证据来自**形态②（线上单文件）**的运行日志与代码行号；本仓只有**形态①**。
  ⇒ 这些「已修」的核验**在公开仓里复现不了**——行号对不上、代码路径也不同。想核必须拿到形态② 的本机副本。
- 因此本仓的 `KNOWN_LIMITS.md` 与 `docs/AUDIT_RESPONSE_LEDGER.md` 里凡是引用线上行号的条目，都只在维护者本机可核；
  外部读者能核的是**行为**（`make test` / `make ci` / 复现命令），不是行号。

## 可复核清单：形态①（公开仓，任何人可复跑）

```
$ find packages/destructive-gate -name '*.py' -not -path '*/tests/*' -not -path '*__pycache__*' | sort \
    | while read f; do printf '%s\t%s\t%s\n' "$f" "$(wc -l <"$f")" "$(sha256sum "$f" | cut -d' ' -f1)"; done
```

现读结果（2026-12-16 17:40 复跑；本块仅是该命令某一次输出，验收一律以命令现读为准，不沿用本文读数）：

```
packages/destructive-gate/_degraded.py	26	967efc18dcc5ba67059bcda80715a03122eac28592dd1c772274abc779de433c
packages/destructive-gate/evaluators/cost.py	352	ef0e108c4fe8137787764fe68c3ab19a3ef430aa139b0dacde405aedbef023e7
packages/destructive-gate/evaluators/cost_verify.py	469	22b2b3d34cc47fe85f20e8e9db6e89c83c031c681cf8879fb6efd7fd19bb80cc
packages/destructive-gate/evaluators/__init__.py	1	2fc5606636260516407abfd8ccd0d1fa676982a8dfd2533a04a2712d7b76bac6
packages/destructive-gate/evaluators/messages.py	177	b5ad5deb4f1d7daf707ec12777db4d86114b4b6fdc8e5e08101e0c9f61cc95d8
packages/destructive-gate/evaluators/push_guard.py	329	eea686eb634bde8060090b0babaaf3379a26ab17fc40fa8d80d7e5372a5535bd
packages/destructive-gate/evaluators/scan.py	421	fd3e210c2eb1365edc4edce72470c9f3f8566f9dfb7bc201eb7908652a4e16d9
packages/destructive-gate/evaluators/scan_s2d.py	200	5f3c846b75cd9fd24b254af69bedee88c9d5af4832463eea5b9207f155020085
packages/destructive-gate/guard_protocol.py	80	11944a68237ed7b72b1d216b8c96d681300a349208d3f7562af288d7451f1c2b
packages/destructive-gate/hooks/__init__.py	106	7915d7a481a0fc104fec3d15864bf4cde2bfa7494110ab60054b5a01e33023bd
packages/destructive-gate/__init__.py	402	6ed36727709e41d087895f80dc543730f34e53d42c92d7922ceed15057db8425
packages/destructive-gate/_platform_lock.py	66	95826ed4b0ebeb4f9bf2b9983a5a35ffb2940124f817e1dd03c1ce1d227a7ea9
packages/destructive-gate/rules/cost_table.py	313	8102a6919208457e421ee47465b49779e707ee02f0d295e289777d6b0fe362ab
packages/destructive-gate/rules/host_imports.py	35	80365a71411119301a8b829ceb96e87eb8151dfbeffb782da6f906947ae77b37
packages/destructive-gate/rules/__init__.py	1	b2c2aa34bd1da17b0f5509d2e353454c52f3ff04db196cdc27dd1467a50ea136
packages/destructive-gate/rules/net.py	399	c62af2a6a164d53b6bdd912102348b3fd91ef25a33c9629b61122f5cc5f1e0fd
packages/destructive-gate/rules/patterns.py	258	753494cfd5403e69d00b46ffbfbd1c39d82047d2e4b123c355d52cd2fc5f91ea
packages/destructive-gate/shell/bodies.py	356	9253d04c11c15d19359af9e57927ddd96491677772343a0d0a1ebb1531843935
packages/destructive-gate/shell/__init__.py	1	698a24a2f1121e9fbffb66c48192f43b77e456b13e3a24614dfdbdb951ff4f7e
packages/destructive-gate/shell/targets.py	229	bc25c703f29e1468ef0e2eaebdd27ce7f37c39e6a263374c65f652658b820a57
packages/destructive-gate/shell/tokens.py	359	0dd6e0842c9a8d05fc7aa7195ee787f8b73828c593c24e28701aad15ce019f77
packages/destructive-gate/state/atq.py	240	cd16f3882c4fa16883ac4095c77fc88dd1b2e5adb9e9874dde8645eda796f814
packages/destructive-gate/state/backup.py	207	525ab6d38cfcf1625f2d03ef44ebd48a4089d170069842fdbd66262a4df23c8d
packages/destructive-gate/state/dirwide.py	444	824c892f7f4af541b569c7c2bac892baa43ffd26af7dbc04c781d279048a7d39
packages/destructive-gate/state/handoff.py	144	6aac7289df8a235ea8997950a231bb609d67ad2dac9b52c703f99b752aa4db7e
packages/destructive-gate/state/override.py	267	d8ed4cfac181f40980f7f35f36c3e85b0efffb00528dd2e7e41551df9804a678
packages/destructive-gate/state/reprepare.py	154	bed775b48ce3f94939f9f4356b052a33d11ba576abc486dffb13f1bee9fadb89
packages/destructive-gate/state/s2d.py	325	36e3df61399681dac6e8b902c538d6c7438c709fe06ab574fce60332c28b15da
packages/destructive-gate/state/store.py	266	b5748bbd957f75c5d8c2dabd58a7b70491a08d419c0a8db7da8e6a40b39f0474
packages/destructive-gate/state/xcopy.py	360	e9c6dc2a08a9e26487eded40c56e4905457d882bae08d6a8ee51406389292325
packages/destructive-gate/state/xcopy_verify.py	269	49e99859e134f74292c2441a35d98e025fc13dd0a99ca9d6d54dad6b9692d5d1
合计：31 个文件 / 7256 行（不含 `packages/destructive-gate/tests/`；带 tests 的行数不同，别混着比；本合计由文末命令现算，别抄本行）

# 单文件形态的两个数字（只有维护者本机能跑）
$ wc -l ~/.hermes/plugins/destructive-gate/__init__.py; md5sum ~/.hermes/plugins/destructive-gate/__init__.py
5654 ~/.hermes/plugins/destructive-gate/__init__.py
2fcb6b69  ~/.hermes/plugins/destructive-gate/__init__.py

# 公开包形态的两个数字（任何人都能跑）
$ wc -l packages/destructive-gate/__init__.py; md5sum packages/destructive-gate/__init__.py
402 packages/destructive-gate/__init__.py
2e22f016  packages/destructive-gate/__init__.py
```

> 上面两个数**以命令现读为准**（`wc -l` / `md5sum`），本文件不承诺它们跨提交不变；2026-12-16 17:40 复核（整篇复跑）：`__init__.py` 行数 403→402、md5 → `2e22f016…`、sha256 → `6ed36727…`；包内文件集 30→31（新增 `_platform_lock.py`）、合计行数 7196→7256，`rules/net.py` / `rules/patterns.py` / `shell/targets.py` / `shell/tokens.py` / `state/override.py` 五份的行数与 sha256 一并变动；形态② 5493→5654 行、md5 `34c7d472`→`2fcb6b69`。改动来自当日的 ci 出口校验与包内重组。

> 上面 `~/.hermes/...` 那两行是**维护者本机回显**，路径里的用户名已换成 `~`；外部读者拿不到该文件，只能核形态①与行为。
> 数字会随提交变化：验收时重跑命令比对，不要沿用本文读数。
