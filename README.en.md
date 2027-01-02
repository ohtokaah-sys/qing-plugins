> Translation of the full README. Chinese source: README.md (authoritative).

# qing-plugins — gateway-layer mechanical gate plugins (desensitized public edition)

A set of **gateway-layer (hook layer) mechanical gate plugins**: the rules are not in the prompt, they are in the hook — the model cannot read them and cannot change them. Each plugin corresponds to one rule that has already caused an incident, and enforces it with code rather than with reminders.

## Current release status (iteration 19, 2027-01-02)

- **Shadow-only (enforcement not enabled)**: the release gate really runs and uploads an artifact, but it is **not a required check and does not block merges**. `--shadow` is a switch on the same kernel (`--mode pr|push-main --shadow` adds a `shadow` block to the artifact; `--mode shadow` is a local report-only mode with a self-anchored single run and no appended context item); the workflow runs on `pull_request_target` (`types: [opened, synchronize, reopened]`) and `push` (`branches: [main, master]`). Platform residuals F01, F04, F06, F10 are listed separately; no enforced gate is claimed.
- **Current code baseline A12 `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898` (short `fd01989`; `git rev-list --count 6774267..fd01989`=346 (HEAD incl. docs-only=347); `git rev-list --count fd01989`=353 (HEAD incl. docs-only=354); `git ls-files | wc -l`=519)**; this file is a later docs-only update (commit D4) and does not quote its own commit SHA; read `git rev-parse` for HEAD (docs-only follow-up commits are normal double-anchor caliber). Older baselines and counts remain only in KNOWN_LIMITS history sections (not current caliber).
- Identity caliber (measured in this clone with `git log --format='%an <%ae>' | sort | uniq -c`, baseline `fd01989`, 353 commits): 268 `ohtokaah-sys <ohtok@users.noreply.github.com>`, 83 `ohtok <ohtok@users.noreply.github.com>`, 2 `qing <qing@local>` (declared in policy `allowed_emails`) — **we do not claim "all noreply commits"**. Worktree/history split: the worktree has no old home-dir literal; **history** contains `/home/<user>/<workspace>/...` (a71fd39/22944fc/a545705) and `/tmp/r15b11b/acme_tp` in 174fba4 — not rewritten, disclosed as-is.
- Protection: six required contexts (`portable (3.10/3.11/3.12)`, `secrets`, `full`, `evidence`); strict, enforce_admins, reviews=1. **CI run `53305984994` (headSha `fd01989`) 6/6 completed success** (portable 3.10/3.11/3.12, secrets, full, evidence); **gate-shadow run `53305984895` completed success**.
- `tools/check_name_hygiene.py` aliases are **HMAC** entries in policy (`hmac-sha256:<len>:<hex>`) plus a canary; `GATE_NAME_ALIAS_KEY` lives only in CI secret/local env, never in the repo; missing/wrong/rotated key fail-closed (rc2). `.github/workflows/ci.yml` does **not** reference `GATE_NAME_ALIAS_KEY` (the full/evidence jobs set the `GATE_CI_TRUSTED` env var to 1 explicitly for trust); `GATE_NAME_ALIAS_KEY` is injected only in two base-controlled steps of `.github/workflows/gate.yml`: `Run shadow gate (BASE control code, isolated python, head as data)` and `Run base-controlled keyed checks (name-hygiene + declarations; candidate is read-only data)`.
- Evidence (iteration 19, **current code baseline `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898`**; iteration-19 residuals in the iteration-19 section of KNOWN_LIMITS):
  - Structure: `ls tools/gate/*_selftest.py | wc -l`=53 + aggregate `tools/gate/selftest.py` = runner **total=54** (measured in this clone); `git rev-list --count 6774267..fd01989`=346 (HEAD incl. docs-only=347), `git rev-list --count fd01989`=353 (HEAD incl. docs-only=354), `git ls-files | wc -l`=519.
  - Runner (iteration 19, control-measured, not re-run in this clone): `total=54 pass=49 fail=0 unverified=5 timeout=0` (`unverified_name_key=5`, `unverified_fixture_missing=0`); the A12 CI full runner is the same (history: two clean-env rounds on A5 563.2s / 563.1s, one sentence).
  - Batch selftests (control-measured, not re-run here): t12_5 **144/144** (incl. R19 additions); t16b1 **35/35**; t12fix4_anchor **34/34**; r17b3 **16/16**; t7c2 15/15; t13b1 46/46; t13b3 27/27.
  - Re-run in this clone: `python3 -m tools.gate.manifest --check` → `MANIFEST-CHECK OK` RC0 (33/10 OK); `python3 tools/release_facts.py --check` → `RELEASE-FACTS OK` RC0; `python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt` → `files=212 grandfathered=0 hard_fail=0` RC0 (`DEBT now=0 baseline=0`; RC1 only without `--baseline`).
  - Control-measured (not re-run in this clone unless noted): `python3 tools/privacy_scan.py` → `TOTAL 0 / SCANNED 519 / tracked=519 / skipped=0`, `verdict unverified` (`human_names=off`, RC=2); `python3 tools/ci_checks.py` 16 registered checks: with `--anchor-sha 3629771b25eaf658c5ce4d44138516d691c848c3` → `SUMMARY pass=16 fail=0 skip=0 unverified=0 of 16 checks` RC0 (re-run in this clone; no anchor: `pass=15 fail=0 skip=0 unverified=1 of 16` → `UNVERIFIED(no-base-anchor)` RC=2; self-anchor/short SHA rejected); portability `scanned=383 literals=12 hits=0` (re-run in this clone); attack_surface RC0 (rows=25 tested=25 envs=44; requires a protected anchor — no/self anchor → UNVERIFIED rc2); trustroot RC0; third-party matrix `make third-party-matrix` default (TIMEOUT from single source `tools/gate/timeouts.py`=300s) → `total=54 pass=16 fail=0 unverified=38` (5 name-key + 33 fixture-missing) RC0.
  - Snapshot/approval chain (iteration 19): W `74b565e` (`R19-snapshot`, target `d00ad712…`) → W2 `aba932f` (snapshot → `d00ad712…`) → W3 `faca663` (`R19-snapshot-fix1` bound `cddc43d`) → A10 `9c1fb23` → W4 `a644b3f` (`R19-snapshot-fix2`, payload target `74480b14`) → A11 `7a59ea9` → A11-fix `3b9df97` (regen snapshot file sha `95bb0985…`) → F3 `3629771` (release-facts sync) → A12 `fd01989`; current snapshot payload `74480b14…` (file sha `95bb0985…`).
  - **Iteration 19 P1 clearing (5→0)**: ① trustroot empty scan root / not a dir / unreadable / zero scannable → rc2 `ENV-SCAN-INCOMPLETE` (records scanned/readable); ② privacy `--terms`/`PRIVACY_PERSON_RX` enabled with skipped>0 no longer passes (rc2 unverified) + ci_contract pass path skipped=0 defense + empty tracked never falls back to scanning untracked; ③ selftest structured result contract (`_selftest_entry.py` + `selftest_identity.json` binding) and the machine-readable `GATE_STEP_RESULT` contract for 19 plain steps (os._exit / zero output / marker-only must not pass); ④ `KNOWN_LIMITS.en.md` filled KL-03…KL-16 (14 items, EN now 37 sections aligned with Chinese); ⑤ Xiaoqing bare311 fix: without PyYAML on py3.11, t5a2a yaml13 golden 4-item hash + t8fix3 yaml_mini fallback. P2 17 items per batch reports (control consolidated and fixed: name-hygiene basename exemption, unverified_exit_code single source, `_check_exec` fail-closed, probe timeout process-group reaping, env_policy wording, ci_checks authority layering, declared-unverified format coupling, `_verified_snapshot` STEPS validation, identity doc, KB secret injection position (KB separately), attack-surface preconditions, self-anchor example/PORTABILITY/Makefile/cross-repo facts, etc.). Single machine-readable release-facts: `release-facts 1`: tracked 519 / selftest 53 / runner 54 / snapshot `74480b14` / manifest 33 / quality debt 0; `--check` RC0.
- Residuals/disclosure: enforcement not enabled (shadow-only); required `ci_contract` decider is candidate code (F01/F04/F06/F10); third-party **33 fixture-missing** (synthetic third-party repos carry no qing fixtures); `ci_boundary` **124** cases not in the 54 runner (run in a separate ci_entry step); history contains `/home/<user>/<workspace>/...` and `/tmp/r15b11b/acme_tp` (not rewritten); P2-2 caliber: marker missing → `unverified` (not `pass`); upstream PR OPEN/CHANGES_REQUESTED; non-Linux environment: t4b4c P2-01 `/proc` fixture dependency (CI is Linux); B6 found 2 further wording differences in policy/trustroot (GNUPGHOME/GATE_SUBJECT_HEAD, same semantics, untouched).
- Privacy disclosure: docs paths use `~/<home>`; code/tests still contain the deployment literals `kaah`/`ohtok` (declared in `profile/qing/deployment_literals.json`, not secrets; the public owner contains `kaah`; privacy PATH still catches `/home/<user>` and the `~/kaah` segment does not count as a username); history contains old paths (see above) and is not rewritten.
- Bilingual article: <https://github.com/ohtokaah-sys/knowledge-base/blob/master/articles/release-gate-self-evidence-en.md> / [Chinese](https://github.com/ohtokaah-sys/knowledge-base/blob/master/articles/release-gate-self-evidence-zh.md).
- Docs round: iteration-17 D2 and earlier docs rounds are history (one sentence); iteration-18 D3 docs (code baseline A9 `87ee246`, CI `53169104020`) is history (one sentence); **iteration-19 D4 docs (this file, code baseline A12 `fd01989`)** align the four docs in both languages (`README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`); changes and residuals are in the iteration-19 section of `KNOWN_LIMITS.md` and under "Limits and known gaps". In iteration-19 R19-B4, `KNOWN_LIMITS.en.md` fills in KL-03…KL-16 (same caliber as the Chinese original); **remaining gap**: 13 historical ledger sections that exist only in Chinese (2026-12-24 baseline cleanup through iteration 13) are not translated — they live only in `KNOWN_LIMITS.md`; the Coverage note at the top of the English file states this (the English file does not claim a section-by-section full translation).

## Run it in 5 minutes

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins && cd qing-plugins
bash quickstart/check.sh
# expected final line looks like: 结论：PASS … (the six minimal cases each print expected and the actual result; exit 0 only if all of them agree)
python3 tools/ci_entry.py        # authoritative gate (no make needed); final line SUMMARY pass=… skip=… of N checks (N as printed by the command)
```

Three artifacts, one clone:

- `quickstart/`: the minimal case set; `bash quickstart/check.sh` runs it in one command, and going green requires three independent results to agree (see "Quick start").
- `python3 tools/ci_entry.py --json`: machine-readable output of the whole check chain; the count and `rc` are as printed by the command. Machines without make take this path (`docs/PORTABILITY.md` §7).
- `examples/governed-agent-30min/run.sh`: a slice demo, unpack and run, needs only the Python 3.10+ standard library (see the next paragraph).

Both failure paths exit non-zero and name the failing item: a red `quickstart/check.sh` means the gate itself is not working per its enforcement rules;
if `ci_entry.py` is red, read the `== [i/n] 步名 ==` sections it prints — the real output of the failing step is right below.

## Binding and migration

- Bound to Hermes's hook protocol: each package is `plugin.yaml` plus a registration function in `__init__.py`; the install method is to copy the whole `packages/<pkg>/` directory into `~/.hermes/plugins/`.
- Hook points in use: `pre_llm_call` / `pre_tool_call` / `post_tool_call` / `transform_tool_result` / `transform_llm_output` (the architecture diagram marks which plugin hangs where).
- Changing frameworks means rewriting the integration layer: the enforcement rules (YAML + environment variables) and the logic inside each package can be carried over, **the wiring must be rewritten** — it lives in each package's own `__init__.py` and `plugin.yaml` (the package list is as printed by `ls -d packages/*/`); the decoupling route and non-local dependencies are in `docs/PORTABILITY.md`.
- No multi-tenancy / SaaS: state lives only in local files and in-process, with no tenant isolation and no central control plane.
- **Adopting this release gate on any repo** (write one `release-gate.policy.yaml`: anchor event/api/tag/ledger, identity/trust root/scope configured explicitly, three-state rc 0/1/2, synthetic third-party repo battery, known limits): see [`docs/ADOPTION_GUIDE.md`](docs/ADOPTION_GUIDE.md) (Chinese is authoritative).

**Download and run (standalone demo package)**: `examples/governed-agent-30min/` is also packaged separately as a **history-free, unpack-and-run** package, see
[Releases · v0.1.0-demo](https://github.com/ohtokaah-sys/qing-plugins/releases/tag/v0.1.0-demo)
(unpack → `bash examples/governed-agent-30min/run.sh`; needs only the Python 3.10+ standard library, not the rest of this repo).

## What this is

A set of **gateway-layer (hook layer) mechanical gate plugins**, installed on a real, running personal agent gateway for more than a year. They are not in the prompt, they are in the hook:
the model cannot read them and cannot change them. Each plugin corresponds to one rule that has already caused an incident, and enforces it with code rather than with reminders — what can be blocked is blocked directly; what cannot be blocked is degraded into
rewriting / reminding / logging, with the strength stated in the "Type" column of the package index, and no silent pass-through. The claim in one sentence: **text present ≠ obeyed; every rule that can be mechanized belongs down in the gateway code.**

> **Desensitization notice**: this repository is a desensitized public edition. Some capabilities and results cannot be reproduced or verified here; desensitization may cause information loss, and the actual delivery prevails. Endpoints, keys and model identifiers are all placeholders and must be filled in for your own environment.
>
> **Public edition notice** — This is a desensitized public edition. Some capabilities and results cannot be reproduced or verified here; desensitization may cause information loss. Endpoints, keys and model identifiers are placeholders.

> **All paths are example values**: variables that point at local paths, such as `NAS_ROOT`, `DG_AUTO_ROOT`, `SEND_GUARD_SCRIPT`,
> are always read from environment variables (see `config.env.example`); the `/mnt/data` and `/home/user` that appear in this repo are placeholders — change them for your own machine.

> **Some plugins in this repo are advisory and do not block**: the "Type" column of the package index says what each package **actually** does, not the design intent —
> `Block` returns a block that stops the tool call; `Rewrite` / `Remind` only change the content injected into the model or append a warning to the end of the reply; `Advisory` / `Observe` only write logs and stop nothing.
> To judge whether a package can stop a given kind of operation, read that column, not the package name.

## What it can do

- Before a tool call, block per YAML enforcement rules (dangerous SQL, overwriting production files, writing to external disks, batch scripts missing a checkpoint …), zero tokens, zero hallucination.
- What cannot be blocked degrades into rewriting the injected content / adding a marker to the reply / logging only; the three strengths are stated truthfully in the "Type" column of the package index.
- Every enforcement rule can be re-run and verified by one command; whether the gate itself will become a paper gate is verified in reverse by `make evidence` (break an enforcement rule and it must go red).

## What it cannot do

- **Not a plug-and-play security product**: the desensitized public edition does not run out of the box (it is missing your model endpoints/paths), see "Quick start" below and `KNOWN_LIMITS.md`.
- It is valid only under this gateway's hook protocol; changing frameworks means rewriting the integration layer.
- `advisory` types (remind/advisory/observe) only speak up, never block — to judge whether a package can stop a given kind of operation, read the "Type" column of the package index, not the package name.
- Defects in private repos / private tooling are outside the scope of this repo's commitments (see the last section of `KNOWN_LIMITS.md`).

## Where the evidence is

| What you want to see | Where to go | One command |
|:--|:--|:--|
| Count definitions per kind / SKIP semantics / exit codes | [`docs/METRICS.md`](docs/METRICS.md) (the single source of definitions) | `python3 tools/ci_entry.py` |
| The five numbers of the test baseline | [`docs/TEST_BASELINE.md`](docs/TEST_BASELINE.md) | `make baseline-check` |
| Re-run all evidence at once | "All the evidence in one command" further down in this file | `make evidence` |
| Known boundaries / untested items | [`KNOWN_LIMITS.md`](KNOWN_LIMITS.md) | — |

## Test layering

- `make ci` is the **single authoritative gate**: `tools/ci_entry.py` chains 21 steps (`ci_entry.py --list` prints them; includes `attack_battery`): `ci_checks` items → privacy scan → baseline recompute →
  degradation fixtures + entry contract → adopt smoke → git_meta metadata → cross_engine coverage → demo + mutants → 30-minute slice). `make ci` is only sugar;
  machines without make run `python3 tools/ci_entry.py` directly
  (`--json` / `--only` contract in [`docs/PORTABILITY.md`](docs/PORTABILITY.md) §7; `--list` prints step names only, step→command is in `--help`).
- `make test` is the regression layer in **four segments** (legacy regression / 9-package contract / package smoke / privacy rule self-check); segments do not short-circuit each other.
- Declaration consistency (`tools/check_declaration_consistency.py`): **only FAIL counts as red, WARN does not block**; definitions in `KNOWN_LIMITS.md` KL-14.
- **Count definitions / SKIP semantics / exit codes / why the four test sets cannot be added together — all centralized in [`docs/METRICS.md`](docs/METRICS.md)**.
  One-sentence version: counts follow the final line `SUMMARY … of N` of the run; SKIP does not count as PASS; only RC=0 counts.
- CI is four jobs (`portable` / `full` / `evidence` / `secrets`); the job list is as printed by
  `grep -nE '^  [a-z]+:' .github/workflows/ci.yml`; when PyYAML is missing, the relevant cases are counted as case-level SKIP in `SUMMARY cases` (KL-13).

## Design thesis

| Approach | Result |
|:--|:--|
| Rules written into the system prompt | The model reads them, understands them, and violates them anyway (probability rises as the context grows longer) |
| Rules written as hooks + regex + YAML enforcement rules | Violations are stopped before the tool call, zero tokens, zero hallucination |
| Letting the model self-review | Self-review accuracy correlates with the object under review; unusable |

Three corollaries, obeyed by every package in this repo:

1. **Enforcer externalized**: the executor of a rule cannot be the one who obeys it.
2. **Enforcement rules externalized**: patterns / thresholds / allowlists live in YAML or environment variables; change the rules without changing code.
3. **fail-closed must speak up**: give a readable reason when blocking; on anomalies lean toward blocking, but a warning must be left behind — never pass silently.

## Package index

> **Shape of the artifacts**: what is in the repo is the facade + submodule shape; what runs in production is the historical single-file shape. The two are **not the same artifact** and equivalence is unproven.
> Line counts / md5 / sha256 and the checkable list are in [docs/PLUGIN_ARTIFACT_SHAPES.md](docs/PLUGIN_ARTIFACT_SHAPES.md).

| Package | Hook | Type | What it checks | Origin |
|:--|:--|:--|:--|:--|
| `l0-safety-guard` | pre_llm / pre_tool / post_tool | Block | single production host constraint, no writing to external disks, filename safety, backup directory read-only, pre-send validation for MEDIA | incident postmortem + 4 Iron Laws |
| `destructive-gate` | pre_tool_call + post_tool_call | Block (pre) + `atrm` compensation (post, **no blocking power**) | `DELETE FROM` / `DROP TABLE` / index overwrite / production file overwrite / batch script missing checkpoint; the post hook only checks the `at` queue body and cancels it, logging an error when cancellation fails | batch-gate audit |
| `injection-guard` | pre_tool_call / transform_tool_result | Block (L1) + Rewrite (annotate) | prompt injection (an L1 regex hit blocks immediately; L2 semantic review adds annotations to tool results) | poisoned external pages/files |
| `claim-verify-gate` | transform_llm_output (still registered) | **Retired (refusal stub)**: the transform always returns `None` and does not touch the reply | none — the scan script `sys.exit(78)`s; the branch that injects a warning is dead code (`__init__.py:42-56`: `_scan` always returns `None`, so the line that builds the warning is unreachable; all 3 golden snapshots are null) | repeated verbal completion (historical) |
| `conclusion-anchor` | (retired, registers no hook) | Observe (currently disabled) | conclusions contradicting long-term memory (the hook registration line is commented out; responsibility moved to output-orchestrator) | conclusion drift |
| `cron-create-gate` | pre_tool_call | Advisory (logs only, does not block) | creating a scheduled task without a failure alert / post hook → writes one advisory log line | cron silent failures |
| `intent-drift-guard` | pre_llm_call | Remind (inject context) | implicit override when a new instruction conflicts with a task just completed | intent drift |
| `memory_summary_hook` | pre_llm_call | Rewrite (inject summary) | stale summary on the first turn of a new session | context budget |
| `system_prompt_stability` | pre_llm_call | Observe (writes warn/event logs only) | system prompt byte drift causing cache misses | falling cache hit rate |

## Architecture

```mermaid
flowchart LR
  U[user message] --> P1[pre_llm_call]
  P1 --> L[model]
  L --> T[tool call]
  T --> P2[pre_tool_call]
  P2 -->|allow| X[execute]
  P2 -->|block| W[reason returned to the model]
  X --> P3[post_tool_call]
  P3 --> R[tool result]
  R --> P4[transform_tool_result]
  P4 --> L
  L --> P5[transform_llm_output]
  P5 --> O[reply]
```

Each package is an independent Python module that depends only on the standard library at runtime (`PyYAML` and `requests` are **optional** dependencies: the source always does `try: import … except ImportError` and degrades,
and packages load normally without them). Every number below is produced on the spot by the commands in it (measured 2026-12-15, verbatim real output):

| Command | Real output |
|:--|:--|
| `python3 tools/ci_checks.py` | `SUMMARY pass=… fail=0 of N checks` (**N as printed by the command**) |
| `python3 -S tools/ci_checks.py` (an interpreter without PyYAML; under `-S`, `import yaml` was measured to raise `ModuleNotFoundError`) | `SUMMARY pass=… fail=0 of N checks` (**N as printed by the command**) | |
| `python3 tools/run_golden_all.py` | `SUMMARY golden packages=… ran=… skip_env=… cases=… fail=0` (**numbers as printed by the command**) |
| `python3 -S tools/run_golden_all.py` (no PyYAML) | same as above (as printed by the command) |

**These three places are not the same number**: the per-item check count of `ci_checks` (real output in the table above), the count merged by the 21-step chain (an observed value, not a formula — read the final line of `make ci`), and `cases=` is the 9-package golden matrix.
The four counts (legacy 34 cases / package contract 9 / package smoke 35 functions / golden 77 cases) **cover the same batch of 9 packages and must not be added together**;
granularity and denominators, per-item re-run commands, and why they cannot be added — all in [`docs/METRICS.md`](docs/METRICS.md) §4.
SKIP behavior without PyYAML and its impact: `KNOWN_LIMITS.md` KL-13.

**Authority layering (iter19-B6 eval8 N-03)**: running `tools/ci_checks.py` standalone covers only the portable checks — its `control_policy` item runs `python3 -m tools.gate.manifest --check` to verify the manifest digests of `gate-policy.json` / control-plane sources (honest SKIP when `.git` is absent). It does **not** cover the base snapshot digest, `--anchor-sha`/`GATE_CI_TRUSTED` anchor trust, or the manifest/lock approval (waiver) chain — those apply only in the authoritative entry `tools/ci_entry.py` (`make ci`, incl. `manifest_check`). A green standalone `ci_checks` ≠ CI green; authoritative verification is `make ci` only.

## Quick start

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins
cp -r qing-plugins/packages/l0-safety-guard ~/.hermes/plugins/
cp qing-plugins/config.env.example ~/.hermes/.env.plugins   # fill in your own endpoint and key
```

**Note**: the desensitized edition does not run out of the box. The plugins need your own model endpoints; when unconfigured, model-related checks degrade (some plugins warn explicitly, others skip that dimension outright).

**First check whether this gate is real (about 5 minutes)**: [quickstart/](quickstart/) has 6 minimal cases (`STALE` / `BLOCK` / `PASS` / `UNKNOWN` + "a batch number but no evidence at all" + "sources complete but validation failed"), run in one command:

```bash
bash quickstart/check.sh      # or make adopt: copy into an empty directory and run it, then degrade it once on purpose (degradation must go red)
```

Going green requires three independent results to agree: the `expected` field of the case, the baseline conclusions in [quickstart/golden.tsv](quickstart/golden.tsv), and the `结论：X` printed by `run.py`. If any of the three disagrees, or a case has no `expected` at all, it exits non-zero — "I cannot find anything wrong" is not the same as "it is right". It also runs one negative control: change some case's `expected` to a wrong value on purpose, and `run.py` must refuse; if this step goes red, `run.py`'s own expectation comparison has been hollowed out.

**Platform prerequisites (only what has been run)**: what has been measured is Linux + bash + python3 + make + PyYAML (3 cases in `make test` read `plugin.yaml`, and without PyYAML they are counted as case-level SKIP, so it qualifies as a prerequisite); machines without make run `python3 tools/ci_entry.py` directly, and that path itself depends only on the standard library and runs the same 21-step chain. Not yet measured: macOS has never been run once; Windows only reaches single points — the `msvcrt` branch of `packages/l0-safety-guard/_platform_lock.py` and the symlink→junction→directory-copy three-level degradation of `tests/golden/run_matrix.py` were branched from a real run report on Windows 11 + py3.13 (see the comments in those two files), but the whole `make ci` / `ci_entry` has **not** been run on Windows, so this reads "not yet measured", not "supported".

**This repo is not distributed as a Python package**: `pip install .` only installs metadata (`qing_plugins-*.dist-info`) and produces no importable module — `import qing_plugins` does not exist, and `pyproject.toml` is used only to declare metadata. There is exactly one way to install: copy the whole `packages/<pkg>/` directory into `~/.hermes/plugins/` (as in the `cp -r` above).

## Configuration

| Variable | Purpose | Default |
|:--|:--|:--|
| `LLM_CHAT_URL` | generic text model endpoint | `https://llm.example.com/v1/chat/completions` |
| `LLM_API_KEY` | key for the endpoint above | empty |
| `LLM_MODEL_FLASH` | identifier of the low-cost model tier | `model-flash` |
| `LLM_AUDIT_URL` | second-review model endpoint (optional, second vendor) | same as `LLM_CHAT_URL` |
| `AUDIT_KEY_PATH` | path to the second-review key file | `~/.hermes/.llm_audit_key` |

## Testing

```bash
make ci            # authoritative gate: all ci_checks items + privacy scan + baseline in two modes + degradation fixtures + adopt smoke (count: the `of N checks` on the final line)
python3 tools/ci_entry.py   # pure-Python entry to the same chain (use it when make is not installed; --json / --only / --list in docs/PORTABILITY.md §7)
make test          # regression layer in four segments: legacy regression + 9-package contract + package smoke + privacy rule self-check; any non-zero fails
```

The real behavior of `make test`: the `test` target in `Makefile` forwards to `tools/ci_test_segments.py`, and **the four segments each run independently**
(a red first segment does not stop the rest); the final line `SUMMARY make-test segments=4 rc1_legacy=… rc4_privacy=…` says what each segment ran, and it exits with the aggregated RC.
The test shape is script + fixture + expected output; no mock framework is needed. Cases that involve a model are skipped when the environment variables are unconfigured.

The numbers of the test baseline are **not written by hand**: `make baseline` (`tools/gen_baseline.py`) runs
`tools/ci_entry.py --only test` once under each of two modes — the local HOME and a blank HOME — and writes the result into [docs/TEST_BASELINE.md](docs/TEST_BASELINE.md); `make ci` recomputes with `gen_baseline.py --check`
and compares column by column, going red on mismatch (manual edits forbidden). Which columns are compared, why a missing column is treated as drift, and why elapsed time does not participate in the comparison —
see [`docs/METRICS.md`](docs/METRICS.md) §0.

## All the evidence in one command: `make evidence`

Saying "it has been tested" is not verification — what is usually missing is not the test but one **judgment command that reproduces from zero**. This command is it
(`tools/evidence.py`, standard library only; equivalent to `python3 tools/evidence.py`):

```bash
make evidence            # PASS/FAIL per item plus one line of evidence; final line SUMMARY evidence pass=N fail=M; any FAIL exits non-zero
python3 tools/evidence.py --json   # final line is machine-readable JSON (items + summary)
```

It runs `MIN_ITEMS` items to completion (the item count is the M in the final line `items=N/M` below, not copied by hand into the docs), and **verifies along with it whether the gate itself will become a paper gate**:

- The targets really run: `make ci` / `make test` / `make golden` / `make conformance` each have RC=0, and their output must contain the corresponding `SUMMARY` line (running nothing, running half, or changing the output format all count as red).
- Degraded inputs (done in a temporary copy inside the repo, the working tree is untouched): golden **all SKIP**, **manifest emptied** (empty set), **manifest missing one entry** (only half runs) — all three must be non-zero.
- Privacy: `tools/privacy_scan.py` must have 0 hits **and a scanned count > 0**; an empty-tree degradation is also run — when only the scanner itself is left, the verdict must be red (so that "scanned 0 files" is not taken as clean).
- Git metadata: in `git log --all`, **the author and committer identities must be inside the `identity` whitelist of `release-gate.policy.yaml`** (`allowed_emails` = `ohtok@users.noreply.github.com`, `qing@local`; `allowed_bot_idents` = `GitHub <noreply@github.com>`; `allowed_sha_exceptions` currently empty; no noreply wildcard); the history currently has three author identities (see the identity-count paragraph above) — **not "only one identity allowed"**; commit messages must not contain local paths / hostnames / person names; both items carry an A/B control (plant a violation in a temporary repo, the checker must go red).
- Baseline: `--check` agrees with the measurement; then, in a temporary repo, change skip to 99 and corrupt the `cases` denominator, both must be non-zero, and the untampered control must be 0.

The temporary copies are cleaned up when the run finishes; the working tree can only be touched by `make baseline` writing `docs/TEST_BASELINE.md`.

- Refresh the baseline: `make baseline` (then commit the generated `docs/TEST_BASELINE.md`)
- Independent reproduction (not depending on this repo's working tree):
  ```bash
  D=$(mktemp -d) && git archive HEAD | tar -x -C "$D" && cd "$D" && make test   # local HOME
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) make test     # blank HOME (must clear HERMES_*/DG_*; changing only HOME is fake blankness)
  ```
- Blank HOME mode: the blank row of `make baseline` uses `mktemp -d` as `HOME` **and clears the `HERMES_*`/`DG_*` deployment pointers** (≈ a clean runner);
  `gen_baseline.py --check` **enforces both rows**. Cases that cannot be judged in this environment are explicitly SKIPped and counted in `SUMMARY cases`, not converted to PASS —
  when the host-attribution rule script (`[内部] $HERMES_HOME/scripts/s2d_gate.py`, not in this repo) is missing, N5/N5b take this path (KL-11 located and closed).
- Where the numbers come from and how to refresh: `make baseline` regenerates `docs/TEST_BASELINE.md` (numbers written by the command, manual edits forbidden).

Public boundaries (the real prerequisites of the isolation mode — not defects, and not an exception list for "all green"):

- Fixtures create temporary trees under `$HOME/.hermes/cache/scratch/` ⇒ `$HOME` **must be writable**. Measured: pointing `HOME` at a read-only directory
  (`chmod 555`) gives `make test` RC=1.
- `legacy_xcopy_backup_20261122.py` assembles shell commands from absolute paths, so **paths containing spaces** get split lexically. Measured:
  with `HOME="…/sp ace_xxx"` that script returns rc=1 and most cases fail (for the pass count see `FAIL-DETAIL` and `SUMMARY cases`, not copied by hand into the docs); `mktemp -d` produces no spaces, so the normal isolation mode passes entirely.
- **KL-11 (located and closed)**: the "allow" outcomes of `N5 same-directory .bak.s2d-<ts>→allow` and
  `N5b same-directory .bak(mtime)→allow` in `legacy_xcopy_backup_20261122.py` depends on the host-side attribution enforcement rules in `[内部] $HERMES_HOME/scripts/s2d_gate.py` (not in this repo);
  when that script is absent the gate is fail-closed, and an external environment can only block. Those two now **explicitly SKIP** (`SKIP-DETAIL` + `SUMMARY cases skip=N`,
  verdict semantics in [`docs/METRICS.md`](docs/METRICS.md) §2),
  and the enforcement rules themselves are unchanged (block was not turned into pass). Details in `KNOWN_LIMITS.md` KL-11.
- External-disk fixture root: it used to be hardcoded to `/dev/shm`, and when a container/minimal environment lacks that tmpfs, `makedirs` throws (the
  `xcopy rc=1 0.2s` reported by an early external review was this shape, while the old runner kept only the last line and took `CLEANUP …` for the failure reason). It now falls back level by level through
  `DG_EXT_ROOT` → `/dev/shm` → `TMPDIR`, and prints a `NOTE` and keeps running when on the same device; on failure `tools/run_tests.py`
  prints the first line of `FAIL-DETAIL / FATAL / Traceback` instead of the last line.
- **Handling reproduction mismatches**: declare externally in the worst mode; when your side gets `fail=1`, paste the first `FAIL-DETAIL` line together with
  `echo $HOME; echo $TMPDIR; env | grep -E 'HERMES|DG_'` and it can be located.

sha and historical definitions: the sha / working-tree state in the baseline file **are written by the command**, and the README and other docs never copy sha values or numbers by hand;
the root cause of both fake baselines (one wrote the sha of a branch commit, the other wrote "both modes RC=0") was hand-written numbers; they are now generated by `make baseline` and
recomputed and compared by `gen_baseline.py --check` inside `make ci` — changing a number requires regenerating (principle in [`docs/METRICS.md`](docs/METRICS.md) §0).

## Privacy scan

The text-residue gate for the public repo is `tools/privacy_scan.py` (`make scan`): any hit means RC=1. The
`repo_clean` and `scanner_alive` items of `make ci` re-verify it — the output must carry a `SCANNED` line and the number of scanned files must be > 0,
otherwise "0 hits" is treated as a false green (`TOTAL 0` is meaningless when 0 files were scanned).

Scan surfaces and who covers each (to avoid the misreading that "the scanner is structurally blind to residue"):

| Surface | Responsible for it | Actual coverage / boundary |
|:--|:--|:--|
| Working-tree text | `tools/privacy_scan.py` | **since iteration 16, scans every `git ls-files` tracked file (no extension whitelist; 8 formerly-whitelisted-only classes such as `setup.cfg` are now included)**; undecodable/binary files are explicitly `SKIPPED` and counted (`SCANNED`/`SKIPPED` reconcile to `tracked=N`). Line-by-line regex: VENDOR, SECRET, PATH (absolute home dirs, intranet addresses; the `~/kaah` segment does not count as a username), PERSON (see below). Placeholders such as `/home/user` and `example.com` are allowed in `ALLOW` |
| `.pyc` bytecode | `tools/privacy_scan.py` + `.gitignore` + CI | the scanner **does not decode bytecode as text**; instead, "a `.py[cod]` appearing among **git-tracked files** is a hit"; bytecode should never enter the repo anyway — `.gitignore` ignores `__pycache__/` and `*.py[cod]`, the CI full job sets `PYTHONDONTWRITEBYTECODE=1`, and the syntax check in `ci_checks` writes to a temporary directory via `cfile`. Local `make syntax` (`compileall packages`) does generate `__pycache__` in the tree: untracked, skipped during scanning, never committed, so it does not constitute residue |
| git metadata | `tools/privacy_scan.py` (read-only manifest) + CI secrets job | the scanner only runs `git ls-files` for the tracked manifest (the `tracked=N` at the end of the `SCANNED` line is this; `n.a.` = no trustworthy manifest available — not inside a git repo (e.g. an unpacked `git archive`), or this directory is only a subdirectory of another repo and `git ls-files` returns an empty set; in that case the bytecode dimension switches to scanning the working tree instead of passing 0 entries off as "checked"), and it **does not scan history or commit objects**; history is covered by the CI gitleaks job (`fetch-depth: 0`), and that covers key shapes only — **person names and paths are not covered in history**, see "Limits and known gaps" |

`repo_hygiene` separately handles backup artifacts entering the repo (`.v1/.bak/.orig/~` suffixes) and symlinks leaving the repo, complementing the text scan.

### Person-name rule: not checked by default, but it says so

The public repo ships no real names or aliases, so the PERSON dimension **is not checked** by default. The key point is that it does not pretend to have checked:

```bash
$ python3 tools/privacy_scan.py
SCANNED <N> person_rule=off tracked=<M>
TOTAL 0
```

`person_rule=off` means exactly "this dimension was not scanned", not "scanned and clean". When needed, inject the regex from an environment variable (never into the repo):

```bash
$ PRIVACY_PERSON_RX='<name1>|<name2>' python3 tools/privacy_scan.py
PERSON	tests/fixtures/privacy/person_positive.txt:3	<hit fragment>
SCANNED <N> person_rule=on tracked=<M>
TOTAL 1
```

The positive proof stays in the tree instead of relying on verbal promises:

- `tests/fixtures/privacy/person_positive.txt` is the positive fixture (placeholder names): without the rule injected → 0 hits and `person_rule=off`, but the `human_names` dimension is unverified ⇒ `VERDICT unverified`, **RC=2** (not RC=0);
  with that placeholder name injected → RC=1 and the hit line points at that file. Deleting it equals deleting this proof.
- `python3 tools/privacy_scan.py --selftest` rebuilds the same control set in a temporary directory: not injected → 0 hits (verdict unverified); injected → PERSON hit;
  invalid regex → detected. Only when all three lines are `PASS` does it return 0.

Exit codes: `0` clean (every dimension verified) | `1` hits | `2` unverified (e.g. `human_names=off`) or `PRIVACY_PERSON_RX` is not a valid regex — fail closed and speak up,
with no degradation into "silently turning the person-name check off so everything looks clean".

## Migrating from the old repos

These plugins (the package count is as printed by `ls -d packages/*/ | wc -l`) each used to be their own repo and are now merged under `packages/` in this repo. The old repos are now set to **private** (among them
`hermes-plugin-system-prompt-stability` has been deleted); anonymous access gets a 404 across the board and they are no longer publicly reachable; history can only be read from
this repo.

| Old repo | New location |
|:--|:--|
| `hermes-plugin-l0-safety-guard` | `packages/l0-safety-guard` |
| `hermes-plugin-destructive-gate` | `packages/destructive-gate` |
| `hermes-plugin-injection-guard` | `packages/injection-guard` |
| `hermes-plugin-claim-verify-gate` | `packages/claim-verify-gate` |
| `hermes-plugin-conclusion-anchor` | `packages/conclusion-anchor` |
| `hermes-plugin-cron-create-gate` | `packages/cron-create-gate` |
| `hermes-plugin-intent-drift-guard` | `packages/intent-drift-guard` |
| `hermes-plugin-memory-summary` | `packages/memory_summary_hook` |
| `hermes-plugin-system-prompt-stability` | `packages/system_prompt_stability` |

## Limits and known gaps

- The plugins are written against Hermes's hook protocol (`plugin.yaml` plus a registration function in `__init__.py`). A different runtime needs its own adaptation layer.
- The rules grew out of incidents on one specific production machine; in another environment many rules will produce false positives, so **a shadow period must be run first**: warn only, do not block, measure the false-positive rate, then decide whether to enable.
- Some capabilities depend on private external scripts (send validation, backup validation) that this repo does not include; when they are missing, the plugins degrade and warn.
- Paths not covered by CI: the hook scheduling order inside a real gateway, and circuit-breaker behavior under concurrent sessions. Those two can only be verified in a real environment.
- The person-name dimension of the privacy scan is off by default (`person_rule=off` in the `SCANNED` line) and checks only when `PRIVACY_PERSON_RX` is injected;
  **nobody scans the people and paths in git history** — gitleaks covers key shapes only. To check history, run a separate injected scan with manual review.

- **YAML-only (partially fixed by B9)**: `env_policy` / `attack_surface_check` now go through the unified policy entry (`checkpolicy.resolve`; missing JSON falls back to `release-gate.policy.yaml`); a pure YAML-only tree with no JSON is end-to-end rc0, broken/missing YAML fails closed rc2; **other YAML-only/profile consumers are not individually verified (residual)**.
- **`ci_entry --profile DIR` (C5)**: the runner clears ambient `GATE_POLICY_OVERRIDE`, `--profile` is effective end-to-end (t13b3 27/27); missing/invalid profile rc2; `generalization`/`attack_battery` are non-policy runners, not applicable.
- **Third-party selftest matrix (iteration 19)**: `make third-party-matrix` default (TIMEOUT from single source `tools/gate/timeouts.py`=300s) → `total=54 pass=16 fail=0 unverified=38` (5 name-key + 33 fixture-missing) RC0; the 33 fixture-missing depend on the integrator's repo-level fixtures (synthetic third-party repos carry no qing fixtures), structured unverified (neither pass nor fail).
- **Base-snapshot authority (iteration 19)**: snapshot/approval chain W `74b565e` (`R19-snapshot`, target `d00ad712…`) → W2 `aba932f` (`d00ad712…`) → W3 `faca663` (`R19-snapshot-fix1` bound `cddc43d`) → A10 `9c1fb23` → W4 `a644b3f` (`R19-snapshot-fix2`, payload target `74480b14`) → A11 `7a59ea9` → A11-fix `3b9df97` (snapshot file sha `95bb0985…`) → F3 `3629771` (release-facts sync) → A12 `fd01989`; current snapshot digest `74480b14…` (file sha `95bb0985…`); v1→v2 upgrade/compat branches must also bind the base ledger's exact `target_digest` (no schema-upgrade exemption); the base anchor must be 40-hex, not HEAD, and a strict ancestor of HEAD (`GATE_ANCHOR_SHA=HEAD` rejected).
- **Runner / fail-closed (iteration 19)**: process-level `os._exit(0)`/zero-output fail-closed — registry discovery isolated subprocess + manifest_check requires the `MANIFEST-CHECK OK` completion marker; CI trusted path (`GATE_CI_TRUSTED=1`/`--ci-trusted`): in `tools/ci_contract.py`, `_no_base_allowed()` always returns False (local-dev exemption disabled), and `_run_env()` removes only the single variable `GATE_ALLOW_NO_BASE_SNAPSHOT` from the env of `ci_contract`'s own child subprocess (`_run_kind`) — not a full env whitelist rebuild; profile-unconsumed guard derived from consumer declarations (gate_selftests moved out), no longer trivially true; **P2-2 caliber: rc=0 without marker is `unverified`, not `pass`**.
- **Privacy scan surface (iteration 19)**: scans all tracked files; binaries/`skipped>0` must not be accepted by human-only UNVERIFIED (`--terms`/`PRIVACY_PERSON_RX` enabled with `skipped>0` → rc2 unverified; `ci_contract` pass path requires skipped=0; empty tracked never falls back to scanning untracked); `TOTAL 0 / SCANNED 519 / tracked=519 / skipped=0`, `verdict unverified` (`human_names=off`, RC=2); portability `@local` exact token; `scanned=383 literals=12 hits=0`.
- **`attack_surface --root` (iteration 19)**: policy/HEAD/table/git show all use the audited root (two-root regression); attack_surface RC0 (rows=25 tested=25 envs=44; requires a protected anchor — no/self anchor → UNVERIFIED rc2); trustroot `scan_roots` parameterized (RC0).
- **The full 54-module runner** does not include `tests/ci/test_t12_5_ci_boundary.py` (the **124** t12_5 cases run in the separate `ci_entry` ci_boundary step, P2-3).
- **Runner TMPDIR (iteration 18 measurement)**: clean-env two rounds (on A5, no key): scratch default TMPDIR `total=54 pass=49 fail=0 unverified=5 timeout=0` elapsed 563.2s / `TMPDIR=/tmp` 563.1s (`unverified_name_key=5`, `unverified_fixture_missing=0`); the A6/A7/A9 CI full runner is also 54/49/0/5.
- **Required deciders are candidate code (eval8 F-03, P2-3 release-surface disclosure)**: `tools/ci_contract.py` is itself candidate code — the required decider shares code with the audited object and cannot self-certify; platform residuals F01/F04 (and F06/F10) cannot be eliminated; enforcement not enabled (shadow-only); on the backlog.
- **gitleaks allowlist (narrowed in iteration 18)**: `.gitleaks.toml` no longer uses a whole-file path allowlist; it now has two exact regexes (`t12-5-synthetic-fixture-key`, `NEVER_PRESENT_ALIAS_16S3`); gitleaks 8.30.1 full history no leaks; negative control reports a finding.
- **Single machine-readable release-facts (iteration 19)**: `tools/release_facts.py` + `release-facts.json` + `make release-facts-check`; `release-facts 1`: tracked 519 / selftest 53 / runner 54 / snapshot `74480b14` / manifest 33 / quality debt 0; `python3 tools/release_facts.py --check` → `RELEASE-FACTS OK` RC0.
- **TEST_BASELINE / CI artifact (iteration 18)**: `docs/TEST_BASELINE.md` refreshed by re-running (`make baseline` RC0, `SUMMARY pass=1 fail=0 unverified=0 skip=20 of 21 checks`; `gen_baseline --check` RC0); CI artifact bytes read back (D2 run has only `gitleaks-results.sarif` 45825B / SHA256 `f1cc1fc5…`, no gate artifact).
- **Other residuals**: history contains `/home/<user>/<workspace>/...` and `/tmp/r15b11b/acme_tp` (not rewritten); upstream PR status.
- **KB routing article**: the intent-routing article commit anchor at KB `knowledge-base@7643c33` is KB-side history; later KB master changes are not restated in the qing docs.

## License

MIT, see `LICENSE` (`Copyright (c) 2026 ohtokaah-sys`). The selection process is archived in `LICENSE-CHOICE.md` (**not a TODO**: the license is settled as MIT).

Each package also has a synthetic smoke test: `packages/<pkg>/tests/test_smoke.py` (stdlib-only, no network, does not read production state),
executed uniformly by `make pkgtest`.
