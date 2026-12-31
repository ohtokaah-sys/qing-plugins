> Translation of the first 60 lines. Chinese source: KNOWN_LIMITS.md (authoritative).

# KNOWN_LIMITS

> Explicit debt ledger: every entry states "current state / risk / why it is not dismantled yet / how it will be dismantled later".
> **Re-run capability comes in three tiers (calibrated 2026-12-14 — do not treat them as equal)**: ①**decidable in this repo with a single command** (KL-01/02/03/04/05/06/07/10/11/12/13/14, each with a "re-run" line that can be pasted whole);
> ②**needs a private workspace** (KL-08: fixtures live in `~/hermes-local/<local username>/journey/tools`, substitute the actual local username; this repo stores only the conclusion);
> ③**not decidable — only "the evidence is still missing" can be re-checked** (KL-09: the R2 cluster fixtures do not exist to this day; the command can only prove "still absent", it cannot return red or green).
> Principle: **only what can be mechanically proven may be written down**; nothing listed here is a "known risk, already recorded" style disclaimer — each is debt with an ID and a way to re-run it.
> The sentence "every entry has a re-run line" was checked item by item on 2026-12-14: until then KL-03/07/12/14 had only the disposition and the measurement and no pasteable re-run command; this round filled them in (see the 2026-12-14 re-run line in each entry).
> The numbers on a re-run line are the values seen at the moment the command ran; where the old hand-copied numbers in this document conflict with them, the command wins (the old numbers in KL-04/KL-05 have been replaced by on-the-spot values).
> Last updated: 2026-12-14 (re-run lines added for KL-03/07/12/14; KL-04's readings that conflicted with the on-the-spot value swapped out; KL-05's title changed to "no longer valid"; KL-13 given its number convention); 2026-12-15 added KL-16 (cross-engine coverage corpus); 2026-12-30 iteration-12 T12-7 documentation round: counts in README/README.en/ADOPTION_GUIDE aligned to the final tree (self-test module count via `ls tools/gate/*_selftest.py`, manifest/quality via their commands); all iteration-12 KNOWN_LIMITS sections after the first 60 lines are kept in the Chinese original only. 2026-12-30 iteration-13 B7 documentation round (historical figures; superseded by the iteration-14 note at the end): README/README.en/KNOWN_LIMITS aligned to the pushed tree at `965b6a4` (50 self-test modules, 504 tracked files, 105 commits since old base `6774267`, clean-env runner `total=50 pass=45 fail=0 unverified=5 elapsed=388.9s`, manifest-check rc=0, CI run 52694833897 6/6 success, gate-shadow 52694833791 success); iteration-13 details are summarised below.

## KL-01 `wide_except` two rule sets: which one is authoritative

- **Authoritative rule set = `except_reason` in `make ci`** (`tools/check_except_reason.py`): the rule is "a broad except must carry a `# reason:` saying why swallowing is acceptable";
  the count is whatever the script's last line says (run the command and read the last line: of the form `宽 except 无 reason 合计 N 处，覆盖 M 个文件（扫过 K 个 .py）；grandfather 记账 0 处`,
  `--strict` passes). The total is not hand-copied into this document — run the command and look. **N/M/K on the last line may differ each time (adding or deleting files changes them); the on-the-spot output is what counts** (the extra one is the counterproof script kl01_wide_except_diff.py added this round, see the re-run line below; the denominator grows with the scripts — that is not a regression).
- The external tool `quality_selfcheck` uses a different rule set (`wide_except` must be 0); this repo **does not adopt it as a blocking item**, because narrowing every
  catch-all except down to a specific exception type would let "unexpected exception types" surface directly outside the hook layer — that is worse engineering practice
  (i.e. trading brittler code for a prettier number).
- **Verdict**: when the two disagree we do not change code to court a number; `make ci` green = this repo's rule set is met, and `quality_selfcheck`'s wide_except
  count serves only as an outside perspective; the discrepancy and its reason are registered here.
- Rule-set consistency is held by the `except_policy` check in `make ci` (delete the marker below and it goes red).

AUTHORITY-MARKER: except_reason=authoritative; quality_selfcheck.wide_except=advisory

**Executable counterproof (added 2026-12-13: turns "not adopted" into a re-checkable trade-off)**

`python3 tools/kl01_wide_except_diff.py` (already wired into `make ci` as `kl01_counterproof`, reusing the broad-except
definition of `except_reason` from the same source — no second rule set is invented).

**Three counts, three rule sets; every number is the command's on-the-spot output (never fixed in this document):**

| Rule set | Rule | How to see the current value |
|---|---|---|
| Authoritative: `tools/check_except_reason.py` | Checks only "does the broad except carry `# reason:`"; without it = red | `python3 tools/check_except_reason.py` (the last line gives the count) |
| External: `quality_selfcheck` (external tool, not in this repo) | Counts every broad except; must be 0 | run the external quality_selfcheck (not in this repo) with `--root . --baseline .quality_baseline.json`, read the `wide_except` line |
| Per-item classification: `tools/kl01_wide_except_diff.py` | Classifies every hit of the external rule set as "protocol-mandated / bypass-degradation / should-fix" | just run it; the last line gives the X-class count |

- Authoritative rule set: broad excepts without a `reason` = **0 occurrences** (green) — enforced mechanically by `make ci`.
- The absolute count under the external rule set moves with the code (measured 49 occurrences on 2026-12-14; the earlier 126/140 are stale values from other periods and are **no longer cited**).
- Of these, 2 are **mandated by protocol §4.5** (the two hardest rows in the X class):
  `packages/destructive-gate/guard_protocol.py:72`, `packages/l0-safety-guard/guard_protocol.py:64`
  (source text at `docs/ARCH-guard-protocol.md:75`: any package raising an exception ⇒ block (fail-closed), `rule_id=ADAPTER-ERROR`).
  Narrowing these 2 to specific exception types = letting unexpected exceptions surface outside the hook layer = the safety catch-all the protocol requires stops working.
- **Conclusion (trade-off)**: making the external rule set 0 ⇒ requires deleting protocol §4.5 ⇒ directly conflicts with this repo's security contract. So we take "a broad catch with a `reason` is allowed,
  one without a `reason` is always red". This is not "admitting we will not fix it" but "the cost of the other rule set has been booked against a specific file:line".
- **The counterproof is itself built to be killed**: if any of "no .py found / not a single broad except / X class not found / only 1 adapter left / a reason-less one appears"
  holds, the script returns **rc=2**, forcing KL-01 to be re-evaluated instead of letting this paragraph self-certify in the document for good.
- Degradation acceptance: `python3 tools/kl01_wide_except_diff.py --selftest` runs 6 fixture classes
  (empty set / no broad except / only an ordinary catch-all / no reason / just 1 adapter / all present), expected rc `2,2,2,2,2,0` in that order.
Re-run: `python3 tools/check_except_reason.py; echo "RC=$?"` ⇒ the last line should be `宽 except 无 reason 合计 0 处，覆盖 0 个文件（扫过 N 个 .py）；grandfather 记账 0 处` together with `OK 无新增无 reason 的宽 except` and `RC=0`; the counterproof script `python3 tools/kl01_wide_except_diff.py; echo "RC=$?"` ⇒ `rc=0` and lists the 3 X-class rows; `--selftest` over the six fixtures gives `rc` `2,2,2,2,2,0` in that order. Read N from the live echo; do not copy it out of this document. Measured 2026-12-14: N=88, both scripts `RC=0`, `SELFTEST PASS`.
## KL-02 when the `cost_verify.py` rule itself errors, the current run is let through (fail-open)

> **Status update (2026-12-13): fixed, no longer fail-open.** The "current state / not dismantled yet" text below is a historical record, kept for traceability;
> the fix and its acceptance are in the "Fixed" block at the end of this section. No rule threshold was changed.

- **Current state (historical)**: if the COST-001 rule inside `_cost_gate_check_inner` itself threw, it went down the `logger.warning` path and let the current run through, so a pricing fault would not hurt the user.
- **Risk (historical)**: when the pricing module broke, the cost gate failed silently (a log line, but no blocking).
- **Not dismantled yet (historical)**: switching to fail-closed would let pricing jitter block production tasks outright — the blast radius outweighs the gain; and the existing log lines can be found by inspection.
- **How it will be dismantled later (historical)**: wire in "degraded status" reporting (the same set as KL-03), and escalate to a hard block after N consecutive degradations.

## Iteration 13 summary (2026-12-30, baseline `965b6a4`, docs aligned by B7)

- **Pushed state**: `965b6a484f98e1bd1f681f095889a1e4535a1127` is pushed to origin/main (2026-12-30 `git ls-remote origin refs/heads/main` readback); CI run `52694833897` 6/6 success (portable 3.10/3.11/3.12, secrets, full, evidence); gate-shadow run `52694833791` success. All later B7 commits touch docs only.
- **Counts (on-the-spot readings)**: 50 gate self-test modules (`ls tools/gate/*_selftest.py | wc -l`=50); 504 tracked files (`git ls-files | wc -l`); 105 commits since old base `6774267` (`git rev-list --count 6774267..HEAD`); clean-env full runner: `total=50 pass=45 fail=0 unverified=5 timeout=0 elapsed=388.9s key=unset` (the 5 UNVERIFIED are the expected no-key `UNVERIFIED(name-key)` case); `python3 -m tools.gate.manifest --check` rc=0 (items=33); `quality_checks --assert-debt` rc=0 (`files=205 grandfathered=0 hard_fail=0`, `DEBT now=0`); `pr_gate_checks --selftest` rc=0; `attack_battery --gate` rc=0 (`controls_ok=True reproduced=0 guarded=28 error=0`); `ci_checks` rc=0 (15/15).
- **B1**: single timeout budget table (`tools/gate/timeouts.py`; data_subject outer default 1260s, others 120s; invalid `GATE_CHECK_TIMEOUT` no longer silently falls back); top-level rc contract 0/1/2 (ERROR folds to rc=2 UNVERIFIED; out-of-range policy values clamp to 2); child process-group SIGKILL cleanup; head-gate mode set fixed to `pr`/`push-main`/`release`.
- **B2a/B2b**: CI trust only via explicit inputs (`--ci-trusted`/`--event-name` or literal `GATE_CI_TRUSTED=1`; forged `GITHUB_ACTIONS` env does not grant trust); signed-tag verification requires full 40/64-hex VALIDSIG fingerprint match; `anchor_provider.py` delegates to the single `tools/gate/anchor.py` implementation; self-anchor (base==HEAD) rejected rc=2.
- **B3 / B3fix**: YAML-only repos work for policy resolution / anchored context / manifest generation and waiver, but **not end to end**: `env_policy` / `attack_surface_check` still read `gate-policy.json` directly → a pure YAML-only repo returns rc=2 UNVERIFIED (B3 covers only policy/context/waiver/manifest/kernel shape); `ci_entry --profile DIR` is only used by the blackbox branch (no longer treats the directory as a policy name; bad/absent overlay dir rc=2 contract JSON) while the main chain silently ignores the flag (full chain not implemented — backlog); `kernel_shape_neutral` policy-shape check uses the same compiled-policy path (old "still looks for gate-policy.json" residual is closed); the YAML-only fixture is renamed into the gate self-test set and wired into the full runner (modules 49→50, cases 18→19).
- **B4**: `tools/keyed_control_gate.py` adds a control-plane digest probe (candidate editing policy/overlay/control plane → rc=2 `control-plane-change`, no fail-open green; genuine violation rc=1 still wins).
- **B5**: `kernel_shape_neutral` whole-file exemptions are replaced by a token-level narrow allowlist (8 file-token pairs / 58 string constants; docstrings and dict keys are scanned; test/selftest/fixture file exemption kept); fixtures N0–N7 added.
- **B6**: `ci_contract` expected set is derived from `ci_entry.STEPS` / `evidence.ITEM_TABLE` and closed as a multiset; runner classifies real FAIL lines or rc=1 as fail, only whole-line `UNVERIFIED(name-key)` without a key as unverified; full/evidence CI steps get `timeout-minutes: 35`.
- **Residuals (disclosed as-is)**: legacy `tools/release_gate_policy.py` parsing path and `gen_declarations`/`check_name_hygiene`/`pr_gate_checks` text-reading `release-gate.policy.yaml` remain; `kernel_shape_neutral` keeps the test/selftest/fixture file exemption; platform residuals F01/F04/F06/F10 unchanged; legacy `release_gate_policy.py`/`gen_declarations` remain text-direct readers.

> End of excerpt: first 60 lines only; for the rest see the Chinese original (KNOWN_LIMITS.md).

## Iteration 14 summary (2026-12-30; B1–B6 merged + CI-fix commits; B5/B5fix interim, docsfinal = `e9e93e5` caliber; **historical, superseded by iteration 15**) — baseline `e9e93e5` at the time

- **Scope of figures**: earlier `965b6a4` / `3e056e5` / `246a2e6` / CI runs `52694833897` / `52694833791` / 105 / 123 / 139 commits / `total=50 pass=45` / 388.9s / 504 / 496 figures are iteration-11–13 or iteration-14 interim (B5/B5fix) history, not current release fact. **Code/CI baseline `e9e93e5` (short SHA)**; this file is a later docs-only update and does not quote its own commit SHA; read `git rev-parse` for HEAD.
- **Current counts (final baseline `e9e93e5`)**: `git rev-list --count 6774267..e9e93e5` = 148; 505 tracked files; 50 self-test modules via `ls tools/gate/*_selftest.py | wc -l` plus the aggregate `tools/gate/selftest.py` explicitly added by the runner (total=51; runner selftest 19/19); B6 merged (expected_ci_snapshot / base snapshot).
- **CI (final baseline `e9e93e5`)**: CI run `52782097212` **6/6 completed success** (portable 3.10/3.11/3.12, secrets, full, evidence); gate-shadow run `52782097279` **completed success**.
- **CI-fix commits after the merge**: ci.yml portable anchor; meta_r3 parent-protection base; attack_battery HEAD~1 anchor; t12fix4f timeout 300s (was 120s, occasionally hit under concurrent load — P2-2 closed); ci_entry marks anchor-unverified only on anchor steps; privacy empty-set scans empty dir; evidence adaptation; lock regen.
- **Runner (clean-env full)**: `SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0` (5 UNVERIFIED are the expected no-`GATE_NAME_ALIAS_KEY` case); **elapsed: read the SUMMARY, typical range roughly 6.5–8.5 min, no single value quoted**. **make ci full chain not run locally** (see CI run `52782097212`); the audit-round make ci 2003.4s reading was an old tree / unfinished run with 1 timeout and is not comparable.
- **Commands (final baseline `e9e93e5`)**: `python3 -m tools.gate.manifest --check` rc0 (`MANIFEST-CHECK OK`, items=33 / 10 check modules); `quality_checks --assert-debt` rc0 (`files=205 grandfathered=0 hard_fail=0`); `ci_checks` rc0 (`SUMMARY pass=15 fail=0 skip=0 of 15 checks`); `privacy_scan` → `TOTAL 0 / SCANNED 498` (B5fix re-measure on same tree printed 497, one file not localised; human_names=off dimension unverified).
- **Batch selftests**: t12_5 66/66, t5c6 7/7, t12fix6b 28/28, t4dfix4c 13/13, t4b3e 6/6, t7c2 15/15, t12fix4f 16/16; runner selftest 19/19.
- **Pre-audit v1.21**: P0=0; of 19 P1, 15 closed / 2 partial-or-backlog (YAML-only env_policy/attack_surface_check still rc2; `ci_entry --profile` blackbox only).
- **Key injection matrix (corrected, unchanged)**: `.github/workflows/ci.yml` never references `GATE_NAME_ALIAS_KEY` (full/evidence jobs set the `GATE_CI_TRUSTED` env var to 1); the key is injected only in the two base-controlled steps of `gate.yml` — `Run shadow gate (BASE control code, isolated python, head as data)` and `Run base-controlled keyed checks (name-hygiene + declarations; candidate is read-only data)`.
- **trustroot_env_policy.yaml (8-F-02; fixed)**: `GITHUB_ACTIONS` is only a hosted-runner hint (event anchor routing), **not trust**; trust only via explicit `ci_trusted`/`--ci-trusted` or the literal `GATE_CI_TRUSTED` value 1 (`tools/gate/anchor.py::_ci_is_trusted`); invalid `GATE_CHECK_TIMEOUT` fails closed (top-level rc=2 UNVERIFIED), **no fallback to 30**; `tools/gate/run.py:10` docstring now says 1260s (7×120×1.5). ("840s" and "fallback 30" are closed old residuals and no longer true.)
- **Disclosed residuals**:
  - YAML-only is **not end to end**: `env_policy` / `attack_surface_check` still read `gate-policy.json` directly → pure YAML-only repo rc=2 UNVERIFIED; B3 covers only policy/context/waiver/manifest/kernel shape (backlog).
  - `ci_entry --profile DIR` is only used by the blackbox branch; the main chain silently ignores the flag (full chain not implemented — backlog).
  - Third-party selftests: 39/50 are framework only (disclosed).
  - The B6 base snapshot (expected_ci_snapshot/base) is not enforced without a base anchor (local/push); a candidate can recompute its own digest (P2-1).
  - The 51-module runner does **not** include `tests/ci/test_t12_5_ci_boundary.py` (the 66 t12_5 cases run in the `ci_entry` ci_boundary step, P2-3).
  - Enforcement not enabled (shadow-only): platform residuals F01/F04/F06/F10 unchanged.
- **Other residuals**: 8-F-05 (profile README/AUDIT SHA pin) is updated in the PR body by the controller; TEST_BASELINE not re-run; CI/shadow artifact byte sizes not read back (unverified).
- **docsfinal scope (docs only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`; no code/tests/policy/manifest changes.

## Iteration 15 summary (2026-12-31; B1–B6 merged + B5b) — **final code/CI baseline `ebbcfad`** (pre-audit v1.22 P1-A/P2-3/P2-new)

- **Scope of figures**: all earlier baselines/counts (`e9e93e5`/148, `246a2e6`/139, 123/504/496/498, t12_5 66/66, t5c6 7/7, t12fix6b 28/28, `965b6a4`/`3e056e5`, CI runs `52782097212`/`52694833897`) are history, not current fact. **Code/CI baseline `ebbcfad` (short SHA; full `ebbcfade3780c8dd84d079716741797f3aad1c8d`)**; this file is a later docs-only update and does not quote its own commit SHA; read `git rev-parse` for HEAD.
- **Current counts (measured 2026-12-31 at `ebbcfad`)**: `git rev-list --count 6774267..ebbcfad` = **180** (`e9e93e5..ebbcfad` = **32**); 505 tracked files; 50 self-test modules via `ls tools/gate/*_selftest.py | wc -l` plus the aggregate `tools/gate/selftest.py` explicitly added by the runner (runner **total=51**; runner selftest 19/19).
- **CI / shadow (gh run view readback, repo ohtokaah-sys/qing-plugins)**: CI run **`52900402159`** (headSha `ebbcfad`) was **in_progress** at readback — portable 3.10/3.11/3.12 and secrets success, full/evidence not finished → **not claimed 6/6, pending controller confirmation**; gate-shadow run **`52900402093`** (headSha `ebbcfad`) **completed success** (gate-shadow / gate-keyed success).
- **Runner (clean-env, `TMPDIR=/tmp`, baseline `ebbcfad`)**: `SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0` (5 UNVERIFIED are the expected no-`GATE_NAME_ALIAS_KEY` case); elapsed from SUMMARY, no single value.
- **Batch selftests (pre-audit v1.22 R3–R7)**: t12_5 **82/82**; t5c6 **total=11 pass=8 unverified=3 fail=0**; t12fix6b **37/37**; t13b1 **32/32**; t12fix4f 16/16; t4dfix4c 13/13; t4b3e 6/6; t7c2 15/15; meta **64/64** (`pending=1` is H13 cross-repo declaration figures, other line D2, outside this repo).
- **Commands (baseline `ebbcfad`)**: `manifest --check` → `MANIFEST-CHECK OK` (rc0, items=33 / 10 check modules); `quality_checks --assert-debt` → `files=205 grandfathered=0 hard_fail=0` (rc0); `ci_checks` → **15/15** (rc0; a fresh clone needs a **non-self base anchor** such as `--anchor-sha e9e93e5…`; a self-anchor does not hold); `privacy_scan` → `TOTAL 0 / SCANNED 497` (`person_rule=off tracked=505 human_names=off`; nonexistent root rc=2 `UNVERIFIED ROOT_NOT_FOUND`, empty dir rc=2 `EMPTY_COVERAGE`).
- **New B1–B6 facts**: B6 merged (expected_ci_snapshot/base snapshot); B5b `kernel.shape_neutral` treats generic English slug components as non-deployment shape (GENERIC_SHAPE_TOKENS lists only generic words; real slug/owner/profile and mixed counter-examples still red → t12fix6b 37/37).
- **Pre-audit v1.22**: P0=0; R15-01…06 empirically closed; R15-07 (doc ledger/KB) being fixed by this file and the KB side; `ci_entry` full chain not finished locally (>500s, two timeouts RC=124; sub-items run individually above; the ci_entry 5/5 step not re-confirmed this round).
- **Newly published disclosures (P2-3 / P2-new)**:
  - **The required decider is candidate code (eval8 F-03)**: `tools/ci_contract.py` is itself candidate code (decider and audited object share code and cannot self-certify); platform residuals **F01/F04 (plus F06/F10) cannot be eliminated**; enforcement not enabled (shadow-only); on the backlog (previously only in a handoff report, now on the release surface).
  - **Runner TMPDIR must not be inside a git worktree**: Hermes' default `~/.hermes/cache/scratch` sits inside the `~/.hermes` git worktree → 4 false runner reds (`t12fix8`, `t4b4a`, `t4dfix5`, `t7b`, `total=51 pass=42 fail=4 unverified=5`); acceptance/CI uses `TMPDIR=/tmp`; disclosed only, code unchanged this round (P2).
- **Existing disclosures retained**: YAML-only **not end to end** (`env_policy`/`attack_surface_check` still read `gate-policy.json` → rc=2 UNVERIFIED; B3 covers only policy/context/waiver/manifest/kernel shape); `ci_entry --profile DIR` blackbox only (main chain silently ignores the flag, backlog); third-party selftests framework only (40–51 caliber); B6 base snapshot not enforced without a base anchor (P2-1); the 51-module runner does not include `tests/ci/test_t12_5_ci_boundary.py` (now 82 cases, run in the `ci_entry` ci_boundary step, P2-3).
- **KB routing article**: KB `knowledge-base@7643c33` (intent-routing article numeric anchor) is KB-side history; later KB master changes are not restated in the qing docs.
- **Key matrix / trustroot (kept accurate)**: `ci.yml` does not reference `GATE_NAME_ALIAS_KEY` (full/evidence set the `GATE_CI_TRUSTED` env var to 1); the key is injected only in the two base-controlled `gate.yml` steps; `GITHUB_ACTIONS` is not trust (only explicit `ci_trusted`/`--ci-trusted`/literal `GATE_CI_TRUSTED` 1); invalid `GATE_CHECK_TIMEOUT` fails closed (no fallback 30); `tools/gate/run.py:10` = 1260s.
- **Privacy**: old home-directory literal replaced with `~/<home>`; history contained it, history not rewritten.
- **Other residuals**: 8-F-05 (profile README/AUDIT SHA pin) and PR body fields updated by the controller; TEST_BASELINE not re-run; CI/shadow artifact bytes not read back (unverified).
- **Scope (docs only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`; no code/tests/policy/manifest changes.
