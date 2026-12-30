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
- **B3 / B3fix**: YAML-only repos work end to end (policy resolution, anchored context, manifest generation and waiver); `ci_entry --profile DIR` no longer treats the directory as a policy name; `kernel_shape_neutral` policy-shape check uses the same compiled-policy path (old "still looks for gate-policy.json" residual is closed); the YAML-only fixture is renamed into the gate self-test set and wired into the full runner (modules 49→50, cases 18→19).
- **B4**: `tools/keyed_control_gate.py` adds a control-plane digest probe (candidate editing policy/overlay/control plane → rc=2 `control-plane-change`, no fail-open green; genuine violation rc=1 still wins).
- **B5**: `kernel_shape_neutral` whole-file exemptions are replaced by a token-level narrow allowlist (8 file-token pairs / 58 string constants; docstrings and dict keys are scanned; test/selftest/fixture file exemption kept); fixtures N0–N7 added.
- **B6**: `ci_contract` expected set is derived from `ci_entry.STEPS` / `evidence.ITEM_TABLE` and closed as a multiset; runner classifies real FAIL lines or rc=1 as fail, only whole-line `UNVERIFIED(name-key)` without a key as unverified; full/evidence CI steps get `timeout-minutes: 35`.
- **Residuals (disclosed as-is)**: legacy `tools/release_gate_policy.py` parsing path and `gen_declarations`/`check_name_hygiene`/`pr_gate_checks` text-reading `release-gate.policy.yaml` remain; `kernel_shape_neutral` keeps the test/selftest/fixture file exemption; platform residuals F01/F04/F06/F10 unchanged; legacy `release_gate_policy.py`/`gen_declarations` remain text-direct readers.

> End of excerpt: first 60 lines only; for the rest see the Chinese original (KNOWN_LIMITS.md).

## Iteration 14 summary (2026-12-30, baseline `1ddebc9`, docs aligned by B5)

- **Scope of figures**: the `965b6a4` / CI runs `52694833897` / `52694833791` / 105 commits / 50 modules / `total=50 pass=45` / 388.9s figures above are iteration-11–13 history, not current release fact. Previous code/CI baseline is `3e056e5`; iteration-14 merge commits (B1–B4 + B2/B3) are in the current tree — read `git rev-parse HEAD` for HEAD (it was `1ddebc9` before the B5 docs commit; README does not quote its own commit SHA).
- **Current counts (B5 readback 2026-12-30 at `1ddebc9`)**: `git rev-list --count 6774267..HEAD` = 123; 504 tracked files; 50 self-test modules via `ls tools/gate/*_selftest.py | wc -l` plus the aggregate `tools/gate/selftest.py` explicitly added by the runner (total=51).
- **Evidence (B1 report `handoff/迭代14_R14-b1_report.md`, clean-env full runner, baseline `1ddebc9`)**: `SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0 elapsed=430.1s key=unset` (5 UNVERIFIED are the expected no-key case; this covers the selftest runner only). Caliber note: 430.1s is not comparable to the audit-round make ci 2003.4s (old tree / unfinished / 1 timeout / full chain); the make ci full chain was not run this round.
- **Commands re-run by B5**: `python3 -m tools.gate.manifest --check` rc0 (`MANIFEST-CHECK OK`, items=33 / 10 check modules); `quality_checks --assert-debt` rc0 (`files=205 grandfathered=0 hard_fail=0`); `ci_checks` 15/15 rc0; `privacy_scan` `TOTAL 0 / SCANNED 496`. TEST_BASELINE not re-run; CI/shadow artifact bytes not read back (unverified).
- **Key injection matrix (corrected)**: `.github/workflows/ci.yml` never references `GATE_NAME_ALIAS_KEY` (full/evidence jobs set the `GATE_CI_TRUSTED` env var to 1); the key is injected only in two base-controlled steps of `gate.yml` — `Run shadow gate (BASE control code, isolated python, head as data)` and `Run base-controlled keyed checks (name-hygiene + declarations; candidate is read-only data)`.
- **Residuals**: `tools/gate/run.py:10` docstring still says 840s while 7×120×1.5=1260 (reported, not changed by B5); the profile SHA pin is updated in the PR body by the controller; platform residuals F01/F04/F06/F10 unchanged (shadow-only).
