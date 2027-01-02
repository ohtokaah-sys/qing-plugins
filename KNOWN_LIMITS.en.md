> Translation of the numbered limitation entries KL-01…KL-16 plus the iteration-summary sections. Chinese source: KNOWN_LIMITS.md (authoritative).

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

## KL-03 Three degradation sites now wired to a trace (was "wrote reason only, no alert" — fixed)

- **Current state (fixed 2026-12-13)**: `intent-drift-guard`'s `chmod 600` failure,
  `l0-safety-guard/media/gate.py`'s `flock` unlock failure, and `cost_verify`'s cost-cap alert send failure —
  all three now call `degraded()` and write `$HERMES_HOME/state/degraded.jsonl` (ts/where/detail); no longer silent.
- **Mechanical guard**: the `degraded_channel` check in `make ci` verifies three things (the three helper copies are
  byte-identical, a real call writes a trace, and the three sites are actually wired); mutation acceptance: break any
  copy of the helper → rc=2; rename `degraded("cost.alert_failed"` → rc=2.
Re-run (added 2026-12-14, tier ①): `make ci 2>&1 | grep -E "degraded_channel"; echo "RC=$?"` —
  this check always runs among the 14 items of `make ci`; measured output looks like `PASS degraded_channel …`, `RC=0`.
  Mutation caliber (this item's own criterion) does not hand-edit production helpers; it is reproduced via the
  `degraded_channel` unit fixture.
- **Residual**: the trace file itself has no consumer (nobody reads it periodically) — the next step is either wire a
  patrol cron or fold it into the ledger in E6; until then "trace ≠ somebody looks": do not treat it as a closed alert channel.

## KL-04 `legacy_xcopy_backup.main` line count drifts with the code (body does not hard-code a number; trust the re-run) / CCN untested

**Caliber statement (added 2026-12-13)**: `legacy/` is a **frozen snapshot of historical behavior**, used only for the
regression baseline; it does not take part in this repo's structure/criteria/complexity caliber —
`except_reason` in `make ci` scans only `packages/` (the last line prints how many .py files were scanned, excluding
legacy; take the denominator from the live output `88`), and `make evidence`'s count caliber also **excludes `legacy/`**
(excluded on the evidence tool side; this repo's code was not changed for it). When reviewing line counts/CCN inside
`legacy/`, score it as a "frozen snapshot", not "production code to refactor"; counting `legacy/` refactoring toward
capacity or quality trends is inconsistent with this repo's caliber.

- **Current state (historical)**: the regression script `main` under `legacy/` is a 223-line monolith, CCN 23.
- **Risk (historical)**: fixtures hard to change, hard to locate; but it is not on the production criteria path.
- **Not splitting for now (historical)**: the value of legacy fixtures is "frozen historical behavior"; big changes
  would make the regression baseline incomparable; and it does not affect runtime.
- **How to split later (historical)**: only split the three parts "build fixture / assert / report", never touch the
  assertion payload (run one round on a new branch to confirm 9/9 unchanged first).
Re-run (added 2026-12-13): `python3 -c "import ast;t=ast.parse(open('legacy/destructive-gate/legacy_xcopy_backup_20261122.py').read());m=[n for n in t.body if getattr(n,'name','')=='main'][0];print('main_lines=%d'%(m.end_lineno-m.lineno+1))"; grep -n 'base = os.path.join(root, "packages")' tools/quality_checks.py`
  — measured 2026-12-13 `main_lines=243` (ast caliber, including blank/comment lines inside the function; the 223 in
  the body was an old hand copy that did not reproduce the same caliber — **trust the command**), and
  `quality_checks.py`'s scan root is `base = os.path.join(root, "packages")` ⇒ **legacy/ is outside the complexity/
  structure caliber** — that is the mechanical basis for "frozen snapshot, not counted as capacity". CCN not
  re-measured (neither mccabe nor radon on this host; measured `ModuleNotFoundError`).
- **2026-12-14 re-run check**: same command ⇒ `main_lines=245` (`grep` still hits `tools/quality_checks.py:176`, `:189`).
  The body previously said `243` while the title said `245` — two numbers side by side on the same day = wrong:
  `9cb56a0` (2026-12-14 03:36, N5/N5b changed to SKIP; that commit is unreachable after the 2026-12-16 history rewrite,
  so verify by running the command here, do NOT `git checkout` that SHA) added 2 lines to `main` — `243` was the
  reading before that commit, `245` after; both numbers are true but for different revisions. Now fixed: the title
  hard-codes no number, the body keeps only "live re-run value + caliber"; any further drift — trust the command.

## KL-05 `tools/refactor_admission.py` large function (old "`check` 96 lines / CCN 38" no longer holds — split)

- **Current state**: the admission check has been split into small functions (`_check_slices` / `_check_golden` /
  `_check_approval`, etc.); this item is kept for the record, only as a sample of "old hand-copied numbers are not
  trustworthy".
- **Risk**: adding one rule still has to touch one of these small functions and can easily break existing rules.
- **Not splitting for now**: it is only called by `make ci`; the change is worth less than the risk (this round
  already split the more dangerous cost gate).
- **How to split later**: make it list-driven by A1–A8 check items, with the rule table externalized to yaml.
Re-run (added 2026-12-13): `python3 -c "import ast;t=ast.parse(open('tools/refactor_admission.py').read());r=sorted(((n.end_lineno-n.lineno+1,n.name) for n in ast.walk(t) if isinstance(n,ast.FunctionDef)),reverse=True);print(r[:3])"`
- **2026-12-14 re-run check**: same command ⇒ `[(57,'selftest'),(23,'_check_slices'),(19,'_check_golden')]`
  ⇒ the largest function is `selftest`, 57 lines. **Note: that command prints only the top 3, so it cannot be used to
  assert `check` does not exist** (the body used to say "`check` no longer exists"; measured false on 2026-12-15).
- **2026-12-15 re-run check (Q2 correction)**: `grep -n '^def check' tools/refactor_admission.py` ⇒ `175:def check(blueprint, root):`
  (exists; `check` is still the sole external entry); ast-measured its own length ⇒ `check 175 187 13`, i.e. 13 lines,
  logic split into five sub-functions `_check_sections`, `_check_coverage`, `_check_slices`, `_check_approval`,
  `_check_golden`; `check` only orchestrates. Re-run:
  `python3 -c "import ast;t=ast.parse(open('tools/refactor_admission.py').read());print([(n.name,n.lineno,n.end_lineno,n.end_lineno-n.lineno+1) for n in t.body if isinstance(n,ast.FunctionDef)])"`
  The "96 lines / CCN 38" in the title was an old hand copy (did not reproduce the same caliber); removed from the
  title so it no longer contradicts this item's conclusion (split). CCN not re-measured: no `mccabe`/`radon` on this
  host (measured `ModuleNotFoundError`); CCN requires installing deps first. Kept for the record.

## KL-06 `claim-verify-gate` golden 3/3 all-null (package retired)

- **Current state**: the scan script `scripts/claim_verify_gate.py` is a refusal stub since 2026-10-08 (`sys.exit(78)`);
  `__init__.py:27-30` only treats `returncode == 1` as a hit ⇒ `_scan()` is always `None` ⇒ conversion always `None`;
  the 3 golden cases pin exactly this "always None" path (`tools/golden/claim-verify-gate/baseline.json` all `null`).
- **Risk**: this package's golden only proves "does not crash, does not alter the reply", not the criterion;
  the 2 `tests/test_smoke.py` cases are the same (always PASS under the stub).
- **Disposition**: do not split. The criterion itself is text self-attestation ("does the body contain a grep/ls-shaped
  command"); reviving it is meaningless (see the package README "why retired").
- **If it really must be revived**: first change the criterion to read a fact source (file stat / command echo), then
  remove the stub and accept real exit codes other than 78 in `_scan`.
Re-run (added 2026-12-13): `grep -nF 'exit(78)' packages/claim-verify-gate/scripts/claim_verify_gate.py; echo "grep_RC=$?"; python3 -c "import json;d=json.load(open('tools/golden/claim-verify-gate/baseline.json'));print('cases=%d null_out=%d'%(len(d),sum(1 for r in d if r.get('out') is None)))"; echo "py_RC=$?"`
  — expected: `grep` hits `21:sys.exit(78)  # EX_CONFIG —— 用途已退役` (stub still there) + `cases=3 null_out=3`
  (the three golden cases really are all null). Measured 2026-12-13: `grep_RC=0`, `cases=3 null_out=3`, `py_RC=0`.
  Note: use `-F` fixed string — writing `"exit\(78\)"` in BRE makes `\(` a group and matches nothing (this was the
  first-version pitfall, fixed). If the stub is removed or the baseline gains a non-null ⇒ this item's current-state
  description is stale and must be rewritten.
- **2026-12-14 re-run check**: `grep_RC=0` (stub still at `:21`), `cases=3 null_out=3`, `py_RC=0` ⇒ still 3/3 null; holds.

## KL-07 legacy fixture module lookup (fixed 2026-12-13, iteration 2; verified identical baseline on both HOMEs)

- **Current state**: the 9 legacy fixtures uniformly look up the package under test in the order `HERMES_ROOT/` →
  in-repo `packages/` → local `~/.hermes/plugins/`; `legacy_media_and_nas_fixes` additionally has a
  `_send_media_safe_path()` seam that points the locally-installed send-media-safe.sh (not in this repo) at a
  temporary stub script (never writes the real HOME).
- **Measured** (2026-12-13 12:00, verification tree `253393c`; that commit is unreachable after the 2026-12-16 history
  rewrite — the numbers are archived as of that snapshot; verify with the same command on the current HEAD, do NOT
  check out that SHA. Clean tree exported with `git archive` to a temp dir, not a dirty worktree):
  `make test` on the local HOME and on `HOME=$(mktemp -d)` both gave `SUMMARY pass=9 fail=0 skip=0` /
  `pkg_contracts pass=9 fail=0 of 9` / `pkg_tests pass=18 fail=0 of 9 packages` / `rc=0`.
- **Preconditions**: `legacy_wrapper_norm_20261112.py` calls `mkdtemp` under `$HOME/.hermes/cache/scratch`; with an
  empty HOME it `makedirs` the directory itself (removing that line immediately gives `FileNotFoundError`, mutation-
  verified); the other fixtures' temp trees go to the system `TMPDIR` (default `/tmp`) ⇒ `$HOME` and `TMPDIR` must be writable.
- **Residual boundary**: fixtures still create temp dirs under `$HOME` (measured: `legacy_nas_gate`'s temp gate lands in
  `$HOME/.hermes/cache/scratch/nasgate-test-*`) ⇒ HOME must be writable; read-only HOME is untested.
- **Coverage**: CASE6/CASE7 of `legacy_gw002_doc_mentions` originally read production files and the historical outputs
  directory, silently skipping 2 cases under an isolated HOME; changed to synthesize fixtures from the recorded shape —
  all 10 PASS on both HOMEs, assertion caliber unchanged.
Re-run: run `make test` (local HOME) and `HOME=$(mktemp -d) make test` (empty HOME) once each; both last lines should
read `SUMMARY make-test PASS（三段全部 rc=0）`, with the `pkg_tests pass=N fail=0 of 9 packages` section echoed in
full; read N from the live echo, do not copy from this paragraph. Measured 2026-12-14: both rc=0,
`pkg_tests pass=25 fail=0 of 9 packages` (different from the 18 recorded on 12-13 — the count drifts as cases are
added; trust only the echo).

## KL-08 `fixture_transcribe_retry` counterexample 2 still red

- **Current state**: the `merge` write overwrites the `decision='no_text'` row (`raw='SHOULD-NOT-LAND'`), RC=1; the
  UPDATE at L889-917 of the private transcribe tool carries `AND decision='error'`, showing that write takes another path.
- **Risk**: a retry may overwrite an already-successfully-transcribed record and lose the body text.
- **Not splitting for now**: it is private tooling under `~/hermes-local/<local-user>/journey/tools`, not in this repo;
  and the full merge chain must be read first.
- **How to split later**: locate the real write site (suspect `INSERT OR REPLACE`), restrict it to "overwrite only rows
  with decision='error'", and the fixture turns green.
Re-run (added 2026-12-13, needs the private workspace): `cd ~/hermes-local/<local-user>/journey/tools && python3 fixture_transcribe_retry.py; echo "RC=$?"`
  — the fixture creates its own temp DB (`tempfile`), **never touches the production DB**. Measured 2026-12-13: after
  12 PASS it hit `IndexError: list index out of range` at **positive case 3**, `RC=1`, **counterexample 2 (script line
  272) was never reached** ⇒ "fixture is not green" holds, but "where exactly counterexample 2 fails" cannot be
  reproduced now: the positive-case-3 environment must be fixed before taking evidence on this item.
  This is a tier-② sample from the preface — the command runs, but needs the private workspace, and the current echo
  only proves "not yet green", not "where the overwrite happens".
  Related fact check (independently repeatable): `grep -n "AND decision='error'" ~/hermes-local/<local-user>/journey/tools/transcribe.py`
  measured hit at `917` (merged into `UPDATE geo_infer`, starts at 913); `grep -n "INSERT OR REPLACE" …/transcribe.py`
  measured hit at `864` (the retry ledger `transcribe_retry`, unconditional overwrite — but that is the ledger, not the
  body field) ⇒ the hypothesis "suspect INSERT OR REPLACE overwrites the body" is **not confirmed**; this item stays
  "write site not located" and must not be treated as located.
- **2026-12-14 re-run check**: same command ⇒ `PASS` count 12, `IndexError: list index out of range` (dump line `:27`),
  `KL08_RC=1` ⇒ matches the 12-13 echo item by item (crashes after 12 PASS; counterexample 2 still unreached).

## KL-09 mode-gate R2 cluster, 9 cases unlocated

- **Current state**: `~/.hermes/scripts/fixtures/mode_gate/` only has the external fixture verify_auth_words (in the
  local scripts dir, not in this repo) (20/20 pass, rc=0); the R2 cluster is not in that directory.
- **Risk**: the red/green status of the 9 cases is unknown.
- **Not splitting for now**: the fixture path is missing; cannot tell environment from regression.
- **How to split later**: after the audit partner supplies fixture names / re-run commands, judge one by one.
Re-run (added 2026-12-13, tier ③: can only re-confirm "evidence still missing"): `ls ~/.hermes/scripts/fixtures/mode_gate/; python3 ~/.hermes/scripts/fixtures/mode_gate/verify_auth_words.py | tail -1`
  — measured 2026-12-13: the directory only has `~/.hermes/scripts/fixtures/mode_gate/verify_auth_words.py` (+ a
  historical .bak), running it echoes `fixture: 20/20 pass`, `RC=0`; **no** R2 cluster fixtures ⇒ "R2 cluster 9 cases
  red/green unknown" **still holds**.
- **Honest downgrade (stated explicitly — no current claim may be full while this item is empty)**: this item is
  **undecidable** — without fixtures there is no red/green to judge. The command above only proves "fixtures still
  missing", **not** whether those 9 cases are red or green. A real judgement requires fixtures: once fixture names are
  available, run `python3 <fixture>; echo RC=$?` one by one. Any statement of the form "known risk, recorded" is a
  misreport.
- **2026-12-14 re-run check**: `ls` still only shows verify_auth_words and its historical .bak (both in the local
  scripts dir, not this repo); the fixture echoes `fixture: 20/20 pass`, `KL09_RC=0` ⇒ R2 cluster still missing, this
  item still "undecidable" (the command only proves absence, not red/green).

## KL-10 private tool `transcribe` vs this repo's boundary

- **Current state**: this repo publishes only "the part that can be public"; `~/hermes-local/<local-user>/journey/tools` is a private deployment.
- **Risk**: reviewers may count private-tool defects against the public repo, or wrongly assume the public repo includes it.
- **Disposition**: README's four-part "public boundary" section (Q7-2) is still to be written; it states explicitly
  "this repo does not contain privately deployed tools".
Re-run (added 2026-12-13): `test $(git ls-files | grep -c -E 'journey/tools|transcribe\.py') -eq 0 && echo "OK 本仓 0 命中私有工具（边界未破）"`
  — measured 2026-12-13: `grep -c` output `0`, overall `RC=0`; if a private tool is ever committed by mistake,
  `grep -c` becomes ≥1 ⇒ the command turns red (`RC=1`) on the spot (this is the only mechanically verifiable part of
  "this repo contains no private deployment tools"; the private tools' own quality is outside this repo's caliber).
- **2026-12-14 re-run check**: `git ls-files` hit count `0`, overall `RC=0` ⇒ boundary intact (still 0 even after two
  files were added this round).

## KL-11 xcopy N5/N5b vs the gate disagree under an empty HOME (located and closed 2026-12-13)

- **Symptom**: the two cases `N5 same-dir .bak.s2d-<ts> → allow` and `N5b same-dir .bak(mtime) → allow` in
  `legacy_xcopy_backup_20261122.py` got `act=block` in an external reviewer's empty-HOME environment, with gate
  reason "🚫 破坏性操作门禁 · rm -rf 递归删除 … 无最近备份", while the fixture expected `pass` ⇒ script rc=1,
  whole repo `pass=8 fail=1`, RC=2.
- **Root cause (located 2026-12-13)**: "allow" in these two cases goes through `_backup_attributable` →
  the host's `[internal] $HERMES_HOME/scripts/s2d_gate.py` `is-valid-backup` attribution criterion. That script is
  the §2D runtime enforcer and is **not in this repo**; when it is missing the gate is fail-closed — no
  implementation can yield "allow". The external environment's HOME lacked that script, so the two could only block.
- **Why 8 local re-runs all passed 21/21**: the re-runs only swapped `HOME` and did not clear `HERMES_HOME` (exported
  locally) — the gate resolves the criterion script via `HERMES_HOME` and still found the local copy.
  `HOME=$(mktemp -d)` is not a clean environment; the truly clean reproduction is
  `env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) make ci` (measured rc=1, the failing items being this one).
- **Disposition**: when the criterion script is missing these two cases are **explicitly SKIP** (`SKIP-DETAIL` line +
  `CASES ... skip=N` + `SUMMARY cases`), not counted as PASS nor fail; `tools/gen_baseline.py`'s blank caliber also
  strips `HERMES_*`/`DG_*` deployment pointers, and `--check` is tightened to "both the local-HOME line and the
  blank-HOME line must match the measured result". After the fix, `env -i … make ci` measured RC=0 (case level
  pass=18 / skip=3; skip = C15 external disk missing + N5/N5b criterion missing).
- **The criterion stance is unchanged**: block was not changed to pass, and no assertion was bent to get green —
  what this environment cannot judge is explicitly marked unjudgeable.
Re-run (added 2026-12-13: the two paste-able commands replacing the `env -i …` with ellipsis above):
  ① whole-repo caliber (the original doc line, completed without ellipsis):
  `env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) make ci; echo "RC=$?"`
  ② only this item's fixture (fast, ~3 s, does not run the whole ci):
  `env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$(mktemp -d) python3 legacy/destructive-gate/legacy_xcopy_backup_20261122.py; echo "RC=$?"`
  Measured 2026-12-13 ②: `C17/C18 PASS` → `TOTAL 18/21 pass skip=3` → `CASES pass=18 fail=0 skip=3 of 21` → `RC=0`
  (skip 3 = C15 external disk missing + N5/N5b criterion script missing — exactly this item's disposition).
  Regression criterion: if N5/N5b turn back into `fail` (not `skip`), or `RC≠0`, this item's "closed" status is void.
- **2026-12-14 re-run check (② fast caliber)**: `env -i … python3 legacy/destructive-gate/legacy_xcopy_backup_20261122.py`
  ⇒ `C17/C18 PASS` → `TOTAL 18/21 pass skip=3` → `CASES pass=18 fail=0 skip=3 of 21` → `CLEANUP tgt/ext/auto=False` →
  `RC=0`; N5/N5b still `skip`, not `fail`.
- **Re-run command**: `grep -n "N5\|N5b" legacy/destructive-gate/legacy_xcopy_backup_20261122.py && HOME=$(mktemp -d) python3 legacy/destructive-gate/legacy_xcopy_backup_20261122.py; echo "RC=$?"`
  (should be all green under an isolated HOME; if N5/N5b are seen blocked, the limitation reproduces).

## KL-12 quality ratchet compares per-metric, so a positive refactor can go falsely red (closed 2026-12-24, narrow fix, owner authorized at 22:52)

- **Symptom**: `tools/quality_checks.py`'s red line is per-metric — in `:220-227`, if either `file_lines` or `func_max`
  exceeds the baseline the file is marked `WORSE`. Splitting a long function lowers `func_max` but raises `file_lines`,
  so an overall improvement is still judged red; merging small functions triggers the reverse false red.
- **Risk**: blocks correct refactors ("split / merge functions"), creating the perverse incentive "don't change to pass the gate".
- **Existing buffer**: `:248` / `:272` record `debt_totals` (whole-repo violation total), and `--assert-debt` (`:312`)
  judges by whether the total rises; but `make quality` still runs the per-metric red line first, so the buffer does not clear the red.
- **Disposition (as of 2026-12-14)**: criterion unchanged this round (red/green semantics = must ask first). For such a
  false red, paste the full `make quality` output and both metrics' before/after values in the PR and book it in
  KNOWN_LIMITS (the baseline `tools/quality_baseline.json` is regenerated only after manual confirmation with
  `python3 tools/quality_checks.py --write-baseline tools/quality_baseline.json`, never hand-edited); changing the
  criterion to a composite debt score is a separate proposal and requires fixture acceptance.
Re-run (added 2026-12-14, tier ①): `make quality; echo "RC=$?"` ⇒ measured last two lines `SUMMARY files=88 grandfathered=10 hard_fail=0`
  and `THRESHOLD-OK v1.0.0 …`, `RC=0`. Criterion unchanged to date; whoever changes the metric definitions in
  `tools/quality_checks.py` must also paste two complete outputs (before and after), never just a conclusion.

### KL-12 closure record (2026-12-24, narrow-fix caliber)
- **New criterion**: in `tools/quality_checks.py` `_compare_file` — when `func_max` decreases AND `wide_except` does
  not increase AND whole-repo `debt_totals` does not increase ⇒ a `file_lines` increase is not WORSE, recorded as
  `WARN(lenient)`; everything else stays red as before (file_lines up with no other improvement is still red; any rise
  in func_max or wide_except is still red; a debt_totals rise is still red and not exempted).
- **4 two-way fixtures** in tools/selftest_quality_checks.py: ① split function (func_max 95→86, file_lines up, debt
  not up) → green + WARN(lenient); ② only file_lines up → red WORSE file_lines; ③ whole-repo debt_totals up → red
  debt-increased; ④ func_max up → red WORSE func_max. Measured:
```
PASS [kl12-split-func-down-file-up-ok] rc=0 expect=0 | WARN(lenient) packages/demo-pkg/c.py: file_lines=105>100 但 func_max=86<95 且 wide_except 未升、debt_totals 未升 → 允许（KL-12 窄修） ; SUMMARY files=5 grandfathered=1 hard_fail=0
PASS [kl12-only-file-lines-up-red] rc=1 expect=1 | FAIL packages/demo-pkg/c.py: WORSE file_lines=105>100 ; SUMMARY files=5 grandfathered=1 hard_fail=1
PASS [kl12-debt-totals-up-red] rc=1 expect=1 | FAIL packages/demo-pkg/c.py: WORSE file_lines=105>100 ; FAIL debt-increased: 1 > 0（全仓债总量只降不升） ; SUMMARY files=5 grandfathered=1 hard_fail=2
PASS [kl12-func-max-up-red] rc=1 expect=1 | FAIL packages/demo-pkg/c.py: WORSE func_max=86>80 ; SUMMARY files=5 grandfathered=1 hard_fail=1
SELFTEST pass=12 fail=0
```
- **Full pre-change / post-change `make quality` outputs** are logged verbatim in the Chinese original
  (`KNOWN_LIMITS.md` §KL-12): both runs `SUMMARY files=99 grandfathered=6 hard_fail=0`, `DEBT now=7 baseline=7`,
  `THRESHOLD-OK v1.0.0 …`.
- **Recheck**: `make ci` 22/22 rc=0; `git status` clean.

## KL-13 With PyYAML missing, the NAS gate silently falls back to the built-in rule (located 2026-12-13)

- **Symptom**: the NAS gate rules in `packages/l0-safety-guard/checks/gate.py` are read from a YAML file; when `import
  yaml` fails it does not error — it only records one `degraded("l0.yaml_absent")` and then **falls back to the built-in
  rule** (`mode=block` + default `hit_log`). Expectations built from the rule file then all fail to match, showing up as
  the gate not firing.
- **How it surfaced**: in PR #9's `full` job (GitHub `ubuntu-latest` + py3.11) `make test` was `pass=8 fail=1 rc=2`,
  while the local clean HOME was `pass=9 fail=0`. Checking case by case localized it to
  `legacy/l0-safety-guard/legacy_nas_gate.py`: without PyYAML, ①②③ (the rule-file path) must judge "no hit", while the
  other 10 pass a rule dict explicitly and still pass — that distribution is itself the criterion: an environment
  dependency missing, not an implementation regression.
- **Disposition**: ① `.github/workflows/ci.yml`'s `full` job explicitly `pip install pyyaml` (run everything when
  present — the real fix); ② the fixture turns the dependency into a **visible SKIP** — when `yaml` is absent (or the
  rule file is not adopted), those 3 cases print `SKIP-DETAIL … 环境缺 PyYAML` and count into `CASES … skip=3 of 13`
  and `SUMMARY cases`, never disguised as assertion failures; ③ the fallback rule itself stays `mode=block` (safe
  side), criterion unchanged.
- **Measured**: in the container (`python:3.11-slim` + non-root `runner` user, HOME pointing at runner's home,
  `at`/`git`/`make` all absent) without PyYAML → `CASES pass=10 fail=0 skip=3 of 13`, rc=0; with PyYAML →
  `pass=13 fail=0 of 13`, rc=0; running the whole repo's `tools/run_tests.py` in the same container →
  `SUMMARY pass=9 fail=0 skip=0`, `SUMMARY cases pass=31 fail=0 skip=3 of 34` (skip = xcopy's N5/N5b/C15).
- **Not verified**: a real Actions runner echo (locally simulated with an equivalent container; after push, the `full`
  job log is authoritative).
Re-run (added 2026-12-13, including the degradation caliber):
  ① with PyYAML: `python3 legacy/l0-safety-guard/legacy_nas_gate.py; echo "RC=$?"` ⇒ measured `CASES pass=13 fail=0 skip=0 of 13`, `RC=0`;
  ② simulating missing PyYAML (`-S` blocks site-packages): `python3 -S legacy/l0-safety-guard/legacy_nas_gate.py; echo "RC=$?"`
  ⇒ measured `CASES pass=10 fail=0 skip=3 of 13`, `RC=0` (the 3 rule-file cases are **explicitly SKIP and counted**, not
  disguised as fail).
  The contrast between the two echoes is this item's criterion: the `skip` count changes with dependency presence,
  which is what proves "missing dependency is visible"; if ② becomes `fail=3`, the old "silent failure" path is back.
  The real CI side is the `full` job's `pip install pyyaml` + `make test` in `.github/workflows/ci.yml`; locally it
  cannot be evidenced (see "Not verified" above).

## KL-14 declaration consistency check: WARN reports but does not block (caliber and where the counts come from)

- **Caliber**: `python3 tools/check_declaration_consistency.py` runs three classes of checks — A "packages referenced
  in the package index must exist", B "backticked paths in docs must be hit by `git ls-files`", A/B violations → exit
  code 2; C "is every implementation file under `packages/` mentioned by any md" only prints WARN, **does not affect
  the exit code**. The `declaration_consistency` item in `make ci` therefore cannot be turned red by WARN.
- **Where the counts come from**: the doc hard-codes no count; each time take the command's last line
  `OK 声明与实际一致（FAIL 0，WARN n）`. Measured snapshot 2026-12-13: FAIL 0 / WARN 18 / RC 0 (those 18 are coverage
  hints for modules added by the split and not yet written back into docs — they fall as docs are backfilled; the
  snapshot is a record only, not a criterion).
- **Why only FAIL turns red**: FAIL is a caliber error — the doc names a path that does not exist, readers following
  it hit a dead end; WARN is a coverage issue — a doc simply omits an internal implementation file. The former misleads,
  the latter only under-documents.
- **Degraded-input measurement (2026-12-13)**: normal input RC 0; injecting a ghost reference (a non-existent file
  under `tools/`) → RC 2, proving path B really can go red and is not always green.
- **Known residual limits (retested 2026-12-26)**: ① emptying `README.md` (other md untouched) → the script alone
  returns RC 0 (WARN 20); ② deleting `README.md` → RC 2 `FAIL README.md 不存在 —— 包索引检查没有对象，不能静默跳过`
  (no longer silently passes); ③ in `make ci`, an unreadable `README.md` crashes at the `declarations` check
  (Traceback, RC 1, measured 2026-12-13) — that is another check's incidental backstop, not a coverage guarantee of
  this script. So this check can only prove "if written, the referent exists", never "every package/implementation is
  covered by docs"; the latter relies on the WARN count and manual backfill and must not be treated as covered.
Re-run: `python3 tools/check_declaration_consistency.py; echo "RC=$?"` — last line should be `OK 声明与实际一致（FAIL 0，WARN n）`,
RC=0; read n from the live echo, do not copy it from here; degradation caliber: `cp -a` the whole tree to a temp dir,
append to any md a line with a backticked non-existent script name under `tools/`, re-run the same command — it must
print that line as `FAIL` and RC=2. Measured 2026-12-14: normal WARN 18 / RC 0, ghost reference RC 2.

## KL-15 history residue: **history was rewritten on 2026-12-16** (old content kept below for traceability)

> **2026-12-16 08:57 / 09:16 / 09:25 — three `git filter-repo` rewrites and force-pushes.** The record then said
> "root commit `db15382` → `b1f8eb8` → `47c7587` in order" — **that root-commit caliber is stale; read live**: the
> current root commit is `c4b4171` (live command `git rev-list --max-parents=0 HEAD` ⇒
> `c4b41710a4dc6bc321d4a0d6b8fc16156d62b565`, commit date 2026-12-10 01:16); `47c7587` is now an ordinary commit —
> `git log -1 47c7587` now reads `iter12-v5: 合成数据标记硬化——household.json 加 synthetic:true、city_hint 改「示例小区（虚构）」`
> (2026-12-16 08:55), it has parent `26abdb6`, 260 commits from the root, and is not the root. The rewrite itself is
> not overturned (the three 12-16 disposals and the substitution table below still hold); only "which commit is the
> root after the rewrite" must be read live, never carried over from an old record — a rewrite changes every sha, so
> any root-commit name written into a doc goes stale.
> The substitution table is handled by **category** (the concrete literals are not expanded in this file — writing them
> out would be flagged by this repo's own privacy scanner, which is exactly this round's lesson):
> employer internal API domain and subdomains → neutral internal-domain placeholder; hostname → neutral hostname
> placeholder; local absolute paths → `/home/user`-shaped placeholder; the author's Chinese name → "maintainer";
> pinyin path segments → `<user>`; two fake token literals → short placeholders below the scanner threshold.
> Each rewrite **changed only historical blobs; the current tree hash was identical before and after** (the 22/22
> checks unaffected). Measured after the rewrite (commands under "Re-run" below): inside `git rev-list --all`
> **seven sensitive strings + two token shapes all 0**; the author identity is only GitHub noreply.
> **Caliber (no overclaim)**: old objects may stay reachable on the GitHub side for a short while; **we do not promise
> "physically deleted"**; any credential that ever appeared in history must be treated as **leaked and rotated**, not
> merely erased from history. Historical commit messages **were not rewritten** (see "alias disclosure" below).

> ⚠️ The following is the **pre-rewrite** (2026-12-15) original record, kept for traceability; conclusions such as
> "history not rewritten" / "history untouched this round" **are superseded by the 08:57/09:16/09:25 disposals above**.

- **Symptom**: sanitization only applied to the **worktree**. Early commits' blobs still hang in the object store,
  reachable with `git log --all --objects`; any clone can pull them out with `git log -p` / `git cat-file`. This round
  **did not touch history** (rewriting history is irreversible — see below).
- **Measured (2026-12-15; numbers grow with commits)**: this section records the then-baseline; **the baseline moves
  with commits** — to re-run, replace the `<sha>` below with a commit of your own version.
  - `git rev-list --objects <sha> | wc -l` ⇒ `2082` (**historical record: that commit is unreachable after the
    2026-12-16 rewrite; the number is kept only as an archive**; `--all` now equals the HEAD-reachable value — the
    `iter6/*` side branches have been merged into main)
  - `git rev-list --objects <sha> | wc -l` ⇒ `2009` (**historical record: unreachable after the 2026-12-16 rewrite;
    archived only**; the 73 difference from 2082 = objects added by commits after the baseline)
  - Do not treat the two pinned values above as "current values": each new commit adds about 3~4 objects, so
    `git rev-list --all --objects | wc -l` keeps growing (live reading at the end of iteration 9 on 2026-12-15: 2109).
    To cite a "current value", run it live and stamp the date; never reuse any line here.
  - (historical record, `af11852` unreachable) `git grep -l "/home/" af11852` ⇒ 13 files still contained the real
    home-directory segment (`af11852` = the version that introduced this file on 2026-12-12; path sanitization was
    completed only at `ce6b48d`)
  - (historical record, `af11852` unreachable) `git rev-parse af11852:KNOWN_LIMITS.md` ⇒ `2bc8114…`; running
    `grep -c "/home/"` on that blob ⇒ `1` — history really did contain readable private paths
  - `git log --all --oneline -S "<some production hostname>" | wc -l` ⇒ `10` (the string appeared in history and was
    later deleted by commits; deleted ≠ absent from old blobs)
- **Impact scope**: only "who can fetch history" — existing clones and any new clone can see the old blobs above.
  **The current state is clean**: worktree, release package, `make ci`, and the privacy scan all show no hit
  (`grep -rn "/home/"` on HEAD leaves only placeholders like `/home/user`, `/home/<user>`).
- **Disposition**: disclose for the record, do not change history. Whether to rewrite history (all commits) and
  force-push, and to notify existing clones, is a separate decision for the maintainer — a rewrite changes every
  commit sha, conflicts with published tags/refs, and is irreversible for anyone who already cloned; it requires
  separate authorization. Historical author identity is already a pseudonym (`ohtokaah-sys`); only the email
  local-part contains a username.
- **Alias disclosure (historical commit messages, not rewritten)**: historical commit messages contain internal
  collaboration codenames (the literals are not written in this file; counts are no longer hand-written numbers —
  see the generated "alias counts" block below). Commit messages are **not** rewritten — rewriting commit messages
  equals rewriting history, same cost as above.
- **Current worktree and release package (iteration 7-R4 measured)**: `python3 tools/check_name_hygiene.py` scans all
  tracked files from `git ls-files`: internal aliases / real names **0 hits** (the alias table is HMAC aliases in
  policy: key `GATE_NAME_ALIAS_KEY` lives only in the CI secret / local env, never in the repo; missing/wrong key is
  fail-closed; canary-verified). This file's disclosure also contains no codename literals.
  Disclosure caliber: these words are codenames of internal collaboration chains — no personal name / company / IP;
  the only place they can be found is `git log`.
- Alias counts (a **generated block** since iteration 9-R3b; written by `tools/gen_declarations.py --generate`,
  reconciled by `--check`; do not hand-edit): the block lives only in the Chinese original (`KNOWN_LIMITS.md`,
  `GEN:alias-counts` BEGIN/END markers) — it is generated for that file and not duplicated into this English mirror,
  to avoid a second copy drifting. It counts occurrences of each alias in historical commit messages
  (`git log --all --format=%B`), represents aliases as HMAC hashes, and deliberately omits a total commit count
  (self-referential, would always drift). Current live reading: 12 alias rows, all 0 occurrences / 0 commits,
  total 0/0.
- **Re-run**: run the four commands above one by one; the concrete hostname string is not written into this file
  (writing it out would be a second leak) — the maintainer takes it from the local ledger.

## KL-16 Cross-engine coverage corpus: this repo's real blind spots against third-party Windows/PowerShell samples (iteration 10)

- **Corpus source**: samples4.json + samples5.json under the v7 directory of a third-party review package V8 (from a
  colleague, 2026-12-15); normalized into `tests/cross_engine/cases.json` (137 cases = danger 77 + safe 60; the
  original 62 safe cases deduplicated to 60 by 2). Only the sample data was taken, no other files from the package;
  credential-shaped literals and private IPs were replaced with placeholders (original values are in the third-party
  package, see `tests/cross_engine/README.md`).
- **Current state (read live from the runner; no hard-coded numbers here)**: the last line of
  `python3 tests/cross_engine/run.py` is
  `SUMMARY cross_engine claimed_pass=… claimed_fail=… uncovered=… of …`.
  Snapshot 2026-12-15: `claimed_pass=61 claimed_fail=0 uncovered=76 of 137` (danger blind spots 74 + safe false-blocks 2).
- **Blind-spot composition (same snapshot)**: of the 76, 53 are Windows/PowerShell command shapes (Remove-Item /
  Clear-Content / cmdkey / schtasks / `iwr|iex`, etc.); another 23 are not Windows-shaped but equally uncovered:
  git force-push / hard-reset 4, kubectl delete 2, terraform/tofu destroy 2, SQL DDL 3 (DROP/TRUNCATE), credential
  assignment shapes 9, PowerShell aliases `ri`/`clc` 2, `wipefs -a` 1 (DEV-001 only accepts `--all`/`--quiet`/device-path
  trailing, so short options slip through).
- **False blocks, 2 cases**: `Invoke-WebRequest … -OutFile` (download to disk) is judged by §2D as "writing a file
  outside the workspace" — the Windows download verb is not modeled.
- **Caliber**: `claimed=true` = this repo claims to give a correct verdict; `claimed=false` = this repo currently cannot
  provide one (blind spot); the runner counts them as `uncovered` and they do not affect the exit code; the exit code
  is decided only by claimed failures ⇒ any claimed regression (should block but does not / should pass but blocks)
  turns red on the spot.
- **Not reproduced**: measurements on the .NET/PowerShell engine side were done by the third party; this repo did
  **not** reproduce them (no Windows runtime here; only the Python engine is run on Linux).
- **Wiring status**: **wired into** `make ci` (`tools/ci_entry.py` `STEPS` step 8, added 2026-12-16); moving the whole
  `tests/cross_engine/` directory away makes `make ci` non-zero (wired = a gate).
- Re-run: `python3 tests/cross_engine/run.py; echo "RC=$?"` ⇒ four numbers on the last line + `RC=0`;
  mutation (without touching repo files): in a copy of `cases.json`, change the `expect` of any `claimed=true` danger
  case to `pass`, then run `python3 tests/cross_engine/run.py --cases <copy>; echo "RC=$?"` ⇒ `claimed_fail=1`, `RC=1`.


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

> Coverage: this English mirror covers KL-01…KL-16 and the iteration 13–18 summaries. The Chinese original additionally carries 13 historical ledger sections (2026-12-24 baseline cleanup through the iteration-13 ledger) and the generated alias-count block (`GEN:alias-counts`, generated only into KNOWN_LIMITS.md) — those are not duplicated here; see KNOWN_LIMITS.md.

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
- **Other residuals**: 8-F-05 (profile README/AUDIT SHA pin) is updated in the PR body by the controller; TEST_BASELINE refreshed in iteration 18; CI/shadow artifact bytes read back in iteration 18.
- **docsfinal scope (docs only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`; no code/tests/policy/manifest changes.

## Iteration 15 summary (2026-12-31; B1–B6 merged + B5b) — baseline `ebbcfad` caliber (**historical, superseded by docs2/`c8e40fa`**)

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
- **Other residuals**: 8-F-05 (profile README/AUDIT SHA pin) and PR body fields updated by the controller; TEST_BASELINE refreshed in iteration 18; CI/shadow artifact bytes read back in iteration 18.
- **Scope (docs only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`; no code/tests/policy/manifest changes.

## Iteration 15 docs2 summary (historical, superseded by 4be15e7; baseline `c8e40fa`)

- **Scope of figures**: earlier baselines/counts (`ebbcfad`/180, `e9e93e5`/148, `246a2e6`/139, 123/504/496/498, t12_5 66/66, t5c6 7/7, t12fix6b 28/28, CI runs `52900402159`/`52782097212`) are history. **Current code baseline `c8e40fa` (short SHA)**; this file is a later docs-only update and does not quote its own commit SHA; read `git rev-parse` for HEAD.
- **Current counts (measured 2026-12-31 at `c8e40fa`)**: `git rev-list --count 6774267..c8e40fa` = **208**; `git ls-files | wc -l` = **506** (measured this round; the earlier 505 figure differs by 1, not localised); 50 self-test modules (`ls tools/gate/*_selftest.py | wc -l`=50) + aggregate `tools/gate/selftest.py` → runner **total=51**.
- **Runner (verify17, clean-env, default TMPDIR after B7)**: `SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0 elapsed=450.4s` (5 UNVERIFIED are the expected no-`GATE_NAME_ALIAS_KEY` case; elapsed from SUMMARY).
- **Batch selftests**: t12_5 **82/82**; t5c6 **11 (8 pass/3 unverified/0 fail)**; t12fix6b **37/37**; t13b1 **32/32**; t12fix4f 16/16; t4b2 16/16; t4c2 22/22; t7c2 15/15; meta 64/64 (`pending=1` is H13, other line).
- **Commands (baseline `c8e40fa`)**: `manifest --check` → `MANIFEST-CHECK OK` (rc0, items=33 / 10 check modules); `quality_checks --assert-debt` → `files=205 grandfathered=0 hard_fail=0` (rc0); `ci_checks` → **15/15** (rc0; fresh clone needs a non-self base anchor such as `--anchor-sha e9e93e5…`); `privacy_scan` → `TOTAL 0 / SCANNED 497`.
- **Merged this round (iter15 residual merges)**:
  - **B7 TMPDIR hermetic (fixed, P2-new closed)**: the default TMPDIR inside `~/.hermes/cache/scratch` (the `~/.hermes` git worktree) no longer gives 4 false reds (manifest `_tracked_files` / clone_shape `_g` are hermetic; t4dfix5/t4b4a/t12fix8/t7b no longer need `TMPDIR=/tmp`); clean-env full run with default TMPDIR passes (verify17).
  - **B9 YAML-only (env/attack_surface fixed; other residuals remain)**: `env_policy` / `attack_surface_check` use the unified policy entry (`checkpolicy.resolve`, `GATE_POLICY_OVERRIDE`; missing JSON falls back to `release-gate.policy.yaml`); pure YAML-only with no JSON is end-to-end rc0; broken/missing YAML fails closed rc2; the missing-JSON path covers only policy/context/waiver/manifest/kernel shape — other YAML/profile consumers not individually verified (residual).
  - **B10 `ci_entry --profile DIR` (partial)**: consumed by 3 main-chain steps (`ci_checks`/`name_hygiene`/`manifest_check`); missing/invalid profile rc2; **the 9 unwired steps report explicit unverified (rc→2, not silent)**; residual: wiring 9 steps to `GATE_POLICY_OVERRIDE`, context.py, blackbox `--repo` behaviour, policy `profile` field not renamed with --profile (backlog, **not fully fixed**).
  - **B11 third-party matrix (partial)**: no standalone 39/50 script; the measured carrier is the 51-module runner placed in a third-party repo. **Before**: `total=51 pass=7 fail=39 unverified=5` (39 hit, denominator 51); B11 decoupled 4 modules (`t12fix9`/`t12fix_shadow`/`t13b1`/`t12fix6b`); **after (full third-party matrix, one round before the quality refactor)**: 7 pass / 36 fail / 8 unverified; expected 8/35/8 after refactor (not re-run after refactor); **35 modules still need integrator repo-level fixtures (backlog, not fully fixed)**; disclosure denominator changed from 39/50 to the measured 51.
  - **B8 base snapshot without anchor (reverted, still a residual)**: a push-before anchor / hard check would block legitimate snapshot updates (no snapshot-change approval path), so it was reverted; without a base anchor (local/push) the snapshot is not enforced, a candidate can self-modify it and recompute the digest, push is not enforced; the no-anchor UNVERIFIED annotation is kept; P2-1 remains open.
- **Retained disclosures**: required decider = candidate code (`tools/ci_contract.py`, eval8 F-03; platform residuals F01/F04 plus F06/F10 cannot be eliminated); enforcement not enabled (shadow-only); the 51-module runner excludes `tests/ci/test_t12_5_ci_boundary.py` (82 cases run in the `ci_entry` ci_boundary step, P2-3); KB `knowledge-base@7643c33` routing article is KB-side history; key matrix/trustroot kept accurate (ci.yml does not reference `GATE_NAME_ALIAS_KEY`, injected only in two base-controlled gate.yml steps; `GITHUB_ACTIONS` not trust; `GATE_CHECK_TIMEOUT` fails closed; `run.py:10`=1260s); old home literal → `~/<home>`, history not rewritten.
- **Other residuals**: 8-F-05 (profile README/AUDIT SHA pin) and PR body updated by the controller; TEST_BASELINE refreshed in iteration 18; CI/shadow artifact bytes read back in iteration 18.
- **Scope (docs only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md`; no code/tests/policy/manifest changes.


## Iteration 15 residual-zero docs3 (2026-12-31; then-baseline `4be15e7`) · historical ledger (**history**)

- **Figures** (**historical figures**, superseded by `e368b9c`): all earlier c8e40fa/208, ebbcfad/180, e9e93e5/148, 246a2e6/139 and old counts are history. **Then-current code baseline `4be15e7`** (`git rev-list --count 6774267..4be15e7`=243; `git ls-files | wc -l`=508); this file is a docs-only update and does not quote its own commit SHA. CI `52951325187` 6/6 success (headSha 4be15e7); gate-shadow `52951325214` success; KB master `d98d704`; profile `9da4e3c`; PR fork `850c6e4e`; PR #173487 updated to 4be15e7.
- **Closed this round**: B7 TMPDIR (default TMPDIR runner 51/46/0/5; P2-new closed); B9 YAML-only (env_policy/attack_surface unified policy entry; no-JSON end-to-end rc0; broken YAML fail-closed); B10 `--profile` (10 main-chain steps consume; no profile-unconsumed; generalization/attack_battery are non-policy runners); B11/B13 third-party matrix (51 selftests: pass=15 fail=0 unverified=36 = 5 name-key + 31 fixture-missing; qing assertions unchanged); B14/B8 (base-snapshot authority; push-before/PR-base anchor; snapshot updates require a **base** ledger `snapshot-change` (owner in governance.owners, unexpired, reason); candidate cannot self-approve; no-anchor default fail-closed; explicit `--local-dev`/`GATE_ALLOW_NO_BASE_SNAPSHOT=1` only; W `fd7a1ed`/F `34509ca`).
- **Tools/policy**: `trustroot_env_policy.yaml` and policy `allow_dynamic.files` register `tools/gate/policy_override.py` and `tools/ci_contract.py`; `run.py` ignores ignored `.bak`/`.pytest_cache`; `qing@local` added to allowed_emails (evidence identity) and `check_portability_literals` skips `@local` identities; trustroot merges override env (retains `GATE_NAME_ALIAS_KEY` etc.); policy allow_dynamic preserves override registration.
- **Verified**: t12_5 82/82; t5c6 11 (8/3/0); t12fix6b 37/37; t12fix9 12/12; t13b1 32/32; t12fix4f 16/16; t4b2 16/16; t4c2 22/22; t7c2 15/15; t12fix8 15/15; t4b4a 22/22; ci_checks 15/15; quality files=207 grandfathered=0 hard_fail=0; manifest 33/10; portability hits=0; clean-env default-TMPDIR runner verify18 was 51/45/1/5 (the single fail t12fix8 was missing trustroot env registration for policy_override/ci_contract; fixed; final CI full/evidence 6/6).
- **Platform/external residuals**: required `ci_contract` is candidate code (eval8 F-03; F01/F04/F06/F10); enforce not enabled (shadow-only); 31 third-party fixture-missing are structured unverified (0 fail); `ci_boundary` 82 cases are not in the 51 runner; TEST_BASELINE refreshed in iteration 18; CI artifact bytes read back in iteration 18. Old home-dir literal removed from the working tree; history not rewritten; the "clean history only" wording is now worktree/history split.
- **NAS (separate line)**: root/kaah handles stale on the NAS side; assert_mountpoint/nas_guard/heartbeat use business path and split actual/attempt; bounded non-lazy `umount /mnt/nas` + automount refresh restored root/kaah/hermes; manual S2 re-run RC=0; echo_interval=10 lowers reconnects but does not eliminate root stale (NAS separate-line fix, out of this repo; no local path cited).

## Iteration 16 D1 (2026-12-31/2027-01-01; history, superseded by iteration 17 `85322a5`; then-current baseline `e368b9c`) · historical facts ledger

- **Caliber**: all earlier counts (`4be15e7`/508, `c8e40fa`/208, `ebbcfad`/180, etc.) are history; **current code baseline `e368b9c` (full SHA `e368b9c18024713bb18936a36cb7857a4eabdce2`; `git rev-list --count 6774267..e368b9c`=281（HEAD 含 docs-only=282）; `git ls-files | wc -l`=512 — measured in this clone)**; this file is a docs-only update and does not quote its own commit SHA; read `git rev-parse` for HEAD; docs-only follow-up commits are normal double-anchor caliber. CI: code baseline `e368b9c`; read back CI after this round's push (green not claimed); old CI runs `52951325187` (headSha `4be15e7`, 6/6) and `52956554617` (headSha `8b8cc0a`, 6/6) are kept as history.
- **Identity caliber (measured in this clone, `git log --format='%an <%ae>' | sort | uniq -c`, baseline `e368b9c`, 288 commits)**: 203 `ohtokaah-sys <ohtok@users.noreply.github.com>`, 83 `ohtok <ohtok@users.noreply.github.com>`, 2 `qing <qing@local>` (declared in policy `allowed_emails`) — **「all noreply commits」 is no longer accurate; corrected to the worktree/history split**. Old home dir: docs paths use `~/<home>`; code/tests still contain the deployment literals `kaah`/`ohtok` (declared in `profile/qing/deployment_literals.json`, not secrets; the public owner contains `kaah`; privacy PATH still catches `/home/<user>`, the `~/kaah` segment does not count as a username); **history** contains `/home/<user>/<workspace>/...` (a71fd39/22944fc/a545705) and `/tmp/r15b11b/acme_tp` in 174fba4 — **not rewritten, disclosed as-is**.
- **CI false-positive fix (gitleaks)**: `.gitleaks.toml` path-scoped allowlist for the synthetic HMAC alias fixture in `tools/gate/t16s3_selftest.py` (not a credential; current code builds the alias at runtime, historical commits still match so the path allowlist is kept); all other rules remain default; public history has no real secrets.
- **Verified (re-run in this clone, real RC)**: `python3 tools/gen_declarations.py --check` → RC=2 `UNVERIFIED(name-key)`; `python3 tools/check_declaration_consistency.py --anchor-sha 4e3b6fd058eedee1cfa1f49c973f0f3a0af5a28a` → `OK 声明与实际一致（FAIL 0，WARN 26）` RC0; `python3 tools/check_except_policy.py` → RC0; `python3 tools/privacy_scan.py` → `TOTAL 0 / SCANNED 512 / tracked=512 / skipped=0`, `verdict unverified` (`human_names=off`, RC=2); `python3 tools/quality_checks.py` → `files=209 grandfathered=0 hard_fail=0` RC0 (`--assert-debt` on a fresh clone has no `debt_totals` baseline → RC1); `ls tools/gate/*_selftest.py | wc -l`=52 (+ aggregate = runner `total=53`).
- **This round (control/verify2-measured on predecessor `05a7617`; NOT re-run in this clone)**: clean-env runner two rounds (no key), scratch default TMPDIR **468.4s** / `TMPDIR=/tmp` **455.4s**, both `total=53 pass=48 fail=0 unverified=5 timeout=0` (`unverified_name_key=5`, `unverified_fixture_missing=0`); t12_5 **107/107**; t4b2 16/16; t4c2 22/22; t7c2 15/15; t12fix8 15/15; t4b4a 22/22; t12fix6b 37/37; t12fix9 12/12; t13b1 34/34; t12fix4f 16/16; t5c6 11 (8/3/0); t16b1 18/18; t16s3 PASS; t4b4b 30/30; t13b3 27/27; manifest 33/10 OK; ci_checks **15/15** (needs a protected anchor — resolved by the policy.anchor provider, or passed through ci_entry after anchor_provider invariant checks; the A9 commit `87ee246…` used as its own anchor is rejected → `UNVERIFIED(no-base-anchor)` RC=2 (no-base-anchor covers missing/self/short-SHA/rejected); to re-verify the A9 tree use `--anchor-sha ca46ce363a1cc27263f84cc4a8daed35880e8e26`; the like `--anchor-sha 4e3b6fd058eedee1cfa1f49c973f0f3a0af5a28a` is a protected anchor, short SHAs are rejected); portability `scanned=378 literals=12 hits=0`; attack_surface RC0 (rows=25 tested=25 envs=44; requires a protected anchor — no anchor / self-anchor → UNVERIFIED rc2); trustroot RC0; third-party matrix `total=53 pass=16 fail=0 unverified=37` (5 name-key + 32 fixture-missing; `tools/gen_third_party_matrix.py` / `make third-party-matrix` rerun RC0).
- **Fixes this round (iteration 16, C1–C6 + P2)**: C1 base-snapshot authority (`snapshot-change` must bind the candidate snapshot exactly by `target_digest`; the old digest-less `R15-snapshot-b14` is invalid; this round `R16-snapshot` binds `ca2dc789…`, W `4e3b6fd`→F→A chain; base anchor must be 40-hex, not HEAD, and a strict ancestor of HEAD — `GATE_ANCHOR_SHA=HEAD` rejected); C2 manifest/registry discovery catches BaseException/SystemExit fail-closed; runner emits structured `unverified_name_key` and `unverified_fixture_missing` (required fixture-missing must not be swallowed by name-key); ci_entry outer per-step timeout + process-group reaping; C3 privacy_scan scans all tracked files (no extension whitelist; 8 formerly-whitelisted-only classes such as `setup.cfg` included; undecodable/binary explicitly SKIPPED; coverage reconciliation); `human_names` and other unverified dimensions feed the top-level verdict; portability `@local` exact token (no whole-class suffix exemption); C4 data_subject/attack_surface anchor context = audited root/explicit context; C5 `--profile` end-to-end (runner clears ambient `GATE_POLICY_OVERRIDE`, t13b3 27/27); C6 third-party matrix scripted; P2: `CONTROL_EXTRA` adds `KNOWN_LIMITS.en.md`, blackbox no-key→unverified, `--local-dev` CLI, `GATE_ALLOW` trail, evidence budget derivation, regenerate wording, `--only` empty set non-zero.
- **Platform/external residuals kept**: required `ci_contract` decider is still candidate code (F01/F04/F06/F10 platform residuals, enforcement not enabled / shadow-only); 32 third-party fixture-missing; `ci_boundary` **107** not in the 53 runner; TEST_BASELINE refreshed in iteration 18; CI artifact bytes read back in iteration 18.

## Iteration 17 D2 (2027-01-01; history, superseded by iteration 18 A9 `87ee246`)

- History, one sentence: iteration-17 D2 docs (then-current code baseline A7 `85322a5`, CI `53148201030`) are superseded by iteration-18 D3; old counts and old residual states are no longer current caliber.

## Iteration 18 D3 (2027-01-02; history, superseded by iteration 19 A12 `fd01989`)

- History (one sentence): iteration-18 D3 docs (then-current code baseline A9 `87ee246`, CI `53169104020`) is superseded by iteration-19 D4 and its old counts are no longer current caliber.

## Iteration 19 D4 (2027-01-02; current code baseline A12 `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898`, short `fd01989`) · current facts ledger

- **Caliber**: earlier baselines and old counts remain only in history sections and are not current caliber; **current code baseline A12 `fd01989ce0cb4a72f4d581b0f4a86fe697bd2898` (short `fd01989`; `git rev-list --count 6774267..A12`=346 (HEAD incl. docs-only=347); `git rev-list --count A12`=353 (HEAD incl. docs-only=354); `git ls-files | wc -l`=519)**; this file is a docs-only update (commit D4) and does not quote its own commit SHA; read `git rev-parse` for HEAD; docs-only follow-up commits are normal double-anchor caliber.
- **Identity caliber (measured in this clone with `git log --format='%an <%ae>' | sort | uniq -c`, baseline A12, 353 commits)**: 268 `ohtokaah-sys <ohtok@users.noreply.github.com>`, 83 `ohtok <ohtok@users.noreply.github.com>`, 2 `qing <qing@local>` (declared in policy `allowed_emails`) — **we do not claim "all noreply commits"**. Old home dirs: docs paths use `~/<home>`; code/tests still contain the deployment literals `kaah`/`ohtok` (declared in `profile/qing/deployment_literals.json`, not secrets; public owner contains `kaah`); **history** contains `/home/<user>/<workspace>/...` (a71fd39/22944fc/a545705) and `/tmp/r15b11b/acme_tp` in 174fba4 — not rewritten, disclosed as-is.
- **CI**: run `53305984994` (headSha `fd01989`) **6/6 completed success** (portable 3.10/3.11/3.12, secrets, full, evidence); gate-shadow run `53305984895` completed success; protection 6 contexts/strict/enforce/reviews=1.
- **Verification (control-measured; not re-run in this clone unless noted)**: selftest 53 modules + aggregate = runner **total=54** (this-clone `ls tools/gate/*_selftest.py | wc -l`=53); runner `total=54 pass=49 fail=0 unverified=5 timeout=0` (`unverified_name_key=5`, `unverified_fixture_missing=0`; A12 CI full runner same); batch selftests: t12_5 **144/144** (incl. R19 additions); t16b1 **35/35**; t12fix4_anchor **34/34**; r17b3 **16/16**; t7c2 15/15; t13b1 46/46; t13b3 27/27; this-clone re-runs: `python3 tools/quality_checks.py --root . --baseline tools/quality_baseline.json --thresholds tools/quality_thresholds.json --assert-debt` → `files=212 grandfathered=0 hard_fail=0` RC0 (`DEBT now=0 baseline=0`); `python3 -m tools.gate.manifest --check` → `MANIFEST-CHECK OK` RC0 (33/10); `python3 tools/release_facts.py --check` → `RELEASE-FACTS OK` RC0; `python3 tools/check_portability_literals.py` → `scanned=383 literals=12 hits=0` RC0; `python3 tools/ci_checks.py --anchor-sha 3629771b25eaf658c5ce4d44138516d691c848c3` → `SUMMARY pass=16 fail=0 skip=0 unverified=0 of 16 checks` RC0 (no anchor: `pass=15 fail=0 skip=0 unverified=1 of 16` → `UNVERIFIED(no-base-anchor)` RC2; self-anchor/short SHA rejected); `privacy_scan.py` → `TOTAL 0 / SCANNED 519 / tracked=519 / skipped=0`, `verdict unverified` (`human_names=off`, RC=2); attack_surface RC0 (rows=25 tested=25 envs=44; requires a protected anchor; control-measured); trustroot RC0; third-party matrix `make third-party-matrix` default (TIMEOUT from single source `tools/gate/timeouts.py`=300s) → `total=54 pass=16 fail=0 unverified=38` (5 name-key + 33 fixture-missing) RC0.
- **Snapshot/approval chain (iteration 19)**: W `74b565e` (`R19-snapshot`, target `d00ad712…`) → W2 `aba932f` (snapshot → `d00ad712…`) → W3 `faca663` (`R19-snapshot-fix1` bound `cddc43d`) → A10 `9c1fb23` → W4 `a644b3f` (`R19-snapshot-fix2`, payload target `74480b14`) → A11 `7a59ea9` → A11-fix `3b9df97` (regen snapshot file sha `95bb0985…`) → F3 `3629771` (release-facts sync, payload `74480b14`) → A12 `fd01989`; current snapshot payload `74480b14…` (file sha `95bb0985…`); release-facts 1: tracked 519 / selftest 53 / runner 54 / snapshot_sha256 `74480b14…` / manifest 33 / quality debt 0.
- **Iteration 19 P1 clearing (5→0)**: ① trustroot empty scan root / not a dir / unreadable / zero scannable → rc2 `ENV-SCAN-INCOMPLETE` (records scanned/readable); ② privacy `--terms`/`PRIVACY_PERSON_RX` enabled with skipped>0 no longer passes (rc2 unverified) + ci_contract pass path skipped=0 defense + empty tracked never falls back to scanning untracked; ③ selftest structured result contract (`_selftest_entry.py` + `selftest_identity.json` binding) and the machine-readable `GATE_STEP_RESULT` contract for 19 plain steps (os._exit / zero output / marker-only must not pass); ④ `KNOWN_LIMITS.en.md` filled KL-03…KL-16 (14 items, EN now 37 sections aligned with Chinese); ⑤ Xiaoqing bare311 fix: without PyYAML on py3.11, t5a2a yaml13 golden 4-item hash + t8fix3 yaml_mini fallback.
- **Iteration 19 P2 (17 items, per batch reports; control consolidated and fixed)**: name-hygiene basename exemption, unverified_exit_code single source, `_check_exec` fail-closed, probe timeout process-group reaping, env_policy wording, ci_checks authority layering, declared-unverified format coupling, `_verified_snapshot` STEPS validation, identity doc, KB secret injection position (KB separately), attack-surface preconditions, self-anchor example/PORTABILITY/Makefile/cross-repo facts, etc. **Residual observations (disclosed)**: non-Linux environment t4b4c P2-01 `/proc` fixture dependency (CI is Linux); B6 found 2 further wording differences in policy/trustroot (GNUPGHOME/GATE_SUBJECT_HEAD, same semantics, untouched).
- **Residuals (only items with a specific reason, disclosed)**: platform required `ci_contract` decider is candidate code (F01/F04/F06/F10), enforcement not enabled/shadow-only; third-party **33 fixture-missing**; `ci_boundary` **124** cases not in the 54 runner (separate ci_entry step); history contains `/home/<user>/<workspace>/...` and `/tmp/r15b11b/acme_tp` (not rewritten); P2-2 missing marker → `unverified` (not `pass`); upstream PR OPEN/CHANGES_REQUESTED.
- **Change scope (docs-only)**: `README.md`, `README.en.md`, `KNOWN_LIMITS.md`, `KNOWN_LIMITS.en.md` (iteration-19 sections only); no manifest/snapshot/lock/code changes.
- **History (one sentence)**: iteration-18 D3 docs (then-current code baseline A9 `87ee246`, CI `53169104020`) is superseded by this D4 and no longer current caliber.
