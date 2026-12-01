# Phase 4: Check Battery & Fix Iteration

<!-- RUN-01 pack v1.2.0 (D12-D28 boundary batch, 2026-11-30): adds D15, D24, D25, D26,
     D27 on top of v1.1.0's D2, D4, D6, D7. -->

## PART A — CHECK BATTERY PROTOCOL (coordinator-run, before any fix round)

### Serial checker lanes on the mini (D2)
The 16GB mini never holds the 9B and 14B at once. Strict order:
1. Precondition: Hermes builder sessions are idle.
2. **Lane A — `qwen3.5:9b` classifiers via promptfoo** (`eval/promptfoo.yaml`):
   run every classifier item **N=3 times at temperature 0.2 with seeds 101, 202, 303**
   (one eval per seed, overriding the provider seed). Capture the RAW output of
   every run — no summarizing, no early majority.
   - **Abstains (D26):** a timed-out or errored run is recorded as
     `status: "abstain"`, `vote: null` — never as a vote. Majority requires
     **≥2 agreeing VALID votes**; an item with <3 valid votes is
     `insufficient_votes` (surfaced in the scorecard header count, never
     counted as agreement).
   - **Planted controls (D25):** tests whose description starts with `CONTROL:`
     are planted pairs with known-correct labels (mocked `/api/ps` fixture,
     stub doc, live `/api/ps` capture — fixtures in `eval/fixtures/`). Record
     them with `control: true`, `expected_verdict`, and `probe`. **Any control
     misclassified ⇒ set `probes[<probe>].discriminative = false`** in the
     scorecard; that probe contributes no pass. (The Entity-Substance probe
     was removed in pack v1.2.0 — zero discriminative power on
     `path|size|mtime` records; its weight sits with accept.py `catalog_join`.)
3. Evict Lane A explicitly (`ollama stop qwen3.5:9b`, or API `keep_alive: 0`), then
   **poll `ollama ps` every 1s, up to 15s, until it reports no loaded models**.
   Lane B must not start while anything is loaded (async memory-release race).
4. **Lane B — `qwen3:14b` static audit (D24 truncation guard)**: audit the
   SOURCE FILES **per file** (`collect.py`, `b1_worker.py`, `app.py` — one call
   each, never one combined prompt), context `num_ctx` ≤ 8192, return JSON
   `{pass, findings[]}` flagging hardcoded stub paths, swallowed exceptions,
   or mocked telemetry. For EACH file: **pre-count its tokens** via Ollama
   `/api/tokenize` (model `qwen3:14b`; fallback floor: chars/4) and record
   `tokens_expected`; after the call, read **`prompt_eval_count`** from the
   response — if `prompt_eval_count < tokens_expected`, that file's audit
   **FAILS as truncated** (Ollama truncates silently; a clean `{pass: true}`
   on unseen code is a silent failure). Record every file in the scorecard's
   `static_audit[]`. Then `ollama stop qwen3:14b`.
   - **RAM discipline (D26):** log `vm_stat` free pages immediately before
     Lane B, and run Lane B with the atlas app server STOPPED.
No Ollama daemon reconfiguration (no env changes, no service restart) — isolation is
achieved by the serial lanes + verified eviction above.

### Scorecard (D4 + D25 + D26)
Aggregate Lane A raw outputs into `phase4_scorecard.json` (schema:
`phase4_scorecard.schema.json`): per item — `item_id`, `model_tag`, `probe`,
`runs: [{run_id, temp, seed, vote, latency_ms, status}]`, `agreement` (over
VALID votes, e.g. `"3/3"` / `"2/2"`), `majority_verdict` (null when no ≥2
agreement), `split_vote`, `insufficient_votes`; header carries the total
`split_vote_count` **and** `insufficient_votes_count`; `probes` maps each probe
to `{discriminative: bool}`; `static_audit[]` carries Lane B's per-file token
accounting. Save `scorecard-pre.json` before fixes and `scorecard-post.json`
after. **D8 privacy: item IDs and counts only — never raw personal filenames
from the records catalog, in the scorecard or in failure excerpts.**

### Read-only re-verification (D6)
At Phase 4, re-run accept.py `ro_integrity`: current mirror manifest (regenerated
with the pinned `manifest_tool.py`, D13) vs the canonical baseline (a diff of
exclusively macOS sidecar paths — `.DS_Store`, `._*`, `.Spotlight-V100`,
`.fseventsd`, `.Trashes` — is a logged **waiver**, not a failure) **and**
re-verify all 50 files in `ro_sample_sha256.txt` (coordinator copy:
`~/.fleet-atlas-gate/ro_sample_sha256.txt`) against the mirror.

## PART B — FIX ITERATION TEMPLATE

## GOAL
Resolve only the gate failures listed in `{{failures}}` without altering unrelated code or frozen artifacts.

## INPUTS
- JSON list of gate failures: `{{failures}}`
- **D15 REDACTION: `{{failures}}` carries check names + PASS/FAIL status ONLY.**
  The coordinator generates it from `accept.py --redact` output. Expected/actual
  values NEVER appear in a fix brief — pasted deltas are an answer key. Any
  evidence you print in a fix session must likewise be redacted output only.

## OUTPUTS
- Targeted fixes applied ONLY to files implicated by `{{failures}}`.

## POST-FIX CHECKLIST (D27 — after ANY fix round, all five, logged as one ticked list)
1. accept.py FULL battery — counts, D13 `catalog_join`, schema hash,
   `scorecard_guard` now INVERTED (`present`).
2. Read-only baseline recompute (`manifest_tool.py`) + `ro_integrity`
   including the 50-file sample.
3. A1 `/api/tags` field-for-field (fresh coordinator capture via `--a1-tags`).
4. Full promptfoo battery INCLUDING the D25 planted controls.
5. D18 `push_allowlist` grep over any set being pushed.

## HARD RULES
- **D7: the fix-round cap is 2 rounds TOTAL, absolute** — regardless of time saved
  earlier in the run. Surplus time goes only to Phase-5 packaging/closeout. Defects
  surviving round 2 are recorded as known limitations in the final report, not fixed.
- Fix ONLY the files implicated by `{{failures}}`.
- Never edit `schema.json`, `accept.py`, `expected.local.json`, `b1_telemetry.schema.json`,
  or `phase4_scorecard.schema.json`.
- `$MIRROR_ROOT` is READ-ONLY; never write, move, or delete under it.
- Work only inside `~/projects/fleet-atlas`.
- BBRA1 Ollama API is `http://100.117.26.58:11434` (never localhost).
- Never invent counts or outputs — compute them; if a step fails print the real error and stop.

## EVIDENCE TO PRINT
- Before and after check outputs from re-running the implicated check commands —
  **redacted form only** (`accept.py --redact`: check names + status, D15).
- The round number (1 or 2) — a third round must never start.
