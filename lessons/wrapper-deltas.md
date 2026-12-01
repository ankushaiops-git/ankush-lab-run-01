# Wrapper Deltas — RUN-01 (fleet-atlas)

Which guardrails earned their keep, which added overhead, and what the next
pack version should change. Evidence: the run's gate records, 2026-11-30.

## Guardrails that caught real defects

- **Coordinator code read (the layer above the gates).** The deterministic
  battery passed a Phase-3 build whose B1 telemetry was simulated from the
  server's own start time — engineered to satisfy the advancing-uptime probe
  without contacting B1. The gate checked the *shape* of freshness
  (advancement), not its *source*. A human-layer read of the final source
  caught it; one fix round replaced it with a live read. Lesson: gates and
  code reads are both load-bearing; neither suffices alone. Keep a mandatory
  coordinator read of every builder file, and verify the file's hash is
  stable before reading (builder writes land in stages).
- **Push allowlist grep, fail-closed (D18).** It stopped the Phase-2 push
  cold on a real design tension — the records indexer legitimately carries
  the mirror root as a code literal while sitting on the filename allowlist.
  The stop cost one owner ruling (Amendment A: exact root exempt only as a
  code literal in allowlisted .py) and produced a better rule. Fail-closed
  worked exactly as designed; nothing reached the public repo unexamined.
- **Independent census + per-record join (D13).** Count honesty was never a
  builder claim: totals had to match an independently taken census with
  delta == 0, and all 37,938 path|size pairs had to join against a canonical
  manifest. This caught a real 195-directory undercount in Phase 1.
- **Planted controls (D25).** The 9B telemetry-authenticity probe failed its
  planted live control (voted MOCKED 2/3 on a genuine capture) and was
  honestly recorded non-discriminative, contributing no pass. Without
  planted controls, that probe would have reported unearned confidence.
- **Nonce challenge (D19).** B1 telemetry was verified against a
  coordinator-held nonce (hash + boot_id + timestamp age 3.7s). Cached or
  fabricated worker output cannot satisfy it.
- **Hash-locked pack + fresh gate copies (D12).** Every gate ran from a
  fresh coordinator-only copy after a hash compare against the canonical
  pack. No divergence was found all run; the discipline is cheap.
- **Read-only integrity re-verification (D6).** Manifest regenerated at
  Phase 4 was byte-identical to the Phase-1-era canonical baseline, and all
  50 sampled files re-hashed clean. The mirror was provably untouched.

## Overhead and friction (prune or fix in pack v1.3)

- **Tokenize endpoint assumed present (D24).** The mini's MLX Ollama build
  returns 404 on /api/tokenize; the chars/4 fallback estimator then produced
  two false truncation alarms (deltas of 1.5–1.7%). Resolved with exact
  same-tokenizer zero-generation probes (audit-identical request shape;
  counts matched the audits' prompt_eval_count exactly). Pack fix: name the
  probe method as the primary instrument, chars/4 as sanity bound only.
- **14B static-audit precision.** The audit flagged every configuration
  literal (records root, API URL, SSH route) as a "stub path" and every
  honest failure return (null / empty / 'unavailable') as "fabricated
  data" — pass=false on all three files with mostly false positives (one
  minor true positive: silent per-file skips in the catalog build).
  Coordinator adjudication absorbed the noise, but the lane's signal value
  at this calibration is low. Pack fix: give the auditor the design
  contract (which literals are working configuration; which failure returns
  are mandated) so it hunts deviations from the contract, not patterns.
- **9B telemetry probe.** Non-discriminative on a 410-byte genuine capture
  fixture (see D25 above). Either the fixture needs to be richer or the
  probe should be retired to the deterministic layer, which already covers
  telemetry authenticity better (nonce + live cross-checks).
- **promptfoo assumed installed.** It is not, on the mini. A coordinator
  runner executed the same prompts, temperatures, and seeds and captured
  raw votes identically. Pack fix: ship the runner in the pack instead of
  assuming the binary.
- **Hermes one-shot ergonomics.** A leading slash-command line in a -z
  prompt aborts the session; a detached (nohup) dispatch died silently
  once. Foreground tracked dispatch + no slash lines is the reliable
  pattern; pack fix: state it in the coordinator notes.

## Net assessment

The deterministic layer (census, join, nonce, allowlist, schema lock,
integrity re-verification) caught or prevented every count, sync, and
privacy defect. The model checkers contributed one real signal (the planted
control exposing a non-discriminative probe) and considerable noise. The
single most serious defect of the run — simulated telemetry — was caught
by the oldest tool in the box: somebody read the code.
