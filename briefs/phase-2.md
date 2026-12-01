# Phase 2: B1 Worker, GitHub Sync & Verified Telemetry

<!-- RUN-01 pack v1.2.0 (D12-D28 boundary batch, 2026-11-30): adds D17, D18, D19, D20
     on top of v1.1.0's D1, D3, D8, D10. -->

## REPO PRECONDITIONS (D17 — coordinator verifies BEFORE this brief is dispatched)
- The repo `ankush-lab-run-01` exists, created with **exactly one empty initial
  commit** (no README / LICENSE / .gitignore). If init files DO exist, the D3
  tracked-manifest parity excludes exactly these names on ALL sides:
  `README`, `README.md`, `LICENSE`, `LICENSE.md`, `.gitignore`.
- The coordinator has logged the default branch and dry-run a GET of the repo
  via the GitHub App token, confirming the App installation covers this repo
  with `contents:write`. You never create or initialize the repo.

## GOAL
Write `b1_worker.py` (Python 3.12, **stdlib only**), sync the project to B1 through
GitHub at a pinned commit, and leave the verified B1 telemetry in its own
coordinator-owned artifact (`b1_telemetry.json`). **You never generate a nonce,
never invoke the worker for gated telemetry, and never embed telemetry into
`fleet_state.json` (D19, below).**

## PRE-FLIGHT (D10 — run first on B1, must complete in ≤10s)
Over SSH from the mini, confirm on B1 and print the output:
- `python3 --version` (expect 3.12.x)
- `git --version`
- HTTPS reachability of `https://github.com` (e.g. `curl -sI https://github.com` → HTTP 200/301)
If any check fails, print the real error and stop.

## OUTPUTS

### 1. `b1_worker.py` (D1 telemetry contract, D19 nonce custody)
Reads the run nonce from the **`NONCE` environment variable** (the coordinator
invokes it as `NONCE=<fresh> python3 b1_worker.py`; never argv, never a file) and
prints ONE JSON object — the `b1_telemetry.json` shape (schema:
`b1_telemetry.schema.json`, staged alongside `schema.json`):
- `hostname` (`socket.gethostname()`)
- `os_release` (NAME + VERSION from `/etc/os-release`)
- `kernel` (`platform.release()`)
- `boot_id` (`/proc/sys/kernel/random/boot_id`, stripped)
- `uptime_sec` (float, from `/proc/uptime`)
- `disk_bytes` (total bytes of `/`, `shutil.disk_usage('/').total`)
- `mem_total_kb`, `mem_avail_kb` (`MemTotal`, `MemAvailable` from `/proc/meminfo`)
- `utc_ts` (now, UTC, RFC3339 with `Z`)
- `nonce_hash` = hex sha256 of the UTF-8 string `"<nonce>|<hostname>|<boot_id>|<utc_ts>"`
- Additional fields for the fleet_state embedding: `tailscale_ip` (`tailscale ip -4`,
  fallback `'unknown'`), `disk_free_bytes` (`shutil.disk_usage('/').free`),
  `ram_total_bytes` (`mem_total_kb * 1024`)
Stdlib only — no pip installs on B1, ever (D10).

### 2. GitHub sync (D3 — the ONLY sync route)
1. On the mini, assemble the staging set — **exactly the repo-relative files listed
   in `push-allowlist.txt`** (D18) — inside `~/projects/fleet-atlas` and compute the
   tracked-file manifest hash: `git ls-files` paths, `LC_ALL=C` sorted, sha256 of
   each file's content in order, **excluding any D17 init files**
   (`README`, `README.md`, `LICENSE`, `LICENSE.md`, `.gitignore`) on every side —
   the coordinator supplies the exact manifest command; record the value as MANIFEST_PRE.
2. The coordinator copies the staged files to the VM, **runs the D18 gate
   (accept.py `push_allowlist`: allowlist + leak grep)**, and only on PASS pushes
   them to the public repo `ankush-lab-run-01` via the Muse connector, then
   records the final `main` tip as REMOTE_SHA. **You never push, and you never
   invent a substitute sync route.**
3. On the mini (clean HTTPS clone/worktree of the repo) and on B1:
   `git fetch origin && git checkout --force <REMOTE_SHA>`.
4. Gate (coordinator-run via accept.py `sync_three_way`): GitHub HEAD == mini HEAD ==
   B1 HEAD == REMOTE_SHA **and** the tracked-file manifest hash recomputed on mini and
   B1 == MANIFEST_PRE.

### 3. Verified telemetry embedding (D19 — nonce custody)
- **The coordinator alone invokes the worker**, from the VM via the mini hop:
  `ssh b1 'NONCE=<fresh openssl rand -hex 16> python3 b1_worker.py'`. The gate
  consumes ONLY the telemetry that invocation returns (accept.py `b1_telemetry`
  + `b1_nonce`, verified with the coordinator's own `--nonce`). A telemetry file
  you produce or return is never gate input.
- The coordinator saves that invocation's stdout as `b1_telemetry.json` in the
  project dir. It is a coordinator-owned artifact: **do not read it into
  `fleet_state.json`, do not modify it.** In particular, `fleet_state.json`'s
  `b1_worker` slot **stays null**: the frozen `schema.json` slot predates D19
  and *requires* a `nonce` value field — populating it would breach nonce
  custody, and accept.py FAILs any state carrying a nonce value. The gated
  telemetry channel is `b1_telemetry.json` alone (Phase 3 serves it as the
  `b1_telemetry` payload key).
- **Never write a nonce VALUE anywhere** — not in `fleet_state.json`, not in any
  file, log, or env file. (The telemetry JSON contains only `nonce_hash`.)
  accept.py FAILs the run if a nonce value appears in state.
- Refresh nodes `probed_at`. B1's Ollama is **not** a telemetry source — do not query
  it and do not include it in any check input (D1).
- D20: the coordinator's Phase-2 pre-flight recorded B1's clock offset and NTP
  state; the D1 ±120s window is judged against that recorded offset, not raw
  wall clock.

## HARD RULES
- `$MIRROR_ROOT` is READ-ONLY; never write, move, or delete under it.
- Work only inside `~/projects/fleet-atlas` (mini) and `~/fleet-atlas` (B1).
- BBRA1 Ollama API is `http://100.117.26.58:11434` (never localhost).
- Never invent counts or outputs — compute them; if a step fails print the real error and stop.
- `schema.json` is frozen; never edit it. (`b1_telemetry.schema.json` is the telemetry schema.)
- **D18 PRE-PUSH ALLOWLIST (hard gate, fail closed):** the push set is EXACTLY the
  files listed in `push-allowlist.txt` (explicit filenames, repo-relative). Before
  any push the coordinator greps the whole set for the seven top-level mirror names
  and the mirror path (accept.py `push_allowlist`); any hit = contaminated set,
  push aborted — never silently strip a file. NEVER stage: `fleet_state.json` or
  any bulk catalog data, `census.json` / `expected.local.json` (expected values live
  coordinator-only in `expected.local.json`, untracked, outside the staging dir),
  `b1_telemetry.json`, raw personal filenames from the records mirror, Hermes
  transcripts/notes, or any nonce material. If a file is not on the list, EXCLUDE
  it and report it — never silently include it.

## EVIDENCE TO PRINT
- The B1 pre-flight output (D10).
- The staged file list for the push set (must match `push-allowlist.txt` entries).
- `git rev-parse HEAD` on the mini and on B1 after checkout of REMOTE_SHA.
(Telemetry evidence is the coordinator's: only its own nonce invocation counts, D19.)
