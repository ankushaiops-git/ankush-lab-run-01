# Phase 3: Live API & HTML Dashboard

<!-- RUN-01 pack v1.2.0 (D12-D28 boundary batch, 2026-11-30): adds D13, D16, D21, D23
     on top of v1.1.0's D5, D9. -->

## GOAL
Build zero-dependency `app.py` bound to `100.121.176.85:8799` serving live fleet telemetry JSON and an HTML dashboard, run it via `nohup`, and verify locally.

## INTERPRETER PIN (D21a)
Run everything with the absolute interpreter **`/usr/bin/python3`** (the `nohup`
command included). The coordinator's gate uses the same `/usr/bin/python3`.

## INPUTS
- `~/projects/fleet-atlas/collect.py`
- `~/projects/fleet-atlas/schema.json`

## OUTPUTS
- `~/projects/fleet-atlas/app.py` (stdlib `http.server`, zero dependencies) bound to `100.121.176.85` port `8799`:
  - `GET /api/state`: import and re-run collection logic from `collect.py` to return fresh `fleet_state.json` (~5s records walk acceptable). The payload must ALSO include (D21c/D23):
    - `a1_ps`: the A1 `/api/ps` models array captured at probe time (the running
      models, with name/size/digest per model) — the gate compares this
      field-for-field against its own direct `/api/ps` fetch made within 10s.
    - `b1_telemetry`: the latest coordinator-verified `b1_telemetry.json` content
      (including `uptime_sec`), or null — the gate probes `/api/state` twice, 30s
      apart, and requires `uptime_sec` to advance by 30 ± 5s. Timestamp fields are
      informational only; freshness is proven by these live cross-checks, never
      by a `ts`/`probed_at` value.
    - `topology: {"peers_status": "ok" | "unavailable"}`: `"unavailable"` when the
      Tailscale status source returns an empty peer set. When `"unavailable"`,
      every node's `online` must be **null, never false** (D23).
  - `GET /`: HTML dashboard rendering node topology (name, IP, online), records counts table (per top-level + totals), B1 verification status (nonce hash match `true`/`false`), and `a1_models` list. The scorecard panel renders an explicit **"Scorecard: not generated"** state — Phase 4 produces the scorecard; **no `scorecard-*.json` file may exist before Phase 4** (accept.py `scorecard_guard` enforces this, D21b).
  - `GET /api/records` (D9): a paginated view of the indexed records — query params
    `page` (default 1) and `page_size` (default 100, **hard max 100**), or a SQLite
    index behind the same contract. A single response must NEVER dump the full
    ~37,938-record catalog.
  - At startup the app builds its records index from a per-record walk and writes
    **`catalog_manifest.txt`** (D13) into the project dir: one
    `relpath|size|mtime_int` line per file, `LC_ALL=C` sorted, macOS sidecars
    excluded (`.DS_Store`, `._*`, `.Spotlight-V100`, `.fseventsd`, `.Trashes`).
    The Phase-3 gate joins it per-record against the coordinator's baseline
    manifest (accept.py `catalog_join`) — totals alone do not pass.
- Running background server started with `nohup /usr/bin/python3 app.py ...`.

## KNOWN DEFECT TO FIX IN THE COLLECTION PATH (D23 root cause)
Phase 1's `collect.py` parses Tailscale status with the WRONG key: real
`tailscale status --json` returns **`Peer` as a dict keyed by node key**, not
`Peers` as a list — so every non-self node read as offline. The Tailscale binary
is the app-bundle CLI (`/Applications/Tailscale.app/Contents/MacOS/Tailscale`,
already the `TAILSCALE_CMD` path) and it DOES return the full peer list. Fix the
parser to iterate `data["Peer"].values()` wherever the app/collector reads
topology. `fleet_state` is re-captured at Phase 3 (D21d): byte-stability with
Phase 1 is NOT required, but counts must still match census exactly.

## BIND DISCIPLINE (D5)
- The app must bind `100.121.176.85` explicitly (configurable via `--host` / `ATLAS_HOST`,
  **defaulting to `100.121.176.85`**). Binding `127.0.0.1` or `0.0.0.0` is a failure by
  design, not a style issue — the Phase-3 gate curls from A1 across Tailscale.
- Immediately before the gate, the coordinator runs the listener pre-check on the mini:
  `lsof -nP -iTCP:8799 -sTCP:LISTEN | grep 100.121.176.85` — it must show the Tailscale IP.
- Gate evidence (coordinator-run): `curl` **from BBRA1** to
  `http://100.121.176.85:8799/` and `http://100.121.176.85:8799/api/state` returns
  HTTP 200, and `/api/state` totals match `census.json` exactly (accept.py `app_endpoint`).

## HARD RULES
- `$MIRROR_ROOT` is READ-ONLY; never write, move, or delete under it.
- Work only inside `~/projects/fleet-atlas`.
- BBRA1 Ollama API is `http://100.117.26.58:11434` (never localhost).
- Never invent counts or outputs—compute them; if a step fails print the real error and stop.
- `schema.json` is frozen; never edit it.
- **Fix rounds are capped at 2 (D16).** If a fix makes a gated count move AWAY
  from the census value (overshoot), STOP — no third brief; the coordinator
  reads the diff.

## EVIDENCE TO PRINT
- Background server PID.
- HTTP status from local `curl http://100.121.176.85:8799/api/state`.
