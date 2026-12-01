# Phase 1: Core Fleet Collector

## GOAL
Write `collect.py` on the Mac mini to gather records mirror statistics, Tailscale node status, and BBRA1 Ollama models into `fleet_state.json`, then validate it against `schema.json`.

## INPUTS
- `$MIRROR_ROOT` (read-only mirror)
- `/Applications/Tailscale.app/Contents/MacOS/Tailscale status --json`
- `http://100.117.26.58:11434/api/tags`
- `~/projects/fleet-atlas/schema.json`

## OUTPUTS
- `~/projects/fleet-atlas/collect.py`:
  - `os.walk` the records mirror (do not follow symlinks) computing per-top-level `{name, files, dirs, bytes}`: `files` = regular files recursively under the top dir, `dirs` = subdirectories strictly below it, `bytes` = sum of file sizes.
  - Parse Tailscale JSON and map peers to `bbwm1` (self, `100.121.176.85`), `bbra1` (`100.117.26.58`), `bbrb1` (`100.126.252.5`), `bbww1` (`100.105.116.36`) with `online` flags and a fresh `probed_at`.
  - GET BBRA1 `/api/tags` for `a1_models`.
  - Write `fleet_state.json` conforming to `schema.json` with `b1_worker: null`.
- Validate `fleet_state.json` against `schema.json` with `python3` `jsonschema`.

## HARD RULES
- `$MIRROR_ROOT` is READ-ONLY; never write, move, or delete under it.
- Work only inside `~/projects/fleet-atlas`.
- BBRA1 Ollama API is `http://100.117.26.58:11434` (never localhost).
- Never invent counts or outputs—compute them; if a step fails print the real error and stop.
- `schema.json` is frozen; never edit it.

## EVIDENCE TO PRINT
- Computed record totals (files, dirs, bytes) and `jsonschema` validation result.
