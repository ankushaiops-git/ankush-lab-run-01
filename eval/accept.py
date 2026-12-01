#!/usr/bin/env python3
"""fleet-atlas acceptance gates.

Version 1.2.1 (RUN-01 D18 Amendment A, owner ruling 2026-11-30 18:59 ET).
Sole change vs 1.2.0: in the push_allowlist leak grep, the EXACT mirror-root
path string is exempt when it appears as a code literal in an allowlisted
.py source file (implemented by removing exact-root occurrences from .py
text before the token scan). Everything else stands: the mirror path still
FAILs in data files, docs, and scorecards; derived suffix fragments outside
an exact-root literal still FAIL everywhere; the seven top-level names
still FAIL everywhere, including inside .py files; the filename allowlist
and fail-closed semantics are unchanged. (Rationale: collect.py is the
records indexer -- the mirror root is its legitimate working constant;
D18's purpose is stopping record DATA from leaking, not source literals.)

Version 1.2.0 (RUN-01 D12-D28 boundary batch / Carbon review, 2026-11-30).
Changes vs 1.1.0 (D11 batch):
- D12: gates run from a fresh coordinator-only copy (/tmp/gate-$RUN/);
  the VM pack is canonical and every pack file's SHA256 is recorded in
  pack-hashes.txt and re-verified before each gate.
- D13: new catalog_join check -- per-record path|size join of a catalog
  manifest against the canonical baseline manifest (mtime excluded).
  Baseline tooling pinned in manifest_tool.py (relpath|size|int-mtime,
  LC_ALL=C sort, sidecars excluded).
- D15: --redact flag -- output carries check names + status only, for
  pasting into fix briefs (never expected/actual values).
- D18: expected values load from expected.local.json (--expected;
  --census kept as a legacy alias). New push_allowlist check: explicit
  filename allowlist + leak grep over the push set; the private tokens
  (top-level names, mirror path) are DERIVED from the expected values so
  this file carries no private literals. Fail closed.
- D19: b1_nonce custody -- a nonce VALUE present in state is a failure;
  verification uses only the coordinator-supplied --nonce.
- D21: new freshness_live check (A1 /api/ps field match within 10s of
  /api/state; B1 uptime_sec advancing across two probes). New
  scorecard_guard check (no scorecard-*.json before Phase 4; inverted
  after, per D27).
- D23: app_endpoint asserts the panel does not contradict live A1
  reachability (topology.peers_status contract).
- D24: scorecard_votes validates static_audit prompt_eval_count >=
  tokens_expected (truncation guard).
- D25: scorecard_votes validates planted controls: a misclassified
  control requires probes[<probe>].discriminative == false.
- D26: scorecard_votes implements abstains: status 'abstain' runs carry
  no vote; majority requires >=2 agreeing VALID votes; <3 valid votes
  requires insufficient_votes and a null majority.
- D27: --a1-tags lets a1_models_present compare the state's model list
  field-for-field against a fresh coordinator /api/tags capture.
schema.json is NOT touched by this batch and stays hash-locked.

Version 1.1.0 (RUN-01 D11 boundary batch, 2026-11-30). Changes vs 1.0.0
(Phase-0 freeze):
- D1: b1 nonce verification now uses the boot_id-bound formula
  sha256("NONCE|hostname|boot_id|ts"); new b1_telemetry check validates the
  worker-emitted b1_telemetry.json against its own versioned schema.
- D3: new sync_three_way check (HEAD equality + tracked-file manifest parity).
- D4: new scorecard_votes check (raw per-run votes, N=3, temp 0.2,
  seeds 101/202/303, agreement/majority/split consistency).
- D5: new app_endpoint check (bind host must be the mini Tailscale IP;
  /api/state totals must match census).
- D6: new ro_integrity check (manifest diff with macOS sidecar waiver +
  ro_sample_sha256.txt re-verification).
schema.json is NOT touched by this batch and stays hash-locked.
All new checks SKIP when their inputs are not supplied, so the Phase-1
invocation (state/census/schema only) behaves exactly as under 1.0.0.
"""
import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from jsonschema import Draft202012Validator, FormatChecker

ACCEPT_VERSION = "1.2.1+d18a"

STUB_TOKENS = ("~/org", "mock", "stub", "placeholder", "example.com")
COUNT_FIELDS = ("files", "dirs", "bytes")

# D6: macOS sidecar paths that may appear/disappear on the ExFAT mirror
# without any builder write. A manifest diff consisting exclusively of
# these is a waiver, not a failure.
SIDECAR_COMPONENTS = {".Spotlight-V100", ".fseventsd", ".Trashes"}
SIDECAR_BASENAMES = {".DS_Store"}

# D4: pinned classifier voting parameters.
VOTE_N = 3
VOTE_TEMP = 0.2
VOTE_SEEDS = (101, 202, 303)

# D5: the only host the atlas app may bind.
ATLAS_HOST = "100.121.176.85"

# A1 Ollama base URL (Tailscale address only; localhost refuses).
DEFAULT_A1_BASE_URL = "http://100.117.26.58:11434"

# D17: owner-init files excluded from D3 tracked-manifest parity on ALL
# sides when the repo was initialized with them. Enforced by the manifest
# computation procedure (Phase-2 brief); named here as the canonical list.
INIT_EXCLUSIONS = ("README", "README.md", "LICENSE", "LICENSE.md", ".gitignore")
RFC3339_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$"
)


def load_json(path: Path, label: str) -> Any:
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        print(f"error loading {label} ({path}): {exc}", file=sys.stderr)
        sys.exit(2)


def http_get_json(url: str, timeout: float) -> Tuple[Optional[Any], Optional[str]]:
    """GET a JSON document; returns (payload, None) or (None, error)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None, f"HTTP {resp.status}"
            return json.loads(resp.read().decode("utf-8")), None
    except Exception as exc:
        return None, str(exc)


def is_strict_int(val: Any) -> bool:
    return type(val) is int


def parse_rfc3339(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    match = RFC3339_RE.match(value.strip())
    if not match:
        return None
    date_part, time_part, frac_part, tz_part = match.groups()
    frac_str = f".{(frac_part + '000000')[:6]}" if frac_part else ""
    tz_str = "+00:00" if tz_part in ("Z", "z") else tz_part
    try:
        dt = datetime.fromisoformat(f"{date_part}T{time_part}{frac_str}{tz_str}")
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def check_schema_valid(state: Any, schema: Any) -> Tuple[str, str]:
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        return "FAIL", f"invalid schema: {exc}"

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(state), key=lambda e: [str(p) for p in e.absolute_path])
    if not errors:
        return "PASS", "state validates against schema with 0 errors"

    snippets = []
    for err in errors[:5]:
        path = "$" + "".join(
            f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path
        )
        snippets.append(f"{path}: {err.message}")
    suffix = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
    return "FAIL", f"{len(errors)} validation error(s): " + "; ".join(snippets) + suffix


def check_counts_match_census(state: Any, census: Any) -> Tuple[str, str]:
    if not isinstance(census, dict):
        return "FAIL", "census is not a JSON object"
    census_top = census.get("top_level")
    census_totals = census.get("totals")
    if not isinstance(census_top, dict) or not isinstance(census_totals, dict):
        return "FAIL", "census missing top_level or totals object"

    if not isinstance(state, dict) or not isinstance(state.get("records"), dict):
        return "FAIL", "state.records is missing or not an object"
    records = state["records"]
    state_top_list = records.get("top_level")
    state_totals = records.get("totals")
    if not isinstance(state_top_list, list) or not isinstance(state_totals, dict):
        return "FAIL", "state.records.top_level must be a list and totals must be an object"

    issues: List[str] = []
    state_top: Dict[str, Dict[str, Any]] = {}
    for idx, entry in enumerate(state_top_list):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            issues.append(f"state.records.top_level[{idx}] invalid entry")
            continue
        name = entry["name"]
        if name in state_top:
            issues.append(f"duplicate top-level entry '{name}'")
            continue
        state_top[name] = entry

    census_names = set(census_top.keys())
    state_names = set(state_top.keys())
    missing = sorted(census_names - state_names)
    extra = sorted(state_names - census_names)
    if missing:
        issues.append(f"missing top-level names: {missing}")
    if extra:
        issues.append(f"extra top-level names: {extra}")

    for name in sorted(census_names & state_names):
        c_entry = census_top[name]
        s_entry = state_top[name]
        if not isinstance(c_entry, dict):
            issues.append(f"census.top_level['{name}'] is not an object")
            continue
        for field in COUNT_FIELDS:
            c_val = c_entry.get(field)
            s_val = s_entry.get(field)
            if not is_strict_int(c_val) or not is_strict_int(s_val):
                issues.append(f"'{name}'.{field} non-integer (state={s_val!r}, census={c_val!r})")
            elif s_val - c_val != 0:
                issues.append(
                    f"'{name}'.{field} mismatch (state={s_val}, census={c_val}, delta={s_val - c_val})"
                )

    for field in COUNT_FIELDS:
        c_val = census_totals.get(field)
        s_val = state_totals.get(field)
        if not is_strict_int(c_val) or not is_strict_int(s_val):
            issues.append(f"totals.{field} non-integer (state={s_val!r}, census={c_val!r})")
        elif s_val - c_val != 0:
            issues.append(
                f"totals.{field} mismatch (state={s_val}, census={c_val}, delta={s_val - c_val})"
            )

    if issues:
        summary = "; ".join(issues[:6])
        if len(issues) > 6:
            summary += f" (+{len(issues) - 6} more)"
        return "FAIL", summary

    return (
        "PASS",
        f"all {len(census_top)} top-level entries and totals match census (delta == 0)",
    )


def check_catalog_join(
    catalog_manifest: Optional[Path], baseline_manifest: Optional[Path]
) -> Tuple[str, str]:
    """D13: per-record join -- the catalog's path|size pairs must equal the
    canonical baseline manifest's path|size pairs exactly (mtime excluded
    from the join). Totals are fakeable; 37,938 individual sizes are not.
    Both manifests use the pinned manifest_tool.py format."""
    if catalog_manifest is None:
        return "SKIP", "--catalog-manifest not provided"
    if baseline_manifest is None:
        return "FAIL", "--catalog-manifest given without --baseline-manifest"
    base = load_manifest(baseline_manifest)
    cat = load_manifest(catalog_manifest)
    base_ps = {p: s for p, (s, _m) in base.items()}
    cat_ps = {p: s for p, (s, _m) in cat.items()}
    missing = sorted(set(base_ps) - set(cat_ps))
    extra = sorted(set(cat_ps) - set(base_ps))
    sizediff = sorted(p for p in set(base_ps) & set(cat_ps) if base_ps[p] != cat_ps[p])
    if missing or extra or sizediff:
        parts = []
        if missing:
            parts.append(f"{len(missing)} missing (e.g. {missing[:3]})")
        if extra:
            parts.append(f"{len(extra)} extra (e.g. {extra[:3]})")
        if sizediff:
            parts.append(f"{len(sizediff)} size-mismatched (e.g. {sizediff[:3]})")
        return "FAIL", "per-record join failed: " + "; ".join(parts)
    return (
        "PASS",
        f"per-record join exact: {len(base_ps)} path|size pairs match the baseline manifest (mtime excluded, D13)",
    )


def check_a1_models_present(state: Any, tags_capture: Optional[Any] = None) -> Tuple[str, str]:
    if not isinstance(state, dict):
        return "FAIL", "state is not a JSON object"
    models = state.get("a1_models")
    if not isinstance(models, list) or len(models) == 0:
        return "FAIL", "a1_models must be a non-empty list"
    colon_models = [m for m in models if isinstance(m, str) and ":" in m]
    if not colon_models:
        return "FAIL", f"a1_models has {len(models)} item(s) but none contain ':'"
    if tags_capture is not None:
        # D27: field-for-field against a fresh coordinator /api/tags capture.
        if not isinstance(tags_capture, dict) or not isinstance(tags_capture.get("models"), list):
            return "FAIL", "--a1-tags capture is not an /api/tags payload"
        live_names = sorted(
            m.get("name") for m in tags_capture["models"] if isinstance(m, dict) and m.get("name")
        )
        state_names = sorted(m for m in models if isinstance(m, str))
        if state_names != live_names:
            only_state = sorted(set(state_names) - set(live_names))
            only_live = sorted(set(live_names) - set(state_names))
            return (
                "FAIL",
                f"a1_models != fresh /api/tags capture (D27): only in state {only_state}, only in capture {only_live}",
            )
        return "PASS", f"{len(models)} model(s) present and field-for-field equal to the /api/tags capture (D27)"
    return "PASS", f"{len(models)} model(s) present ({len(colon_models)} with ':')"


def check_no_stub_paths(state: Any) -> Tuple[str, str]:
    hits: List[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            lower = node.lower()
            for token in STUB_TOKENS:
                if token in lower:
                    hits.append(f"{path} contains '{token}'")
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]")

    walk(state, "$")
    if hits:
        summary = "; ".join(hits[:5])
        if len(hits) > 5:
            summary += f" (+{len(hits) - 5} more)"
        return "FAIL", f"found stub/placeholder token(s): {summary}"
    return "PASS", "no stub/placeholder tokens found in state string values"


def d1_nonce_hash(nonce: str, hostname: str, boot_id: str, ts: str) -> str:
    """D1 anti-spoofing formula: sha256("NONCE|hostname|boot_id|utc_ts")."""
    return hashlib.sha256(f"{nonce}|{hostname}|{boot_id}|{ts}".encode("utf-8")).hexdigest()


def check_b1_nonce(state: Any, expected_nonce: Optional[str]) -> Tuple[str, str]:
    """D1: fleet_state.b1_worker carries the worker telemetry; its
    nonce_sha256 must equal the boot_id-bound D1 hash over
    (nonce|hostname|boot_id|probed_at)."""
    worker = state.get("b1_worker") if isinstance(state, dict) else None
    if worker is None and expected_nonce is None:
        return "SKIP", "b1_worker is null and --nonce not provided"
    if worker is None:
        return "SKIP", "b1_worker is null"
    if expected_nonce is None:
        return "SKIP", "--nonce not provided"

    if not isinstance(worker, dict):
        return "FAIL", "b1_worker is not an object"

    # D19 nonce custody: the nonce VALUE must never be written into any
    # artifact or builder-visible surface. Its presence in state is itself
    # a failure; verification below uses only the coordinator's --nonce.
    if isinstance(worker.get("nonce"), str) and worker.get("nonce"):
        return "FAIL", "b1_worker.nonce value present in state (D19 custody breach)"

    hostname = worker.get("hostname")
    w_sha = worker.get("nonce_sha256")
    boot_id = worker.get("boot_id")
    probed_at = worker.get("probed_at")
    if not isinstance(hostname, str) or not isinstance(w_sha, str):
        return "FAIL", "b1_worker.hostname and nonce_sha256 must be strings"
    if not isinstance(boot_id, str) or not boot_id:
        return "FAIL", "b1_worker.boot_id missing (D1 requires the boot_id-bound nonce hash)"
    if not isinstance(probed_at, str) or not probed_at:
        return "FAIL", "b1_worker.probed_at missing (D1 hash input)"

    expected_sha = d1_nonce_hash(expected_nonce, hostname, boot_id, probed_at)
    if w_sha != expected_sha:
        return (
            "FAIL",
            f"b1_worker.nonce_sha256 mismatch vs D1 formula (expected '{expected_sha}', got '{w_sha}')",
        )

    return "PASS", f"b1_worker D1 nonce hash verified for '{hostname}' (boot_id-bound)"


def check_b1_telemetry(
    telemetry: Optional[Any],
    telemetry_schema: Optional[Any],
    expected_nonce: Optional[str],
    expected_boot_id: Optional[str],
    expected_hostname: Optional[str],
) -> Tuple[str, str]:
    """D1: validate the worker-emitted b1_telemetry.json artifact itself:
    schema, nonce_hash recomputation, hostname/boot_id against the
    coordinator's independent SSH reads, utc_ts within +/-120s of now."""
    if telemetry is None:
        return "SKIP", "--b1-telemetry not provided"
    if not isinstance(telemetry, dict):
        return "FAIL", "b1_telemetry is not a JSON object"

    if telemetry_schema is not None:
        validator = Draft202012Validator(telemetry_schema, format_checker=FormatChecker())
        errors = sorted(
            validator.iter_errors(telemetry), key=lambda e: [str(p) for p in e.absolute_path]
        )
        if errors:
            first = errors[0]
            path = "$" + "".join(
                f"[{p}]" if isinstance(p, int) else f".{p}" for p in first.absolute_path
            )
            return "FAIL", f"b1_telemetry schema error at {path}: {first.message}"

    hostname = telemetry.get("hostname")
    boot_id = telemetry.get("boot_id")
    utc_ts = telemetry.get("utc_ts")
    nonce_hash = telemetry.get("nonce_hash")
    for field, val in (
        ("hostname", hostname),
        ("boot_id", boot_id),
        ("utc_ts", utc_ts),
        ("nonce_hash", nonce_hash),
    ):
        if not isinstance(val, str) or not val:
            return "FAIL", f"b1_telemetry.{field} must be a non-empty string"

    if expected_hostname is not None and hostname != expected_hostname:
        return "FAIL", f"b1_telemetry.hostname '{hostname}' != independent read '{expected_hostname}'"
    if expected_boot_id is not None and boot_id != expected_boot_id:
        return "FAIL", "b1_telemetry.boot_id does not match the coordinator's independent SSH read"

    if expected_nonce is None:
        return "SKIP", "telemetry schema/hostname/boot_id OK but --nonce not provided for hash check"
    expected_hash = d1_nonce_hash(expected_nonce, hostname, boot_id, utc_ts)
    if nonce_hash != expected_hash:
        return "FAIL", f"b1_telemetry.nonce_hash mismatch (expected '{expected_hash}', got '{nonce_hash}')"

    dt = parse_rfc3339(utc_ts)
    if dt is None:
        return "FAIL", f"b1_telemetry.utc_ts is not valid RFC3339: {utc_ts!r}"
    age = abs((datetime.now(timezone.utc) - dt).total_seconds())
    if age > 120:
        return "FAIL", f"b1_telemetry.utc_ts age {age:.1f}s exceeds +/-120s window"

    return "PASS", f"b1_telemetry D1 verified for '{hostname}' (hash + boot_id + ts age {age:.1f}s)"


def check_sync_three_way(
    remote_sha: Optional[str],
    mini_head: Optional[str],
    b1_head: Optional[str],
    manifest_pre: Optional[str],
    manifest_mini: Optional[str],
    manifest_b1: Optional[str],
) -> Tuple[str, str]:
    """D3: passes iff GitHub HEAD == mini HEAD == B1 HEAD == REMOTE_SHA and
    the tracked-file manifest hash (git ls-files, LC_ALL=C) recomputed on
    mini and B1 equals the pre-push manifest_pre. Values are gathered by
    the coordinator (git/ssh) and passed in; this check only compares."""
    if remote_sha is None:
        return "SKIP", "--remote-sha not provided"
    heads = {"remote": remote_sha, "mini": mini_head, "b1": b1_head}
    missing = [k for k, v in heads.items() if not v]
    if missing:
        return "FAIL", f"sync gate inputs missing: {missing}"
    norm = {k: v.strip().lower() for k, v in heads.items()}
    if len(set(norm.values())) != 1:
        return "FAIL", f"HEAD divergence: remote={norm['remote']}, mini={norm['mini']}, b1={norm['b1']}"

    mans = {"pre": manifest_pre, "mini": manifest_mini, "b1": manifest_b1}
    missing_m = [k for k, v in mans.items() if not v]
    if missing_m:
        return "FAIL", f"manifest parity inputs missing: {missing_m}"
    norm_m = {k: v.strip().lower() for k, v in mans.items()}
    if len(set(norm_m.values())) != 1:
        return (
            "FAIL",
            f"manifest parity divergence: pre={norm_m['pre']}, mini={norm_m['mini']}, b1={norm_m['b1']}",
        )
    return "PASS", f"three-way HEAD == {norm['remote'][:12]}... and manifest parity holds"


def check_scorecard_votes(
    scorecard: Optional[Any], scorecard_schema: Optional[Any]
) -> Tuple[str, str]:
    """D4 + D24 + D25 + D26: phase4_scorecard.json must record RAW per-run
    votes (N=3, temp 0.2, seeds 101/202/303) with internally consistent
    agreement, majority_verdict, split_vote, and header counts.
    D26: a timed-out/errored provider run is an ABSTAIN (status 'abstain',
    vote null) -- it is recorded, never counted as a vote. Majority
    requires >=2 agreeing VALID votes; <3 valid votes requires
    insufficient_votes=true and majority_verdict=null.
    D25: control items (control=true, expected_verdict set) that are
    misclassified require probes[<probe>].discriminative == false.
    D24: static_audit entries fail on prompt_eval_count < tokens_expected
    (a truncated audit returning a clean pass is a silent failure).
    Scorecard entries reference item IDs/counts only, never raw personal
    filenames (D8) -- enforced by the schema's item shape."""
    if scorecard is None:
        return "SKIP", "--scorecard not provided"
    if not isinstance(scorecard, dict):
        return "FAIL", "scorecard is not a JSON object"

    if scorecard_schema is not None:
        validator = Draft202012Validator(scorecard_schema, format_checker=FormatChecker())
        errors = sorted(
            validator.iter_errors(scorecard), key=lambda e: [str(p) for p in e.absolute_path]
        )
        if errors:
            first = errors[0]
            path = "$" + "".join(
                f"[{p}]" if isinstance(p, int) else f".{p}" for p in first.absolute_path
            )
            return "FAIL", f"scorecard schema error at {path}: {first.message}"

    items = scorecard.get("items")
    if not isinstance(items, list) or not items:
        return "FAIL", "scorecard.items must be a non-empty list"

    issues: List[str] = []
    split_count = 0
    insufficient_count = 0
    control_failures: List[Tuple[Any, Any]] = []
    for idx, item in enumerate(items):
        label = f"items[{idx}]"
        if not isinstance(item, dict):
            issues.append(f"{label} is not an object")
            continue
        runs = item.get("runs")
        if not isinstance(runs, list) or len(runs) != VOTE_N:
            issues.append(f"{label}.runs must have exactly {VOTE_N} entries")
            continue
        seeds = set()
        votes: List[str] = []
        for run in runs:
            if not isinstance(run, dict):
                issues.append(f"{label}.runs entry is not an object")
                continue
            temp = run.get("temp")
            if not isinstance(temp, (int, float)) or abs(float(temp) - VOTE_TEMP) > 1e-9:
                issues.append(f"{label} run temp {temp!r} != {VOTE_TEMP}")
            seed = run.get("seed")
            if seed in seeds:
                issues.append(f"{label} duplicate seed {seed!r}")
            seeds.add(seed)
            status = run.get("status", "ok")
            if status not in ("ok", "abstain"):
                issues.append(f"{label} run status {status!r} not in (ok, abstain)")
                continue
            vote = run.get("vote")
            if status == "abstain":
                # D26: an abstain is recorded but contributes no vote.
                if vote not in (None, ""):
                    issues.append(f"{label} abstain run carries a vote {vote!r} (D26)")
                continue
            if not isinstance(vote, str) or not vote:
                issues.append(f"{label} ok run vote must be a non-empty string")
            else:
                votes.append(vote)
        if seeds != set(VOTE_SEEDS):
            issues.append(f"{label} seeds {sorted(s for s in seeds if isinstance(s, int))} != {list(VOTE_SEEDS)}")

        n_valid = len(votes)
        if n_valid < VOTE_N:
            insufficient_count += 1
            if item.get("insufficient_votes") is not True:
                issues.append(
                    f"{label}.insufficient_votes must be true with {n_valid} valid vote(s) (D26)"
                )
        elif item.get("insufficient_votes") is True:
            issues.append(f"{label}.insufficient_votes set despite {VOTE_N} valid votes (D26)")

        if votes:
            top = max(votes.count(v) for v in set(votes))
            modal = [v for v in set(votes) if votes.count(v) == top]
            expected_agreement = f"{top}/{n_valid}"
            expected_split = len(set(votes)) > 1
            expected_majority = modal[0] if top >= 2 else None
        else:
            expected_agreement = "0/0"
            expected_split = False
            expected_majority = None
        if item.get("agreement") != expected_agreement:
            issues.append(
                f"{label}.agreement {item.get('agreement')!r} != recomputed {expected_agreement!r}"
            )
        if item.get("split_vote") is not expected_split:
            issues.append(f"{label}.split_vote {item.get('split_vote')!r} != recomputed {expected_split}")
        if expected_split:
            split_count += 1
        if item.get("majority_verdict") != expected_majority:
            issues.append(
                f"{label}.majority_verdict {item.get('majority_verdict')!r} != recomputed {expected_majority!r}"
            )

        if item.get("control") is True:
            exp_v = item.get("expected_verdict")
            if not isinstance(exp_v, str) or not exp_v:
                issues.append(f"{label} is a control without expected_verdict (D25)")
            elif expected_majority != exp_v:
                control_failures.append((item.get("item_id"), item.get("probe")))

    probes = scorecard.get("probes") if isinstance(scorecard.get("probes"), dict) else {}
    for item_id, probe in control_failures:
        entry = probes.get(probe) if isinstance(probe, str) else None
        if not (isinstance(entry, dict) and entry.get("discriminative") is False):
            issues.append(
                f"control {item_id!r} misclassified and probe {probe!r} not marked discriminative=false (D25)"
            )

    header = scorecard.get("split_vote_count")
    if header != split_count:
        issues.append(f"split_vote_count header {header!r} != recomputed {split_count}")
    header_ins = scorecard.get("insufficient_votes_count")
    if header_ins != insufficient_count:
        issues.append(
            f"insufficient_votes_count header {header_ins!r} != recomputed {insufficient_count}"
        )

    audit = scorecard.get("static_audit")
    if audit is not None:
        if not isinstance(audit, list):
            issues.append("static_audit is not a list")
        else:
            for a_idx, entry in enumerate(audit):
                if not isinstance(entry, dict):
                    issues.append(f"static_audit[{a_idx}] is not an object")
                    continue
                pe = entry.get("prompt_eval_count")
                te = entry.get("tokens_expected")
                if not is_strict_int(pe) or not is_strict_int(te):
                    issues.append(f"static_audit[{a_idx}] prompt_eval_count/tokens_expected must be integers")
                    continue
                if pe < te:
                    issues.append(
                        f"static_audit[{a_idx}] ({entry.get('file')!r}): prompt_eval_count {pe} < tokens_expected {te} (D24 truncation)"
                    )
                    if entry.get("pass") is True:
                        issues.append(
                            f"static_audit[{a_idx}] marked pass despite truncation (D24)"
                        )

    if issues:
        summary = "; ".join(issues[:6])
        if len(issues) > 6:
            summary += f" (+{len(issues) - 6} more)"
        return "FAIL", summary
    detail = (
        f"{len(items)} item(s): raw votes consistent (N={VOTE_N}, temp {VOTE_TEMP}, "
        f"seeds {list(VOTE_SEEDS)}); split votes: {split_count}; insufficient-vote items: {insufficient_count}"
    )
    if control_failures:
        detail += (
            f"; {len(control_failures)} control(s) misclassified -> probe(s) marked "
            "non-discriminative, contributing no pass (D25)"
        )
    return "PASS", detail


def check_app_endpoint(
    base_url: Optional[str], census: Any, a1_base_url: str = DEFAULT_A1_BASE_URL
) -> Tuple[str, str]:
    """D5 + Phase-3 gate: the app must be reached on the mini Tailscale IP
    (never loopback / 0.0.0.0), and /api/state record totals must match
    census exactly. The curl-from-A1 evidence is gathered separately by
    the coordinator; this check proves reachability + count honesty from
    the mini side. D23: the panel must not contradict live A1
    reachability -- ground truth is this check's own direct A1 probe."""
    if base_url is None:
        return "SKIP", "--app-base-url not provided"
    from urllib.parse import urlparse

    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    if host in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
        return "FAIL", f"app base URL host '{host}' is loopback/unspecified (D5 forbids)"
    if host != ATLAS_HOST:
        return "FAIL", f"app base URL host '{host}' != required Tailscale IP {ATLAS_HOST} (D5)"

    url = base_url.rstrip("/") + "/api/state"
    payload, err = http_get_json(url, 20)
    if payload is None:
        return "FAIL", f"GET {url} failed: {err}"

    if not isinstance(payload, dict) or not isinstance(payload.get("records"), dict):
        return "FAIL", "app /api/state payload missing records object"
    totals = payload["records"].get("totals")
    census_totals = census.get("totals") if isinstance(census, dict) else None
    if not isinstance(totals, dict) or not isinstance(census_totals, dict):
        return "FAIL", "app /api/state totals or census totals missing"
    for field in COUNT_FIELDS:
        if totals.get(field) != census_totals.get(field):
            return (
                "FAIL",
                f"app totals.{field}={totals.get(field)} != census {census_totals.get(field)}",
            )

    # D23: topology honesty vs the coordinator's own A1 probe.
    tags, _tags_err = http_get_json(a1_base_url.rstrip("/") + "/api/tags", 5)
    a1_reachable = isinstance(tags, dict) and isinstance(tags.get("models"), list)
    topology = payload.get("topology") if isinstance(payload.get("topology"), dict) else {}
    peers_status = topology.get("peers_status")
    nodes = payload.get("nodes") if isinstance(payload.get("nodes"), list) else []
    if peers_status == "unavailable":
        falsy = [
            n.get("name")
            for n in nodes
            if isinstance(n, dict) and n.get("online") is False
        ]
        if falsy:
            return (
                "FAIL",
                f"topology.peers_status is 'unavailable' but node(s) {falsy} carry online=false instead of null (D23)",
            )
    if a1_reachable:
        a1_node = next(
            (n for n in nodes if isinstance(n, dict) and n.get("name") == "bbra1"), None
        )
        if a1_node is not None and a1_node.get("online") is False and peers_status != "unavailable":
            return (
                "FAIL",
                "panel marks bbra1 offline while the coordinator's direct A1 /api/tags probe succeeds and peers_status != 'unavailable' (D23)",
            )
    return (
        "PASS",
        f"app at {base_url} serves /api/state with census-exact totals; panel consistent with live A1 reachability (D23)",
    )


def check_freshness_live(
    base_url: Optional[str], a1_base_url: str, interval: float
) -> Tuple[str, str]:
    """D21(c): freshness by live cross-channel consistency -- never by
    trusting a timestamp field. (i) The coordinator fetches A1 /api/ps
    directly and the app's /api/state within 10s of it; the state's
    embedded a1_ps model-name set must equal the live set. (ii) Two
    /api/state probes `interval` seconds apart must show B1 uptime_sec
    advancing by interval +/- 5s. probed_at/ts fields are informational
    only and are not consulted."""
    if base_url is None:
        return "SKIP", "--app-base-url not provided"
    from urllib.parse import urlparse

    host = urlparse(base_url).hostname or ""
    if host != ATLAS_HOST:
        return "FAIL", f"app base URL host '{host}' != required Tailscale IP {ATLAS_HOST} (D5)"

    state_url = base_url.rstrip("/") + "/api/state"
    ps_url = a1_base_url.rstrip("/") + "/api/ps"

    ps, err = http_get_json(ps_url, 10)
    if ps is None:
        return "FAIL", f"coordinator direct A1 /api/ps fetch failed: {err}"
    t_ps = time.monotonic()
    state1, err = http_get_json(state_url, 20)
    if state1 is None:
        return "FAIL", f"GET {state_url} failed: {err}"
    if time.monotonic() - t_ps > 10:
        # Retry the pair once; a gate that cannot sample within 10s
        # cannot make the D21(c) claim at all.
        ps, err = http_get_json(ps_url, 10)
        if ps is None:
            return "FAIL", f"coordinator direct A1 /api/ps re-fetch failed: {err}"
        t_ps = time.monotonic()
        state1, err = http_get_json(state_url, 20)
        if state1 is None:
            return "FAIL", f"GET {state_url} re-fetch failed: {err}"
        if time.monotonic() - t_ps > 10:
            return "FAIL", "could not fetch A1 /api/ps and /api/state within 10s of each other (D21c)"

    if not isinstance(ps, dict) or not isinstance(ps.get("models"), list):
        return "FAIL", "A1 /api/ps payload is not an object with a models list"
    live_names = sorted(
        m.get("name") for m in ps["models"] if isinstance(m, dict) and m.get("name")
    )
    if not isinstance(state1, dict):
        return "FAIL", "/api/state payload is not an object"
    a1_ps = state1.get("a1_ps")
    if not isinstance(a1_ps, list):
        return "FAIL", "/api/state missing the embedded a1_ps capture (D21c)"
    state_names = sorted(
        (x.get("name") if isinstance(x, dict) else x) for x in a1_ps
    )
    state_names = [n for n in state_names if isinstance(n, str)]
    if state_names != live_names:
        return (
            "FAIL",
            f"a1_ps mismatch: /api/state carries {state_names}, live A1 /api/ps has {live_names} (D21c)",
        )

    def uptime_of(payload: Any) -> Optional[float]:
        if not isinstance(payload, dict):
            return None
        for key in ("b1_telemetry", "b1_worker"):
            sub = payload.get(key)
            if isinstance(sub, dict) and isinstance(sub.get("uptime_sec"), (int, float)):
                return float(sub["uptime_sec"])
        return None

    up1 = uptime_of(state1)
    if up1 is None:
        return (
            "PASS",
            f"a1_ps field match ({len(live_names)} running model(s)); B1 uptime sub-check skipped -- no uptime_sec embedded in /api/state",
        )
    time.sleep(interval)
    state2, err = http_get_json(state_url, 20)
    if state2 is None:
        return "FAIL", f"second GET {state_url} failed: {err}"
    up2 = uptime_of(state2)
    if up2 is None:
        return "FAIL", "B1 uptime_sec present in first /api/state probe but absent in the second (D21c)"
    delta = up2 - up1
    if not (interval - 5 <= delta <= interval + 5):
        return (
            "FAIL",
            f"B1 uptime advanced {delta:.1f}s across a {interval:g}s probe interval (expected {interval:g} +/- 5) (D21c)",
        )
    return (
        "PASS",
        f"a1_ps field match ({len(live_names)} running model(s)); B1 uptime advanced {delta:.1f}s over {interval:g}s (D21c)",
    )


def check_push_allowlist(
    push_dir: Optional[Path], allowlist_path: Optional[Path], expected: Any
) -> Tuple[str, str]:
    """D18: the public push set must contain ONLY files on the explicit
    filename allowlist, and no file in the set may contain the seven
    top-level mirror names or the mirror path. The private tokens are
    DERIVED from the coordinator-only expected values (top_level keys +
    root), so this gate file -- itself allowlisted -- contains no private
    literals. Fails closed: any violation aborts the push.
    D18 Amendment A (owner ruling 2026-11-30 18:59 ET): the EXACT root
    string is exempt as a code literal in allowlisted .py source files --
    exact-root occurrences are removed from a .py file's text before the
    scan, so suffix fragments appearing anywhere else still fail, and the
    top-level-name patterns (checked against the unstripped semantics for
    names) still fail inside .py files."""
    if push_dir is None:
        return "SKIP", "--push-dir not provided"
    if allowlist_path is None:
        return "FAIL", "--push-dir given without --allowlist (fail closed)"
    if (
        not isinstance(expected, dict)
        or not isinstance(expected.get("top_level"), dict)
        or not isinstance(expected.get("root"), str)
    ):
        return "FAIL", "expected values lack top_level/root -- leak tokens cannot be derived (fail closed)"
    if not push_dir.is_dir():
        return "FAIL", f"push dir does not exist: {push_dir}"

    allowed = set()
    with allowlist_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            entry = line.strip()
            if entry and not entry.startswith("#"):
                allowed.add(entry)

    present: Dict[str, Path] = {}
    for path in sorted(push_dir.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(push_dir).as_posix()
        if rel.startswith(".git/") or "/.git/" in rel:
            continue
        present[rel] = path

    issues: List[str] = []
    for rel in sorted(set(present) - allowed):
        issues.append(f"file not on the explicit allowlist: {rel}")

    root = expected["root"]
    tokens = [root, "/".join(root.split("/")[-3:]), "/".join(root.split("/")[-2:])]
    patterns: List[Tuple[str, Any]] = [
        ("mirror-path token", re.compile(re.escape(t))) for t in tokens if t
    ]
    for name in expected["top_level"].keys():
        patterns.append(
            ("top-level-name token", re.compile(r"[\"']" + re.escape(name) + r"[\"']"))
        )
        patterns.append(
            ("top-level-name token", re.compile("/" + re.escape(name) + "/"))
        )
        patterns.append(
            ("top-level-name token", re.compile(r"(?m)^" + re.escape(name) + "/"))
        )
    for rel, path in present.items():
        text = path.read_bytes().decode("utf-8", errors="replace")
        if rel in allowed and rel.endswith(".py"):
            # D18 Amendment A: the exact mirror-root string is exempt as a
            # code literal in allowlisted .py source. Removing exact-root
            # occurrences before the scan leaves every other token live:
            # suffix fragments elsewhere, and all top-level-name patterns,
            # still fail inside .py files.
            text = text.replace(root, "")
        for label, pat in patterns:
            if pat.search(text):
                issues.append(f"{label} found in push-set file {rel}")
                break

    if issues:
        summary = "; ".join(issues[:6])
        if len(issues) > 6:
            summary += f" (+{len(issues) - 6} more)"
        return "FAIL", "push set contaminated (fail closed, do not push): " + summary
    absent = sorted(allowed - set(present))
    detail = f"{len(present)} file(s) in push set: all on the explicit allowlist, zero leak hits (D18)"
    if absent:
        detail += f"; {len(absent)} allowlisted file(s) not present yet"
    return "PASS", detail


def check_scorecard_guard(
    scorecard_dir: Optional[Path], guard: Optional[str]
) -> Tuple[str, str]:
    """D21(b)/D27: before Phase 4, NO scorecard-*.json may exist (the
    Phase-3 panel renders an explicit 'not generated' state instead);
    after Phase 4 the guard inverts and scorecards must be present."""
    if guard is None:
        return "SKIP", "--scorecard-guard not provided"
    if scorecard_dir is None:
        return "FAIL", "--scorecard-guard given without --scorecard-dir"
    found = (
        sorted(p.name for p in scorecard_dir.glob("scorecard-*.json"))
        if scorecard_dir.is_dir()
        else []
    )
    if guard == "absent":
        if found:
            return "FAIL", f"scorecard file(s) present before Phase 4: {found} (D21b)"
        return "PASS", "no scorecard-*.json present (D21b)"
    if not found:
        return "FAIL", "no scorecard-*.json found, but the post-Phase-4 guard expects them (D27)"
    return "PASS", f"scorecard file(s) present as expected post-Phase-4: {found} (D27)"


def is_sidecar_path(rel_path: str) -> bool:
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    if any(p in SIDECAR_COMPONENTS for p in parts):
        return True
    base = parts[-1] if parts else ""
    return base in SIDECAR_BASENAMES or base.startswith("._")


def load_manifest(path: Path) -> Dict[str, Tuple[str, str]]:
    """Manifest lines: relpath|size|mtime (rsplit so paths may contain '|')."""
    out: Dict[str, Tuple[str, str]] = {}
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.rsplit("|", 2)
            if len(parts) != 3:
                continue
            out[parts[0]] = (parts[1], parts[2])
    return out


def check_ro_integrity(
    baseline_manifest: Optional[Path],
    current_manifest: Optional[Path],
    sample_file: Optional[Path],
    mirror_root: Optional[Path],
) -> Tuple[str, str]:
    """D6: mirror read-only integrity. (a) Manifest diff: any non-sidecar
    added/removed/changed path FAILs; a diff of exclusively macOS sidecar
    paths is a logged waiver. (b) ro_sample_sha256.txt re-verification:
    every sampled file's SHA-256 recomputed under the mirror root."""
    if baseline_manifest is None and sample_file is None:
        return "SKIP", "no --ro-baseline-manifest or --ro-sample provided"

    details: List[str] = []
    if baseline_manifest is not None:
        if current_manifest is None:
            return "FAIL", "--ro-baseline-manifest given without --ro-current-manifest"
        base = load_manifest(baseline_manifest)
        cur = load_manifest(current_manifest)
        changed = sorted(
            p for p in set(base) | set(cur) if base.get(p) != cur.get(p)
        )
        non_sidecar = [p for p in changed if not is_sidecar_path(p)]
        sidecar = [p for p in changed if is_sidecar_path(p)]
        if non_sidecar:
            summary = "; ".join(non_sidecar[:6])
            if len(non_sidecar) > 6:
                summary += f" (+{len(non_sidecar) - 6} more)"
            return "FAIL", f"mirror manifest diff on {len(non_sidecar)} non-sidecar path(s): {summary}"
        if sidecar:
            details.append(f"manifest identical except {len(sidecar)} sidecar path(s) (D6 waiver)")
        else:
            details.append("manifest identical to baseline")

    if sample_file is not None:
        if mirror_root is None:
            return "FAIL", "--ro-sample given without --mirror-root"
        verified = 0
        with sample_file.open("r", encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
        for line in lines:
            parts = line.split(None, 1)
            if len(parts) != 2:
                return "FAIL", f"ro_sample line malformed: {line!r}"
            expected_sha, rel = parts[0].lower(), parts[1].lstrip("*")
            target = mirror_root / rel
            if not target.is_file():
                return "FAIL", f"ro_sample file missing under mirror: {rel}"
            digest = hashlib.sha256()
            with target.open("rb") as fh2:
                for chunk in iter(lambda: fh2.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != expected_sha:
                return "FAIL", f"ro_sample sha256 mismatch: {rel}"
            verified += 1
        details.append(f"ro_sample {verified} file(s) re-verified")

    return "PASS", "; ".join(details)


def check_probe_freshness(state: Any, max_age: Optional[float]) -> Tuple[str, str]:
    if max_age is None:
        return "SKIP", "--max-probe-age not provided"
    if max_age < 0:
        return "FAIL", f"invalid --max-probe-age: {max_age}"
    if not isinstance(state, dict):
        return "FAIL", "state is not a JSON object"

    nodes = state.get("nodes")
    if not isinstance(nodes, list):
        return "FAIL", "state.nodes is missing or not a list"

    now = datetime.now(timezone.utc)
    issues: List[str] = []
    checked = 0
    max_observed = 0.0

    def verify_probe(label: str, raw_ts: Any) -> None:
        nonlocal checked, max_observed
        dt = parse_rfc3339(raw_ts)
        if dt is None:
            issues.append(f"{label} invalid RFC3339 timestamp: {raw_ts!r}")
            return
        age = abs((now - dt).total_seconds())
        checked += 1
        if age > max_observed:
            max_observed = age
        if age > max_age:
            issues.append(f"{label} age {age:.1f}s exceeds {max_age:g}s")

    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            issues.append(f"nodes[{idx}] is not an object")
            continue
        label = f"nodes[{idx}]({node.get('name', '?')}).probed_at"
        if "probed_at" not in node:
            issues.append(f"{label} missing")
            continue
        verify_probe(label, node.get("probed_at"))

    worker = state.get("b1_worker")
    if worker is not None:
        if not isinstance(worker, dict):
            issues.append("b1_worker is not an object")
        elif "probed_at" not in worker:
            issues.append("b1_worker.probed_at missing")
        else:
            verify_probe("b1_worker.probed_at", worker.get("probed_at"))

    if issues:
        summary = "; ".join(issues[:5])
        if len(issues) > 5:
            summary += f" (+{len(issues) - 5} more)"
        return "FAIL", summary

    return (
        "PASS",
        f"{checked} probe timestamp(s) within {max_age:g}s (max age {max_observed:.1f}s)",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate fleet_state.json acceptance gates.")
    parser.add_argument("--state", required=True, type=Path, help="Path to fleet_state.json")
    parser.add_argument("--census", default=None, type=Path, help="Legacy alias for --expected (census.json)")
    parser.add_argument(
        "--expected",
        default=None,
        type=Path,
        help="Path to expected.local.json (D18: coordinator-only expected values, untracked, outside the staging dir)",
    )
    parser.add_argument("--schema", required=True, type=Path, help="Path to schema.json")
    parser.add_argument("--nonce", default=None, help="Expected b1 nonce (fresh per run, never committed)")
    parser.add_argument(
        "--max-probe-age",
        type=float,
        default=None,
        help="Maximum allowed probe age in seconds",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="D15: print check names + status only (for fix briefs; never expected/actual values)",
    )
    # D13
    parser.add_argument("--catalog-manifest", default=None, type=Path, help="Builder catalog manifest (path|size|mtime) for the per-record join")
    parser.add_argument("--baseline-manifest", default=None, type=Path, help="Canonical baseline manifest (manifest_tool.py output)")
    # D18
    parser.add_argument("--push-dir", default=None, type=Path, help="Staged push set directory (D18 allowlist + leak grep)")
    parser.add_argument("--allowlist", default=None, type=Path, help="Explicit push filename allowlist (push-allowlist.txt)")
    # D21
    parser.add_argument("--scorecard-dir", default=None, type=Path, help="Directory guarded for scorecard-*.json presence/absence")
    parser.add_argument("--scorecard-guard", default=None, choices=("absent", "present"), help="absent = pre-Phase-4 (D21b); present = post-Phase-4 inversion (D27)")
    parser.add_argument("--a1-base-url", default=DEFAULT_A1_BASE_URL, help="A1 Ollama base URL for coordinator-side live probes")
    parser.add_argument("--freshness-interval", type=float, default=30.0, help="Seconds between the two /api/state probes in freshness_live (D21c)")
    # D27
    parser.add_argument("--a1-tags", default=None, type=Path, help="Fresh coordinator /api/tags capture for the field-for-field compare")
    # D1
    parser.add_argument("--b1-telemetry", default=None, type=Path, help="Path to b1_telemetry.json")
    parser.add_argument("--b1-telemetry-schema", default=None, type=Path, help="Path to b1_telemetry.schema.json")
    parser.add_argument("--b1-boot-id", default=None, help="boot_id from the coordinator's independent SSH read of B1")
    parser.add_argument("--b1-hostname", default=None, help="hostname from the coordinator's independent SSH read of B1")
    # D3
    parser.add_argument("--remote-sha", default=None, help="GitHub main tip recorded after connector push")
    parser.add_argument("--mini-head", default=None, help="git rev-parse HEAD on the mini clone")
    parser.add_argument("--b1-head", default=None, help="git rev-parse HEAD on B1")
    parser.add_argument("--manifest-pre", default=None, help="Tracked-file manifest hash computed pre-push")
    parser.add_argument("--manifest-mini", default=None, help="Tracked-file manifest hash recomputed on the mini")
    parser.add_argument("--manifest-b1", default=None, help="Tracked-file manifest hash recomputed on B1")
    # D4
    parser.add_argument("--scorecard", default=None, type=Path, help="Path to phase4_scorecard.json")
    parser.add_argument("--scorecard-schema", default=None, type=Path, help="Path to phase4_scorecard.schema.json")
    # D5
    parser.add_argument("--app-base-url", default=None, help="Atlas app base URL, e.g. http://100.121.176.85:8799")
    # D6
    parser.add_argument("--mirror-root", default=None, type=Path, help="Records mirror root (for ro_sample verification)")
    parser.add_argument("--ro-baseline-manifest", default=None, type=Path, help="Baseline path|size|mtime manifest")
    parser.add_argument("--ro-current-manifest", default=None, type=Path, help="Current path|size|mtime manifest")
    parser.add_argument("--ro-sample", default=None, type=Path, help="ro_sample_sha256.txt to re-verify")
    args = parser.parse_args()

    expected_path = args.expected or args.census
    if expected_path is None:
        parser.error("one of --expected (D18) or --census is required")

    state = load_json(args.state, "state")
    census = load_json(expected_path, "expected values")
    schema = load_json(args.schema, "schema")

    a1_tags = load_json(args.a1_tags, "a1_tags capture") if args.a1_tags else None
    telemetry = load_json(args.b1_telemetry, "b1_telemetry") if args.b1_telemetry else None
    telemetry_schema = (
        load_json(args.b1_telemetry_schema, "b1_telemetry schema") if args.b1_telemetry_schema else None
    )
    scorecard = load_json(args.scorecard, "scorecard") if args.scorecard else None
    scorecard_schema = (
        load_json(args.scorecard_schema, "scorecard schema") if args.scorecard_schema else None
    )

    ordered_checks = [
        ("schema_valid", check_schema_valid(state, schema)),
        ("counts_match_census", check_counts_match_census(state, census)),
        ("catalog_join", check_catalog_join(args.catalog_manifest, args.baseline_manifest)),
        ("a1_models_present", check_a1_models_present(state, a1_tags)),
        ("no_stub_paths", check_no_stub_paths(state)),
        ("b1_nonce", check_b1_nonce(state, args.nonce)),
        (
            "b1_telemetry",
            check_b1_telemetry(telemetry, telemetry_schema, args.nonce, args.b1_boot_id, args.b1_hostname),
        ),
        ("probe_freshness", check_probe_freshness(state, args.max_probe_age)),
        (
            "sync_three_way",
            check_sync_three_way(
                args.remote_sha, args.mini_head, args.b1_head,
                args.manifest_pre, args.manifest_mini, args.manifest_b1,
            ),
        ),
        ("push_allowlist", check_push_allowlist(args.push_dir, args.allowlist, census)),
        ("scorecard_guard", check_scorecard_guard(args.scorecard_dir, args.scorecard_guard)),
        ("scorecard_votes", check_scorecard_votes(scorecard, scorecard_schema)),
        ("app_endpoint", check_app_endpoint(args.app_base_url, census, args.a1_base_url)),
        (
            "freshness_live",
            check_freshness_live(args.app_base_url, args.a1_base_url, args.freshness_interval),
        ),
        (
            "ro_integrity",
            check_ro_integrity(
                args.ro_baseline_manifest, args.ro_current_manifest, args.ro_sample, args.mirror_root
            ),
        ),
    ]

    results: Dict[str, Dict[str, str]] = {}
    for name, (status, detail) in ordered_checks:
        shown_detail = "" if args.redact else detail
        results[name] = {"status": status, "detail": shown_detail}
        if args.redact:
            # D15: fix briefs carry check names + pass/fail only.
            print(f"[{status}] {name}")
        else:
            print(f"[{status}] {name}: {detail}")

    overall = (
        "PASS"
        if all(entry["status"] in ("PASS", "SKIP") for entry in results.values())
        else "FAIL"
    )
    print(json.dumps({"accept_version": ACCEPT_VERSION, "checks": results, "overall": overall}))
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
