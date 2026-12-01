# B1 (BBRB1) Remediation Runbook — RUN-01, 2026-11-30

How BBRB1 was brought back as a reachable, verifiable fleet node, and the
standing route for future workloads.

## Symptom

- The legacy SSH route to B1 was unusable from the mini (tailnet-policy
  denial when attempted as the wrong user; the pre-existing key/queue-runner
  path was broken). B1 itself was healthy on the LAN.

## Fix applied

1. **Fleet key route (the sanctioned path, pin it verbatim in every
   brief):** from the mini —
   `ssh -i ~/.ssh/bbwm1-fleet spunk@192.168.1.220`
   (B1: hostname `bbrb1`, Ubuntu 24.04.5, LAN 192.168.1.220, Tailscale
   100.126.252.5, Wi-Fi only until the Dec 5–6 cabling/surgery window.)
   The B1-side authorized key was installed with the owner's hands via a
   LAN-served one-shot script from the mini; the temporary HTTP server used
   for that install was closed immediately after. SSH mini→B1 verified
   working the same evening.
2. **Wi-Fi power save OFF** (B1 console, owner-executed, verified by
   read-back): `sudo iw dev wlp6s0 set power_save off` → `Power save: off`.
   Runtime-only; persistence is a Dec 5–6 surgery item (NetworkManager /
   udev rule) once Ethernet lands.
3. **Clock discipline (D20):** NTP synced, offset ≈ 0s on direct read —
   telemetry timestamps from B1 are trustworthy for freshness windows.
4. **BIOS (owner-verified from photos):** Gigabyte Z170XP-SLI, BIOS F21 —
   Wake-on-LAN **Enabled**, ErP **Disabled**, AC BACK set to **Always On**
   (power-recovery after outage). Wake model, settled: WoL works from full
   shutdown, does not work from suspend (s2idle); RTC self-wake from
   suspend is proven. OFF segments end in full shutdown (mini sends the
   magic packet); STANDBY segments suspend with an RTC timer set first.

## Verification pattern (reuse for future B1 workloads)

- Telemetry is only trusted through the nonce channel: coordinator
  generates a fresh nonce in-session (never written to any file), invokes
  `b1_worker.py` on B1 with the nonce in the environment only, and verifies
  `sha256("nonce|hostname|boot_id|utc_ts")` plus boot_id/hostname against
  independent SSH reads and a ≤120s timestamp age. RUN-01 Phase 2:
  verified, age 3.7s.
- Live uptime cross-check: the atlas app reads B1's `/proc/uptime` over
  the same fleet-key SSH route at request time; a coordinator-side read
  seconds later must agree within timing slop (RUN-01: 5166.65 served vs
  5167.07 direct, ~2s apart).

## Known remaining items (Dec 5–6 surgery window)

- Ethernet cabling (B1 is Wi-Fi-only until then).
- Dual-3090 GPU install + PSU/RAM work; re-verify Ollama service after.
- Persist Wi-Fi power_save off (or retire it once wired).
