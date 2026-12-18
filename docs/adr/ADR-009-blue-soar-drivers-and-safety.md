# ADR-009: Vendor-neutral SOAR, safety gates and virtual-patch retest (M07, OQ-03)

**Status:** Proposed (Blue Team) · **Date:** 2026-12-18 · **Owner:** Youssef

## Decision

1. **Intents, not commands.** Playbooks produce `ContainmentIntent(action, target)` with
   strictly validated values (IP, host, account, `host|/path`). Drivers translate them.
2. **Drivers (answer to OQ-03):**
   - `lab_proxy` (live): writes `containment.json`; the nginx lab proxy renders it and
     reloads within 5 s. Used for `block_ip`, `isolate_host`, `virtual_patch`.
   - `iptables` (argv built, dry run by default; live with a runner).
   - `fortigate` REST `/api/v2/monitor/user/banned/add_users` (dry run / mock sender).
   - `active_directory` PowerShell `Disable-ADAccount` (dry run).
   Every listed driver runs; dry-run drivers return the exact command as `simulated`.
3. **Safety order:** protected infrastructure (DC, gateway, SIEM/GRC, lab proxy, admin
   accounts) is always refused; low-confidence ML -> human; tier 1/2 -> human approval with
   the XAI rationale; tier 3/4 with confidence >= 0.8 -> automatic. Approve, reject,
   rollback and resolve are audit-logged with the analyst ID.
4. **Virtual patch + retest (M07-04):** a payload-mode patch on the attacked path, plus an
   exact-path patch for every related Red finding on the asset. `vpatch.py` (stdlib only)
   is the single matching logic used by both the nginx proxy and the retest, so they
   cannot disagree. PoCs are replayed with the shared outcome table; `patched` requires a
   passed control check.
5. **Replayers:** `RedLibraryReplayer` uses Ahmed's `red_team.verification.replay` when it
   is installed and a lab transport is approved; until then Standalone Mode uses the
   deterministic `LabTwinReplayer`, which never sends a packet.
