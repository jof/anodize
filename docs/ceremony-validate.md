# Disc Validation Ceremony

Validates the integrity of a ceremony audit disc before and between ceremony
operations. Can be run as a TUI ceremony phase or as a standalone CLI tool.

## Purpose

The Disc Validator answers three questions:

1. **Is the disc consistent?** — sessions form a superset chain, CRL numbers
   don't regress, root cert SHA-256 is constant, and the disc is not
   prematurely finalized.
2. **Is the audit log intact?** — every record's hash chain links correctly
   from genesis through the current session.
3. **Does the HSM agree?** (optional, requires quorum) — was any key used or
   changed since the last operation on the disc? Each YubiHSM keeps its own log
   and cannot be told to stop.

## Checks Performed

### Offline (disc-only)

| Check | Severity | Description |
|---|---|---|
| `disc.finalization` | PASS/ERROR | Disc must be appendable (not finalized) |
| `disc.track[N]` | WARN/ERROR | Track N cannot be read. WARN if its burn was cut off |
| `session.count` | PASS/ERROR | At least one session must exist |
| `session.continuity[N→M]` | PASS/ERROR | Each session's directory listing is a superset of the prior |
| `session.root_cert[N→M]` | ERROR | `root_cert_sha256` must not change between sessions |
| `session.crl_number[N→M]` | ERROR | CRL number must not decrease |
| `session.migration` | PASS | Flags session 0 as a migration from a prior disc |
| `audit.chain[session N]` | PASS/ERROR | Per-session audit log hash chain verification |
| `audit.superset[N→M]` | PASS/ERROR | Later session's audit log is a prefix-superset of earlier |
| `audit.state_hash[N]` | PASS/ERROR | `STATE.JSON` `last_audit_hash` matches actual last record |
| `state.parse[session N]` | WARN/ERROR | `STATE.JSON` can be parsed. WARN if a record session has none |
| `revoked.parse[session N]` | ERROR | `REVOKED.TOML` cannot be parsed |
| `state.rekey_unfinished` | WARN | The last Re-key was neither finished nor undone |
| `audit.sessions_given_up` | WARN | The CA went on without a session that could not be read |

`disc.track` is only checked in the TUI. The standalone tool reads directories,
not tracks.

### Online (comparison with the HSMs' logs)

Every operation empties the log of the HSMs it uses. In its audit record it says
how far, for each HSM: `"hsm_log": {"0011112222": 34}`. Whatever comes after that
entry was not an operation on this disc. These checks are made for each HSM:

| Check | Severity | Description |
|---|---|---|
| `hsm.unlogged_boots` | PASS/ERROR | No boot events were lost to a full log |
| `hsm.unlogged_auths` | PASS/ERROR | No logins were lost to a full log |
| `hsm.enforced` | PASS/WARN | The HSM logs everything that matters, and cannot be told to stop |
| `hsm.continuity` | PASS/WARN/ERROR | No entries are missing after the position on the disc. WARN if the disc has none yet |
| `hsm.auth_key` | PASS/ERROR | Only anodize's login key (0x0002) was used |
| `hsm.unrecorded` | PASS/WARN/ERROR | No key was used or changed after that position. WARN if the HSM refused it |

An operation that failed after it used the HSM, but before its record was on the
disc, shows up as missing entries. The audit log then ends with its intent.

Discs written before December 2026 have one position for all HSMs, in
`STATE.JSON`. It is used if the CA has only ever had one. Otherwise the check
says that it cannot tell, until the next operation with that HSM.

An operation does not compare the log before it empties it. So run this check
**before** the next operation, not after.

If the comparison is not made, the report and the last screen say why.

## TUI Usage

1. Boot the ceremony environment, load the shuttle, and connect every HSM.
2. At the operation selection screen, press **[8] Validate Disc**.
3. Read the report on the disc.
4. If an HSM is connected, press **[1]** to compare the HSMs' logs, and enter a
   quorum of shares.
5. Read the combined report. `VALIDATE.LOG` is then written to the shuttle.

## Standalone CLI

```bash
anodize-validate --staging /run/anodize/staging
```

Reads session subdirectories from the staging path. Each subdirectory should
contain at minimum `AUDIT.LOG` and `STATE.JSON`. A top-level `audit.log`
(combined log) is also checked if present.

### Exit Codes

| Code | Meaning |
|---|---|
| 0 | All checks PASS |
| 1 | At least one WARN, no ERRORs |
| 2 | At least one ERROR |

### Example

```
$ anodize-validate --staging /mnt/ceremony-disc
=== Disc Validation Report ===
8 PASS, 0 WARN, 0 ERROR

[PASS] disc.finalization: Disc is appendable (not finalized)
[PASS] session.count: 3 session(s) found
[PASS] session.continuity[0→1]: Session 1 is a superset of session 0 (2 dirs → 4 dirs)
[PASS] session.continuity[1→2]: Session 2 is a superset of session 1 (4 dirs → 6 dirs)
[PASS] audit.chain[session 0]: 5 records, hash chain valid
[PASS] audit.chain[session 1]: 8 records, hash chain valid
[PASS] audit.chain[session 2]: 12 records, hash chain valid
[PASS] audit.combined_chain: Combined audit.log hash chain verified (12 entries)

--- VALIDATION PASSED ---
```

## When to Run

- **Before every ceremony operation** — run validate to confirm the disc is
  in a good state before signing, revoking, or migrating.
- **After unattended storage** — if the disc was stored and later retrieved,
  validate confirms nothing was altered.
- **During audits** — external auditors can run the standalone validator
  without needing HSM access for the offline checks.

## Architecture

- `crates/anodize-audit/src/validate.rs` — pure validation functions, no
  side effects. Takes parsed `SessionSnapshot` structs and returns `Finding`
  vectors.
- `crates/anodize-hsm/src/lib.rs` — `get_audit_log()` / `drain_audit_log()`
  on the `Hsm` trait; `HsmAuditEntry` / `HsmAuditSnapshot` types.
- `crates/anodize-tui/src/validation.rs` — the checks on a scanned disc.
- `crates/anodize-tui/src/ceremony/scripts/validate_disc.rs` — the ceremony.
- `Session::settle_log` / `Vault::settle_logs` in `ceremony/io.rs` — empty the
  HSMs' logs and return the positions that go into the audit record.

## HSM Audit Log Hardening

Every device gets the following audit configuration when it is taken into use,
the first one during InitRoot and spares during Key Backup. Key Backup also
applies it to devices that are already in use, because releases up to December
2026 set up spares without it. The first two settings cannot be undone without a
factory reset.

1. **Force Audit = Fix** — the HSM will halt rather than silently drop log
   entries when the ring buffer fills.
2. **Per-command audit = Fix** — all ceremony-critical commands
   (`SignEcdsa`, `GenerateAsymmetricKey`, `ExportWrapped`, `ImportWrapped`,
   `PutWrapKey`, `ChangeAuthenticationKey`, …) are permanently set to audit.
3. **Initial log drain** — the bootstrap log entries are drained so the first
   ceremony operation starts with a clean sequence.

A device with a full log (62 entries) refuses to work, so a ceremony empties it
before using the key if fewer than 30 entries are free.
