# Compatibility Contract

A root CA outlives the software that made it. Discs, HSMs, paper shares and
issued certificates from every release have to keep working, so the formats
below only change on purpose, and never in a way that locks out something that
already exists.

Each section names the tests that hold it. If one of them fails, change the
code. Do not change the test or a fixture unless the format change is intended
and written down here.

---

## What is promised

1. Current code opens every disc, HSM and share made since v0.1.0, and can run
   every operation on them.
2. What current code issues has the same structure as before.
3. A disc written by a newer release may not be readable by an older one. If the
   newest `STATE.JSON` has an unknown field or another `version`, current code
   stops and says so. v0.1.0 and the builds up to December 2026 do not stop:
   they quietly use the one from an earlier session, so a new field has to be
   safe for them.

**Held by** `crates/anodize-tui/src/e2e/compat.rs`, which picks up real CAs left
behind by earlier releases (`crates/anodize-tui/tests/fixtures/`), then signs,
revokes, re-keys and migrates them.

## Disc

- Write-once media. Each session is one track holding a complete ISO 9660
  Level 2 image.
- A session's image contains one directory per session so far. Names are
  `YYYYMMDDTHHMMSS_nnnnnnnnnZ` in UTC, with the suffix `-landing`, `-intent`,
  `-prepared`, `-record` or `-migrate`.
- The newest session holds the newest version of every file on the disc.
- Addresses in the image are relative to the disc, not to the image.
- `ANODIZE.ID` marks a disc as ours. Without it, an intact `AUDIT.LOG` together
  with a readable `STATE.JSON` does.

| File | Content |
|---|---|
| `ANODIZE.ID` | Marker, from the landing pad session |
| `ROOT.CRT` | Root certificate, DER |
| `<NAME>.CRT` | Issued certificate, DER. A repeated name gets `_1`, `_2`, … |
| `ROOT-CRL-NNN.CRL` | CRL number NNN, DER |
| `REVOKED.TOML` | Revocation list |
| `AUDIT.LOG` | Audit log up to this session |
| `STATE.JSON` | CA state after this session |

`STATE.JSON` has `pending_sss`, in the same form as `sss`, only while a Re-key
is unfinished. Releases without it then see the state from before the Re-key, so
the HSM may refuse the shares they ask for. Finish or undo the Re-key with a
current release; after that they can read the disc again.

**v0.1.0 differs:** no landing pad; one `ROOT.CRL` that is overwritten;
`crl_number` left at 0 after the first CRL; addresses relative to the image;
later sessions do not repeat earlier files; the audit log starts over after a
reboot. Current code reads all of this, and the next session it writes is
complete again. `anodize-validate` still reports these differences as errors,
because on a newer disc they would be signs of tampering.

**Held by** `compat.rs`, the tests in `media/iso9660.rs`, and
`e2e/ceremonies.rs`.

## Audit log

One JSON object per line: `seq`, `timestamp`, `event`, `op_data`, `prev_hash`,
`entry_hash`.

- `entry_hash` is SHA-256 over `seq` (8 bytes, little-endian), `timestamp`,
  `event`, `op_data` as compact JSON, and `prev_hash` as hex text.
- `prev_hash` is the `entry_hash` of the line before. In the first record it is
  the SHA-256 of `profile.toml`.
- `seq` starts at 0 and grows by one.

Events: `cert.root.intent`, `cert.root.issue`, `cert.csr.intent`,
`cert.intermediate.issue`, `cert.revoke.intent`, `cert.revoke`, `crl.intent`,
`crl.issue`, `sss.rekey.intent`, `sss.rekey.prepared`, `sss.rekey`,
`sss.rekey.abandoned`, `hsm.backup.intent`, `hsm.backup.pair`, `hsm.backup.key`,
`disc.sessions_given_up`. Validation depends on these names.

`disc.sessions_given_up` has a `crl_number` that the next CRL must exceed.
Releases without it ignore that, and may reuse the number of a lost CRL.

The last event of an operation that used a YubiHSM has the field `hsm_log`, an
object with the number of the last log entry accounted for, by device ID. It is
missing in records from before December 2026 and with SoftHSM2. Releases without
it ignore it.

**Held by** the unit tests in `anodize-audit`, and by reading the fixtures' logs.

## Shares

A share is written as words, one word per byte: the index, the data, and a
CRC-8/AUTOSAR checksum over both. For the 32-byte PIN that is 34 words.

- The word list has 256 entries and is final.
- Splitting is Shamir over GF(2^8), byte by byte, with the secret at x = 0.
- The commitment in `STATE.JSON` is SHA-256(index, custodian name, data). A
  custodian's name can therefore not be corrected afterwards.
- `pin_verify_hash` is SHA-256(PIN).

**Held by** `wordlist_is_frozen` in `anodize-sss`, and by unlocking the
fixtures' HSMs with their original shares.

## HSM

**YubiHSM 2.** Objects are found by ID, so the IDs are the contract.

| Object | ID | Label | Notes |
|---|---|---|---|
| Factory auth key | 1 | | Deleted at bootstrap |
| Auth key | 2 | `anodize-auth` | Derived from the PIN; all capabilities and domains |
| Signing key | 0x0100 | `key_label` from the profile | P-384; sign-ecdsa and exportable-under-wrap |
| Wrap key | 0x0200 | `anodize-wrap` | AES-256-CCM, shared by paired devices |

Every device is set to log its use for good (force audit and 12 commands at
"fix"), and then stops working when its log is full. Current code empties the
log in time. Spares set up by releases up to December 2026 lack the setting
until the next Key Backup. Those releases can use a spare that has it, just as
they use a primary.

**SoftHSM2** (development only). Tokens are found by `token_label`, keys by
`key_label`.

YubiHSM signatures arrive as DER and SoftHSM ones as r ‖ s. Both are accepted.

**Held by** `crates/anodize-hsm/tests/yubihsm_layout.rs` and
`e2e/yubihsm.rs`, against the `yubihsm` crate's simulated device.

## Certificates and CRLs

- Certificates: v3, ecdsa-with-SHA384, 16-octet random serial. Extension order:
  SKID, AKID (not in the root), BasicConstraints (critical), KeyUsage
  (critical), CRL Distribution Points.
- CRLs: v2, valid for 365 days, extensions CRL Number and AKID.
- CRL dates are UTCTime since September 2026, as RFC 5280 requires. Earlier
  releases wrote GeneralizedTime.

**Held by** `issued_certificates_and_crls_have_not_changed_shape` in
`compat.rs`, which compares new output with files the old releases issued.

## Changing a format

1. Keep reading the old form. Add the new one next to it.
2. Freeze a fixture of the last release that wrote the old form, if there is
   none yet. The README in the fixtures directory says how.
3. Update this page and the changelog in the same commit.
