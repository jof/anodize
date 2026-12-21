# SSS & PIN Management

The HSM PIN is a 32-byte random value, never chosen by an operator. It is split via Shamir Secret Sharing over GF(256) among named custodians. A threshold *k* of *n* custodians must present their shares to reconstruct the PIN for any HSM operation. Shares are never stored digitally — custodians hold paper transcripts.

---

## Shamir Secret Sharing

Implemented in the `anodize-sss` crate. Each byte of the 32-byte PIN is split independently using a random polynomial of degree *k* − 1 in GF(256). Share indices start at 1 (x = 0 is reserved for the secret itself).

### Share format

A share is serialized as: `index (1 byte) ‖ data (32 bytes) ‖ CRC-8 checksum (1 byte)`.

- **Index**: the x-coordinate (evaluation point), 1-indexed.
- **Data**: the y-values — one byte per byte of the original secret.
- **CRC-8**: CRC-8/AUTOSAR (polynomial 0x2F) over `[index] ‖ data`. Branchless implementation using arithmetic masking.
- **Zeroize**: share data is zeroized on drop.

### Wordlist encoding

Shares are encoded as human-readable words from a fixed 256-word list (one word per byte). A 32-byte PIN produces 34 words per share (1 index + 32 data + 1 checksum). Operators transcribe the words onto paper.

Tab-autocomplete and per-word validation are provided during share entry. `prefix_matches()` returns candidate words matching a typed prefix.

### Share commitments

Each share has a SHA-256 commitment stored in `STATE.JSON`:

```
commitment = SHA-256(index ‖ custodian_name ‖ y_bytes)
```

At quorum time, the presented share is checked against its commitment before reconstruction proceeds. This prevents:
- **Share-index spoofing**: changing the index and recomputing the checksum still fails the commitment.
- **Cross-custodian substitution**: the custodian name is bound into the commitment.

### PIN verification hash

`SHA-256(pin_bytes)` is stored as `pin_verify_hash` in `STATE.JSON`. After reconstructing the PIN from threshold shares, the TUI verifies the hash before attempting HSM login — avoiding wasting HSM retry attempts on transcription errors.

---

## SSS generation counter

`SssMetadata.generation` starts at 1 during `InitRoot` and increments on every `RekeyShares`. The generation number is displayed in the share reveal and share input screens (e.g., "Generation 2 — Share 1 of 3") so custodians can distinguish current shares from obsolete ones.

---

## STATE.JSON: SSS metadata

```json
{
  "sss": {
    "generation": 1,
    "threshold": 2,
    "total": 3,
    "custodians": [
      { "name": "Alice", "index": 1 },
      { "name": "Bob",   "index": 2 },
      { "name": "Carol", "index": 3 }
    ],
    "pin_verify_hash": "abcd1234...",
    "share_commitments": [
      "sha256hex_for_alice...",
      "sha256hex_for_bob...",
      "sha256hex_for_carol..."
    ]
  }
}
```

Validation rules (enforced by `SessionState::validate()`):
- `threshold >= 2`
- `total >= threshold`
- `custodians.len() == total`
- `share_commitments.len() == total`
- Custodian indices are 1..=total, unique

---

## PIN rotation (RekeyShares)

`RekeyShares` performs a full PIN rotation — the HSM authentication credential is replaced, not merely re-split among new custodians. The protocol:

1. **Check the disc** has room for the Re-key and for finishing or undoing it later (5 sessions).
2. **Commit the intent** to disc.
3. **Reconstruct the old PIN** from a quorum of existing shares.
4. **Check every fleet HSM** is connected and accepts the old PIN. Otherwise stop: nothing was changed.
5. **Generate a new random 32-byte PIN** via the system CSPRNG, and split it among the new custodians (new names, new threshold).
6. **Distribute shares** (ShareReveal phase — one at a time, hidden by default, revealed on `[S]` press).
7. **Verify all shares** — every new custodian re-enters their share word by word. The TUI reconstructs the PIN from them and compares it with the generated value.
8. **Commit the new share details** to disc, as `pending_sss` in `STATE.JSON`, next to the old ones in `sss`.
9. **Change the PIN on every fleet HSM**, then ask each one whether it accepts the new PIN and refuses the old one.
10. **Commit the record**, which moves the new share details to `sss` and drops `pending_sss`.

Until step 8 the old shares are valid. From step 10 on the new ones are. In between the disc knows both sets, so whichever PIN an HSM has, there are shares on record for it. **Custodians keep their old shares until the ceremony says it is complete.**

Each set of shares has a generation number, shown when shares are entered. A number is never used twice, even if its Re-key was undone.

### Failure recovery

- **Before step 9**: no PIN was changed, and the old shares stay valid. If the new share details did reach the disc, the Re-key counts as unfinished.
- **An HSM fails in step 9**: the old PIN is put back on the others. If every HSM confirms it, the disc records `sss.rekey.abandoned` and the old shares stay valid. Otherwise the Re-key is unfinished.
- **Power loss, or a disc failure in step 10**: the Re-key is unfinished.

While a Re-key is unfinished the operation menu says so, and operations that need an HSM are refused. The disc can still be validated and migrated. **Keep both sets of shares**, connect every HSM, and select Re-key again. It offers two ways out:

| | Finish | Undo |
|---|---|---|
| Valid afterwards | new shares | old shares |
| Needs a quorum of | the new shares | the old shares |
| and also, if some HSM has the other PIN | the old shares | the new shares |

If an HSM is lost or broken, it can be removed from the fleet at this point, as long as another one works. The audit log names it in `removed_devices`. It may still hold the CA key, so lock it away or destroy it. Key Backup can enroll it again.

If this ceremony is interrupted too, run it again.

### A Re-key that the disc knows nothing about

Releases up to June 2026 changed the PIN first and wrote the disc last. If that write failed, the disc accepts only the old shares and the HSM only the new ones. v0.1.0 did not even record that a Re-key was started, so the program cannot detect this. It shows as an HSM that refuses the PIN of the old shares.

The new cards still hold the PIN. Select Re-key, then **[2] Recover**, with:

- a quorum of the new cards, all from the same Re-key,
- the names of all new custodians, in the order of the share numbers on their cards, and the threshold,
- at least one HSM of the fleet.

The disc cannot check these shares, so the HSM has to: nothing is written unless one accepts the PIN. A quorum determines every other share, so the commitments of all custodians can be written, also of those who are not there. They go to disc as `pending_sss`, and no HSM is changed. From there on it is an unfinished Re-key: select Re-key again to finish or undo it.

Names that are spelled differently than in the lost Re-key do no harm. They are what the disc will show from then on.

This eliminates the risk that former custodians could reconstruct the original PIN after losing custodianship.

---

## Share display invariants

- **No secrets on terminal**: the HSM PIN is never displayed. SSS shares are the one controlled exception.
- **One-way reveal**: the `[S]` key is a latch — it reveals but never hides. A `⚠ REVEALED` indicator tracks exposure.
- **Sequential display**: shares are shown one at a time. The screen is cleared before the next custodian steps forward.
- **tty2 mirror exclusion**: the TUI mirrors its status log to tty2 for audit trail, but secrets are excluded from this mirror.

---

## Related documents

- **[Architecture](architecture.md)** — `anodize-sss` crate details
- **[Ceremony Pipeline](ceremony-pipeline.md)** — RekeyShares operation lifecycle
- **[HSM Fleet & Key Backup](hsm-fleet.md)** — PIN propagation to backup devices
