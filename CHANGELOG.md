# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Compatibility

- CAs created with v0.1.0 work again. Their discs were refused, and all but the
  first session on them could not be read.
- CRL dates are UTCTime, as RFC 5280 requires. Earlier releases wrote
  GeneralizedTime.
- `docs/compatibility.md` lists the formats that must not change, and the tests
  that hold them.

### Changed

- Re-key writes the new share details to disc before it changes any PIN. If it
  is interrupted, the operation menu says so, and Re-key then finishes or undoes
  it. Before, a disc failure at the end left a CA that no shares could open.
- Re-key checks that every HSM of the fleet is connected before it hands out new
  shares, and needs room for 5 sessions on the disc.
- An HSM that was lost can be removed from the fleet while finishing or undoing
  a Re-key.
- Re-key can recover a CA that an earlier release locked out: one whose HSM has
  the PIN of the new shares while the disc only knows the old ones. Messages
  about a refused PIN say so.
- `anodize-recover` accepts both sets of shares while a Re-key is unfinished.
- Setup stops at a disc whose newest session cannot be read. Going on without it
  needs a confirmation, which is recorded on the disc, and the next CRL skips
  the numbers that the lost session may have used.
- Validation, setup and the disc inspector name every track that cannot be read.
- Disc Sync refuses a disc whose newest session cannot be read.
- Validation compares the log of every connected YubiHSM with the disc, and
  reports any use of the CA key since the last operation. If it cannot, or if
  the operator skips it, the report says so. For this, every operation records
  how far it emptied each HSM's log.
- Key Backup turns on the permanent audit log on both YubiHSMs, also on spares
  that are already in use.
- Setup says so when a disc is nearly full.
- Disc Sync writes the next session only when the drive has confirmed the one
  before it, and offers to check again if it has not.
- Setup stops at a disc whose newest `STATE.JSON` or `REVOKED.TOML` cannot be
  used, and says so if a newer release wrote it.

### Fixed

- The operation menu called a new disc with only its landing pad a legacy disc.
- A session that could not be read was skipped without telling anybody. If it was
  the newest, its revocations were forgotten, and the next CRL reused its number.
- A `STATE.JSON` or `REVOKED.TOML` that could not be parsed was silently replaced
  by an older one, or by none. This also happened with discs of newer releases.
- Validation never offered to compare the HSM's log, and passed without saying
  so. The comparison itself would have failed on nearly every CA.
- Validation reported an error if two HSMs of a fleet took turns.
- Spare YubiHSMs did not enforce their audit log, so they could be used without
  leaving a trace.
- A YubiHSM with a full log failed in the middle of a ceremony.
- A disc without any readable session was taken for a blank one.
- One HSM that refused the PIN kept the others in the fleet from being used.
- InitRoot was not refused on a disc that already has a CA. With a fresh HSM it
  ran to the end, and the new CA took the place of the old one.
- A disc that was swapped after setup was written to unseen, even one of another
  CA. Now nothing is written unless the disc is the one that was scanned. If not,
  the ceremony waits until the right one is back.
- Disc Migration did not check that the new disc is blank.
- InitRoot could pick an HSM that was already in use instead of a fresh one.
- Re-key always failed on a CA with an HSM in its fleet.
- A revoked serial with an odd number of digits was silently left out of CRLs,
  and `keyCompromise` was recorded as "unspecified".
- The last operation that fits on a BD-R could never be confirmed.
- A full disc was refused, so the CA on it could not be moved to a new one.
- Disc Sync refused every current disc.
- Disc Sync went on, and reported success, after a failed verification.
- After a failed verification, retrying could pass without checking enough, or
  never pass after a migration.
- After an interrupted burn, the next session could be hidden, and reading the
  disc could run out of memory.
- The disc writer crashed at about 41 files or 48 sessions, after the HSM had
  already signed.
- Audit records were not checked to follow one another, and
  `anodize-validate` skipped its audit checks on current discs.
- A key pressed twice could answer the next prompt.

### Security

- Updated crates with published vulnerabilities, among them timing leaks in the
  elliptic-curve arithmetic (RUSTSEC-2026-0385, -0387, -0662).

### Testing

- Whole ceremonies now run in process, on an emulated write-once drive, with
  SoftHSM2 or simulated YubiHSMs. See `docs/testing.md`.

---

## [0.0.1] — 2026-04-26

Initial proof-of-concept release. All core subsystems are implemented and
integrated into a bootable NixOS appliance ISO. The key ceremony workflow
runs end-to-end against SoftHSM2 in development and is structured to run
against a YubiHSM 2 in production.

### Added

- **`anodize-hsm`** — Pluggable HSM abstraction layer. `HsmBackend` trait
  handles device lifecycle (probe, bootstrap, open session); `Hsm` trait
  handles session operations (login, sign, key generation). Two backends:
  `SoftHsmBackend` (PKCS#11 via `cryptoki` for SoftHSM2, dev/CI) and
  `YubiHsmBackend` (native USB via `yubihsm` crate for YubiHSM 2, production).
  `HsmActor` wraps any `Box<dyn Hsm>` in a dedicated thread + rendezvous
  channel so `!Sync` session handles are safe to use from multi-threaded
  callers. The `create_backend()` factory instantiates the appropriate backend
  from the `backend` field in `profile.toml`.

- **`anodize-ca`** — X.509 operations. Issues root certificates, signs
  intermediate CSRs, and produces CRLs via P-384/ECDSA. Private key material
  never leaves the HSM. CSR self-signature is verified before any field is
  parsed; only a fixed extension allowlist (BasicConstraints, KeyUsage, SKID,
  AKID, CDP) is copied; all others are rejected.

- **`anodize-audit`** — Hash-chained JSONL audit log. Each entry's
  `prev_hash` commits to the previous entry; the genesis entry's `prev_hash`
  is `SHA-256(root_cert_DER)`, binding the log irreversibly to the ceremony
  that produced it. Arithmetic and chain-verification helpers included.

- **`anodize-config`** — TOML profile loader (`profile.toml` on the USB
  stick). Defines `HsmBackendKind` enum (`Softhsm`, `Yubihsm`) for backend
  selection via the `backend` field in `[hsm]`.

- **`anodize-tui`** — ratatui ceremony binary. Full flow: HSM login (with
  randomised display length to prevent PIN-length disclosure), key
  generation vs. reuse selection, root certificate issuance, audit log
  genesis, disc burn, USB export. Runs on both tty1 (framebuffer) and
  ttyS0 (serial, 115200 baud).

- **Disc lifecycle** (`media/` inside `anodize-tui`) — pure-Rust SG_IO
  SCSI/MMC driver, ISO 9660 Level 2 writer, Sequential Access Only (SAO)
  burn to write-once optical media without depending on any external tool.
  Disc capacity is detected and a session limit is enforced before the first
  write.

- **Write-ahead log** — an intent session record is written to disc before
  the HSM key operation. This establishes the disc-before-USB ordering
  invariant at the software level.

- **`anodize-sentinel`** — terminal gatekeeper. Acquires an `flock` on
  `/run/anodize/ceremony.lock` before exec-ing the ceremony binary,
  preventing two terminals from running a ceremony simultaneously. Holds
  `CAP_SYS_BOOT` (via a capability wrapper) for the power-off option;
  emits an ANSI RIS reset before display to clear any prior terminal state.

- **NixOS appliance ISO** — air-gapped bootable image. No network stack,
  ephemeral `tmpfs` root (nothing survives reboot), read-only squashfs,
  instant GRUB timeout, auto-login to the ceremony shell on both tty1 and
  ttyS0, udev rules for YubiHSM 2 and optical drives, minimal capability
  wrappers (no setuid). Built via `nix build .#iso`.

- **Dev ISO** (`nix build .#cdemu-iso`) — identical NixOS configuration with
  `dev-softhsm-usb` feature enabled. SoftHSM2 on a profile USB substitutes
  for the YubiHSM. Optical disc writes go through cdemu SCSI generic
  passthrough, exercising the real SG_IO MMC code path (`mmc.rs`,
  `sgdev.rs`) end-to-end in QEMU. A red warning banner in the TUI header
  distinguishes dev builds from production.

- **CI** — GitHub Actions pipeline: `cargo fmt --check`, `cargo clippy`,
  `cargo test` (with SoftHSM2 integration), `cargo deny` (license +
  advisory audit), `nix build` + `nix flake check`, and automated ISO
  release upload on semver-tagged commits.

[0.0.1]: https://github.com/jof/anodize/releases/tag/v0.0.1
