# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
make test    # cargo test --all -- --test-threads=1
make lint    # cargo clippy --all-targets --all-features -- -D warnings
make fmt     # cargo fmt --all -- --check
make deny    # cargo deny check
make ci      # full CI job locally via act + Docker
```

```sh
# Build ceremony binary with dev features (never use in a real ceremony)
make build-dev

# ISO builds — Nix in Docker, first run 10–30 min, cached after
# Two types (prod / dev) × two architectures (amd64 / arm64)
make prod-amd64        # production ISO (YubiHSM + real optical drive)
make dev-amd64         # dev ISO (SoftHSM2 USB + cdemu inside the VM)
make dev-arm64         # dev ISO for Apple Silicon

# QEMU dev loop — requires dev ISO and fake shuttle; no host cdemu setup needed
make fake-shuttle.img          # 64 MiB FAT profile USB (token init'd during ceremony)
make qemu-dev-nographic    # boot dev ISO amd64 (Ctrl-A X to quit)
make qemu-dev-sdl          # same with SDL graphics window
make qemu-aarch64          # boot dev ISO arm64 (Apple Silicon via HVF)
make qemu-nographic        # boot production ISO (no-graphics)
make ssh-dev               # SSH into running dev VM

# After a dev session, inspect the BD-R disc image on the host:
ls dev-disc/test-bdr.img
```

`--test-threads=1` is used in `make test` as a safe default. It is required for `anodize-hsm` and `anodize-ca` integration tests because `init_test_token()` resets a token store shared by all tests in one binary. Pure-logic crates (`anodize-config`, `anodize-audit`) do not need it.

### Running a single test

```sh
cargo test -p anodize-hsm p384_keygen_sign_verify -- --test-threads=1
cargo test -p anodize-audit hash_chain_arithmetic   # no flag needed
```

### HSM integration tests

Tests that need SoftHSM2 use the `anodize-testkit` crate (dev-dependency only). `softhsm::module()` finds the library (`SOFTHSM2_MODULE`, then well-known paths), and `softhsm::init_test_token(label)` resets a per-crate token store under `target/test-softhsm/` and sets `SOFTHSM2_CONF`. No environment setup is needed when `softhsm2` is installed from the distro.

If SoftHSM2 is missing the tests print `SKIP` and pass. Set `ANODIZE_REQUIRE_SOFTHSM=1` (CI does) to make that a failure instead.

## Architecture

### Workspace structure

Five library crates plus one binary crate.

| Crate | Role | Status |
|---|---|---|
| `anodize-hsm` | HSM abstraction (pluggable backends) | Implemented |
| `anodize-ca` | X.509 cert/CRL/CSR | Implemented |
| `anodize-audit` | Hash-chained JSONL log | Implemented |
| `anodize-config` | TOML profile loader | Implemented |
| `anodize-tui` | Ceremony binary (ratatui) | Implemented |

### HSM abstraction layer (`anodize-hsm`)

Two traits form the central seam (`crates/anodize-hsm/src/lib.rs`). All signing happens inside the HSM; private key material never crosses into the process.

- **`HsmBackend`** trait: device lifecycle — `probe_token`, `list_tokens`, `bootstrap`, `open_session`. Returns `Box<dyn Hsm>`.
- **`Hsm`** trait: session operations — `login`, `logout`, `find_key`, `generate_keypair`, `sign`, `public_key_der`, `list_slot_details`.

Three implementations:

- **`SoftHsmBackend` / `Pkcs11Hsm`** (`softhsm.rs`): opens SoftHSM2 via PKCS#11 `dlopen`. Locates the module from `SOFTHSM2_MODULE` env var or well-known paths. Finds tokens by label (not slot index). Used in dev/CI.

- **`YubiHsmBackend` / `YubiHsmSession`** (`yubihsm_backend.rs`): talks to YubiHSM 2 over native USB HID via the `yubihsm` crate + `libusb`. No PKCS#11 wrapper or connector daemon needed. Used in production.

- **`HsmActor`**: wraps any `Box<dyn Hsm>` on a dedicated thread with `SyncSender<HsmRequest>` rendezvous channels. `HsmActor` is `Send + Sync + Clone` and is the type to use everywhere outside the HSM crate.

The factory function `create_backend(kind: HsmBackendKind)` instantiates the appropriate backend from the `backend` field in `profile.toml`.

### X.509 signing bridge (`anodize-ca`)

`x509-cert`'s builder API requires a signer implementing `signature::Keypair + spki::DynSignatureAlgorithmIdentifier`. The bridge is `P384HsmSigner<H: Hsm>` in `crates/anodize-ca/src/lib.rs`:

- Constructed with a `KeyHandle` and a `p384::ecdsa::VerifyingKey` (parsed from `hsm.public_key_der()`)
- `try_sign(msg)` calls `hsm.sign(key, EcdsaSha384, msg)` → parses the 96-byte P1363 result → converts to DER via `p384::ecdsa::Signature::try_from(bytes)?.to_der()`
- No CRL builder exists in x509-cert 0.2; `issue_crl` manually constructs `TbsCertList`, signs its DER bytes, calls `to_bitstring()` on the `DerSignature`
- `sign_intermediate_csr` verifies the CSR self-signature before reading any fields

### Ceremony TUI (`anodize-tui`)

Two binaries ship on the ISO:

- **`anodize-ceremony`** (`src/main.rs`): ratatui TUI. Setup (clock, shuttle, HSM, disc) runs once; then each operation is a straight-line script in `src/ceremony/scripts/` against the `Operator`, `Vault` and `Archive` traits. A record can only be committed with the token returned by the intent commit, and artifacts can only be exported with the token returned by the record commit, so write-ahead and disc-before-USB are enforced by types. See `docs/ceremony-scripts.md`.

- **`anodize-sentinel`** (`src/sentinel.rs`): terminal gatekeeper. Acquires an exclusive `flock` on its lock file (`/tmp/anodize-ceremony.lock` unless `--lock-file` says otherwise) before exec-ing the ceremony binary. Prevents concurrent ceremony runs across multiple TTYs. Offers power-off via `reboot(2)` with `CAP_SYS_BOOT`.

**Write-ahead log (WAL)**: before any HSM key operation, an intent session is committed to disc (`cert.root.intent` AUDIT.LOG entry anchored to SHA-256(profile.toml)). The HSM only signs after that disc commit succeeds. A half-burned session is detectable on resume; the ceremony must refuse to burn a second session to the same disc position.

**Media layer** (`src/media/`): pure-Rust ISO 9660 Level 2 writer (`iso9660.rs`), typed MMC/SCSI disc commands over SG_IO ioctl (`mmc.rs`, `sgdev.rs`), USB partition scanning via sysfs and `nix::mount` (`mod.rs`).

**Dev compile feature** (never enable in a real ceremony):
- `dev-softhsm-usb`: loads a SoftHSM2 token directory from the profile USB instead of the YubiHSM 2. The disc write path (SG_IO MMC via mmc.rs/sgdev.rs) is unchanged — dev testing uses cdemu SCSI generic passthrough so the real write code is exercised.
- Dev builds display a red "DEV BUILD" warning banner so production and dev environments are visually distinct

### Security invariants to preserve

- **Disc before USB**: no cert or CRL may be written to USB until the write-once optical disc commit succeeds. Enforced by the commit tokens in `ceremony/io.rs`.
- **Write-ahead log**: intent committed to disc before HSM key operation. A half-burned session is detectable on resume; the TUI must refuse to burn again at the same disc position.
- **Audit log genesis**: `prev_hash[0]` must be SHA-256(profile.toml bytes) — established as a WAL prerequisite before any key operation. Do not allow a configurable or zero genesis hash.
- **CSR policy**: verify the CSR signature before parsing any fields. Only copy a fixed extension allowlist (BasicConstraints, KeyUsage, SKID, AKID, CDP). Reject all others.
- **PIN handling**: the HSM PIN is always generated as a 32-byte random value and split via SSS. No operator-chosen PINs or external PIN sources.

## Development workflow

### QEMU dev loop

`make test` drives whole ceremonies through the real `App` in process, with an emulated drive and SoftHSM2 or simulated YubiHSMs. Start there; `docs/testing.md` explains the rig. QEMU + the cdemu dev ISO covers what that cannot: the kernel's SG_IO path, the ISO and its services.

The cdemu dev ISO exercises the real SG_IO MMC disc write path (mmc.rs + sgdev.rs) via cdemu SCSI generic passthrough — the same code path used in production, unlike any USB-based substitute.

**One-time setup** (delete files to regenerate):

```sh
make fake-shuttle.img        # profile USB (token init'd during ceremony)
make dev-amd64           # dev ISO — first run is slow, cached after
# or: make dev-arm64     # for Apple Silicon
```

**Each dev session** (no host cdemu/vhba setup needed — runs inside the VM):

```sh
make qemu-dev-nographic       # Ctrl-A X to quit
# or
make qemu-dev-sdl             # SDL window
# Apple Silicon:
make qemu-aarch64             # near-native speed via HVF
```

**SSH into the dev VM** (192.168.2.2 when booted via QEMU):

```sh
# ceremony user — drops into the sentinel TUI (same as ttyS0)
ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no \
    -i scripts/dev-ssh-key ceremony@192.168.2.2

# debug user — bash shell, wheel group (access to /dev/sr*, /dev/vhba_ctl, etc.)
ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no \
    -i scripts/dev-ssh-key debug@192.168.2.2
```

The dev SSH key (`scripts/dev-ssh-key`) must be `chmod 600`. Both users are configured in `nix/dev-iso.nix`; prod ISOs have SSH disabled.

**Three-terminal debug flow** (recommended for TUI development):

```sh
# Terminal 1 — QEMU VM
make clean qemu-aarch64-nographic

# Terminal 2 — ceremony TUI (press Enter at sentinel to start)
make ssh-dev

# Terminal 3 — debug log tail (ceremony.log is created when the ceremony starts)
make ssh-dev-debug
# then inside the debug shell:
tail -f /run/anodize/ceremony.log
```

The ceremony binary writes structured tracing logs to `/run/anodize/ceremony.log` inside the VM. The log file is created when the ceremony binary starts (after pressing Enter at the sentinel screen), so start the tail after that.

**Boot detection**: the VM does not emit a standard `login:` prompt — the ceremony user is auto-logged-in and the sentinel TUI starts immediately. Wait for `"ANODIZE ROOT CA CEREMONY"` or `"Press Enter to begin the ceremony"` to detect that the VM is ready.

**term-cli sessions**: when driving the ceremony via `term-cli`, start the session at **120×60** (or larger) so that share word panels and log views render without clipping. The default 80×24 terminal truncates SSS share words (34 words across ~9 lines don't fit in a 12-row panel). Use `j`/`k` keys to scroll content within TUI panels if the panel is still too short.

```sh
term-cli start --session qemu --cwd /path/to/anodize
term-cli resize --session qemu --cols 120 --rows 60
term-cli run --session qemu "make qemu-aarch64-nographic"
term-cli wait-for --session qemu "Press Enter to begin" --timeout 120
```

**After a session**, inspect the BD-R image on your laptop:

```sh
ls -lh dev-disc/test-bdr.img
# isoinfo, cdemu (if installed), or anodize's own read path for analysis
```

The dev ISO runs `anodize-sentinel` on tty1 and ttyS0. Sentinel execs `anodize-ceremony` built with `dev-softhsm-usb`. The ceremony binary shows a red "DEV BUILD" banner. Inside the guest, vhba + cdemu-daemon start automatically and expose a blank BD-R as `/dev/sr0`.

### End-to-end InitRoot ceremony test

The full InitRoot ceremony can be driven interactively (via SSH or term-cli) or automatically via the expect script:

```sh
# Automated (arm64 on Apple Silicon — default):
rm -f fake-shuttle.img && make fake-shuttle.img
rm -f anodize-dev-arm64.iso && make dev-arm64
rm -f dev-disc/*
expect scripts/e2e-test.expect

# Automated (x86_64 with KVM):
ARCH=amd64 expect scripts/e2e-test.expect
```

The expect script (`scripts/e2e-test.expect`) launches QEMU, SSHes in, and drives the full ceremony flow unattended.  It captures shares during distribution and replays them during verification.  Output goes to `/tmp/anodize-e2e.log`.

**Manual walkthrough** (arm64 via term-cli or SSH):

```sh
# Prerequisites — clean slate
rm -f fake-shuttle.img && make fake-shuttle.img
rm -f anodize-dev-arm64.iso && make dev-arm64
rm -f dev-disc/*

# Start QEMU (Ctrl-A X to quit)
make qemu-aarch64-nographic

# In a second terminal, SSH in
make ssh-dev
```

**Ceremony interaction sequence** (key presses at each screen):

| # | Screen | Key | Notes |
|---|--------|-----|-------|
| 1 | Sentinel | `Enter` | Launches ceremony TUI |
| 2 | Clock Verification | `1` | Confirm time is correct |
| 3 | Profile Loaded | `1` | Detect HSM and continue |
| 4 | HSM Detection | `1` | Acknowledge (token not yet init'd — expected) |
| 5 | Insert Disc | `1` | Confirm disc (cdemu BD-R at /dev/sr0) |
| 6 | Operation Select | `1` | Init root CA |
| 7 | Custodian Setup | type names + `Enter` | Add ≥2 custodians (e.g. "Alice", "Bob") |
| 8 | Threshold Picker | `Tab`, then `Enter` | Default 2-of-2; ↑/↓ to adjust |
| 9 | Share Distribution ×N | `S` to reveal, `Enter` to confirm | **Record every word** — needed in step 10 |
| 10 | Share Verification ×N | type each word + `Space` | Re-enter all words; auto-submits on last word |
| 11 | Key Management | `1` | Generate new P-384 keypair |
| 12 | *Intent burn + HSM bootstrap + keygen* | *(automatic)* | Writes intent to disc, then HSM operations |
| 13 | Certificate Preview | `1` | Proceed to disc write (verify fingerprint first) |
| 14 | Write Confirmation | `1`, then `Enter` | Two-step confirmation |
| 15 | *Disc burn* | *(automatic)* | TAO session write via cdemu SCSI |
| 16 | Disc Done | `1` | Copy artifacts to shuttle |
| 17 | Ceremony Complete | `q` | Done |

**Critical detail — share capture**: during step 9, each share is displayed as kebab-case word groups (e.g. `acid-cope-deer-bell`).  You must record every word — typically 34 words per share in 9 groups.  Use a terminal ≥120×50 so the full share fits on screen without scrolling.  If driving via term-cli, capture the screen after pressing `S` to reveal each share.

**What to verify**:
- Step 12 should transition from Commit → Execute (not get stuck in Commit or hit PostCommitError). If it hits PostCommitError, the HSM operation failed — check the log via `ssh debug@localhost -p 2222` then `tail /run/anodize/ceremony.log`.
- `dev-disc/` should contain `session-01.iso` and `session-02.iso` (intent + cert sessions).
- Status bar should show "Certificate built. Verify fingerprint before writing." at step 13.

### Multi-session test (InitRoot → reboot → SignCsr)

Tests disc persistence across VM reboots and quorum PIN reconstruction.
This test is driven interactively by the AI assistant using **term-cli**
(interactive terminal sessions), not expect scripts.  Ratatui renders with
cursor positioning between words, making byte-level pattern matching in
expect unreliable.  Term-cli reads the rendered screen, interprets it
visually, and sends keystrokes — adapting to whatever the TUI shows.

**Prerequisites:**
```sh
rm -f fake-shuttle.img && make fake-shuttle.img   # must include cert_profiles
rm -rf dev-disc && mkdir dev-disc                 # clean slate
make dev-arm64                                    # ISO with cdemu persistence fix
```

**Phase 1 — InitRoot:** Launch QEMU via term-cli, SSH in as ceremony user,
drive sentinel → setup → InitRoot → SSS custodian setup → share distribution
(capture shares from screen) → share verification → keygen → cert preview →
disc burn → shuttle copy.  Quit and shutdown VM.

**Inter-boot:** Generate ephemeral P-384 CSR on host (`openssl`), inject
`csr.der` into shuttle (`mcopy -oi fake-shuttle.img csr.der ::csr.der`).

**Phase 2 — SignCsr:** Relaunch QEMU (cdemu loads existing BD-R), SSH in,
drive setup → SignCsr → profile selection → CSR preview → quorum (re-enter
captured shares) → signing → disc burn → shuttle copy.

**Validation:** Check `dev-disc/` for ≥ 4 session ISOs, shuttle for
`root.crt`, `intermediate.crt`, `audit.log`.

Key prerequisite: `nix/dev-iso.nix` `cdemu-load-bdr` service must detect and
load existing BD-R images (not always create blank).

See `docs/ceremony-multisession-test.md` for full methodology.

### Compatibility

Discs, HSMs, paper shares and certificates from every release must keep working. `docs/compatibility.md` lists the formats and the tests that hold them. Never regenerate a fixture in `crates/anodize-tui/tests/fixtures/` to make a test pass.

### Tests as you go

Each new function or module gets a test in the same commit that introduces it — not deferred to later. Follow the pattern already established in `anodize-hsm`:

- **Unit tests** (`#[cfg(test)]` mod at the bottom of the source file) for pure logic: parsing, validation, error paths, hash-chain arithmetic.
- **Integration tests** (`crates/<name>/tests/`) for anything that crosses a crate boundary or talks to SoftHSM2. Use the `anodize-testkit` SoftHSM fixture, as `crates/anodize-hsm/tests/softhsm_basic.rs` does.
- Negative tests matter here: malformed CSRs, corrupted audit log bytes, wrong PIN, path-len overflow. Add them alongside the happy-path test.

### Commit cadence

Commit when a coherent unit of functionality works and its tests pass — not at the end of a session. Natural boundaries:

- A new public function + its tests = one commit
- A complete module (e.g., all of `anodize-config`) = one commit
- A security invariant enforcement (e.g., CSR signature check before field parsing) = its own commit, clearly named

Run `make test && make lint` before each commit. Don't batch unrelated changes.

### `deny.toml`

License allow-list is strict. `RUSTSEC-2024-0436` (`paste` crate, transitive via `cryptoki`) is explicitly ignored as unmaintained-but-safe. Any new advisory ignores need a comment explaining why.
