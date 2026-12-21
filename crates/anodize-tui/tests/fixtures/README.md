# Compatibility fixtures

Each directory is what one release of anodize left behind after real ceremonies:
the disc, the HSM token, the shuttle, and the custodians' shares. The tests in
`src/e2e/compat.rs` pick each CA up with current code and carry on with it.

| Directory | Written by | History |
|---|---|---|
| `v0.1.0` | tag `v0.1.0` | InitRoot, SignCsr |
| `2026-06` | commit `a415a24`, the last before the September 2026 dependency upgrade | landing pad, InitRoot, SignCsr, RevokeCert, IssueCrl, one IssueCrl aborted at the quorum |

| Path | Content |
|---|---|
| `disc/` | `disc.json`: media type and track table. `sectors.dat`: every non-zero sector as a 4-byte big-endian LBA and 2048 bytes. Read by `media::emu::Disc::load`. |
| `disc-migrated/` | The same CA after MigrateDisc, if the release was asked to migrate |
| `softhsm/` | SoftHSM2 token directory holding the root key |
| `shuttle/` | Files on the USB stick |
| `shares.txt` | One share per line, for Alice, Bob and Carol (2 of 3) |

To run without a drive, both releases got the emulated drive, other paths for
`/dev` and `/sys`, and shorter waits. Their ceremony and format code is unchanged.

These are throwaway CAs. Publishing their keys and shares is harmless.

**Never regenerate a fixture to make a test pass.** The point is that the bytes
came from the old program. When a release changes what it writes, add a new
directory for it: check the release out, run its ceremonies through the rig in
`src/e2e/rig.rs` with token label `fixture-<directory>`, and save the disc with
`Disc::save`.
