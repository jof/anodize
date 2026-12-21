# Testing

`make test` runs everything here in under a minute, without a VM, an optical
drive or an HSM. It needs SoftHSM2 from the distribution.

## The rig: whole ceremonies in process

`crates/anodize-tui/src/e2e/rig.rs` runs the real `App`, with its real threads,
adapters and disc code, on a 120×60 in-memory terminal. Only the outermost layer
is replaced:

| Real | In the rig |
|---|---|
| Keyboard and terminal | `rig.press('1')`, `rig.wait("Select Operation")` |
| Optical drive | `media/emu.rs`, below the SCSI command layer |
| `/sys/block`, `/dev`, `/proc/mounts`, staging | `HostEnv`, pointing into a temporary directory |
| YubiHSM 2 over USB | Simulated devices on a virtual bus |

SoftHSM2 is the real library. A test reads like an operator's notes:

```rust
let Some(mut rig) = Rig::new() else { return }; // no SoftHSM2 installed
rig.setup_blank_disc();
let cards = rig.init_root(&["Alice", "Bob", "Carol"], 2);
rig.back_to_menu();
std::fs::write(rig.shuttle.join("ops.csr"), csr("CN=Ops CA")).unwrap();
rig.sign_csr(&cards[..2]);
assert!(rig.disc_file("OPS.CRT").len() > 0);
```

`wait` fails with a picture of the screen, so a failure shows what the operator
would have seen. `rig.reboot()` restarts the app and loses staging, as a power
cut would. `Rig::with_yubihsms(&["0011112222"])` uses the production HSM backend.

## The emulated drive

It is write-once: it only writes at the next writable address, never the same
sector twice, and refuses unknown commands, reads of unrecorded sectors and any
write to a finalized disc. `drive.set_faults(…)` makes writes
fail part-way, tracks unreadable, the disc information lag behind, or the drive
stay busy. `drive.eject()` and `drive.insert(…)` swap the disc at any point.

## Which test to add

| Change | Test |
|---|---|
| New ceremony, or a new screen in one | `e2e/ceremonies.rs`, through the rig |
| New prompt order or abort path | Transcript test next to the script |
| Disc, share, audit, state or certificate format | [Compatibility Contract](compatibility.md) first |
| YubiHSM objects or commands | `anodize-hsm/tests/yubihsm_layout.rs` |

## What this does not cover

The simulated YubiHSM does not enforce capabilities. Its log has only the logins
and what a test adds with `Bus::log`, and it goes on when the log is full. Real
drives differ from the emulated one, and from each other. The kernel's SG_IO
path, the ISO and its services are only exercised in the QEMU loop
([E2E Test Plan](e2e-test-plan.md)). Before a release, run that, and a real
YubiHSM and burner.
