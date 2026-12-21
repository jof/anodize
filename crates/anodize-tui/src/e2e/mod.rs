//! End-to-end ceremony tests, in process and without a VM.
//!
//! See [`rig`] for what is real and what is emulated. The QEMU flow remains the
//! outer check on the pieces these tests cannot reach: the kernel's SG_IO path,
//! systemd mounts, and the ISO itself.

mod ceremonies;
mod compat;
mod lost_sessions;
mod rekey;
mod rig;
mod swapped_disc;
mod unusable_state;
mod yubihsm;
