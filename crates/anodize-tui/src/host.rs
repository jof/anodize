//! Where the ceremony finds the machine it runs on.
//!
//! Every path the app reads or writes outside the shuttle lives here, so the
//! whole application can be pointed at a scratch directory and an emulated
//! drive by the in-process tests. The production values are
//! [`HostEnv::system`]; nothing else in the crate should spell out a `/run`,
//! `/sys`, `/proc` or `/etc` path that affects a ceremony.

use std::path::PathBuf;

/// Host locations used by a ceremony.
#[derive(Debug, Clone)]
pub struct HostEnv {
    /// Block-device directory scanned for `sr*` optical drives.
    pub sys_block: PathBuf,
    /// Directory holding the matching device nodes.
    pub dev: PathBuf,
    /// Mount table consulted before every shuttle write.
    pub mount_table: PathBuf,
    /// Volatile directory where the audit log is assembled.
    pub staging: PathBuf,
    /// Directory with the source tarball and build info copied onto Track 1.
    pub provenance: PathBuf,
}

impl HostEnv {
    /// The real machine: the ceremony ISO.
    pub fn system() -> Self {
        Self {
            sys_block: "/sys/block".into(),
            dev: "/dev".into(),
            mount_table: "/proc/mounts".into(),
            staging: "/run/anodize/staging".into(),
            provenance: "/etc/anodize".into(),
        }
    }

    /// Path of the in-progress audit log.
    pub fn staging_log(&self) -> PathBuf {
        self.staging.join("audit.log")
    }
}
