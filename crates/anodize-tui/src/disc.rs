//! Disc / session management types extracted from `app.rs`.

use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use anodize_config::state::SessionState;

use crate::helpers::UnusableFile;
use crate::media::{BadTrack, DiscId, SessionEntry};

/// Disc / session management state.
pub struct DiscContext {
    pub optical_dev: Option<PathBuf>,
    pub prior_sessions: Vec<SessionEntry>,
    /// Tracks whose session is missing from `prior_sessions`.
    pub bad_tracks: Vec<BadTrack>,
    pub sessions_remaining: Option<u16>,
    /// What the scanned disc is recognised by before anything is written.
    pub disc_id: DiscId,
    pub session_state: Option<SessionState>,
    /// The newest STATE.JSON or REVOKED.TOML, if it is of no use.
    pub unusable_file: Option<UnusableFile>,
    /// Background disc scan result channel.  `Some` while a scan thread is
    /// running; the tick handler polls `try_recv` so the TUI stays responsive.
    pub disc_scan_rx: Option<Receiver<DiscScanBatch>>,
    /// Persistent error about the inserted disc (e.g. missing landing pad).
    /// Displayed prominently in the WaitDisc panel so the operator doesn't
    /// miss it.  Cleared when a valid disc is detected or the disc changes.
    pub disc_error: Option<String>,
}

/// Result bundle from a background disc-scan thread.
pub struct DiscScanBatch {
    pub drives: Vec<PathBuf>,
    pub scans: Vec<(PathBuf, Result<crate::media::DiscScan, String>)>,
}

impl DiscContext {
    pub fn new() -> Self {
        Self {
            optical_dev: None,
            prior_sessions: Vec::new(),
            bad_tracks: Vec::new(),
            sessions_remaining: None,
            disc_id: DiscId::default(),
            session_state: None,
            unusable_file: None,
            disc_scan_rx: None,
            disc_error: None,
        }
    }

    /// The newest session cannot be read, so `prior_sessions` and
    /// `session_state` may be out of date.
    pub fn newest_lost(&self) -> bool {
        crate::media::lost_newest(&self.bad_tracks).next().is_some()
    }

    /// Why the current state of the CA is not known. If there is a reason, no
    /// operation may use what was read from the disc.
    pub fn stop_reason(&self) -> Option<String> {
        if self.newest_lost() {
            return Some("the newest session on the disc cannot be read".into());
        }
        let file = self.unusable_file.as_ref()?.file;
        Some(format!("{file} on the disc cannot be used"))
    }

    /// No operation fits on the disc any more: it takes an intent and a record.
    pub fn is_full(&self) -> bool {
        self.sessions_remaining.is_some_and(|r| r < 2)
    }

    /// Going on without the newest session is possible: there is an older one
    /// to go on from.
    pub fn can_give_up_newest(&self) -> bool {
        self.newest_lost()
            && self.optical_dev.is_some()
            && self.disc_error.is_none()
            && self.unusable_file.is_none()
            && !self.prior_sessions.is_empty()
    }
}

/// Summary of a certificate found on disc, for the revocation picker.
#[derive(Debug, Clone)]
pub struct CertSummary {
    /// Uppercase hex string of the full certificate serial number.
    pub serial: String,
    pub subject: String,
    pub is_root: bool,
    pub already_revoked: bool,
}
