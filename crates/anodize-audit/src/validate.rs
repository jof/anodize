//! Disc validation logic for the Disc Validator ceremony phase.
//!
//! Pure functions that take parsed session data and return findings.
//! No HSM dependency: [`cross_check_hsm_log`] takes the HSM's log as data.

use std::collections::BTreeMap;
use std::fmt;

use crate::{ChainVerifier, Record};

// ── Finding types ──────────────────────────────────────────────────────────

/// Severity level for a validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Pass,
    Warn,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Pass => write!(f, "PASS"),
            Severity::Warn => write!(f, "WARN"),
            Severity::Error => write!(f, "ERROR"),
        }
    }
}

/// A single validation finding.
#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub check: String,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.check, self.message)
    }
}

// ── Input types ────────────────────────────────────────────────────────────

/// Parsed snapshot of a single disc session's contents.
#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    /// 0-indexed session number on disc.
    pub index: usize,
    /// File names → SHA-256 content hashes for this session's directory.
    pub file_hashes: BTreeMap<String, String>,
    /// Parsed audit log records from this session's `AUDIT.LOG`.
    pub audit_records: Vec<Record>,
    /// Fields extracted from this session's `STATE.JSON`.
    pub state: StateFields,
}

/// Subset of `SessionState` fields needed for validation.
/// Avoids a dependency on `anodize-config`.
/// All fields are empty when the session has no `STATE.JSON`.
#[derive(Debug, Clone, Default)]
pub struct StateFields {
    pub root_cert_sha256: String,
    pub crl_number: u64,
    pub last_audit_hash: String,
    pub last_hsm_log_seq: Option<u64>,
    /// How many HSMs the CA has had. `last_hsm_log_seq` is one number for all
    /// of them.
    pub hsm_count: usize,
    /// True if this session contains a `MIGRATION.JSON` marker.
    pub is_migration: bool,
    /// Custodian names from `STATE.JSON`, for cross-checking rekey events.
    pub custodian_names: Vec<String>,
    /// Serials in the revocation list.
    pub revoked_serials: Vec<String>,
}

impl SessionSnapshot {
    fn has_file(&self, name: &str) -> bool {
        self.file_hashes
            .keys()
            .any(|k| k.eq_ignore_ascii_case(name))
    }

    /// True if this session is the Track 1 landing pad, which predates the
    /// audit-chain genesis and has no `AUDIT.LOG`.
    ///
    /// The [`crate::LANDING_PAD_MARKER`] file alone does not say so: it is
    /// carried forward into every later session.
    pub fn is_landing_pad(&self) -> bool {
        self.has_file(crate::LANDING_PAD_MARKER) && !self.has_file("AUDIT.LOG")
    }
}

/// Disc-level status, mirroring `media::DiscStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscStatus {
    Blank,
    Incomplete,
    Complete,
    Other(u8),
}

// ── STATE.JSON consistency ──────────────────────────────────────────────────

/// Verify STATE.JSON fields are consistent with the actual files on disc.
///
/// Checks:
/// - `root_cert_sha256` matches the SHA-256 of `ROOT.CRT` on disc.
/// - CRL number is consistent with CRL-issuing events in the audit log.
/// - Custodian list changes correspond to rekey events in the audit log.
/// - `last_hsm_log_seq` does not go back, as long as there is only one HSM.
pub fn validate_state_consistency(sessions: &[SessionSnapshot]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for session in sessions {
        let i = session.index;

        // ── root_cert_sha256 vs ROOT.CRT file hash ──────────────────────
        if !session.state.root_cert_sha256.is_empty() {
            if let Some(file_hash) = session.file_hashes.get("ROOT.CRT") {
                if !file_hash.is_empty()
                    && file_hash.eq_ignore_ascii_case(&session.state.root_cert_sha256)
                {
                    findings.push(Finding {
                        severity: Severity::Pass,
                        check: format!("state.root_cert_hash[session {i}]"),
                        message: "STATE.JSON root_cert_sha256 matches ROOT.CRT on disc".into(),
                    });
                } else if !file_hash.is_empty() {
                    findings.push(Finding {
                        severity: Severity::Error,
                        check: format!("state.root_cert_hash[session {i}]"),
                        message: format!(
                            "STATE.JSON root_cert_sha256 ({}) does not match ROOT.CRT hash ({})",
                            session.state.root_cert_sha256, file_hash
                        ),
                    });
                }
            } else {
                findings.push(Finding {
                    severity: Severity::Warn,
                    check: format!("state.root_cert_hash[session {i}]"),
                    message: "ROOT.CRT not found on disc — cannot verify root_cert_sha256".into(),
                });
            }
        }

        // ── CRL number vs crl-issuing audit events ──────────────────────
        // The CRL number should equal the count of CRL-issuing events seen
        // up to and including this session's audit log.
        let crl_issue_count = session
            .audit_records
            .iter()
            .filter(|r| {
                r.event.contains("crl") && (r.event.contains("issue") || r.event.contains("signed"))
            })
            .count() as u64;
        if session.state.crl_number > 0 || crl_issue_count > 0 {
            if session.state.crl_number >= crl_issue_count {
                findings.push(Finding {
                    severity: Severity::Pass,
                    check: format!("state.crl_number[session {i}]"),
                    message: format!(
                        "CRL number ({}) consistent with {} CRL event(s) in audit log",
                        session.state.crl_number, crl_issue_count
                    ),
                });
            } else {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: format!("state.crl_number[session {i}]"),
                    message: format!(
                        "CRL number ({}) is less than CRL event count ({}) in audit log",
                        session.state.crl_number, crl_issue_count
                    ),
                });
            }
        }
    }

    // ── Custodian list vs rekey events ───────────────────────────────────
    // If custodian names change between sessions, there should be a rekey
    // event in the later session's audit log.
    for i in 1..sessions.len() {
        let prev = &sessions[i - 1];
        let curr = &sessions[i];

        if !prev.state.custodian_names.is_empty()
            && !curr.state.custodian_names.is_empty()
            && prev.state.custodian_names != curr.state.custodian_names
        {
            let has_rekey = curr.audit_records.iter().any(|r| r.event.contains("rekey"));
            if has_rekey {
                findings.push(Finding {
                    severity: Severity::Pass,
                    check: format!("state.custodians[{}→{}]", i - 1, i),
                    message: format!(
                        "Custodian list changed ({:?} → {:?}) with corresponding rekey event",
                        prev.state.custodian_names, curr.state.custodian_names
                    ),
                });
            } else {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: format!("state.custodians[{}→{}]", i - 1, i),
                    message: format!(
                        "Custodian list changed ({:?} → {:?}) but no rekey event in audit log",
                        prev.state.custodian_names, curr.state.custodian_names
                    ),
                });
            }
        }
    }

    // ── last_hsm_log_seq monotonicity ────────────────────────────────────
    for i in 1..sessions.len() {
        let prev = &sessions[i - 1];
        let curr = &sessions[i];
        if curr.state.hsm_count > 1 {
            continue;
        }

        if let (Some(prev_seq), Some(curr_seq)) =
            (prev.state.last_hsm_log_seq, curr.state.last_hsm_log_seq)
        {
            if log_distance(prev_seq, curr_seq) >= 0 {
                findings.push(Finding {
                    severity: Severity::Pass,
                    check: format!("state.hsm_log_seq[{}→{}]", i - 1, i),
                    message: format!("HSM log sequence advanced: {prev_seq} → {curr_seq}"),
                });
            } else {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: format!("state.hsm_log_seq[{}→{}]", i - 1, i),
                    message: format!("HSM log sequence regressed: {prev_seq} → {curr_seq}"),
                });
            }
        }
    }

    findings
}

// ── HSM audit log types (backend-agnostic) ─────────────────────────────────

/// A single entry from the HSM's internal audit log.
#[derive(Debug, Clone)]
pub struct HsmLogEntry {
    /// Monotonic command sequence number.
    pub item: u16,
    /// Command code (e.g. 0x56 = SignEcdsa).
    pub command: u8,
    /// Auth key ID used for the session that issued this command.
    pub session_key: u16,
    /// Target object ID affected by the command.
    pub target_key: u16,
    /// Secondary key ID (e.g. wrap key for export/import).
    pub second_key: u16,
    /// Result code (success or error).
    pub result: u8,
    /// HSM systick at command execution.
    pub tick: u32,
    /// 16-byte truncated SHA-256 digest chain.
    pub digest: [u8; 16],
}

/// Snapshot of the HSM audit log as returned by `get_log_entries`.
#[derive(Debug, Clone)]
pub struct HsmLogSnapshot {
    pub unlogged_boot_events: u16,
    pub unlogged_auth_events: u16,
    /// Whether the HSM cannot be used without logging it.
    pub enforced: bool,
    pub entries: Vec<HsmLogEntry>,
}

/// Well-known YubiHSM command codes used by anodize.
pub mod hsm_commands {
    pub const RESET_DEVICE: u8 = 0x08;
    pub const PUT_AUTHENTICATION_KEY: u8 = 0x44;
    pub const PUT_ASYMMETRIC_KEY: u8 = 0x45;
    pub const GENERATE_ASYMMETRIC_KEY: u8 = 0x46;
    pub const EXPORT_WRAPPED: u8 = 0x4a;
    pub const IMPORT_WRAPPED: u8 = 0x4b;
    pub const PUT_WRAP_KEY: u8 = 0x4c;
    pub const SET_OPTION: u8 = 0x4f;
    pub const SIGN_ECDSA: u8 = 0x56;
    pub const DELETE_OBJECT: u8 = 0x58;
    pub const CHANGE_AUTHENTICATION_KEY: u8 = 0x6c;

    /// Commands that neither use nor change a key or a setting. A login and a
    /// look at the device leave these behind.
    pub const HARMLESS: &[u8] = &[
        0x00, // boot
        0x01, // echo
        0x03, // create session
        0x04, // authenticate session
        0x05, // session message
        0x06, // device info
        0x40, // close session
        0x41, // storage info
        0x48, // list objects
        0x4d, // get log entries
        0x4e, // get object info
        0x50, // get option
        0x51, // get pseudo random
        0x54, // get public key
        0x67, // set log index
        0x6b, // blink
        0xff, // first entry after a factory reset
    ];

    /// What a command does, for a person.
    pub fn describe(command: u8) -> String {
        match command {
            RESET_DEVICE => "factory reset".into(),
            PUT_AUTHENTICATION_KEY => "new login key".into(),
            PUT_ASYMMETRIC_KEY => "key put in".into(),
            GENERATE_ASYMMETRIC_KEY => "key generated".into(),
            EXPORT_WRAPPED => "key copied out".into(),
            IMPORT_WRAPPED => "key copied in".into(),
            PUT_WRAP_KEY => "new wrap key".into(),
            SET_OPTION => "setting changed".into(),
            SIGN_ECDSA => "signature".into(),
            DELETE_OBJECT => "object deleted".into(),
            CHANGE_AUTHENTICATION_KEY => "PIN changed".into(),
            other => format!("command 0x{other:02x}"),
        }
    }
}

// ── Validation functions ───────────────────────────────────────────────────

/// Check that the disc is not finalized (must remain appendable).
pub fn validate_disc_status(status: DiscStatus) -> Vec<Finding> {
    let mut findings = Vec::new();
    match status {
        DiscStatus::Incomplete => {
            findings.push(Finding {
                severity: Severity::Pass,
                check: "disc.finalization".into(),
                message: "Disc is appendable (not finalized)".into(),
            });
        }
        DiscStatus::Complete => {
            findings.push(Finding {
                severity: Severity::Error,
                check: "disc.finalization".into(),
                message: "Disc has been finalized — no further sessions can be appended".into(),
            });
        }
        DiscStatus::Blank => {
            findings.push(Finding {
                severity: Severity::Error,
                check: "disc.finalization".into(),
                message: "Disc is blank — no sessions present".into(),
            });
        }
        DiscStatus::Other(v) => {
            findings.push(Finding {
                severity: Severity::Warn,
                check: "disc.finalization".into(),
                message: format!("Unexpected disc status byte: 0x{v:02x}"),
            });
        }
    }
    findings
}

/// Verify that each session builds upon the prior without hiding information.
pub fn validate_session_continuity(sessions: &[SessionSnapshot]) -> Vec<Finding> {
    let mut findings = Vec::new();

    if sessions.is_empty() {
        findings.push(Finding {
            severity: Severity::Error,
            check: "session.count".into(),
            message: "No sessions found on disc".into(),
        });
        return findings;
    }

    findings.push(Finding {
        severity: Severity::Pass,
        check: "session.count".into(),
        message: format!("{} session(s) found", sessions.len()),
    });

    for i in 1..sessions.len() {
        let prev = &sessions[i - 1];
        let curr = &sessions[i];
        let check = format!("session.continuity[{}→{}]", i - 1, i);

        // Every file from the prior session must exist in the current session
        // with identical content.  AUDIT.LOG and STATE.JSON are exempt from
        // the content check — they legitimately grow/change between session
        // directories and are verified separately by validate_audit_chain
        // and the state-field checks. So does REVOKED.TOML: the check below
        // makes sure revocations are only ever added.
        const MUTABLE_FILES: &[&str] = &["AUDIT.LOG", "STATE.JSON", "REVOKED.TOML"];
        let mut missing: Vec<String> = Vec::new();
        let mut changed: Vec<String> = Vec::new();
        for (name, prev_hash) in &prev.file_hashes {
            match curr.file_hashes.get(name) {
                None => missing.push(name.clone()),
                Some(curr_hash)
                    if curr_hash != prev_hash
                        && !MUTABLE_FILES.iter().any(|m| name.eq_ignore_ascii_case(m)) =>
                {
                    changed.push(name.clone())
                }
                _ => {}
            }
        }

        if missing.is_empty() && changed.is_empty() {
            findings.push(Finding {
                severity: Severity::Pass,
                check: check.clone(),
                message: format!(
                    "Session {i} is a superset of session {} ({} files → {} files, content verified)",
                    i - 1,
                    prev.file_hashes.len(),
                    curr.file_hashes.len()
                ),
            });
        } else {
            if !missing.is_empty() {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: check.clone(),
                    message: format!(
                        "Session {i} is missing {} file(s) from session {}: {:?}",
                        missing.len(),
                        i - 1,
                        missing
                    ),
                });
            }
            if !changed.is_empty() {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: check.clone(),
                    message: format!(
                        "Session {i} has {} file(s) with changed content vs session {}: {:?}",
                        changed.len(),
                        i - 1,
                        changed
                    ),
                });
            }
        }

        let lost: Vec<&String> = prev
            .state
            .revoked_serials
            .iter()
            .filter(|r| !curr.state.revoked_serials.contains(r))
            .collect();
        if !lost.is_empty() {
            findings.push(Finding {
                severity: Severity::Error,
                check: format!("session.revocations[{}→{}]", i - 1, i),
                message: format!("Session {i} no longer lists revoked serial(s): {lost:?}"),
            });
        }

        // root_cert_sha256 must not change once the CA exists.
        if !prev.state.root_cert_sha256.is_empty()
            && prev.state.root_cert_sha256 != curr.state.root_cert_sha256
        {
            findings.push(Finding {
                severity: Severity::Error,
                check: format!("session.root_cert[{}→{}]", i - 1, i),
                message: format!(
                    "root_cert_sha256 changed between sessions {} and {}",
                    i - 1,
                    i
                ),
            });
        }

        // CRL number must not go backwards.
        if curr.state.crl_number < prev.state.crl_number {
            findings.push(Finding {
                severity: Severity::Error,
                check: format!("session.crl_number[{}→{}]", i - 1, i),
                message: format!(
                    "CRL number decreased from {} to {} between sessions {} and {}",
                    prev.state.crl_number,
                    curr.state.crl_number,
                    i - 1,
                    i
                ),
            });
        }
    }

    // Handle migration: the first non-landing-pad session may be a migration
    // from a prior disc. (With a landing pad at session 0, the migration marker
    // lands on session 1.)
    if let Some(first_op) = sessions.iter().find(|s| !s.is_landing_pad()) {
        if first_op.state.is_migration {
            findings.push(Finding {
                severity: Severity::Pass,
                check: "session.migration".into(),
                message: format!(
                    "Session {} is a migration from a prior disc",
                    first_op.index
                ),
            });
        }
    }

    findings
}

/// Strict landing-pad requirement: every anodize disc must begin with a Track 1
/// landing pad (session 0 carrying [`crate::LANDING_PAD_MARKER`]). Kept separate
/// from [`validate_session_continuity`] so it can be wired into the validator
/// driver explicitly.
pub fn validate_landing_pad(sessions: &[SessionSnapshot]) -> Vec<Finding> {
    let Some(first) = sessions.first() else {
        return Vec::new();
    };
    if first.has_file(crate::LANDING_PAD_MARKER) {
        vec![Finding {
            severity: Severity::Pass,
            check: "session.landing_pad".into(),
            message: format!("Session 0 carries {}", crate::LANDING_PAD_MARKER),
        }]
    } else {
        vec![Finding {
            severity: Severity::Error,
            check: "session.landing_pad".into(),
            message: format!(
                "Disc does not begin with a Track 1 landing pad \
                 (no {} marker in session 0)",
                crate::LANDING_PAD_MARKER
            ),
        }]
    }
}

/// Verify the audit log hash chain across all sessions.
pub fn validate_audit_chain(sessions: &[SessionSnapshot]) -> Vec<Finding> {
    let mut findings = Vec::new();

    if sessions.is_empty() {
        return findings;
    }

    // Check each session's audit log individually.
    for session in sessions {
        let check = format!("audit.chain[session {}]", session.index);

        // The Track 1 landing pad has no AUDIT.LOG — it predates the audit-chain
        // genesis (which is anchored to profile.toml). Exempt it.
        if session.is_landing_pad() {
            findings.push(Finding {
                severity: Severity::Pass,
                check,
                message: "Landing pad session — no audit chain".into(),
            });
            continue;
        }

        if session.audit_records.is_empty() {
            findings.push(Finding {
                severity: Severity::Error,
                check,
                message: "Audit log is empty".into(),
            });
            continue;
        }

        let mut chain = ChainVerifier::default();
        match session
            .audit_records
            .iter()
            .try_for_each(|r| chain.check(r))
        {
            Ok(()) => findings.push(Finding {
                severity: Severity::Pass,
                check,
                message: format!("Hash chain valid ({} records)", chain.count()),
            }),
            Err(e) => findings.push(Finding {
                severity: Severity::Error,
                check,
                message: format!("Hash chain broken: {e}"),
            }),
        }

        // STATE.JSON names the log tail as of the last completed operation.
        // Intents burned since then carry the older STATE.JSON forward, so only
        // intent records may follow the one it names.
        let last = &session.state.last_audit_hash;
        if !last.is_empty() {
            let check = format!("audit.state_hash[session {}]", session.index);
            let named = session
                .audit_records
                .iter()
                .position(|r| r.entry_hash == *last);
            findings.push(match named {
                None => Finding {
                    severity: Severity::Error,
                    check,
                    message: format!("STATE.JSON last_audit_hash ({last}) is not in the log"),
                },
                Some(at) => {
                    let after = &session.audit_records[at + 1..];
                    match after.iter().find(|r| !r.event.ends_with(".intent")) {
                        Some(r) => Finding {
                            severity: Severity::Error,
                            check,
                            message: format!(
                                "STATE.JSON is older than audit record {} ({})",
                                r.seq, r.event
                            ),
                        },
                        None => Finding {
                            severity: Severity::Pass,
                            check,
                            message: "STATE.JSON last_audit_hash matches the log".into(),
                        },
                    }
                }
            });
        }
    }

    // Verify that each later session's audit log is a strict superset of the prior.
    for i in 1..sessions.len() {
        let prev = &sessions[i - 1];
        let curr = &sessions[i];
        // The landing pad has no audit chain; skip comparisons on either side.
        if prev.is_landing_pad() || curr.is_landing_pad() {
            continue;
        }
        let check = format!("audit.superset[{}→{}]", i - 1, i);

        if curr.audit_records.len() < prev.audit_records.len() {
            findings.push(Finding {
                severity: Severity::Error,
                check,
                message: format!(
                    "Session {i} has fewer audit records ({}) than session {} ({})",
                    curr.audit_records.len(),
                    i - 1,
                    prev.audit_records.len()
                ),
            });
            continue;
        }

        // The first N records of `curr` must be identical to `prev`.
        let mut prefix_ok = true;
        for (j, (p, c)) in prev
            .audit_records
            .iter()
            .zip(curr.audit_records.iter())
            .enumerate()
        {
            if p != c {
                findings.push(Finding {
                    severity: Severity::Error,
                    check: check.clone(),
                    message: format!(
                        "Session {i} audit record {j} differs from session {}",
                        i - 1
                    ),
                });
                prefix_ok = false;
                break;
            }
        }

        if prefix_ok {
            let new_count = curr.audit_records.len() - prev.audit_records.len();
            findings.push(Finding {
                severity: Severity::Pass,
                check,
                message: format!(
                    "Session {i} audit log is a superset of session {} ({new_count} new record(s))",
                    i - 1
                ),
            });
        }
    }

    findings
}

/// The field of an audit record that says up to where the log of each HSM is
/// accounted for: `{"<device id>": <log item>}`. The operation read and emptied
/// the logs up to there.
pub const HSM_LOG_FIELD: &str = "hsm_log";

/// Up to where the log of `device` is accounted for on the disc.
pub fn recorded_log_position(disc_records: &[Record], device: &str) -> Option<u64> {
    disc_records
        .iter()
        .rev()
        .find_map(|r| r.op_data.get(HSM_LOG_FIELD)?.get(device)?.as_u64())
}

/// How far `to` is after `from` in an HSM's log. Its numbers have 16 bits and
/// start over after 65535.
fn log_distance(from: u64, to: u64) -> i16 {
    (to as u16).wrapping_sub(from as u16) as i16
}

/// Compare what an HSM says it did with what the disc says it did.
///
/// Every operation empties the HSM's log and records on the disc how far
/// (`recorded`, see [`recorded_log_position`]). So whatever used or changed a
/// key after that is not on the disc. `None` means that the disc does not say
/// where the log of this HSM stood; then nothing can be concluded from it.
///
/// `auth_key_id` is the login key that ceremonies use.
pub fn cross_check_hsm_log(
    log: &HsmLogSnapshot,
    auth_key_id: u16,
    recorded: Option<u64>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut add = |severity, check: &str, message: String| {
        findings.push(Finding {
            severity,
            check: check.into(),
            message,
        });
    };

    // Entries that the log had no room for.
    for (count, check, what) in [
        (log.unlogged_boot_events, "hsm.unlogged_boots", "boot"),
        (log.unlogged_auth_events, "hsm.unlogged_auths", "login"),
    ] {
        if count > 0 {
            add(
                Severity::Error,
                check,
                format!("{count} {what} event(s) are missing, because the log was full"),
            );
        } else {
            add(
                Severity::Pass,
                check,
                format!("No {what} events are missing"),
            );
        }
    }
    if log.enforced {
        add(
            Severity::Pass,
            "hsm.enforced",
            "The HSM cannot be used without logging it".into(),
        );
    } else {
        add(
            Severity::Warn,
            "hsm.enforced",
            "The HSM can be used without logging it, so this comparison proves little. \
             A Key Backup with this HSM turns the permanent log on."
                .into(),
        );
    }

    // What came after the last operation on the disc.
    let newer: Vec<_> = log
        .entries
        .iter()
        .filter(|e| recorded.is_none_or(|r| log_distance(r, e.item.into()) > 0))
        .collect();
    match (recorded, newer.first()) {
        (None, _) => add(
            Severity::Warn,
            "hsm.continuity",
            "The disc does not say yet up to where this log is accounted for. \
             The next operation with this HSM records it."
                .into(),
        ),
        // Logging in to read the log leaves an entry of its own.
        (Some(recorded), None) => add(
            Severity::Error,
            "hsm.continuity",
            format!(
                "The disc has the HSM's log up to entry {recorded}, but the HSM has nothing after \
                 it. It was reset, or does not log"
            ),
        ),
        (Some(recorded), Some(first)) => {
            let missing = log_distance(recorded, first.item.into()) - 1;
            if missing > 0 {
                add(
                    Severity::Error,
                    "hsm.continuity",
                    format!(
                        "{missing} entries after entry {recorded} are gone. Either an operation \
                         failed before its record was on the disc, or somebody emptied the log"
                    ),
                );
            } else {
                add(
                    Severity::Pass,
                    "hsm.continuity",
                    format!("Nothing is missing after entry {recorded}, the last on the disc"),
                );
            }
        }
    }

    // Any login with another key. Entries outside a session have 0xffff.
    let mut foreign = false;
    for e in &newer {
        if e.session_key != 0xffff && e.session_key != auth_key_id {
            foreign = true;
            add(
                Severity::Error,
                "hsm.auth_key",
                format!(
                    "Entry {}: {} with login key 0x{:04x}, which is not ours",
                    e.item,
                    hsm_commands::describe(e.command),
                    e.session_key
                ),
            );
        }
    }
    if !foreign {
        add(
            Severity::Pass,
            "hsm.auth_key",
            format!("Only login key 0x{auth_key_id:04x} was used"),
        );
    }

    // Any use or change of a key.
    let mut unrecorded = false;
    for e in &newer {
        if hsm_commands::HARMLESS.contains(&e.command) {
            continue;
        }
        unrecorded = true;
        let what = hsm_commands::describe(e.command);
        let object = e.target_key;
        let (severity, verdict) = match (recorded, e.result) {
            (None, _) => (Severity::Warn, "may or may not be on the disc"),
            (_, 0) => (Severity::Error, "not on the disc"),
            _ => (Severity::Warn, "refused by the HSM, not on the disc"),
        };
        add(
            severity,
            "hsm.unrecorded",
            format!("Entry {}: {what}, object 0x{object:04x}: {verdict}", e.item),
        );
    }
    if !unrecorded {
        add(
            Severity::Pass,
            "hsm.unrecorded",
            "No key was used or changed since then".into(),
        );
    }

    findings
}

// ── Report formatting ──────────────────────────────────────────────────────

/// Format findings as a human-readable report.
pub fn format_report(findings: &[Finding]) -> String {
    format_titled_report("Disc Validation Report", findings)
}

/// The same for findings about something else than the disc.
pub fn format_titled_report(title: &str, findings: &[Finding]) -> String {
    let mut out = String::new();
    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warns = findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .count();
    let passes = findings
        .iter()
        .filter(|f| f.severity == Severity::Pass)
        .count();

    out.push_str(&format!(
        "=== {title} ===\n{passes} PASS, {warns} WARN, {errors} ERROR\n\n"
    ));

    for f in findings {
        out.push_str(&format!("{f}\n"));
    }

    if errors > 0 {
        out.push_str("\n*** VALIDATION FAILED ***\n");
    } else if warns > 0 {
        out.push_str("\n--- VALIDATION PASSED (with warnings) ---\n");
    } else {
        out.push_str("\n--- VALIDATION PASSED ---\n");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_entry_hash;

    fn make_record(seq: u64, event: &str, prev_hash: &str) -> Record {
        let timestamp = "2026-01-01T00:00:00Z";
        let op_data = serde_json::json!({});
        let entry_hash = compute_entry_hash(seq, timestamp, event, &op_data, prev_hash);
        Record {
            seq,
            timestamp: timestamp.to_string(),
            event: event.to_string(),
            op_data,
            prev_hash: prev_hash.to_string(),
            entry_hash,
        }
    }

    fn make_chain(events: &[&str]) -> Vec<Record> {
        let mut records = Vec::new();
        let mut prev = "0".repeat(64);
        for (i, event) in events.iter().enumerate() {
            let r = make_record(i as u64, event, &prev);
            prev = r.entry_hash.clone();
            records.push(r);
        }
        records
    }

    /// Build a test session. `files` maps name → content (hashed via SHA-256).
    fn make_session_with_files(
        index: usize,
        files: &[(&str, &str)],
        events: &[&str],
        crl: u64,
    ) -> SessionSnapshot {
        use sha2::{Digest, Sha256};
        let records = make_chain(events);
        let last_hash = records
            .last()
            .map(|r| r.entry_hash.clone())
            .unwrap_or_default();
        let file_hashes = files
            .iter()
            .map(|(name, content)| {
                let hash = hex::encode(Sha256::digest(content.as_bytes()));
                (name.to_string(), hash)
            })
            .collect();
        SessionSnapshot {
            index,
            file_hashes,
            audit_records: records,
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: crl,
                last_audit_hash: last_hash,
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        }
    }

    /// Convenience: build a session with dummy file content (each name hashes uniquely).
    fn make_session(index: usize, dirs: &[&str], events: &[&str], crl: u64) -> SessionSnapshot {
        let files: Vec<(&str, &str)> = dirs.iter().map(|d| (*d, *d)).collect();
        make_session_with_files(index, &files, events, crl)
    }

    #[test]
    fn disc_status_incomplete_passes() {
        let f = validate_disc_status(DiscStatus::Incomplete);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Pass);
    }

    #[test]
    fn disc_status_complete_errors() {
        let f = validate_disc_status(DiscStatus::Complete);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Error);
    }

    #[test]
    fn session_continuity_superset() {
        let s0 = make_session_with_files(0, &[("AUDIT.LOG", "log-v1")], &["key.generate"], 0);
        let s1 = make_session_with_files(
            1,
            &[
                ("AUDIT.LOG", "log-v1"),
                ("STATE.JSON", "state-v1"),
                ("ROOT.CRT", "cert-data"),
                ("ROOT.CRL", "crl-data"),
            ],
            &["key.generate", "cert.issue"],
            0,
        );
        let findings = validate_session_continuity(&[s0, s1]);
        assert!(
            findings.iter().all(|f| f.severity != Severity::Error),
            "unexpected error: {findings:?}"
        );
    }

    #[test]
    fn session_continuity_missing_file() {
        let s0 = make_session_with_files(
            0,
            &[("AUDIT.LOG", "log"), ("STATE.JSON", "state")],
            &["key.generate"],
            0,
        );
        // Session 1 is missing STATE.JSON.
        let s1 = make_session_with_files(
            1,
            &[("AUDIT.LOG", "log"), ("ROOT.CRT", "cert")],
            &["key.generate", "cert.issue"],
            0,
        );
        let findings = validate_session_continuity(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.message.contains("missing")));
    }

    #[test]
    fn session_continuity_changed_content() {
        let s0 = make_session_with_files(0, &[("ROOT.CRT", "original-cert")], &["key.generate"], 0);
        // Session 1 has ROOT.CRT but with different content.
        let s1 = make_session_with_files(
            1,
            &[("ROOT.CRT", "tampered-cert"), ("STATE.JSON", "state")],
            &["key.generate", "cert.issue"],
            0,
        );
        let findings = validate_session_continuity(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.message.contains("changed content")));
    }

    #[test]
    fn session_continuity_crl_regression() {
        let s0 = make_session_with_files(0, &[("a", "x")], &["key.generate"], 5);
        let s1 = make_session_with_files(
            1,
            &[("a", "x"), ("b", "y")],
            &["key.generate", "crl.issue"],
            3,
        );
        let findings = validate_session_continuity(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("crl_number")));
    }

    #[test]
    fn audit_chain_valid() {
        let s0 = make_session(0, &["a"], &["key.generate", "cert.issue"], 0);
        let findings = validate_audit_chain(&[s0]);
        let errors: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn audit_chain_hash_mismatch_in_state() {
        let mut s0 = make_session(0, &["a"], &["key.generate"], 0);
        s0.state.last_audit_hash = "wrong".into();
        let findings = validate_audit_chain(&[s0]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("state_hash")));
    }

    #[test]
    fn audit_superset_check() {
        let chain = make_chain(&["key.generate", "cert.issue", "crl.issue"]);
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: [("a".to_string(), "h1".to_string())].into_iter().collect(),
            audit_records: chain[..2].to_vec(),
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: 0,
                last_audit_hash: chain[1].entry_hash.clone(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: [
                ("a".to_string(), "h1".to_string()),
                ("b".to_string(), "h2".to_string()),
            ]
            .into_iter()
            .collect(),
            audit_records: chain.clone(),
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: 1,
                last_audit_hash: chain[2].entry_hash.clone(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_audit_chain(&[s0, s1]);
        let errors: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn audit_chain_corrupt_hash() {
        let mut s0 = make_session(0, &["a"], &["key.generate", "cert.issue"], 0);
        // Corrupt a record hash in the chain.
        s0.audit_records[1].entry_hash = "deadbeef".repeat(8);
        let findings = validate_audit_chain(&[s0]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("chain")));
    }

    #[test]
    fn session_continuity_root_cert_change() {
        let mut s0 = make_session_with_files(0, &[("a", "x")], &["key.generate"], 0);
        let mut s1 = make_session_with_files(
            1,
            &[("a", "x"), ("b", "y")],
            &["key.generate", "cert.issue"],
            0,
        );
        s0.state.root_cert_sha256 = "a".repeat(64);
        s1.state.root_cert_sha256 = "b".repeat(64);
        let findings = validate_session_continuity(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("root_cert")));
    }

    #[test]
    fn session_continuity_migration_flag() {
        let mut s0 = make_session_with_files(0, &[("a", "x")], &["migrate"], 3);
        s0.state.is_migration = true;
        let findings = validate_session_continuity(&[s0]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.check.contains("migration")));
    }

    #[test]
    fn multi_session_with_gap_in_audit_records() {
        let chain = make_chain(&["key.generate", "cert.issue", "crl.issue"]);
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: [("a".to_string(), "h1".to_string())].into_iter().collect(),
            audit_records: chain[..2].to_vec(),
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: 0,
                last_audit_hash: chain[1].entry_hash.clone(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        // Session 1 starts with a record whose prev_hash doesn't match session 0's
        // last hash — simulates a gap between sessions.
        let bad_record = make_record(
            0,
            "orphan.event",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: [
                ("a".to_string(), "h1".to_string()),
                ("b".to_string(), "h2".to_string()),
            ]
            .into_iter()
            .collect(),
            audit_records: vec![bad_record],
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: 1,
                last_audit_hash: "x".repeat(64),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_audit_chain(&[s0, s1]);
        // Should detect the cross-session gap.
        assert!(findings.iter().any(|f| f.severity == Severity::Error));
    }

    #[test]
    fn format_report_summary() {
        let findings = vec![
            Finding {
                severity: Severity::Pass,
                check: "a".into(),
                message: "ok".into(),
            },
            Finding {
                severity: Severity::Error,
                check: "b".into(),
                message: "fail".into(),
            },
        ];
        let report = format_report(&findings);
        assert!(report.contains("1 PASS"));
        assert!(report.contains("1 ERROR"));
        assert!(report.contains("VALIDATION FAILED"));
    }

    #[test]
    fn format_report_all_pass() {
        let findings = vec![Finding {
            severity: Severity::Pass,
            check: "a".into(),
            message: "ok".into(),
        }];
        let report = format_report(&findings);
        assert!(report.contains("VALIDATION PASSED"));
        assert!(!report.contains("FAILED"));
    }

    #[test]
    fn disc_status_blank_errors() {
        let f = validate_disc_status(DiscStatus::Blank);
        assert_eq!(f[0].severity, Severity::Error);
    }

    #[test]
    fn disc_status_other_warns() {
        let f = validate_disc_status(DiscStatus::Other(0x42));
        assert_eq!(f[0].severity, Severity::Warn);
    }

    #[test]
    fn empty_sessions_errors() {
        let findings = validate_session_continuity(&[]);
        assert!(findings.iter().any(|f| f.severity == Severity::Error));
    }

    // ── validate_state_consistency tests ─────────────────────────────────

    #[test]
    fn state_root_cert_hash_match() {
        use sha2::{Digest, Sha256};
        let cert_content = b"fake-root-cert-der";
        let hash = hex::encode(Sha256::digest(cert_content));
        let s = SessionSnapshot {
            index: 0,
            file_hashes: [("ROOT.CRT".to_string(), hash.clone())]
                .into_iter()
                .collect(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: hash,
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.check.contains("root_cert_hash")));
    }

    #[test]
    fn state_root_cert_hash_mismatch() {
        let s = SessionSnapshot {
            index: 0,
            file_hashes: [("ROOT.CRT".to_string(), "b".repeat(64))]
                .into_iter()
                .collect(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: "a".repeat(64),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("root_cert_hash")));
    }

    #[test]
    fn state_crl_number_consistent() {
        let records = make_chain(&["key.generate", "crl.issue"]);
        let s = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: records,
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 1,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.check.contains("crl_number")));
    }

    #[test]
    fn state_crl_number_less_than_events() {
        let records = make_chain(&["crl.issue", "crl.issue"]);
        let s = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: records,
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 1,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("crl_number")));
    }

    #[test]
    fn state_custodian_change_with_rekey() {
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: make_chain(&["key.generate"]),
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec!["Alice".into(), "Bob".into()],
                revoked_serials: vec![],
            },
        };
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: BTreeMap::new(),
            audit_records: make_chain(&["sss.rekey"]),
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec!["Charlie".into(), "Diana".into()],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.check.contains("custodians")));
    }

    #[test]
    fn state_custodian_change_without_rekey() {
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: make_chain(&["key.generate"]),
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec!["Alice".into(), "Bob".into()],
                revoked_serials: vec![],
            },
        };
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: BTreeMap::new(),
            audit_records: make_chain(&["cert.issue"]),
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: None,
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec!["Charlie".into(), "Diana".into()],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("custodians")));
    }

    #[test]
    fn state_hsm_seq_monotonic() {
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: Some(10),
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: BTreeMap::new(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: Some(20),
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.check.contains("hsm_log_seq")));
    }

    #[test]
    fn state_hsm_seq_regression() {
        let s0 = SessionSnapshot {
            index: 0,
            file_hashes: BTreeMap::new(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: Some(20),
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let s1 = SessionSnapshot {
            index: 1,
            file_hashes: BTreeMap::new(),
            audit_records: vec![],
            state: StateFields {
                root_cert_sha256: String::new(),
                crl_number: 0,
                last_audit_hash: String::new(),
                last_hsm_log_seq: Some(10),
                hsm_count: 1,
                is_migration: false,
                custodian_names: vec![],
                revoked_serials: vec![],
            },
        };
        let findings = validate_state_consistency(&[s0, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.contains("hsm_log_seq")));
    }

    // ── landing pad tests ────────────────────────────────────────────────

    /// A session carrying the marker is recognized as the landing pad.
    #[test]
    fn landing_pad_detected_from_marker() {
        let lp = make_session(
            0,
            &[crate::LANDING_PAD_MARKER, "README.TXT", "SOURCE.TGZ"],
            &[],
            0,
        );
        assert!(lp.is_landing_pad());
        let op = make_session_with_files(1, &[("AUDIT.LOG", "log")], &["key.generate"], 0);
        assert!(!op.is_landing_pad());
    }

    /// Strict: a disc whose session 0 is a landing pad passes; otherwise errors.
    #[test]
    fn landing_pad_strict_requirement() {
        let lp = make_session(0, &[crate::LANDING_PAD_MARKER, "README.TXT"], &[], 0);
        let pass = validate_landing_pad(&[lp]);
        assert_eq!(pass.len(), 1);
        assert_eq!(pass[0].severity, Severity::Pass);

        let legacy = make_session_with_files(0, &[("AUDIT.LOG", "log")], &["cert.root.intent"], 0);
        let err = validate_landing_pad(&[legacy]);
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].severity, Severity::Error);
        assert!(err[0].message.contains(crate::LANDING_PAD_MARKER));

        // No sessions → no finding (blank disc is handled elsewhere).
        assert!(validate_landing_pad(&[]).is_empty());
    }

    /// The landing pad has no AUDIT.LOG; the audit-chain check must exempt it
    /// (PASS, not the "Audit log is empty" error) and the genesis chain on the
    /// following session must still verify.
    #[test]
    fn landing_pad_exempt_from_audit_chain() {
        let lp = make_session(0, &[crate::LANDING_PAD_MARKER, "README.TXT"], &[], 0);
        let s1 = make_session_with_files(1, &[("AUDIT.LOG", "log")], &["cert.root.intent"], 0);
        let findings = validate_audit_chain(&[lp, s1]);
        assert!(
            !findings
                .iter()
                .any(|f| f.message.contains("Audit log is empty")),
            "landing pad must not trigger empty-audit-log error: {findings:?}"
        );
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Pass && f.message.contains("Landing pad session")));
    }

    /// Continuity still applies to the landing pad: the next session must carry
    /// its files forward (README/source immutable across the disc).
    #[test]
    fn landing_pad_files_must_carry_forward() {
        let lp = make_session(
            0,
            &[crate::LANDING_PAD_MARKER, "README.TXT", "SOURCE.TGZ"],
            &[],
            0,
        );
        // Session 1 drops SOURCE.TGZ → continuity error.
        let s1 = make_session_with_files(
            1,
            &[
                (crate::LANDING_PAD_MARKER, crate::LANDING_PAD_MARKER),
                ("README.TXT", "README.TXT"),
                ("AUDIT.LOG", "log"),
            ],
            &["cert.root.intent"],
            0,
        );
        let findings = validate_session_continuity(&[lp, s1]);
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Error && f.message.contains("missing")));
    }

    /// The marker is in every session of a real disc. A chain break must still
    /// be found.
    #[test]
    fn chain_is_checked_in_sessions_that_carry_the_landing_pad_marker() {
        let files = &[crate::LANDING_PAD_MARKER, "AUDIT.LOG"];
        let mut s = make_session(1, files, &["key.generate", "cert.issue"], 0);
        assert!(!s.is_landing_pad());
        s.audit_records[1].entry_hash = "deadbeef".repeat(8);
        assert!(validate_audit_chain(&[s])
            .iter()
            .any(|f| f.severity == Severity::Error && f.check.starts_with("audit.chain")));
    }

    #[test]
    fn only_intents_may_follow_the_state_hash() {
        for (events, expected) in [
            (["cert.root.issue", "crl.intent"], Severity::Pass),
            (["cert.root.issue", "crl.issue"], Severity::Error),
        ] {
            let mut s = make_session(1, &["AUDIT.LOG"], &events, 0);
            s.state.last_audit_hash = s.audit_records[0].entry_hash.clone();
            let findings = validate_audit_chain(&[s]);
            let f = findings
                .iter()
                .find(|f| f.check.starts_with("audit.state_hash"))
                .unwrap();
            assert_eq!(f.severity, expected, "{f}");
        }
    }

    #[test]
    fn revocations_may_be_added_but_not_removed() {
        let with = |i, serials: &[&str]| {
            let mut s = make_session(i, &["AUDIT.LOG"], &["a"], 0);
            s.file_hashes
                .insert("REVOKED.TOML".into(), format!("{serials:?}"));
            s.state.revoked_serials = serials.iter().map(|s| s.to_string()).collect();
            s
        };
        let errors = |a, b| {
            validate_session_continuity(&[a, b])
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count()
        };
        assert_eq!(errors(with(0, &["01"]), with(1, &["01", "02"])), 0);
        assert_eq!(errors(with(0, &["01", "02"]), with(1, &["02"])), 1);
    }

    // ── HSM log ─────────────────────────────────────────────────────────────

    /// A log whose entries are `(item, command, login key)`.
    fn hsm_log(entries: &[(u16, u8, u16)]) -> HsmLogSnapshot {
        HsmLogSnapshot {
            unlogged_boot_events: 0,
            unlogged_auth_events: 0,
            enforced: true,
            entries: entries
                .iter()
                .map(|&(item, command, session_key)| HsmLogEntry {
                    item,
                    command,
                    session_key,
                    target_key: 0x0100,
                    second_key: 0xffff,
                    result: 0,
                    tick: 0,
                    digest: [0; 16],
                })
                .collect(),
        }
    }

    fn problems(findings: &[Finding], severity: Severity) -> Vec<&str> {
        let hits = findings.iter().filter(|f| f.severity == severity);
        hits.map(|f| f.check.as_str()).collect()
    }

    const LOGIN: u8 = 0x04;
    const SET_LOG_INDEX: u8 = 0x67;

    /// What every ceremony leaves behind, and what the check itself adds.
    #[test]
    fn hsm_log_after_an_ordinary_ceremony_is_clean() {
        let log = hsm_log(&[
            (41, 0x4d, 2),
            (42, SET_LOG_INDEX, 2),
            (43, 0x40, 2),
            (44, 0x00, 0xffff), // power off and on
            (45, 0x03, 0xffff),
            (46, LOGIN, 0xffff),
        ]);
        let findings = cross_check_hsm_log(&log, 2, Some(40));
        assert!(findings.iter().all(|f| f.severity == Severity::Pass));

        // The HSM may not have dropped what is accounted for already.
        let log = hsm_log(&[
            (39, hsm_commands::SIGN_ECDSA, 2),
            (40, 0x54, 2),
            (41, 0x4d, 2),
        ]);
        let findings = cross_check_hsm_log(&log, 2, Some(40));
        assert!(findings.iter().all(|f| f.severity == Severity::Pass));
    }

    #[test]
    fn hsm_use_after_the_last_ceremony_is_an_error() {
        for command in [
            hsm_commands::SIGN_ECDSA,
            hsm_commands::EXPORT_WRAPPED,
            hsm_commands::PUT_AUTHENTICATION_KEY,
            hsm_commands::PUT_WRAP_KEY,
            hsm_commands::SET_OPTION,
            0x70, // not one we know
        ] {
            let mut log = hsm_log(&[(41, LOGIN, 0xffff), (42, command, 2)]);
            let findings = cross_check_hsm_log(&log, 2, Some(40));
            assert_eq!(problems(&findings, Severity::Error), ["hsm.unrecorded"]);
            // Refused: worth a look, but nothing happened.
            log.entries[1].result = 0xff;
            let findings = cross_check_hsm_log(&log, 2, Some(40));
            assert_eq!(problems(&findings, Severity::Error), [""; 0]);
            assert_eq!(problems(&findings, Severity::Warn), ["hsm.unrecorded"]);
        }
    }

    #[test]
    fn hsm_login_with_a_foreign_key_is_an_error() {
        let log = hsm_log(&[(41, 0x4e, 99)]);
        let findings = cross_check_hsm_log(&log, 2, Some(40));
        assert_eq!(problems(&findings, Severity::Error), ["hsm.auth_key"]);
    }

    #[test]
    fn hsm_log_with_missing_entries_is_an_error() {
        let findings = cross_check_hsm_log(&hsm_log(&[(43, LOGIN, 0xffff)]), 2, Some(40));
        assert_eq!(problems(&findings, Severity::Error), ["hsm.continuity"]);
        let gap = findings.iter().find(|f| f.check == "hsm.continuity");
        assert!(gap.unwrap().message.starts_with("2 entries"), "{gap:?}");

        // A reset device starts over, and one that logs nothing stays empty.
        for log in [hsm_log(&[(1, 0xff, 0xffff), (2, 0, 0xffff)]), hsm_log(&[])] {
            let findings = cross_check_hsm_log(&log, 2, Some(40));
            assert_eq!(problems(&findings, Severity::Error), ["hsm.continuity"]);
        }

        let mut log = hsm_log(&[(41, LOGIN, 0xffff)]);
        log.unlogged_boot_events = 1;
        log.unlogged_auth_events = 3;
        let findings = cross_check_hsm_log(&log, 2, Some(40));
        assert_eq!(
            problems(&findings, Severity::Error),
            ["hsm.unlogged_boots", "hsm.unlogged_auths"]
        );
    }

    #[test]
    fn hsm_log_numbers_start_over_after_65535() {
        let clean = hsm_log(&[(65535, 0x4d, 2), (0, SET_LOG_INDEX, 2), (1, LOGIN, 0xffff)]);
        let findings = cross_check_hsm_log(&clean, 2, Some(65534));
        assert!(findings.iter().all(|f| f.severity == Severity::Pass));
        let used = hsm_log(&[(0, hsm_commands::SIGN_ECDSA, 2)]);
        let findings = cross_check_hsm_log(&used, 2, Some(65535));
        assert_eq!(problems(&findings, Severity::Error), ["hsm.unrecorded"]);
    }

    /// A disc from before positions were kept for each HSM. No false alarms.
    #[test]
    fn hsm_log_without_a_recorded_position_is_only_a_warning() {
        let log = hsm_log(&[(9, hsm_commands::SIGN_ECDSA, 2)]);
        let findings = cross_check_hsm_log(&log, 2, None);
        assert_eq!(problems(&findings, Severity::Error), [""; 0]);
        assert_eq!(
            problems(&findings, Severity::Warn),
            ["hsm.continuity", "hsm.unrecorded"]
        );
    }

    #[test]
    fn hsm_that_need_not_log_is_a_warning() {
        let mut log = hsm_log(&[(41, LOGIN, 0xffff)]);
        log.enforced = false;
        let findings = cross_check_hsm_log(&log, 2, Some(40));
        assert_eq!(problems(&findings, Severity::Warn), ["hsm.enforced"]);
    }

    #[test]
    fn the_newest_position_of_each_hsm_counts() {
        let mut records = make_chain(&["crl.issue", "hsm.backup.key", "crl.issue", "crl.issue"]);
        records[1].op_data = serde_json::json!({ "hsm_log": { "A": 10, "B": 5 } });
        records[2].op_data = serde_json::json!({ "hsm_log": { "A": 20 } });
        assert_eq!(recorded_log_position(&records, "A"), Some(20));
        assert_eq!(recorded_log_position(&records, "B"), Some(5));
        assert_eq!(recorded_log_position(&records, "C"), None);
    }

    /// Two HSMs count separately, so taking turns is no sign of tampering.
    #[test]
    fn state_hsm_seq_may_go_back_with_a_second_hsm() {
        let mut s0 = make_session_with_files(0, &[("a", "x")], &["crl.issue"], 1);
        let mut s1 = make_session_with_files(1, &[("a", "x")], &["crl.issue"], 1);
        s0.state.last_hsm_log_seq = Some(20);
        s1.state.last_hsm_log_seq = Some(10);
        let errors = |s: &[SessionSnapshot]| {
            let findings = validate_state_consistency(s);
            let hits = findings.iter().filter(|f| {
                f.severity == Severity::Error && f.check.starts_with("state.hsm_log_seq")
            });
            hits.count()
        };
        assert_eq!(errors(&[s0.clone(), s1.clone()]), 1);
        s1.state.hsm_count = 2;
        assert_eq!(errors(&[s0.clone(), s1.clone()]), 0);
        // The numbers of one HSM start over after 65535.
        s1.state.hsm_count = 1;
        s0.state.last_hsm_log_seq = Some(65530);
        assert_eq!(errors(&[s0, s1]), 0);
    }
}
