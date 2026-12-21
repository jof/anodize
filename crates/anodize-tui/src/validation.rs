//! Every offline check on an audit disc, in one place.
//!
//! The ValidateDisc operation and the standalone `anodize-validate` tool both
//! call [`validate_sessions`], so they cannot disagree about a disc.

use std::collections::BTreeMap;

use anodize_audit::validate::{
    validate_audit_chain, validate_landing_pad, validate_session_continuity,
    validate_state_consistency, Finding, SessionSnapshot, Severity, StateFields,
};
use anodize_ca::{
    extract_crl_number, verify_cert_issued_by, verify_crl_issued_by, verify_root_cert_self_signed,
};
use anodize_config::state::{SessionState, STATE_FILENAME};
use der::Decode;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use crate::media::{BadTrack, BadTrackKind, SessionEntry};

fn finding(severity: Severity, check: impl Into<String>, message: impl Into<String>) -> Finding {
    Finding {
        severity,
        check: check.into(),
        message: message.into(),
    }
}

/// `Pass` with `ok`, or `Error` with `failed` and the reason.
fn verdict<E: std::fmt::Display>(
    check: &str,
    result: Result<(), E>,
    ok: String,
    failed: String,
) -> Finding {
    match result {
        Ok(()) => finding(Severity::Pass, check, ok),
        Err(e) => finding(Severity::Error, check, format!("{failed}: {e}")),
    }
}

fn file<'a>(session: &'a SessionEntry, name: &str) -> Option<&'a [u8]> {
    session
        .files
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .map(|f| f.data.as_slice())
}

/// Report the tracks whose session could not be read.
#[allow(dead_code)] // anodize-validate reads directories, not tracks
pub fn validate_tracks(bad_tracks: &[BadTrack]) -> Vec<Finding> {
    bad_tracks
        .iter()
        .map(|b| {
            let severity = match b.kind {
                BadTrackKind::CutOff => Severity::Warn,
                _ => Severity::Error,
            };
            let check = format!("disc.track[{}]", b.number);
            finding(severity, check, format!("{} ({})", b.describe(), b.reason))
        })
        .collect()
}

/// Check the sessions of a disc, oldest first. `profile` is the profile.toml
/// in use, if there is one, to compare with the audit log's genesis hash.
pub fn validate_sessions(sessions: &[SessionEntry], profile: Option<&[u8]>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let snapshots: Vec<SessionSnapshot> = sessions
        .iter()
        .enumerate()
        .map(|(i, s)| snapshot(i, s, &mut findings))
        .collect();

    findings.extend(validate_landing_pad(&snapshots));
    findings.extend(validate_session_continuity(&snapshots));
    findings.extend(validate_audit_chain(&snapshots));
    if let Some(profile) = profile {
        findings.extend(check_genesis(&snapshots, profile));
    }
    findings.extend(validate_state_consistency(&snapshots));
    findings.extend(check_given_up(&snapshots));
    if let Some(last) = sessions.last() {
        findings.extend(check_signatures(last));
        findings.extend(check_rekey(last));
    }
    findings
}

fn snapshot(index: usize, session: &SessionEntry, findings: &mut Vec<Finding>) -> SessionSnapshot {
    let file_hashes: BTreeMap<String, String> = session
        .files
        .iter()
        .map(|f| (f.name.to_uppercase(), hex::encode(Sha256::digest(&f.data))))
        .collect();

    let mut audit_records = Vec::new();
    for line in file(session, "AUDIT.LOG")
        .unwrap_or_default()
        .split(|&b| b == b'\n')
    {
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice(line) {
            Ok(r) => audit_records.push(r),
            Err(e) => findings.push(finding(
                Severity::Error,
                format!("audit.parse[session {index}]"),
                format!("Unreadable audit record after {}: {e}", audit_records.len()),
            )),
        }
    }

    let mut state = StateFields {
        is_migration: file(session, "MIGRATION.JSON").is_some(),
        ..Default::default()
    };
    match file(session, STATE_FILENAME).map(SessionState::from_json) {
        Some(Ok(s)) => {
            state = StateFields {
                root_cert_sha256: s.root_cert_sha256,
                crl_number: s.crl_number,
                last_audit_hash: s.last_audit_hash,
                last_hsm_log_seq: s.last_hsm_log_seq,
                hsm_count: s.fleet.devices.len(),
                is_migration: state.is_migration,
                custodian_names: s.sss.custodians.into_iter().map(|c| c.name).collect(),
                revoked_serials: s.revocation_list.into_iter().map(|e| e.serial).collect(),
            }
        }
        Some(Err(e)) => findings.push(finding(
            Severity::Error,
            format!("state.parse[session {index}]"),
            format!("Unreadable STATE.JSON in {}: {e}", session.dir_name),
        )),
        // Normal until the root CA exists.
        None if session.dir_name.ends_with("-record") => findings.push(finding(
            Severity::Warn,
            format!("state.parse[session {index}]"),
            format!("No STATE.JSON in {}", session.dir_name),
        )),
        None => {}
    }

    if let Some(Err(e)) = file(session, "REVOKED.TOML").map(anodize_config::parse_revocation_list) {
        findings.push(finding(
            Severity::Error,
            format!("revoked.parse[session {index}]"),
            format!("Unreadable REVOKED.TOML in {}: {e}", session.dir_name),
        ));
    }

    SessionSnapshot {
        index,
        file_hashes,
        audit_records,
        state,
    }
}

/// The audit log is anchored to the profile.toml of the first operation.
fn check_genesis(snapshots: &[SessionSnapshot], profile: &[u8]) -> Option<Finding> {
    let first = snapshots.iter().find_map(|s| s.audit_records.first())?;
    let expected = hex::encode(anodize_audit::genesis_hash(profile));
    Some(if first.prev_hash == expected {
        finding(
            Severity::Pass,
            "audit.genesis",
            "Audit log starts from the SHA-256 of this profile.toml",
        )
    } else {
        finding(
            Severity::Warn,
            "audit.genesis",
            format!(
                "Audit log starts from {}, but this profile.toml hashes to {expected}. \
                 Expected if the profile was edited after InitRoot.",
                first.prev_hash
            ),
        )
    })
}

/// The CA went on without a session that nobody could read.
fn check_given_up(snapshots: &[SessionSnapshot]) -> Vec<Finding> {
    snapshots
        .iter()
        .rev()
        .find(|s| !s.audit_records.is_empty())
        .into_iter()
        .flat_map(|s| &s.audit_records)
        .filter(|r| r.event == "disc.sessions_given_up")
        .map(|r| {
            finding(
                Severity::Warn,
                "audit.sessions_given_up",
                format!(
                    "On {} the CA went on without unreadable track(s) {}. Whatever \
                     they recorded is missing.",
                    r.timestamp, r.op_data["tracks"]
                ),
            )
        })
        .collect()
}

/// A Re-key that stopped half-way needs somebody to finish or undo it.
fn check_rekey(newest: &SessionEntry) -> Option<Finding> {
    let state = SessionState::from_json(file(newest, STATE_FILENAME)?).ok()?;
    let pending = state.pending_sss?;
    Some(finding(
        Severity::Warn,
        "state.rekey_unfinished",
        format!(
            "The Re-key from generation {} to {} was neither finished nor undone. \
             Keep both sets of shares.",
            state.sss.generation, pending.generation
        ),
    ))
}

/// Check the root certificate and everything it signed.
fn check_signatures(session: &SessionEntry) -> Vec<Finding> {
    const ROOT: &str = "cert.root_self_signed";
    let Some(root_der) = file(session, "ROOT.CRT") else {
        return vec![finding(
            Severity::Warn,
            ROOT,
            "ROOT.CRT not found — cannot verify signatures",
        )];
    };
    let root = match Certificate::from_der(root_der) {
        Ok(c) => c,
        Err(e) => {
            return vec![finding(
                Severity::Error,
                ROOT,
                format!("ROOT.CRT is not valid DER: {e}"),
            )]
        }
    };
    let mut findings = vec![verdict(
        ROOT,
        verify_root_cert_self_signed(&root),
        "ROOT.CRT self-signature verified".into(),
        "ROOT.CRT self-signature FAILED".into(),
    )];

    let mut newest_crl = None;
    for f in &session.files {
        let name = f.name.to_uppercase();
        if name.ends_with(".CRT") && name != "ROOT.CRT" {
            let result = Certificate::from_der(&f.data)
                .map_err(|e| e.to_string())
                .and_then(|c| verify_cert_issued_by(&c, &root).map_err(|e| e.to_string()));
            findings.push(verdict(
                "cert.intermediate_chain",
                result,
                format!("{name} is signed by ROOT.CRT"),
                format!("{name} is NOT signed by ROOT.CRT"),
            ));
        } else if name.ends_with(".CRL") {
            findings.push(verdict(
                "cert.crl_signature",
                verify_crl_issued_by(&f.data, &root),
                format!("{name} is signed by ROOT.CRT"),
                format!("{name} is NOT signed by ROOT.CRT"),
            ));
            newest_crl = newest_crl.max(extract_crl_number(&f.data).ok().flatten());
        }
    }

    let state = file(session, STATE_FILENAME).and_then(|b| SessionState::from_json(b).ok());
    if let (Some(crl), Some(state)) = (newest_crl, state) {
        findings.push(if crl == state.crl_number {
            finding(
                Severity::Pass,
                "cert.crl_number",
                format!("Newest CRL and STATE.JSON agree on number {crl}"),
            )
        } else {
            finding(
                Severity::Error,
                "cert.crl_number",
                format!(
                    "Newest CRL is number {crl}, but STATE.JSON says {}",
                    state.crl_number
                ),
            )
        });
    }
    findings
}
