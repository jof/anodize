//! The ValidateDisc ceremony, as a script.
//!
//! Read-only audit and integrity check of a ceremony disc. No HSM signing,
//! no disc mutation — this ceremony only reads disc state, optionally
//! cross-checks the HSM audit log, and exports a report to the shuttle.
//!
//! 1. show pre-computed validation report (confirm gate),
//! 2. offer to compare the log of every HSM in the fleet with the disc,
//!    a. if accepted: collect quorum → read the logs → compare,
//!    b. show the combined report (confirm gate),
//!    c. if it was not done for any reason, say so in the report,
//! 3. export VALIDATE.LOG to shuttle.

use anodize_audit::validate::{
    cross_check_hsm_log, format_titled_report, recorded_log_position, HsmLogEntry, HsmLogSnapshot,
};

use crate::ceremony::io::*;

/// The login key that ceremonies use on a YubiHSM.
const AUTH_KEY_ID: u16 = 0x0002;

/// Convert the io-layer `HsmAuditLog` to the `anodize_audit::validate` type.
fn to_validate_snapshot(log: &HsmAuditLog) -> HsmLogSnapshot {
    HsmLogSnapshot {
        unlogged_boot_events: log.unlogged_boot_events,
        unlogged_auth_events: log.unlogged_auth_events,
        enforced: log.enforced,
        entries: log
            .entries
            .iter()
            .map(|e| HsmLogEntry {
                item: e.item,
                command: e.command,
                session_key: e.session_key,
                target_key: e.target_key,
                second_key: e.second_key,
                result: e.result,
                tick: e.tick,
                digest: e.digest,
            })
            .collect(),
    }
}

/// Parse the newest AUDIT.LOG on the disc into `anodize_audit::Record`s.
fn parse_disc_records(bytes: &[u8]) -> Vec<anodize_audit::Record> {
    std::str::from_utf8(bytes)
        .unwrap_or("")
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

/// Compare the log of each HSM with the disc: one report for each. An HSM whose
/// log cannot be read goes to `not_compared`, because a report about the disc
/// alone is better than none.
fn compare_logs(
    vault: &dyn Vault,
    pin: &Pin,
    plan: &ValidateDiscPlan,
    not_compared: &mut Vec<String>,
) -> Vec<String> {
    let logs = match vault.hsm_logs(pin) {
        Ok(logs) => logs,
        Err(e) => {
            not_compared.push(format!("The HSM's log was not compared: {e}."));
            return Vec::new();
        }
    };
    let disc_records = parse_disc_records(plan.disc_audit_bytes.as_deref().unwrap_or_default());
    let mut reports = Vec::new();
    for (id, log) in logs {
        match log {
            Ok(log) => {
                let recorded = recorded_log_position(&disc_records, &id).or(plan.last_hsm_log_seq);
                let findings =
                    cross_check_hsm_log(&to_validate_snapshot(&log), AUTH_KEY_ID, recorded);
                reports.push(format_titled_report(&format!("Log of HSM {id}"), &findings));
            }
            Err(e) => not_compared.push(format!("The log of HSM {id} was not compared: {e}.")),
        }
    }
    reports
}

/// Run the ValidateDisc ceremony.
pub fn validate_disc(
    op: &mut dyn Operator,
    vault: &mut dyn Vault,
    arc: &mut dyn Archive,
    env: &Env<ValidateDiscPlan>,
) -> Result<Outcome, Abort> {
    let plan = &env.plan;

    // 1. Show the pre-computed validation report.
    let report_lines: Vec<String> = plan.initial_report.lines().map(String::from).collect();
    op.review("Disc Validation Report", &report_lines);

    // 2. Compare the HSMs' own logs. What is not compared has to be said, or a
    //    report that passes would suggest that it was.
    let mut final_report = plan.initial_report.clone();
    let mut not_compared = Vec::new();
    let mut compare = false;
    if let Some(reason) = &plan.no_hsm_check {
        not_compared.push(format!("The HSM's log was not compared: {reason}."));
    } else {
        compare = op.choose(
            "HSM Audit Log",
            &[
                "Each HSM keeps its own log. It can be compared with the disc, to find any".into(),
                "use of the CA key outside a ceremony. That needs a quorum of the shares.".into(),
                String::new(),
                "Do this before the next operation, which empties the log.".into(),
                "Connect every HSM of the fleet first.".into(),
            ],
            &[
                Choice {
                    key: '1',
                    label: "Compare the HSMs' logs with the disc (requires quorum)".into(),
                },
                Choice {
                    key: '2',
                    label: "Skip HSM check".into(),
                },
            ],
        )? == 0;
        if !compare {
            not_compared.push("The HSM's log was not compared: skipped by the operator.".into());
        }
    }
    if compare {
        let pin = op.collect_quorum(&env.sss)?;
        op.note("Reading the logs of the HSMs\u{2026}");
        for section in compare_logs(vault, &pin, plan, &mut not_compared) {
            final_report.push_str(&format!("\n\n{section}"));
        }
    }
    if !not_compared.is_empty() {
        final_report.push_str(&format!("\n\n{}\n", not_compared.join("\n")));
    }
    if compare {
        let combined_lines: Vec<String> = final_report.lines().map(String::from).collect();
        op.review("Combined Validation Report", &combined_lines);
    }

    // 3. Export VALIDATE.LOG to shuttle.
    let actual = arc.write_shuttle_direct(&[("VALIDATE.LOG", final_report.as_bytes())])?;
    let log_name = actual.first().map(|s| s.as_str()).unwrap_or("VALIDATE.LOG");
    op.note(&format!("Writing {log_name} to shuttle\u{2026}"));

    let has_errors = final_report.contains("*** VALIDATION FAILED ***");
    let status = if has_errors {
        "FAILED"
    } else if final_report.contains("with warnings") {
        "PASSED (with warnings)"
    } else {
        "PASSED"
    };

    let mut detail = vec!["VALIDATE.LOG exported to shuttle.".into()];
    detail.extend(not_compared);
    Ok(Outcome {
        headline: format!("Disc validation {status}"),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::scripts::init_root::tests::{FakeArchive, FakeOperator};
    use anodize_audit::validate::{format_report, Finding, Severity};
    use anodize_config::state::SssMetadata;

    fn sample_sss() -> SssMetadata {
        SssMetadata {
            generation: 1,
            threshold: 2,
            total: 2,
            custodians: vec![],
            pin_verify_hash: String::new(),
            share_commitments: vec![],
        }
    }

    /// `no_hsm_check` as in the plan. The disc has the log of HSM "A" up to 10.
    fn sample_env(no_hsm_check: Option<&str>) -> Env<ValidateDiscPlan> {
        let record = serde_json::json!({
            "seq": 0,
            "timestamp": "2026-01-01T00:00:00Z",
            "event": "crl.issue",
            "op_data": { "hsm_log": { "A": 10, "B": 3 } },
            "prev_hash": "",
            "entry_hash": "",
        });
        Env {
            sss: sample_sss(),
            plan: ValidateDiscPlan {
                initial_report: format_report(&[Finding {
                    severity: Severity::Pass,
                    check: "disc_status".into(),
                    message: "Disc is appendable".into(),
                }]),
                no_hsm_check: no_hsm_check.map(String::from),
                disc_audit_bytes: Some(format!("{record}\n").into_bytes()),
                last_hsm_log_seq: None,
            },
        }
    }

    /// HSM "A" with a login after entry 10, and then `command`.
    struct FakeVault {
        asked: std::cell::Cell<usize>,
        command: u8,
        fails: bool,
    }

    impl FakeVault {
        fn new() -> Self {
            Self {
                asked: Default::default(),
                command: 0x4d,
                fails: false,
            }
        }
    }

    impl Vault for FakeVault {
        fn login<'a>(&'a mut self, _pin: Pin) -> Result<Box<dyn Session + 'a>, Abort> {
            Err(Abort::new("validation has no use for a session"))
        }

        fn hsm_logs(&self, _: &Pin) -> Result<HsmLogs, Abort> {
            self.asked.set(self.asked.get() + 1);
            if self.fails {
                return Err(Abort::new("USB trouble"));
            }
            let entry = |item, command| HsmAuditEntry {
                item,
                command,
                session_key: 2,
                target_key: 0x0100,
                second_key: 0xffff,
                result: 0,
                tick: 0,
                digest: [0; 16],
            };
            let log = HsmAuditLog {
                unlogged_boot_events: 0,
                unlogged_auth_events: 0,
                enforced: true,
                entries: vec![entry(11, 0x04), entry(12, self.command)],
            };
            Ok(vec![
                ("A".into(), Ok(log)),
                ("B".into(), Err("device not found".into())),
            ])
        }
    }

    #[test]
    fn happy_path_no_hsm() {
        let env = sample_env(Some("no HSM is connected"));
        let mut op = FakeOperator::new();
        let mut vault = FakeVault::new();
        let mut arc = FakeArchive::new();

        let out = validate_disc(&mut op, &mut vault, &mut arc, &env).unwrap();
        assert_eq!(out.headline, "Disc validation PASSED");
        assert!(out.detail[0].contains("VALIDATE.LOG"));
        assert_eq!(
            out.detail[1],
            "The HSM's log was not compared: no HSM is connected."
        );

        // Verify: no intent/record/shuttle, one direct shuttle write.
        assert_eq!(arc.intents, 0);
        assert_eq!(arc.records, 0);
        assert_eq!(arc.shuttles, 0);
        assert_eq!(arc.shuttle_directs, 1);
        assert_eq!(vault.asked.get(), 0);
        assert_eq!(op.transcript.iter().filter(|e| *e == "review").count(), 1);
    }

    #[test]
    fn the_log_of_every_hsm_is_compared_or_mentioned() {
        let env = sample_env(None);
        // FakeOperator.choose returns 0 → compare
        let mut op = FakeOperator::new();
        let mut vault = FakeVault::new();
        let mut arc = FakeArchive::new();

        let out = validate_disc(&mut op, &mut vault, &mut arc, &env).unwrap();
        assert_eq!(out.headline, "Disc validation PASSED");
        assert_eq!(
            out.detail[1..],
            ["The log of HSM B was not compared: device not found."]
        );
        assert_eq!(vault.asked.get(), 1);
        // The report on the disc, then the combined one.
        assert_eq!(op.transcript.iter().filter(|e| *e == "review").count(), 2);
        assert_eq!(arc.shuttle_directs, 1);

        vault.command = 0x56; // a signature nobody recorded
        let out = validate_disc(&mut op, &mut vault, &mut arc, &env).unwrap();
        assert_eq!(out.headline, "Disc validation FAILED");
    }

    #[test]
    fn an_hsm_that_cannot_be_read_does_not_cost_the_report() {
        let env = sample_env(None);
        let mut op = FakeOperator::new();
        let mut vault = FakeVault::new();
        vault.fails = true;
        let mut arc = FakeArchive::new();
        let out = validate_disc(&mut op, &mut vault, &mut arc, &env).unwrap();
        assert!(out.detail[1].contains("USB trouble"), "{out:?}");
        assert_eq!(arc.shuttle_directs, 1);
    }

    #[test]
    fn skip_hsm_crosscheck() {
        let env = sample_env(None);
        let mut op = FakeOperator::new();
        // Make choose return 1 → "Skip HSM check"
        op.choose_index = Some(1);
        let mut vault = FakeVault::new();
        let mut arc = FakeArchive::new();

        let out = validate_disc(&mut op, &mut vault, &mut arc, &env).unwrap();
        assert!(out.detail[1].contains("skipped"), "{out:?}");
        assert_eq!(vault.asked.get(), 0);
        assert_eq!(op.transcript.iter().filter(|e| *e == "review").count(), 1);
        assert_eq!(arc.shuttle_directs, 1);
    }
}
