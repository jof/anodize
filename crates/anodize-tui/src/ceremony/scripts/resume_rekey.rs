//! Finish or undo a Re-key that stopped half-way.
//!
//! The disc holds two sets of shares, and each HSM has the PIN of one or the
//! other. The operator picks the set to keep:
//!
//! 1. choose: finish (the new shares take over) or undo (the old ones stay),
//! 2. collect a quorum of the shares to keep,
//! 3. ask every HSM whether it already has their PIN,
//! 4. if one has not, collect a quorum of the other shares too,
//! 5. if one cannot be used, try again or drop it from the fleet,
//! 6. commit the intent WAL to disc,
//! 7. change the PIN where needed, and check the result,
//! 8. commit the record session, after which the disc holds one set of shares,
//! 9. export the audit log to the shuttle.
//!
//! Nothing is changed before step 6, and the disc keeps both sets until step 8.
//! If this ceremony stops too, it can simply be run again.

use anodize_config::state::{HsmDeviceStatus, HsmFleet, SssMetadata};

use super::rekey_shares::{abandoned, activated, audit_seq, move_pins, unfinished};
use crate::ceremony::io::*;

/// Run the ceremony. `env.sss` are the shares from before the Re-key.
pub fn resume_rekey(
    env: &Env<ResumeRekeyPlan>,
    op: &mut dyn Operator,
    vault: &mut dyn Vault,
    arc: &mut dyn Archive,
) -> Result<Outcome, Abort> {
    let (old, new) = (&env.sss, &env.plan.pending);

    // 1. Which shares to keep
    let finish = op.choose(
        "Unfinished Re-key",
        &[
            "A Re-key stopped half-way. The HSMs may have the old or the new PIN.".into(),
            String::new(),
            format!("Old shares: {}", describe(old)),
            format!("New shares: {}", describe(new)),
            String::new(),
            "You need a quorum of the shares you want to keep. If an HSM has the other".into(),
            "PIN, you will be asked for a quorum of the other shares as well.".into(),
            "Connect every HSM of the fleet first.".into(),
        ],
        &[
            Choice {
                key: '1',
                label: "Finish it: the new shares become the valid ones".into(),
            },
            Choice {
                key: '2',
                label: "Undo it: the old shares stay the valid ones".into(),
            },
        ],
    )? == 0;
    let (keep, drop) = if finish { (new, old) } else { (old, new) };

    // 2. to 5. Everything that is needed, before anything changes
    let keep_pin = op.collect_quorum(keep)?;
    let mut drop_pin = None;
    let mut left_out: Vec<String> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    loop {
        op.note("Asking every HSM which PIN it has…");
        let mut usable = 0;
        let mut behind = Vec::new();
        let mut unusable = Vec::new();
        for (id, check) in vault.check_pin(&keep_pin)? {
            match check {
                _ if left_out.contains(&id) => {}
                PinCheck::Accepted => usable += 1,
                PinCheck::Rejected => behind.push(id),
                PinCheck::Unavailable(e) => unusable.push((id, e)),
            }
        }
        if !behind.is_empty() {
            if drop_pin.is_none() {
                op.note(&format!(
                    "Not every HSM has that PIN. The other shares are needed too: {}.",
                    describe(drop)
                ));
                drop_pin = Some(op.collect_quorum(drop)?);
            }
            for (id, check) in vault.check_pin(drop_pin.as_ref().expect("just collected"))? {
                match check {
                    _ if !behind.contains(&id) => {}
                    PinCheck::Accepted => usable += 1,
                    PinCheck::Rejected => unusable.push((id, "accepts neither PIN".into())),
                    PinCheck::Unavailable(e) => unusable.push((id, e)),
                }
            }
        }
        if unusable.is_empty() {
            break;
        }

        let mut body = vec!["These HSMs belong to the fleet but cannot be used:".into()];
        body.extend(unusable.iter().map(|(id, e)| format!("  {id}: {e}")));
        let mut options = vec![Choice {
            key: '1',
            label: "Connect them and try again".into(),
        }];
        if usable > 0 {
            body.extend([
                String::new(),
                "If they are lost or broken, you can remove them from the fleet. They may".into(),
                "still hold the CA key, and open with the old or the new shares. Lock them".into(),
                "away or destroy them.".into(),
            ]);
            options.push(Choice {
                key: '2',
                label: "Remove them from the fleet and go on".into(),
            });
        }
        if op.choose("HSM Cannot Be Used", &body, &options)? == 1 {
            for (id, e) in unusable {
                reasons.push(e);
                left_out.push(id);
            }
        }
    }
    let fleet = (!left_out.is_empty()).then(|| {
        without(&env.plan.fleet, |id| {
            let i = left_out.iter().position(|l| l == id)?;
            Some(format!("not usable during a Re-key: {}", reasons[i]))
        })
    });

    // 6. Commit intent WAL
    let intent = arc.commit_intent(IntentEvent {
        name: "sss.rekey.intent".into(),
        data: serde_json::json!({
            "operation": if finish { "finish-rekey" } else { "undo-rekey" },
            "old_generation": old.generation,
            "new_generation": new.generation,
        }),
    })?;

    // 7. Bring the HSMs that are behind along
    let prepared = arc.already_prepared(&intent)?;
    op.note("Changing the PIN where needed…");
    move_pins(vault, &prepared, drop_pin.as_ref(), &keep_pin, &left_out).map_err(unfinished)?;

    // 8. Commit record session
    op.note("Every HSM has the right PIN. Writing session to disc…");
    let hsm_log_seq = audit_seq(vault, &keep_pin);
    let record = if finish {
        activated(new, hsm_log_seq, fleet, &left_out)
    } else {
        abandoned(old, new, hsm_log_seq, fleet, &left_out)
    };
    let record = arc.commit_record(intent, record).map_err(unfinished)?;

    // 9. Export audit log to shuttle
    op.note("Exporting audit log to shuttle\u{2026}");
    arc.export_shuttle(&record, &[])?;

    let mut detail = vec![
        format!("Valid shares: {}", describe(keep)),
        format!("Destroy the shares of generation {}.", drop.generation),
    ];
    if !left_out.is_empty() {
        detail.push(format!("Removed from the fleet: {}", left_out.join(", ")));
    }
    Ok(Outcome {
        headline: if finish {
            format!("Re-key to generation {} finished", new.generation)
        } else {
            format!("Re-key to generation {} undone", new.generation)
        },
        detail,
    })
}

fn describe(sss: &SssMetadata) -> String {
    let names: Vec<_> = sss.custodians.iter().map(|c| c.name.as_str()).collect();
    format!(
        "generation {}, any {} of {}",
        sss.generation,
        sss.threshold,
        names.join(", ")
    )
}

/// `fleet` with every device marked as removed for which `reason` gives one.
fn without(fleet: &HsmFleet, reason: impl Fn(&str) -> Option<String>) -> HsmFleet {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut fleet = fleet.clone();
    for device in &mut fleet.devices {
        if let Some(reason) = reason(&device.device_id) {
            device.status = HsmDeviceStatus::Removed {
                at: format!("{}Z", now.as_secs()),
                reason,
            };
        }
    }
    fleet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::scripts::rekey_shares::tests::{sample_sss, Disc, Fleet};
    use anodize_config::state::HsmDevice;
    use anodize_config::HsmBackendKind;

    /// Answers menus from a list, and hands out the PIN of the shares asked for.
    struct Op {
        choices: Vec<usize>,
        quorums: Vec<u64>,
    }

    impl Operator for Op {
        fn choose(&mut self, _: &str, _: &[String], options: &[Choice]) -> Result<usize, Abort> {
            if self.choices.is_empty() {
                return Err(Abort::new("operator aborted"));
            }
            let choice = self.choices.remove(0);
            assert!(choice < options.len(), "that option is not offered");
            Ok(choice)
        }
        fn confirm(&mut self, _: &str, _: &[String]) -> Result<(), Abort> {
            unreachable!()
        }
        fn collect_quorum(&mut self, sss: &SssMetadata) -> Result<Pin, Abort> {
            self.quorums.push(sss.generation);
            Ok(format!("pin{}", sss.generation).into())
        }
        fn reconfirm_clock(&mut self) -> Result<Timestamp, Abort> {
            unreachable!()
        }
        fn prompt_text(&mut self, _: &str, _: &str) -> Result<String, Abort> {
            unreachable!()
        }
        fn note(&mut self, _: &str) {}
    }

    const FINISH: usize = 0;
    const UNDO: usize = 1;

    struct Ran {
        result: Result<Outcome, Abort>,
        quorums: Vec<u64>,
        pins: Vec<String>,
        log: Vec<String>,
        record: Option<RecordSession>,
    }

    /// Resume a Re-key from generation 1 to 2, with HSMs that have these PINs.
    fn run(pins: &[(&str, &str)], choices: &[usize], fail: Option<&'static str>) -> Ran {
        let mut pending = sample_sss();
        pending.generation = 2;
        let device = |id: &str| HsmDevice {
            device_id: id.into(),
            model: "test".into(),
            backend: HsmBackendKind::Yubihsm,
            enrolled_at: "1Z".into(),
            last_seen_at: "1Z".into(),
            status: HsmDeviceStatus::Active,
        };
        let env = Env {
            sss: sample_sss(),
            plan: ResumeRekeyPlan {
                pending,
                fleet: HsmFleet {
                    devices: pins.iter().map(|(id, _)| device(id)).collect(),
                },
            },
        };
        let mut fleet = Fleet::new(pins);
        let mut disc = Disc {
            log: fleet.log.clone(),
            has_pending: true,
            fail,
            ..Default::default()
        };
        let mut op = Op {
            choices: choices.to_vec(),
            quorums: vec![],
        };
        let result = resume_rekey(&env, &mut op, &mut fleet, &mut disc);
        let pins = fleet.pins.borrow().values().cloned().collect();
        let log = disc.log.borrow().clone();
        Ran {
            result,
            quorums: op.quorums,
            pins,
            log,
            record: disc.record,
        }
    }

    /// Wherever the Re-key stopped, both ways out lead to one PIN everywhere,
    /// and the second quorum is only asked for if an HSM needs it.
    #[test]
    fn both_ways_out_work_from_every_state() {
        for (a, b) in [
            ("pin1", "pin1"),
            ("pin2", "pin1"),
            ("pin1", "pin2"),
            ("pin2", "pin2"),
        ] {
            for (choice, keep, event) in [
                (FINISH, "pin2", "sss.rekey"),
                (UNDO, "pin1", "sss.rekey.abandoned"),
            ] {
                let ran = run(&[("A", a), ("B", b)], &[choice], None);
                ran.result.unwrap();
                assert_eq!(ran.pins, [keep, keep]);
                assert_eq!(ran.log.first().unwrap(), "intent");
                assert_eq!(ran.log[ran.log.len() - 2..], [event, "export"]);
                let both = a != keep || b != keep;
                assert_eq!(ran.quorums.len(), if both { 2 } else { 1 });
                assert!(ran.record.unwrap().state.unwrap().fleet.is_none());
            }
        }
    }

    #[test]
    fn nothing_happens_before_both_quorums_are_there() {
        let ran = run(&[("A", "pin1"), ("B", "unplugged")], &[FINISH], None);
        assert!(ran.result.is_err(), "aborted at the HSM menu");
        assert_eq!(ran.pins, ["pin1", "unplugged"]);
        assert!(ran.log.is_empty());
    }

    #[test]
    fn a_failed_record_can_be_retried() {
        let ran = run(&[("A", "pin1")], &[FINISH], Some("sss.rekey"));
        let err = ran.result.unwrap_err().to_string();
        assert!(err.contains("KEEP BOTH"), "{err}");
        assert_eq!(ran.pins, ["pin2"]);
        run(&[("A", "pin2")], &[FINISH], None).result.unwrap();
    }

    /// A dead HSM must not hold the CA hostage. A stranger's must not either.
    #[test]
    fn an_unusable_hsm_can_be_removed_from_the_fleet() {
        for broken in ["unplugged", "pin9"] {
            let ran = run(&[("A", "pin1"), ("B", broken)], &[FINISH, 1], None);
            let out = ran.result.unwrap();
            assert!(out.detail.iter().any(|l| l.contains("Removed")), "{out:?}");
            assert_eq!(ran.pins, ["pin2", broken]);
            let record = ran.record.unwrap();
            assert_eq!(record.audit_events[0].1["removed_devices"][0], "B");
            let fleet = record.state.unwrap().fleet.unwrap();
            assert_eq!(fleet.active_device_ids(), ["A"]);
        }
    }

    /// The last HSM holds the only key. It cannot be removed.
    #[test]
    fn the_last_hsm_cannot_be_removed() {
        // Try again once, then give up. Choosing 1 here would panic.
        let ran = run(&[("A", "unplugged")], &[UNDO, 0], None);
        assert!(ran.result.is_err());
        assert!(ran.log.is_empty());
    }
}
