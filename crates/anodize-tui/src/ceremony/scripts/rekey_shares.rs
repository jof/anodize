//! The RekeyShares ceremony, as a script.
//!
//! Rotate the HSM PIN and redistribute Shamir shares to (potentially new)
//! custodians. The old quorum authenticates with the current PIN, then:
//!
//! 1. choose: start a Re-key, or recover from one that the disc has no trace of
//!    (see [`recover_rekey`](super::recover_rekey::recover_rekey)),
//! 2. commit the intent WAL to disc,
//! 3. collect old quorum to reconstruct the current PIN,
//! 4. re-confirm the clock,
//! 5. check that every fleet HSM is connected and accepts the current PIN,
//! 6. set up new custodians (names + threshold),
//! 7. generate a new random PIN, split into shares,
//! 8. reveal each new share one-at-a-time,
//! 9. verify all new shares (round-trip reconstruction check),
//! 10. commit the new share details to disc, next to the current ones,
//! 11. change the PIN on every fleet HSM, and check the result,
//! 12. commit the record session, which makes the new shares the current ones,
//! 13. export the audit log to the shuttle.
//!
//! Up to step 10 the old shares are the valid ones. From step 10 to step 12 the
//! disc accepts both sets, so whatever PIN an HSM has, there are shares for it.
//! A ceremony that stops there is picked up by
//! [`resume_rekey`](super::resume_rekey::resume_rekey).

use std::collections::BTreeMap;

use anodize_config::state::{Custodian, SssMetadata};
use secrecy::SecretString;

use super::recover_rekey::{recover_rekey, LOST_REKEY_HINT};
use crate::ceremony::io::*;

/// Free sessions a Re-key asks for: intent, new shares and record, plus the two
/// it takes to finish or undo it if it stops half-way.
const SESSIONS_NEEDED: u16 = 5;

/// Run the RekeyShares ceremony.
///
/// `op`   — human interaction (confirm / collect shares / reveal shares / …)
/// `vault` — HSM backend (check_pin / change_pin)
/// `arc`  — optical disc + shuttle
pub fn rekey_shares(
    env: &Env<RekeyPlan>,
    op: &mut dyn Operator,
    vault: &mut dyn Vault,
    arc: &mut dyn Archive,
) -> Result<Outcome, Abort> {
    let sss = &env.sss;

    // 1. Confirm
    let choice = op.choose(
        "Re-key Shares",
        &[
            format!(
                "Current scheme: {}-of-{}, generation {}",
                sss.threshold, sss.total, sss.generation
            ),
            "This will:".into(),
            "  • collect the current quorum to unlock the HSM".into(),
            "  • generate a NEW random PIN and split it among new custodians".into(),
            "  • burn the new share details to the audit disc".into(),
            "  • change the PIN on all fleet HSMs, which must all be connected".into(),
            "  • burn the finished Re-key to the audit disc".into(),
            String::new(),
            "Keep the old shares until this ceremony says it is complete.".into(),
        ],
        &[
            Choice {
                key: '1',
                label: "Start the Re-key".into(),
            },
            Choice {
                key: '2',
                label: "Recover: an earlier Re-key failed, and the HSM refuses the old shares"
                    .into(),
            },
        ],
    )?;
    if choice == 1 {
        return recover_rekey(sss, op, vault, arc);
    }
    arc.require_room(SESSIONS_NEEDED)?;

    // 2. Commit intent WAL
    let intent = arc.commit_intent(IntentEvent {
        name: "sss.rekey.intent".into(),
        data: serde_json::json!({
            "operation": "rekey-shares",
            "old_generation": sss.generation,
            "new_generation": env.plan.generation,
        }),
    })?;

    // 3. Collect old quorum → reconstruct old PIN
    let old_pin = op.collect_quorum(sss)?;

    // 4. Re-confirm clock
    let _when = op.reconfirm_clock()?;

    // 5. Better to find a missing HSM now than after the shares are handed out.
    for (id, check) in vault.check_pin(&old_pin)? {
        let why = match check {
            PinCheck::Accepted => continue,
            PinCheck::Rejected => format!("does not accept the current PIN. {LOST_REKEY_HINT}"),
            PinCheck::Unavailable(e) => format!("cannot be used: {e}."),
        };
        return Err(Abort::new(format!(
            "A Re-key needs every HSM of the fleet, and nothing was changed: HSM {id} {why}"
        )));
    }

    // 6. Set up new custodians
    let cr = op.setup_custodians("New Custodian Setup (Re-key)")?;
    let custodian_names = cr.names;
    let threshold = cr.threshold;

    // 7. Generate new random PIN, split into shares
    let mut new_pin_bytes = vec![0u8; 32];
    getrandom::fill(&mut new_pin_bytes).map_err(|e| Abort::new(format!("CSPRNG failure: {e}")))?;

    let total = custodian_names.len() as u8;
    let shares = anodize_sss::split(&new_pin_bytes, threshold, total)
        .map_err(|e| Abort::new(format!("SSS split failed: {e}")))?;

    let new_sss = SssMetadata {
        generation: env.plan.generation,
        threshold,
        total,
        custodians: custodian_names
            .iter()
            .zip(1u8..)
            .map(|(name, index)| Custodian {
                name: name.clone(),
                index,
            })
            .collect(),
        share_commitments: shares
            .iter()
            .zip(custodian_names.iter())
            .map(|(share, name)| hex::encode(share.commitment(name)))
            .collect(),
        pin_verify_hash: hex::encode(anodize_sss::pin_verify_hash(&new_pin_bytes)),
    };
    let new_pin = SecretString::from(hex::encode(&new_pin_bytes));

    // 8. Reveal shares
    op.reveal_shares(&shares, &custodian_names, new_sss.generation)?;

    // 9. Verify shares — round-trip reconstruction check
    op.verify_shares(&new_sss)?;

    // 10. The disc learns the new shares before any HSM learns the new PIN.
    op.note("Verified. Writing the new share details to disc…");
    let prepared = arc.commit_prepared(&intent, &new_sss).map_err(|e| {
        Abort::new(format!(
            "{e}. No PIN was changed: the old shares stay valid."
        ))
    })?;

    // 11. Change the PIN everywhere. If that fails, put the old one back.
    op.note("Changing the PIN on every HSM…");
    if let Err(e) = move_pins(vault, &prepared, Some(&old_pin), &new_pin, &[]) {
        op.note("The PIN change failed. Restoring the old PIN…");
        move_pins(vault, &prepared, Some(&new_pin), &old_pin, &[])
            .map_err(|back| unfinished(format!("{e}. Restoring the old PIN failed too: {back}")))?;
        let hsm_log = vault.settle_logs(&[], &old_pin);
        let record = arc
            .commit_record(intent, abandoned(sss, &new_sss, hsm_log, None, &[]))
            .map_err(|burn| unfinished(format!("{e}. The old PIN is back, but {burn}")))?;
        if let Err(copy) = arc.export_shuttle(&record, &[]) {
            tracing::warn!("audit log not copied to the shuttle: {copy}");
        }
        return Err(Abort::new(format!(
            "{e}. The Re-key was undone: the old shares stay valid. Destroy the new ones."
        )));
    }

    // 12. Commit record session
    op.note("Every HSM has the new PIN. Writing session to disc…");
    let hsm_log = vault.settle_logs(&[], &new_pin);
    let record = arc
        .commit_record(intent, activated(&new_sss, hsm_log, None, &[]))
        .map_err(unfinished)?;

    // 13. Export audit log to shuttle
    op.note("Exporting audit log to shuttle\u{2026}");
    arc.export_shuttle(&record, &[])?;

    Ok(Outcome {
        headline: format!(
            "Shares re-keyed: generation {} → {}",
            sss.generation, new_sss.generation
        ),
        detail: vec![
            format!("Scheme: {threshold}-of-{total}"),
            format!("Custodians: {}", custodian_names.join(", ")),
            "The old shares no longer work. Destroy them.".into(),
        ],
    })
}

// ── Shared with resume_rekey ─────────────────────────────────────────────────

/// Give every HSM the PIN `to`, whichever one it has now, then ask each of them
/// whether it worked. Tries all of them even if one fails.
///
/// `from` is only needed if some HSM does not have `to` yet. `left_out` are
/// devices that no longer count.
pub(super) fn move_pins(
    vault: &dyn Vault,
    prepared: &RekeyPrepared,
    from: Option<&Pin>,
    to: &Pin,
    left_out: &[String],
) -> Result<(), Abort> {
    let ask = |pin: &Pin| -> Result<Vec<(String, PinCheck)>, Abort> {
        let mut checks = vault.check_pin(pin)?;
        checks.retain(|(id, _)| !left_out.contains(id));
        Ok(checks)
    };

    let mut errors = BTreeMap::new();
    if let Some(from) = from {
        for (id, check) in ask(to)? {
            if check == PinCheck::Rejected {
                if let Err(e) = vault.change_pin(prepared, &id, from, to) {
                    errors.insert(id, e.to_string());
                }
            }
        }
    }

    // A failed reply does not mean that the change failed, or the other way
    // around. Only what the HSM accepts now counts.
    let mut wrong = Vec::new();
    for (id, check) in ask(to)? {
        match check {
            PinCheck::Accepted => {}
            PinCheck::Rejected => wrong.push(format!(
                "HSM {id} did not take the PIN ({})",
                errors
                    .remove(&id)
                    .unwrap_or_else(|| "no reason given".into())
            )),
            PinCheck::Unavailable(e) => wrong.push(format!("HSM {id} cannot be checked ({e})")),
        }
    }
    if let (true, Some(from)) = (wrong.is_empty(), from) {
        for (id, check) in ask(from)? {
            match check {
                PinCheck::Rejected => {}
                PinCheck::Accepted => wrong.push(format!("HSM {id} still accepts the other PIN")),
                PinCheck::Unavailable(e) => wrong.push(format!("HSM {id} cannot be checked ({e})")),
            }
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(Abort::new(wrong.join("; ")))
    }
}

/// The abort for any failure while the disc has two sets of shares.
pub(super) fn unfinished(reason: impl std::fmt::Display) -> Abort {
    Abort::new(format!(
        "{reason}. The Re-key may be unfinished: KEEP BOTH the old and the new shares. \
         The operation menu says whether it has to be finished or undone."
    ))
}

/// How a set of shares is described in the audit log.
pub(crate) fn shares_event(sss: &SssMetadata) -> serde_json::Value {
    serde_json::json!({
        "generation": sss.generation,
        "threshold": sss.threshold,
        "total": sss.total,
        "custodians": sss.custodians.iter().map(|c| &c.name).collect::<Vec<_>>(),
    })
}

/// The record that makes `new` the current shares.
pub(super) fn activated(
    new: &SssMetadata,
    hsm_log: HsmLogPositions,
    fleet: Option<anodize_config::state::HsmFleet>,
    left_out: &[String],
) -> RecordSession {
    let mut event = shares_event(new);
    if !left_out.is_empty() {
        event["removed_devices"] = serde_json::json!(left_out);
    }
    RecordSession::single(
        "sss.rekey",
        event,
        Vec::new(),
        Some(StateDelta {
            hsm_log,
            sss: Some(SssChange::Activate(new.clone())),
            fleet,
            ..Default::default()
        }),
    )
}

/// The record that drops `new` again, so that `old` stays current.
pub(super) fn abandoned(
    old: &SssMetadata,
    new: &SssMetadata,
    hsm_log: HsmLogPositions,
    fleet: Option<anodize_config::state::HsmFleet>,
    left_out: &[String],
) -> RecordSession {
    let mut event = serde_json::json!({
        "generation": new.generation,
        "kept_generation": old.generation,
    });
    if !left_out.is_empty() {
        event["removed_devices"] = serde_json::json!(left_out);
    }
    RecordSession::single(
        "sss.rekey.abandoned",
        event,
        Vec::new(),
        Some(StateDelta {
            hsm_log,
            sss: Some(SssChange::Abandon),
            fleet,
            ..Default::default()
        }),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ceremony::scripts::init_root::tests::{FakeArchive, FakeOperator, FakeSession};

    use std::cell::RefCell;
    use std::rc::Rc;

    type Log = Rc<RefCell<Vec<String>>>;

    /// HSMs that remember their PIN. Everything done to them goes in the log.
    #[derive(Default)]
    pub(crate) struct Fleet {
        pub pins: RefCell<BTreeMap<String, String>>,
        /// PIN changes on this HSM fail.
        pub stubborn: Option<&'static str>,
        /// The next this many PIN changes work; then every HSM is gone.
        pub changes_left: std::cell::Cell<Option<u32>>,
        pub log: Log,
    }

    impl Fleet {
        pub fn new(pins: &[(&str, &str)]) -> Self {
            Self {
                pins: RefCell::new(
                    pins.iter()
                        .map(|(id, pin)| (id.to_string(), pin.to_string()))
                        .collect(),
                ),
                ..Default::default()
            }
        }
    }

    impl Vault for Fleet {
        fn login<'a>(&'a mut self, _: Pin) -> Result<Box<dyn Session + 'a>, Abort> {
            Ok(Box::new(FakeSession))
        }

        fn check_pin(&self, pin: &Pin) -> Result<Vec<(String, PinCheck)>, Abort> {
            use secrecy::ExposeSecret;
            Ok(self
                .pins
                .borrow()
                .iter()
                .map(|(id, has)| {
                    let check = if self.changes_left.get() == Some(0) || has == "unplugged" {
                        PinCheck::Unavailable("unplugged".into())
                    } else if has == pin.expose_secret() {
                        PinCheck::Accepted
                    } else {
                        PinCheck::Rejected
                    };
                    (id.clone(), check)
                })
                .collect())
        }

        fn change_pin(
            &self,
            _: &RekeyPrepared,
            id: &str,
            from: &Pin,
            to: &Pin,
        ) -> Result<(), Abort> {
            use secrecy::ExposeSecret;
            if let Some(n) = self.changes_left.get() {
                self.changes_left.set(Some(
                    n.checked_sub(1).ok_or_else(|| Abort::new("unplugged"))?,
                ));
            }
            if self.stubborn == Some(id) {
                return Err(Abort::new("refused"));
            }
            assert_eq!(self.pins.borrow()[id], from.expose_secret());
            self.log.borrow_mut().push(format!("change_pin {id}"));
            let to = to.expose_secret().to_string();
            self.pins.borrow_mut().insert(id.into(), to);
            Ok(())
        }
    }

    /// Archive that logs into the same list as the fleet.
    #[derive(Default)]
    pub(crate) struct Disc {
        pub log: Log,
        pub fail: Option<&'static str>,
        pub room: Option<u16>,
        pub has_pending: bool,
        pub record: Option<RecordSession>,
    }

    impl Disc {
        fn burn(&self, what: &str) -> Result<(), Abort> {
            self.log.borrow_mut().push(what.into());
            match self.fail {
                Some(f) if f == what => Err(Abort::new("Disc burn failed")),
                _ => Ok(()),
            }
        }
    }

    impl Archive for Disc {
        fn commit_intent(&mut self, e: IntentEvent) -> Result<IntentCommitted, Abort> {
            assert_eq!(e.name, "sss.rekey.intent");
            self.burn("intent")?;
            Ok(IntentCommitted::new("intent"))
        }
        fn require_room(&self, sessions: u16) -> Result<(), Abort> {
            match self.room {
                Some(r) if r < sessions => Err(Abort::new("no room")),
                _ => Ok(()),
            }
        }
        fn commit_prepared(
            &mut self,
            _: &IntentCommitted,
            _: &SssMetadata,
        ) -> Result<RekeyPrepared, Abort> {
            self.burn("prepared")?;
            Ok(RekeyPrepared::new())
        }
        fn already_prepared(&self, _: &IntentCommitted) -> Result<RekeyPrepared, Abort> {
            assert!(self.has_pending);
            Ok(RekeyPrepared::new())
        }
        fn commit_record(
            &mut self,
            _: IntentCommitted,
            record: RecordSession,
        ) -> Result<RecordCommitted, Abort> {
            let event = record.audit_events[0].0.clone();
            self.burn(&event)?;
            self.record = Some(record);
            Ok(RecordCommitted::new("record"))
        }
        fn export_shuttle(
            &mut self,
            _: &RecordCommitted,
            _: &[(&str, &[u8])],
        ) -> Result<(), Abort> {
            self.log.borrow_mut().push("export".into());
            Ok(())
        }
    }

    /// The PIN that `FakeOperator` reconstructs from any shares.
    pub(crate) const OLD: &str = "00ff";

    /// Run a Re-key against `fleet` and `disc`, with one log for both.
    fn run(mut fleet: Fleet, mut disc: Disc) -> (Result<Outcome, Abort>, Fleet, Disc) {
        disc.log = fleet.log.clone();
        let result = rekey_shares(
            &sample_env(),
            &mut FakeOperator::new(),
            &mut fleet,
            &mut disc,
        );
        (result, fleet, disc)
    }

    pub(crate) fn sample_sss() -> SssMetadata {
        SssMetadata {
            generation: 1,
            threshold: 2,
            total: 3,
            custodians: vec![
                Custodian {
                    name: "Alice".into(),
                    index: 1,
                },
                Custodian {
                    name: "Bob".into(),
                    index: 2,
                },
                Custodian {
                    name: "Carol".into(),
                    index: 3,
                },
            ],
            pin_verify_hash: "ab".repeat(32),
            share_commitments: vec!["c1".into(), "c2".into(), "c3".into()],
        }
    }

    fn sample_env() -> Env<RekeyPlan> {
        Env {
            sss: sample_sss(),
            plan: RekeyPlan { generation: 2 },
        }
    }

    #[test]
    fn happy_path_transcript() {
        let env = sample_env();
        let mut op = FakeOperator::new();
        let mut vault = Fleet::new(&[("A", OLD)]);
        let mut arc = FakeArchive::new();

        let result = rekey_shares(&env, &mut op, &mut vault, &mut arc);
        assert!(result.is_ok(), "expected Ok, got: {result:?}");

        let out = result.unwrap();
        assert!(out.headline.contains("1 → 2"), "got: {}", out.headline);

        // Verify effect ordering via transcript.
        let t = &op.transcript;
        let has = |s: &str| t.iter().position(|e| e == s);
        let confirm_pos = has("choose").expect("choose");
        let quorum_pos = has("collect_quorum").expect("collect_quorum");
        let clock_pos = has("reconfirm_clock").expect("reconfirm_clock");
        let setup_pos = has("setup_custodians").expect("setup_custodians");
        let reveal_pos = has("reveal_shares").expect("reveal_shares");
        let verify_pos = has("verify_shares").expect("verify_shares");

        assert!(confirm_pos < quorum_pos);
        assert!(quorum_pos < clock_pos);
        assert!(clock_pos < setup_pos);
        assert!(setup_pos < reveal_pos);
        assert!(reveal_pos < verify_pos);

        assert_eq!(arc.intents, 1);
        assert_eq!(arc.records, 1);
        assert_eq!(arc.shuttles, 1);
    }

    #[test]
    fn abort_at_confirm_touches_nothing() {
        let env = sample_env();
        let mut op = FakeOperator::new();
        op.abort_at = Some("choose");
        let mut vault = Fleet::new(&[("A", OLD)]);
        let mut arc = FakeArchive::new();

        let result = rekey_shares(&env, &mut op, &mut vault, &mut arc);
        assert!(result.is_err());
        assert_eq!(arc.intents, 0, "no intent on confirm abort");
        assert_eq!(arc.records, 0);
    }

    #[test]
    fn abort_at_quorum_does_not_touch_hsm() {
        let env = sample_env();
        let mut op = FakeOperator::new();
        op.abort_at = Some("collect_quorum");
        let mut vault = Fleet::new(&[("A", OLD)]);
        let mut arc = FakeArchive::new();

        let result = rekey_shares(&env, &mut op, &mut vault, &mut arc);
        assert!(result.is_err());
        // Intent was committed before quorum
        assert_eq!(arc.intents, 1);
        assert_eq!(arc.records, 0);
    }

    #[test]
    fn abort_at_custodian_setup() {
        let env = sample_env();
        let mut op = FakeOperator::new();
        op.abort_at = Some("setup_custodians");
        let mut vault = Fleet::new(&[("A", OLD)]);
        let mut arc = FakeArchive::new();

        let result = rekey_shares(&env, &mut op, &mut vault, &mut arc);
        assert!(result.is_err());
        // Intent + quorum + clock + login all happened
        assert_eq!(arc.intents, 1);
        assert_eq!(arc.records, 0);
    }

    #[test]
    fn abort_at_verify_shares() {
        let env = sample_env();
        let mut op = FakeOperator::new();
        op.abort_at = Some("verify_shares");
        let mut vault = Fleet::new(&[("A", OLD)]);
        let mut arc = FakeArchive::new();

        let result = rekey_shares(&env, &mut op, &mut vault, &mut arc);
        assert!(result.is_err());
        assert_eq!(arc.intents, 1);
        assert_eq!(arc.records, 0, "no record when shares not verified");
    }

    /// The order that keeps a CA from being locked out: the disc knows the new
    /// shares before the first HSM has the new PIN.
    #[test]
    fn the_disc_learns_the_new_shares_before_any_hsm_does() {
        let (result, fleet, disc) = run(Fleet::new(&[("A", OLD), ("B", OLD)]), Disc::default());
        result.unwrap();
        assert_eq!(
            *disc.log.borrow(),
            [
                "intent",
                "prepared",
                "change_pin A",
                "change_pin B",
                "sss.rekey",
                "export"
            ]
        );
        assert!(fleet.pins.borrow().values().all(|p| p != OLD));
    }

    #[test]
    fn no_pin_changes_if_the_new_shares_cannot_be_burned() {
        let disc = Disc {
            fail: Some("prepared"),
            ..Default::default()
        };
        let (result, fleet, disc) = run(Fleet::new(&[("A", OLD)]), disc);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("the old shares stay valid"), "{err}");
        assert_eq!(fleet.pins.borrow()["A"], OLD);
        assert_eq!(*disc.log.borrow(), ["intent", "prepared"]);
    }

    #[test]
    fn a_failed_record_says_to_keep_both_sets() {
        let disc = Disc {
            fail: Some("sss.rekey"),
            ..Default::default()
        };
        let (result, fleet, _) = run(Fleet::new(&[("A", OLD)]), disc);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("KEEP BOTH"), "{err}");
        assert_ne!(fleet.pins.borrow()["A"], OLD);
    }

    /// One HSM refuses the new PIN: the others get the old one back, and the
    /// disc drops the new shares.
    #[test]
    fn a_failed_pin_change_is_undone_at_once() {
        for stubborn in ["A", "B"] {
            let mut fleet = Fleet::new(&[("A", OLD), ("B", OLD)]);
            fleet.stubborn = Some(stubborn);
            let (result, fleet, disc) = run(fleet, Disc::default());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("refused"), "{err}");
            assert!(err.contains("the old shares stay valid"), "{err}");
            assert!(fleet.pins.borrow().values().all(|p| p == OLD));
            assert_eq!(
                disc.record.unwrap().audit_events[0].0,
                "sss.rekey.abandoned"
            );
        }
    }

    /// If the rollback cannot be confirmed, the disc must keep both sets.
    #[test]
    fn an_unconfirmed_rollback_leaves_the_rekey_open() {
        let fleet = Fleet::new(&[("A", OLD), ("B", OLD)]);
        fleet.changes_left.set(Some(1));
        let (result, _, disc) = run(fleet, Disc::default());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("KEEP BOTH"), "{err}");
        assert!(disc.record.is_none());
    }

    #[test]
    fn every_hsm_must_be_there_before_shares_are_handed_out() {
        for (pin, why) in [("unplugged", "cannot be used"), ("other", "current PIN")] {
            let (result, _, disc) = run(Fleet::new(&[("A", OLD), ("B", pin)]), Disc::default());
            let err = result.unwrap_err().to_string();
            assert!(err.contains("HSM B") && err.contains(why), "{err}");
            assert_eq!(*disc.log.borrow(), ["intent"]);
        }
    }

    #[test]
    fn a_nearly_full_disc_is_refused_up_front() {
        let disc = Disc {
            room: Some(SESSIONS_NEEDED - 1),
            ..Default::default()
        };
        let (result, _, disc) = run(Fleet::new(&[("A", OLD)]), disc);
        assert!(result.is_err());
        assert!(disc.log.borrow().is_empty());
    }
}
