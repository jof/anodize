//! Recover from a Re-key that changed the PIN but left no trace on the disc.
//!
//! Releases up to June 2026 changed the PIN first and wrote the new share
//! details to disc last. If that write failed, the disc refuses the new shares
//! and the HSM refuses the old ones. The new cards still hold the PIN, and a
//! quorum of them determines all the others, so what is missing on the disc can
//! be worked out:
//!
//! 1. confirm,
//! 2. ask for the custodians and the threshold of the new shares,
//! 3. collect a quorum of them, which the disc cannot check,
//! 4. check that they open at least one HSM of the fleet,
//! 5. commit the intent WAL to disc,
//! 6. commit the new share details to disc, next to the current ones.
//!
//! That is the state of any Re-key that stopped half-way, so
//! [`resume_rekey`](super::resume_rekey::resume_rekey) does the rest. No HSM is
//! changed here.

use anodize_config::state::{Custodian, SssMetadata};
use anodize_sss::{derive_share, reconstruct, Share};
use secrecy::SecretString;

use crate::ceremony::io::*;

/// For every message that says that an HSM refused the recorded shares.
pub const LOST_REKEY_HINT: &str = "If an earlier Re-key failed after new shares were handed out, \
     the HSM may have their PIN: select Re-key [5], then Recover [2].";

/// Free sessions this asks for: its two, and the two that finish the Re-key.
const SESSIONS_NEEDED: u16 = 4;

/// Run the ceremony. `old` are the shares that the disc knows.
pub fn recover_rekey(
    old: &SssMetadata,
    op: &mut dyn Operator,
    vault: &mut dyn Vault,
    arc: &mut dyn Archive,
) -> Result<Outcome, Abort> {
    arc.require_room(SESSIONS_NEEDED)?;

    // Those releases always counted up from the shares on the disc.
    let generation = old.generation + 1;

    // 1. Confirm
    op.confirm(
        "Recover a Lost Re-key",
        &[
            "Use this if a Re-key handed out new shares and then failed, so that the".into(),
            "disc accepts only the old shares and the HSM only the new ones.".into(),
            String::new(),
            "You need:".into(),
            format!("  • a quorum of the new cards (generation {generation})"),
            "  • the names of ALL new custodians, in the order of their share numbers".into(),
            "  • the threshold: how many of the new cards are needed".into(),
            "  • at least one HSM of the fleet".into(),
            String::new(),
            "This writes the new shares to the disc. No HSM is changed.".into(),
        ],
    )?;

    // 2. and 3. What the disc should have known
    let custodians = op.setup_custodians("Custodians of the NEW cards, by number")?;
    let mut new = SssMetadata {
        generation,
        threshold: custodians.threshold,
        total: custodians.names.len() as u8,
        custodians: custodians
            .names
            .into_iter()
            .zip(1u8..)
            .map(|(name, index)| Custodian { name, index })
            .collect(),
        pin_verify_hash: String::new(),
        share_commitments: Vec::new(),
    };
    let shares = op.collect_unrecorded_shares(&new)?;
    let pin = complete(&mut new, &shares)?;
    let pin = SecretString::from(hex::encode(pin));

    // 4. Only an HSM can tell whether these are the right cards.
    op.note("Asking every HSM whether it has this PIN…");
    let checks = vault.check_pin(&pin)?;
    if !checks.iter().any(|(_, c)| *c == PinCheck::Accepted) {
        let answers: Vec<_> = checks
            .iter()
            .map(|(id, check)| match check {
                PinCheck::Unavailable(e) => format!("HSM {id} cannot be used ({e})"),
                _ => format!("HSM {id} refuses the PIN"),
            })
            .collect();
        return Err(Abort::new(format!(
            "These shares open no HSM: {}. Nothing was changed. Check the threshold, and that \
             all cards are from the same Re-key.",
            answers.join("; ")
        )));
    }

    // 5. Commit intent WAL
    let intent = arc.commit_intent(IntentEvent {
        name: "sss.rekey.intent".into(),
        data: serde_json::json!({
            "operation": "recover-rekey",
            "old_generation": old.generation,
            "new_generation": generation,
        }),
    })?;

    // 6. Commit the new share details
    op.note("They open the CA. Writing the new share details to disc…");
    arc.commit_prepared(&intent, &new)?;

    let names: Vec<_> = new.custodians.iter().map(|c| c.name.as_str()).collect();
    Ok(Outcome {
        headline: format!("The shares of generation {generation} are on the disc"),
        detail: vec![
            format!("Scheme: {}-of-{}", new.threshold, new.total),
            format!("Custodians: {}", names.join(", ")),
            "NOT DONE YET: select Re-key [5] again to finish the Re-key.".into(),
            "Keep both the old and the new shares until then.".into(),
        ],
    })
}

/// Fill in what `sss` is missing from a quorum of its shares. Returns the PIN.
fn complete(sss: &mut SssMetadata, shares: &[Share]) -> Result<Vec<u8>, Abort> {
    let failed = |e| Abort::new(format!("PIN reconstruction failed: {e}"));
    let pin = reconstruct(shares, sss.threshold).map_err(failed)?;

    // More shares than needed give the same PIN. Do not record a threshold that
    // is higher than the real one.
    for fewer in 2..sss.threshold {
        if reconstruct(shares, fewer).map_err(failed)? == pin {
            sss.threshold = fewer;
            break;
        }
    }

    sss.share_commitments = sss
        .custodians
        .iter()
        .map(|c| {
            let share = derive_share(shares, sss.threshold, c.index).map_err(failed)?;
            Ok(hex::encode(share.commitment(&c.name)))
        })
        .collect::<Result<_, Abort>>()?;
    sss.pin_verify_hash = hex::encode(anodize_sss::pin_verify_hash(&pin));
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::scripts::rekey_shares::tests::{sample_sss, Disc, Fleet};

    const PIN: [u8; 32] = [7; 32];

    /// Has the cards with these numbers of a 2-of-3 split, and says the
    /// threshold is `threshold`.
    struct Op {
        shares: Vec<Share>,
        threshold: u8,
    }

    impl Op {
        fn new(cards: &[usize], threshold: u8) -> Self {
            let all = anodize_sss::split(&PIN, 2, 3).unwrap();
            let shares = cards.iter().map(|n| all[n - 1].clone()).collect();
            Self { shares, threshold }
        }
    }

    impl Operator for Op {
        fn choose(&mut self, _: &str, _: &[String], _: &[Choice]) -> Result<usize, Abort> {
            unreachable!()
        }
        fn confirm(&mut self, _: &str, _: &[String]) -> Result<(), Abort> {
            Ok(())
        }
        fn setup_custodians(&mut self, _: &str) -> Result<CustodianResult, Abort> {
            Ok(CustodianResult {
                names: ["Dan", "Erin", "Frank"].map(String::from).to_vec(),
                threshold: self.threshold,
            })
        }
        fn collect_quorum(&mut self, _: &SssMetadata) -> Result<Pin, Abort> {
            unreachable!("the disc cannot check these shares")
        }
        fn collect_unrecorded_shares(&mut self, sss: &SssMetadata) -> Result<Vec<Share>, Abort> {
            assert_eq!(sss.generation, 2);
            Ok(self.shares.clone())
        }
        fn reconfirm_clock(&mut self) -> Result<Timestamp, Abort> {
            unreachable!()
        }
        fn prompt_text(&mut self, _: &str, _: &str) -> Result<String, Abort> {
            unreachable!()
        }
        fn note(&mut self, _: &str) {}
    }

    /// Run against HSMs with these PINs. Returns the shares put on record.
    fn run(op: &mut Op, pins: &[&str], room: u16) -> (Result<Outcome, Abort>, Vec<String>) {
        let ids = ["A", "B"];
        let pins: Vec<_> = ids.into_iter().zip(pins.iter().copied()).collect();
        let mut fleet = Fleet::new(&pins);
        let mut disc = Disc {
            log: fleet.log.clone(),
            room: Some(room),
            ..Default::default()
        };
        let result = recover_rekey(&sample_sss(), op, &mut fleet, &mut disc);
        let log = disc.log.borrow().clone();
        (result, log)
    }

    #[test]
    fn everything_is_rebuilt_from_any_quorum() {
        for cards in [[1, 2], [3, 1], [2, 3]] {
            let op = Op::new(&cards, 2);
            let mut sss = sample_sss();
            let pin = complete(&mut sss, &op.shares).unwrap();
            assert_eq!(pin, PIN);
            assert!(anodize_sss::verify_pin_hash(&PIN, &sss.pin_verify_hash));
            assert_eq!(sss.share_commitments.len(), 3);
            for share in &op.shares {
                let i = share.index as usize - 1;
                let want = hex::encode(share.commitment(&sss.custodians[i].name));
                assert_eq!(sss.share_commitments[i], want);
            }
        }
    }

    #[test]
    fn a_threshold_that_is_too_high_is_corrected() {
        let op = Op::new(&[1, 2, 3], 3);
        let mut sss = sample_sss();
        sss.threshold = 3;
        assert_eq!(complete(&mut sss, &op.shares).unwrap(), PIN);
        assert_eq!(sss.threshold, 2);
    }

    /// No HSM is changed, and one that accepts the PIN is enough.
    #[test]
    fn one_hsm_with_the_new_pin_is_enough() {
        let new = hex::encode(PIN);
        for other in ["old", "unplugged", &new] {
            let (result, log) = run(&mut Op::new(&[1, 3], 2), &[other, &new], 4);
            let out = result.unwrap();
            assert!(out.detail.iter().any(|l| l.contains("NOT DONE YET")));
            assert_eq!(log, ["intent", "prepared"]);
        }
    }

    #[test]
    fn shares_that_open_no_hsm_are_not_recorded() {
        let (result, log) = run(&mut Op::new(&[1, 2], 2), &["old", "unplugged"], 4);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("HSM A refuses the PIN"), "{err}");
        assert!(err.contains("HSM B cannot be used"), "{err}");
        assert!(log.is_empty(), "nothing may be burned: {log:?}");
    }

    #[test]
    fn there_must_be_room_to_finish() {
        let (result, log) = run(&mut Op::new(&[1, 2], 2), &[&hex::encode(PIN)], 3);
        assert!(result.is_err());
        assert!(log.is_empty());
    }
}
