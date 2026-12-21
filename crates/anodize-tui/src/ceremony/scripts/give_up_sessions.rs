//! Go on although the newest sessions on the disc cannot be read.
//!
//! Setup stops at such a disc, because the latest state of the CA may be in
//! them. This is the way on when nothing makes them readable: the operator
//! confirms what that means, and the decision goes to disc before anything else
//! can happen. Later scans find a readable session after the bad ones, so setup
//! does not stop there again.
//!
//! No HSM key is used, so there is no intent.

use crate::ceremony::io::*;
use crate::helpers::SESSIONS_GIVEN_UP;

/// Record that the CA goes on without `plan.tracks`.
pub fn give_up_sessions(
    op: &mut dyn Operator,
    arc: &mut dyn Archive,
    env: &Env<GiveUpSessionsPlan>,
) -> Result<Outcome, Abort> {
    let plan = &env.plan;
    let numbers: Vec<u8> = plan.tracks.iter().map(|t| t.number).collect();
    let list = numbers
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    // Each session issues at most one CRL. Two CRLs must never have the same
    // number, and gaps do no harm.
    let crl_number = plan.last_crl_number + numbers.len() as u64;

    op.confirm(
        "Go On Without The Newest Session",
        &[
            format!("Cannot be read      : track {list}"),
            format!("Newest readable     : {}", plan.newest_readable),
            format!("Last thing on record: {}", plan.last_event),
            format!("Last CRL number     : {}", plan.last_crl_number),
            format!("Revoked certificates: {}", plan.revocations),
            String::new(),
            "If the last thing on record is an intent, the unreadable track is most".into(),
            "likely the result of the same operation.".into(),
            "Compare this with the last CRL you published and with your notes.".into(),
            String::new(),
            "Whatever the unreadable track recorded will be forgotten:".into(),
            "  - a certificate revoked in it counts as valid again until you".into(),
            "    revoke it again".into(),
            "  - after a Re-key in it, the old shares are asked for, but the HSM".into(),
            "    only accepts the new ones".into(),
            String::new(),
            "It is harmless if the last burn failed and nothing was issued.".into(),
            "Do not do this if another drive or the backup disc can be tried.".into(),
            String::new(),
            format!(
                "This is recorded on the disc. The next CRL is #{}.",
                crl_number + 1
            ),
        ],
    )?;

    arc.commit_note(IntentEvent {
        name: SESSIONS_GIVEN_UP.into(),
        data: serde_json::json!({
            "tracks": numbers,
            "reasons": plan.tracks.iter().map(|t| &t.reason).collect::<Vec<_>>(),
            "newest_readable": plan.newest_readable,
            "crl_number": crl_number,
        }),
    })?;

    Ok(Outcome {
        headline: format!("Going on without track {list}"),
        detail: vec![
            format!("State taken from: {}", plan.newest_readable),
            "Revoke again whatever was revoked in the lost session.".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::scripts::init_root::tests::{FakeArchive, FakeOperator};
    use crate::media::{BadTrack, BadTrackKind};

    fn env() -> Env<GiveUpSessionsPlan> {
        let bad = |number| BadTrack {
            number,
            kind: BadTrackKind::Newest,
            reason: "scratched".into(),
        };
        Env {
            sss: anodize_config::state::SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: vec![],
                pin_verify_hash: String::new(),
                share_commitments: vec![],
            },
            plan: GiveUpSessionsPlan {
                tracks: vec![bad(5), bad(6)],
                newest_readable: "20260101T000000_000000000Z-record".into(),
                last_event: "crl.intent {}".into(),
                last_crl_number: 3,
                revocations: 1,
            },
        }
    }

    #[test]
    fn the_note_reserves_a_crl_number_for_every_lost_session() {
        let (mut op, mut arc) = (FakeOperator::new(), FakeArchive::new());
        give_up_sessions(&mut op, &mut arc, &env()).unwrap();
        let [note] = &arc.notes[..] else {
            panic!("{:?}", arc.notes)
        };
        assert_eq!(note.name, "disc.sessions_given_up");
        assert_eq!(note.data["tracks"], serde_json::json!([5, 6]));
        assert_eq!(note.data["crl_number"], 5);
        assert_eq!((arc.intents, arc.records), (0, 0));
    }

    #[test]
    fn nothing_is_written_unless_confirmed() {
        let (mut op, mut arc) = (FakeOperator::new(), FakeArchive::new());
        op.abort_at = Some("confirm");
        assert!(give_up_sessions(&mut op, &mut arc, &env()).is_err());
        assert!(arc.notes.is_empty());
    }
}
