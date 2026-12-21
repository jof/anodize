//! A Re-key that stops half-way, at every point where it can.
//!
//! What must hold after each of them: some quorum of paper shares leads back to
//! a CA that signs.

use anodize_config::HsmBackendKind::Yubihsm;
use anodize_hsm::{create_backend, create_backup};
use crossterm::event::KeyCode;
use secrecy::SecretString;

use super::rig::{Card, Rig};
use crate::media::emu::{Disc, Faults, PROFILE_BD_R};

const PRIMARY: &str = "0011112222";
const SPARE: &str = "0033334444";
const OLD: &[&str] = &["Alice", "Bob"];
const NEW: &[&str] = &["Dan", "Erin"];

/// A CA with two HSMs, at the operation menu.
fn with_two_hsms() -> (Rig, Vec<Card>) {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let cards = rig.init_root(OLD, 2);
    rig.back_to_menu();
    rig.back_up_key(&cards);
    (rig, cards)
}

/// Start a Re-key and hand out the new shares. The next thing it asks for is
/// that they are typed in again.
#[track_caller]
fn hand_out_new_shares(rig: &mut Rig, old: &[Card]) -> Vec<Card> {
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(old);
    rig.enter_custodians(NEW, 2);
    rig.copy_shares(NEW)
}

/// Make the disc fail at the second session from now: the record.
fn break_the_record(rig: &Rig) {
    rig.drive.set_faults(Faults {
        fail_from_track: Some(rig.drive.disc().tracks.len() + 1),
        ..Default::default()
    });
}

/// A Re-key whose record cannot be burned: every HSM has the new PIN.
fn stopped_before_the_record(rig: &mut Rig, old: &[Card]) -> Vec<Card> {
    let new = hand_out_new_shares(rig, old);
    break_the_record(rig);
    rig.enter_shares(&new);
    rig.wait("Ceremony Aborted");
    rig.drive.set_faults(Faults::default());
    rig.reboot();
    rig.setup();
    new
}

fn pin_of(cards: &[Card]) -> SecretString {
    let shares: Vec<_> = cards
        .iter()
        .map(|c| anodize_sss::Share::from_words(&c.join("-"), 32).unwrap())
        .collect();
    hex::encode(anodize_sss::reconstruct(&shares, 2).unwrap()).into()
}

fn opens(serial: &str, cards: &[Card]) -> bool {
    create_backend(Yubihsm)
        .unwrap()
        .open_session_by_id(serial, &pin_of(cards))
        .is_ok()
}

/// Nothing is in progress any more, `cards` are the valid shares, and the disc
/// is in order.
#[track_caller]
fn assert_settled(rig: &mut Rig, generation: u64, cards: &[Card]) {
    let state = rig.state();
    assert_eq!(state.sss.generation, generation);
    // Earlier releases can read the disc again.
    let json = String::from_utf8(rig.disc_file("STATE.JSON")).unwrap();
    assert!(!json.contains("pending_sss"), "{json}");
    let profile = rig.shuttle_file("profile.toml");
    for f in crate::validation::validate_sessions(&rig.sessions(), Some(&profile)) {
        let pass = anodize_audit::validate::Severity::Pass;
        assert_eq!(f.severity, pass, "{}: {}", f.check, f.message);
    }
    rig.issue_crl(cards);
}

#[test]
fn a_rekey_leaves_the_new_shares_on_disc_before_the_record() {
    let (mut rig, old) = with_two_hsms();
    let new = hand_out_new_shares(&mut rig, &old);
    rig.enter_shares(&new);
    rig.wait("Shares re-keyed");
    let kinds = rig.session_kinds();
    assert_eq!(kinds[kinds.len() - 3..], ["intent", "prepared", "record"]);
    let events = rig.events();
    assert_eq!(
        events[events.len() - 3..],
        ["sss.rekey.intent", "sss.rekey.prepared", "sss.rekey"]
    );
    rig.back_to_menu();
    assert_settled(&mut rig, 2, &new);
}

/// The bug this order is for: the disc fails after the HSMs changed their PIN,
/// and then neither set of shares opened the CA.
#[test]
fn a_rekey_that_lost_its_record_can_be_finished() {
    let (mut rig, old) = with_two_hsms();
    let new = stopped_before_the_record(&mut rig, &old);
    let menu = rig.screen();
    assert!(menu.contains("UNFINISHED RE-KEY"), "{menu}");
    assert!(opens(PRIMARY, &new) && opens(SPARE, &new));

    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '1');
    // Every HSM has the new PIN, so the old custodians are not needed.
    rig.enter_shares(&new);
    rig.wait("Re-key to generation 2 finished");
    rig.back_to_menu();
    assert_settled(&mut rig, 2, &new);
}

#[test]
fn a_rekey_that_lost_its_record_can_be_undone() {
    let (mut rig, old) = with_two_hsms();
    let new = stopped_before_the_record(&mut rig, &old);
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '2');
    rig.enter_shares(&old);
    // The HSMs have the new PIN, and only the new shares can change it back.
    rig.wait("Share Input (Gen 2)");
    rig.enter_shares(&new);
    rig.wait("Re-key to generation 2 undone");
    assert!(opens(PRIMARY, &old) && opens(SPARE, &old));
    assert!(!opens(PRIMARY, &new) && !opens(SPARE, &new));
    rig.back_to_menu();
    assert_settled(&mut rig, 1, &old);

    // The number on the new cards is taken, even though they are void.
    rig.back_to_menu();
    let newer = hand_out_new_shares(&mut rig, &old);
    rig.enter_shares(&newer);
    rig.wait("Shares re-keyed: generation 1 → 3");
}

/// Power is lost after one HSM changed its PIN and before the other did.
#[test]
fn hsms_with_different_pins_are_brought_together() {
    for (key, done) in [('1', "finished"), ('2', "undone")] {
        let (mut rig, old) = with_two_hsms();
        let new = stopped_before_the_record(&mut rig, &old);
        create_backup(Yubihsm)
            .unwrap()
            .change_pin_on_device(SPARE, &pin_of(&new), &pin_of(&old))
            .unwrap();
        assert!(opens(PRIMARY, &new) && opens(SPARE, &old));

        let (keep, other, generation) = match key {
            '1' => (&new, &old, 2),
            _ => (&old, &new, 1),
        };
        rig.on("Select Operation", '5');
        rig.on("Unfinished Re-key", key);
        rig.enter_shares(keep);
        rig.wait(if key == '1' { "(Gen 1)" } else { "(Gen 2)" });
        rig.enter_shares(other);
        rig.wait(&format!("Re-key to generation 2 {done}"));
        assert!(opens(PRIMARY, keep) && opens(SPARE, keep));
        rig.back_to_menu();
        assert_settled(&mut rig, generation, keep);
    }
}

#[test]
fn a_disc_that_fails_before_the_pin_change_costs_nothing() {
    let (mut rig, old) = with_two_hsms();
    let new = hand_out_new_shares(&mut rig, &old);
    rig.drive.set_faults(Faults {
        fail_writes_after: Some(0),
        ..Default::default()
    });
    rig.enter_shares(&new);
    let reason = rig.back_from_abort();
    assert!(reason.contains("the old shares stay valid"), "{reason}");
    rig.drive.set_faults(Faults::default());
    assert!(!rig.screen().contains("UNFINISHED"));
    assert_eq!(rig.state().sss.generation, 1);
    rig.issue_crl(&old);
}

/// The new shares reach the disc, but the operator gives up on verifying that.
/// No PIN has changed yet.
#[test]
fn a_rekey_stopped_before_the_pin_change_can_be_undone() {
    let (mut rig, old) = with_two_hsms();
    let new = hand_out_new_shares(&mut rig, &old);
    rig.drive.set_faults(Faults {
        stale_disc_info: 4,
        ..Default::default()
    });
    rig.enter_shares(&new);
    rig.wait("Post-burn verification failed");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    rig.drive.set_faults(Faults::default());
    rig.reboot();
    rig.setup();
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '2');
    rig.enter_shares(&old);
    rig.wait("Re-key to generation 2 undone");
    rig.back_to_menu();
    assert_settled(&mut rig, 1, &old);
}

/// While the PINs are in doubt, nothing may use an HSM. The disc can still be
/// checked and moved, and the Re-key finished on the new one.
#[test]
fn an_unfinished_rekey_blocks_the_hsm_but_not_the_disc() {
    let (mut rig, old) = with_two_hsms();
    let new = stopped_before_the_record(&mut rig, &old);
    let sessions = rig.sessions().len();
    for op in ['1', '2', '3', '4', '7'] {
        rig.on("Select Operation", op);
        rig.wait("finish or undo the interrupted Re-key first");
    }
    assert_eq!(rig.sessions().len(), sessions);

    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.wait("Disc validation");
    let report = String::from_utf8(rig.shuttle_file("VALIDATE.LOG")).unwrap();
    assert!(report.contains("neither finished nor undone"), "{report}");
    assert!(!report.contains("[ERROR]"), "{report}");
    rig.back_to_menu();

    rig.on("Select Operation", '6');
    rig.on("Disc Migration", '1');
    rig.wait("Swap Disc");
    rig.drive.eject();
    rig.drive.insert(Disc::blank(PROFILE_BD_R));
    rig.press('1');
    rig.wait("Disc migrated");
    rig.back_to_menu();
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '1');
    rig.enter_shares(&new);
    rig.wait("Re-key to generation 2 finished");
    rig.back_to_menu();
    rig.issue_crl(&new);
}

/// The spare is pulled out in the middle. The primary goes back to the old PIN,
/// but nobody can tell about the spare until it is back.
#[test]
fn an_hsm_unplugged_during_a_rekey() {
    let (mut rig, old) = with_two_hsms();
    let new = hand_out_new_shares(&mut rig, &old);
    let spare = rig.yubihsms.as_ref().unwrap().unplug(SPARE).unwrap();
    rig.enter_shares(&new);
    let reason = rig.back_from_abort();
    assert!(reason.contains("KEEP BOTH"), "{reason}");
    assert!(opens(PRIMARY, &old));

    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '2');
    rig.enter_shares(&old);
    let screen = rig.wait("HSM Cannot Be Used");
    assert!(screen.contains(SPARE), "{screen}");
    rig.yubihsms.as_ref().unwrap().plug_back_in(spare);
    rig.press('1');
    rig.wait("Re-key to generation 2 undone");
    assert!(opens(SPARE, &old));
    rig.back_to_menu();
    assert_settled(&mut rig, 1, &old);
}

/// The primary dies during a Re-key and never comes back.
#[test]
fn a_dead_hsm_does_not_keep_a_rekey_open() {
    let (mut rig, old) = with_two_hsms();
    let new = stopped_before_the_record(&mut rig, &old);
    rig.yubihsms.as_ref().unwrap().unplug(PRIMARY);
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '1');
    rig.enter_shares(&new);
    rig.on("HSM Cannot Be Used", '2');
    let screen = rig.wait("Re-key to generation 2 finished");
    assert!(screen.contains(&format!("Removed from the fleet: {PRIMARY}")));
    assert_eq!(rig.state().fleet.active_device_ids(), [SPARE]);
    rig.back_to_menu();
    assert_settled(&mut rig, 2, &new);

    // The next Re-key no longer waits for it.
    rig.back_to_menu();
    let newest = hand_out_new_shares(&mut rig, &new);
    rig.enter_shares(&newest);
    rig.wait("Shares re-keyed: generation 2 → 3");
}

/// The same on SoftHSM2, where the fleet is found by token label.
#[test]
fn softhsm_rekey_can_be_finished() {
    let Some(mut rig) = Rig::new() else { return };
    rig.setup_blank_disc();
    let old = rig.init_root(OLD, 2);
    rig.back_to_menu();
    let new = stopped_before_the_record(&mut rig, &old);
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '1');
    rig.enter_shares(&new);
    rig.wait("Re-key to generation 2 finished");
    rig.back_to_menu();
    assert_settled(&mut rig, 2, &new);
}

// ── Locked out by a release that changed the PIN first ───────────────────────

/// The new cards, any two of which open the HSMs in `changed`. As a Re-key of
/// those releases left it, the disc knows nothing about them.
fn locked_out(old: &[Card], changed: &[&str]) -> Vec<Card> {
    let pin: [u8; 32] = std::array::from_fn(|i| i as u8 ^ 0xA5);
    let new: Vec<Card> = anodize_sss::split(&pin, 2, 3)
        .unwrap()
        .iter()
        .map(|s| s.to_words().split('-').map(String::from).collect())
        .collect();
    for serial in changed {
        create_backup(Yubihsm)
            .unwrap()
            .change_pin_on_device(serial, &pin_of(old), &pin_of(&new[..2]))
            .unwrap();
    }
    new
}

/// From the operation menu: put the shares of Dan, Erin and Frank on record.
#[track_caller]
fn recover(rig: &mut Rig, quorum: &[Card], threshold: usize) {
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '2');
    rig.on("Recover a Lost Re-key", '1');
    rig.enter_custodians(&["Dan", "Erin", "Frank"], threshold);
    rig.enter_shares(quorum);
}

/// Bug 009: neither set of cards opens the CA. The new ones are put on record,
/// and then it is a Re-key like any other that has to be finished.
#[test]
fn a_ca_locked_out_by_an_old_rekey_is_recovered() {
    let (mut rig, old) = with_two_hsms();
    let new = locked_out(&old, &[PRIMARY, SPARE]);

    // The way out is where the operator will look for it.
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&old);
    let reason = rig.back_from_abort();
    assert!(reason.contains("then Recover [2]"), "{reason}");
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&old);
    let reason = rig.back_from_abort();
    assert!(reason.contains("then Recover [2]"), "{reason}");

    // Any two of the three cards will do.
    recover(&mut rig, &[new[2].clone(), new[0].clone()], 2);
    rig.wait("The shares of generation 2 are on the disc");
    rig.back_to_menu();
    assert!(rig.screen().contains("UNFINISHED RE-KEY"));

    // Now the disc can check the cards, including the one not entered so far.
    rig.on("Select Operation", '5');
    rig.on("Unfinished Re-key", '1');
    rig.enter_shares(&new[1..]);
    rig.wait("Re-key to generation 2 finished");
    rig.back_to_menu();
    assert_settled(&mut rig, 2, &new[..2]);
}

/// The old Re-key only got as far as the first HSM.
#[test]
fn hsms_that_an_old_rekey_left_apart_are_brought_together() {
    for (key, keep, generation) in [('1', "new", 2), ('2', "old", 1)] {
        let (mut rig, old) = with_two_hsms();
        let new = locked_out(&old, &[PRIMARY]);
        recover(&mut rig, &new[..2], 2);
        rig.wait("are on the disc");
        rig.back_to_menu();
        rig.on("Select Operation", '5');
        rig.on("Unfinished Re-key", key);
        let (keep, other) = match keep {
            "new" => (&new[..2], &old[..]),
            _ => (&old[..], &new[..2]),
        };
        rig.enter_shares(keep);
        rig.wait(if key == '1' { "(Gen 1)" } else { "(Gen 2)" });
        rig.enter_shares(other);
        rig.wait(if key == '1' { "finished" } else { "undone" });
        assert!(opens(PRIMARY, keep) && opens(SPARE, keep));
        rig.back_to_menu();
        assert_settled(&mut rig, generation, keep);
    }
}

/// Cards that do not open an HSM never reach the disc.
#[test]
fn recovery_refuses_shares_that_open_no_hsm() {
    let (mut rig, old) = with_two_hsms();
    let new = locked_out(&old, &[]);
    let sessions = rig.sessions().len();
    recover(&mut rig, &new[..2], 2);
    let reason = rig.back_from_abort();
    assert!(reason.contains("These shares open no HSM"), "{reason}");
    assert_eq!(rig.sessions().len(), sessions);
    rig.issue_crl(&old);
}
