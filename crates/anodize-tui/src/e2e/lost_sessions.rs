//! Discs with a session that cannot be read back.

use crossterm::event::KeyCode;

use super::ceremonies::{assert_disc_sound, revoke_manually, revoked, with_root};
use super::rig::{Card, Rig};
use crate::media::emu::{Drive, Faults};

/// The CA of `with_root` after it revoked serial 0ABC in CRL #2. Tracks 1 to 5
/// are the landing pad, InitRoot and the revocation.
fn with_revocation() -> Option<(Rig, Vec<Card>)> {
    let (mut rig, cards) = with_root()?;
    revoke_manually(&mut rig, "abc");
    rig.wait("Reason (optional");
    rig.key(KeyCode::Enter);
    rig.on("Revoke and sign CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(rig.drive.disc().tracks.len(), 5);
    Some((rig, cards))
}

/// Read errors on these tracks, numbered from 1.
fn scratch(drive: &Drive, tracks: &[usize]) {
    drive.set_faults(Faults {
        scratched: tracks.iter().map(|t| t - 1).collect(),
        ..Default::default()
    });
}

/// Setup, up to the disc check, which must stop.
#[track_caller]
fn setup_stops(rig: &mut Rig) -> String {
    rig.on("Time is correct", '1');
    rig.on("Detect HSM and continue", '1');
    let screen = rig.wait("STOP: THE NEWEST SESSION CANNOT BE READ");
    assert!(!screen.contains("Confirm disc"), "{screen}");
    screen
}

fn validation(rig: &mut Rig) -> String {
    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.wait("Disc validation");
    String::from_utf8(rig.shuttle_file("VALIDATE.LOG")).unwrap()
}

#[test]
fn an_unreadable_newest_session_stops_setup_until_it_can_be_read() {
    let Some((mut rig, cards)) = with_revocation() else {
        return;
    };
    let disc = rig.drive.disc();
    scratch(&rig.drive, &[5]);
    rig.reboot();
    let screen = setup_stops(&mut rig);
    assert!(screen.contains("Track 5: "), "{screen}");
    assert!(screen.contains("4 session(s) can be read"), "{screen}");
    // The scan replaces the status line at the next tick.
    rig.press('1');
    assert!(rig.screen().contains("This disc cannot be used"));
    rig.key(KeyCode::F(2));
    assert!(rig.screen().contains("Complete Setup before"));
    assert_eq!(rig.drive.disc(), disc);

    // Cleaned: the next scan finds it, and nothing was forgotten.
    scratch(&rig.drive, &[]);
    rig.on("Disc ready in", '1');
    rig.issue_crl(&cards[..2]);
    assert_eq!(revoked(&rig, 3), ["0ABC"]);
    assert_disc_sound(&rig);
}

#[test]
fn going_on_without_the_newest_session_is_recorded_and_skips_its_crl_number() {
    let Some((mut rig, cards)) = with_revocation() else {
        return;
    };
    scratch(&rig.drive, &[5]);
    rig.reboot();
    setup_stops(&mut rig);
    rig.press('c');
    let screen = rig.wait("Go On Without The Newest Session");
    assert!(screen.contains("Last CRL number     : 1"), "{screen}");
    assert!(screen.contains("Revoked certificates: 0"), "{screen}");
    assert!(screen.contains("The next CRL is #3"), "{screen}");
    // What was lost can be done again.
    assert!(screen.contains("cert.revoke.intent"), "{screen}");
    assert!(screen.contains(r#""serial_hex":"0ABC""#), "{screen}");
    rig.press('1');
    rig.wait("Going on without track 5");
    assert_eq!(rig.events().last().unwrap(), "disc.sessions_given_up");
    assert_disc_sound(&rig);

    // Setup no longer stops, neither now nor after a reboot.
    rig.back_to_menu();
    rig.reboot();
    let screen = rig.setup_until_disc();
    assert!(screen.contains("Note: Track 5 cannot be read"), "{screen}");
    rig.press('1');
    rig.issue_crl(&cards[..2]);
    // The lost CRL #2 may have been published. There must not be another one.
    assert_eq!(revoked(&rig, 3), [] as [String; 0]);
    assert_eq!(rig.state().crl_number, 3);
    assert_disc_sound(&rig);

    rig.back_to_menu();
    let report = validation(&mut rig);
    assert!(report.contains("[ERROR] disc.track[5]"), "{report}");
    assert!(
        report.contains("[WARN] audit.sessions_given_up"),
        "{report}"
    );
    assert_eq!(report.matches("[ERROR]").count(), 1, "{report}");
}

#[test]
fn declining_to_go_on_writes_nothing() {
    let Some((mut rig, _)) = with_revocation() else {
        return;
    };
    let disc = rig.drive.disc();
    scratch(&rig.drive, &[5]);
    rig.reboot();
    setup_stops(&mut rig);
    rig.press('c');
    rig.wait("Go On Without The Newest Session");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    rig.key(KeyCode::Esc);
    rig.wait("STOP: THE NEWEST SESSION CANNOT BE READ");
    assert_eq!(rig.drive.disc(), disc);
}

#[test]
fn an_unreadable_older_session_is_only_mentioned() {
    let Some((mut rig, cards)) = with_revocation() else {
        return;
    };
    scratch(&rig.drive, &[3]);
    rig.reboot();
    let screen = rig.setup_until_disc();
    assert!(screen.contains("A later track repeats"), "{screen}");
    rig.press('1');
    rig.issue_crl(&cards[..2]);
    assert_eq!(revoked(&rig, 3), ["0ABC"]);
    assert_disc_sound(&rig);
    rig.back_to_menu();
    let report = validation(&mut rig);
    assert!(report.contains("[ERROR] disc.track[3]"), "{report}");
}

#[test]
fn the_menu_is_no_way_around_the_stop() {
    let Some((mut rig, _)) = with_revocation() else {
        return;
    };
    // The session that was just burned cannot be read back.
    scratch(&rig.drive, &[5]);
    rig.wait("Ceremony Complete");
    rig.key(KeyCode::Esc);
    rig.wait("STOP: THE NEWEST SESSION CANNOT BE READ");
    // Setup was completed once, so F2 leads to the menu.
    rig.key(KeyCode::F(2));
    for operation in ['1', '2', '3', '4', '5', '6', '7'] {
        rig.on("Select Operation", operation);
        rig.wait("Not now: the newest session");
    }
    assert!(validation(&mut rig).contains("[ERROR] disc.track[5]"));
}

#[test]
fn a_disc_without_any_readable_session_is_not_taken_for_a_blank_one() {
    let Some(mut rig) = Rig::new() else { return };
    rig.setup_blank_disc();
    let disc = rig.drive.disc();
    scratch(&rig.drive, &[1]);
    rig.reboot();
    rig.on("Time is correct", '1');
    rig.on("Detect HSM and continue", '1');
    rig.press('1'); // the token does not exist yet
    let screen = rig.wait("STOP: THE NEWEST SESSION CANNOT BE READ");
    assert!(!screen.contains("go on without it"), "{screen}");
    for c in ['1', 'c'] {
        rig.press(c);
        rig.wait("STOP: THE NEWEST SESSION CANNOT BE READ");
    }
    assert_eq!(rig.drive.disc(), disc);
}

#[test]
fn disc_sync_refuses_a_disc_without_its_newest_session() {
    let Some((mut rig, _)) = with_revocation() else {
        return;
    };
    rig.back_to_menu();
    rig.key(KeyCode::F(3));
    rig.wait("Utilities");
    rig.press('5');
    rig.wait("Insert the master disc");
    scratch(&rig.drive, &[5]);
    rig.press('1');
    let screen = rig.screen();
    assert!(
        screen.contains("newest session on the master disc cannot be read"),
        "{screen}"
    );
    rig.key(KeyCode::Esc);

    // As the backup, it may hold something that the master does not.
    scratch(&rig.drive, &[]);
    rig.press('5');
    rig.on("Insert the master disc", '1');
    rig.wait("Insert a backup disc");
    scratch(&rig.drive, &[5]);
    rig.press('1');
    let screen = rig.screen();
    assert!(
        screen.contains("newest session on the backup disc cannot be read"),
        "{screen}"
    );
}

/// Share the PIN for CRL #2, up to the last prompt before the HSM signs. Track
/// 4 is the intent.
fn crl_up_to_signing() -> Option<(Rig, Vec<Card>)> {
    let (mut rig, cards) = with_root()?;
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    assert_eq!(rig.drive.disc().tracks.len(), 4);
    Some((rig, cards))
}

/// The HSM has signed by now, so the ceremony must be able to go on.
#[test]
fn the_record_waits_until_the_intent_can_be_read() {
    let Some((mut rig, _)) = crl_up_to_signing() else {
        return;
    };
    let disc = rig.drive.disc();
    scratch(&rig.drive, &[4]);
    rig.press('1');
    let screen = rig.wait("its newest session cannot be read");
    assert!(screen.contains("Check the Disc"), "{screen}");
    assert!(screen.contains("Nothing was written to it."), "{screen}");
    assert_eq!(rig.drive.disc(), disc);

    scratch(&rig.drive, &[]);
    rig.press('1');
    rig.wait("CRL #2 written");
    assert_eq!(rig.drive.disc().tracks.len(), 5);
    assert_disc_sound(&rig);
}

#[test]
fn giving_up_on_an_unreadable_intent_exports_nothing() {
    let Some((mut rig, cards)) = crl_up_to_signing() else {
        return;
    };
    let disc = rig.drive.disc();
    scratch(&rig.drive, &[4]);
    rig.press('1');
    rig.wait("its newest session cannot be read");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    assert_eq!(rig.drive.disc(), disc);
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));

    // The next setup sees it too.
    rig.reboot();
    setup_stops(&mut rig);
    scratch(&rig.drive, &[]);
    rig.on("Disc ready in", '1');
    rig.issue_crl(&cards[..2]);
    assert_disc_sound(&rig);
}

/// A drive that reports the old session count for good.
fn never_reports(drive: &Drive) {
    drive.set_faults(Faults {
        stale_disc_info: u32::MAX,
        ..Default::default()
    });
}

#[test]
fn an_intent_that_is_never_confirmed_keeps_the_hsm_out_of_it() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    never_reports(&rig.drive);
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.wait("Post-burn verification failed");
    rig.key(KeyCode::Esc);
    let screen = rig.wait("Ceremony Aborted");
    assert!(!screen.contains("Share Input"), "{screen}");
    assert_eq!(rig.drive.disc().tracks.len(), 4);

    rig.drive.set_faults(Faults::default());
    rig.reboot();
    rig.setup();
    rig.issue_crl(&cards[..2]);
    assert_eq!(rig.state().crl_number, 2);
    assert_disc_sound(&rig);
}

#[test]
fn a_record_that_is_never_confirmed_is_not_exported_but_not_lost() {
    let Some((mut rig, cards)) = crl_up_to_signing() else {
        return;
    };
    never_reports(&rig.drive);
    rig.press('1');
    rig.wait("Post-burn verification failed");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    assert_eq!(rig.drive.disc().tracks.len(), 5);
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));

    // CRL #2 is on the disc, so its number is not given out again.
    rig.drive.set_faults(Faults::default());
    rig.reboot();
    rig.setup();
    assert_eq!(rig.state().crl_number, 2);
    rig.issue_crl(&cards[..2]);
    assert_eq!(rig.state().crl_number, 3);
    assert_disc_sound(&rig);
}
