//! Somebody changes the disc after it was scanned.

use crossterm::event::KeyCode;

use super::ceremonies::{assert_disc_sound, ready_to_sync, revoked, with_root};
use super::rig::{Card, Rig};
use crate::media::emu::{Disc, PROFILE_BD_R};

const OTHER: &str = "This is not the disc that this ceremony started with.";
const NOT_BLANK: &str = "The disc in the drive is not blank.";

/// Swap the disc in the drive for `disc`, and return it.
fn swap(rig: &Rig, disc: &Disc) -> Disc {
    let old = rig.drive.eject();
    rig.drive.insert(disc.clone());
    old
}

/// Start a CRL and leave it before the HSM is used, so that only the intent is
/// on the disc.
fn add_intent(rig: &mut Rig) {
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.wait("Share Input");
    rig.key(KeyCode::Esc);
    rig.back_from_abort();
}

/// The disc of another CA, with 4 sessions, and a machine with a CA whose disc
/// has 3.
fn two_cas() -> Option<(Disc, Rig, Vec<Card>)> {
    let (mut rig, _) = with_root()?;
    add_intent(&mut rig);
    let other = rig.drive.disc();
    drop(rig);
    let (rig, cards) = with_root()?;
    assert_eq!((other.tracks.len(), rig.drive.disc().tracks.len()), (4, 3));
    Some((other, rig, cards))
}

/// The operator is told, and nothing was written.
#[track_caller]
fn refused(rig: &mut Rig, why: &str, disc: &Disc) {
    let screen = rig.wait(why);
    assert!(screen.contains("Check the Disc"), "{screen}");
    assert!(screen.contains("Nothing was written to it."), "{screen}");
    assert!(rig.drive.disc() == *disc, "the wrong disc was written to");
}

/// Take the disc out and go on. Between two tries with a wrong disc, this also
/// makes sure that the second prompt is a new one.
#[track_caller]
fn try_without_disc(rig: &mut Rig) -> Disc {
    let disc = rig.drive.eject();
    rig.press('1');
    let screen = rig.wait("There is no disc in the drive.");
    assert!(screen.contains("Check the Disc"), "{screen}");
    disc
}

#[test]
fn a_disc_swapped_at_the_menu_gets_no_intent() {
    let Some((mut other, mut rig, cards)) = two_cas() else {
        return;
    };
    // Three sessions, like the right one.
    other.tracks.pop();
    let right = swap(&rig, &other);
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    refused(&mut rig, OTHER, &other);
    // Trying again does not help until the right one is back.
    let other = try_without_disc(&mut rig);
    rig.drive.insert(other.clone());
    rig.press('1');
    refused(&mut rig, OTHER, &other);
    swap(&rig, &right);
    rig.press('1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(rig.drive.disc().tracks.len(), 5);
    assert_disc_sound(&rig);
}

/// The HSM has signed by the time the record is written, so the ceremony must
/// not end there.
#[test]
fn a_disc_swapped_before_the_record_can_be_put_back() {
    let Some((other, mut rig, cards)) = two_cas() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    let right = try_without_disc(&mut rig);
    assert_eq!(right.tracks.len(), other.tracks.len());

    rig.drive.insert(other.clone());
    rig.press('1');
    refused(&mut rig, OTHER, &other);
    swap(&rig, &right);
    rig.press('1');
    rig.wait("CRL #2 written");
    revoked(&rig, 2);
    assert_disc_sound(&rig);
    rig.back_to_menu();
    rig.issue_crl(&cards[1..]);
    assert_disc_sound(&rig);
}

#[test]
fn giving_up_at_the_wrong_disc_writes_nothing() {
    let Some((other, mut rig, cards)) = two_cas() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    let right = swap(&rig, &other);
    rig.press('1');
    refused(&mut rig, OTHER, &other);
    rig.key(KeyCode::Esc);
    let screen = rig.wait("Ceremony Aborted");
    assert!(screen.contains("not the disc"), "{screen}");
    assert!(swap(&rig, &right) == other);
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));

    // The number was not used up.
    rig.back_from_abort();
    assert!(rig.drive.disc() == right);
    rig.issue_crl(&cards[..2]);
    assert_eq!(rig.state().crl_number, 2);
}

#[test]
fn init_root_does_not_follow_a_swap_to_a_disc_with_a_ca() {
    let Some((mut first, _)) = with_root() else {
        return;
    };
    add_intent(&mut first);
    let other = first.drive.disc();
    drop(first);

    let mut rig = Rig::new().unwrap();
    rig.setup_blank_disc();
    let right = swap(&rig, &other);
    rig.on("Select Operation", '1');
    rig.enter_custodians(&["Dan", "Erin"], 2);
    let cards = rig.copy_shares(&["Dan", "Erin"]);
    rig.enter_shares(&cards);
    refused(&mut rig, OTHER, &other);
    swap(&rig, &right);
    rig.press('1');
    rig.on("Clock Re-confirm", '1');
    rig.on("Certificate Preview", '1');
    rig.wait("Root CA initialised");
    assert_disc_sound(&rig);
}

#[test]
fn migration_only_takes_a_blank_disc() {
    let Some((other, mut rig, cards)) = two_cas() else {
        return;
    };
    rig.on("Select Operation", '6');
    rig.on("Disc Migration", '1');
    rig.wait("Swap Disc");
    // Forgot to change it, and then took another CA's.
    let old = rig.drive.disc();
    rig.press('1');
    refused(&mut rig, NOT_BLANK, &old);
    try_without_disc(&mut rig);
    rig.drive.insert(other.clone());
    rig.press('1');
    refused(&mut rig, NOT_BLANK, &other);
    swap(&rig, &Disc::blank(PROFILE_BD_R));
    rig.press('1');
    rig.wait("Disc migrated");
    assert_eq!(rig.drive.disc().tracks.len(), 1);
    rig.back_to_menu();
    rig.issue_crl(&cards[..2]);
    assert_disc_sound(&rig);
}

#[test]
fn the_landing_pad_only_goes_on_a_blank_disc() {
    let Some((first, _)) = with_root() else {
        return;
    };
    let other = first.drive.disc();
    drop(first);
    let mut rig = Rig::new().unwrap();
    rig.setup_until_disc();
    rig.press('1');
    rig.wait("Initialize Anodize Disc");
    let blank = swap(&rig, &other);
    rig.press('1');
    refused(&mut rig, NOT_BLANK, &other);
    swap(&rig, &blank);
    rig.press('1');
    rig.wait("Disc initialized as anodize audit disc");
}

#[test]
fn disc_sync_only_writes_to_the_disc_it_scanned() {
    let Some((first, _)) = with_root() else {
        return;
    };
    let other = first.drive.disc();
    drop(first);
    let (mut rig, master) = ready_to_sync().unwrap();
    let backup = rig.drive.disc();
    // The other disc has as many sessions as the backup. The master has more.
    assert_eq!(other.tracks.len(), backup.tracks.len());
    for wrong in [&other, &master] {
        swap(&rig, wrong);
        rig.key(KeyCode::Enter);
        while rig.screen().contains("writing…") {
            rig.tick();
        }
        let screen = rig.screen();
        assert!(
            screen.contains("Sync stopped — 0 of 2 track(s) written."),
            "{screen}"
        );
        assert!(screen.contains("not the one that was scanned"), "{screen}");
        assert!(rig.drive.disc() == *wrong);
        swap(&rig, &backup);
        rig.press('r');
        rig.on("Insert a backup disc", '1');
        rig.wait("Will write 2 new track(s)");
    }
    rig.key(KeyCode::Enter);
    rig.wait("Sync complete");
    assert_disc_sound(&rig);
    assert_eq!(rig.drive.disc().tracks.len(), master.tracks.len());
}
