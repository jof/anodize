//! Discs whose newest STATE.JSON or REVOKED.TOML this program cannot use.

use std::sync::mpsc;
use std::time::SystemTime;

use crossterm::event::KeyCode;

use super::ceremonies::{revoke_manually, with_root};
use super::rig::Rig;
use crate::media::{scan_disc, session_dir_name, write_session, BurnProgress, Target};

/// Burn one more session, as another release would, with `file` changed.
fn burn_changed(rig: &Rig, file: &str, change: impl Fn(String) -> String) {
    let dev = rig.host.dev.join("sr0");
    let scan = scan_disc(&dev).unwrap();
    let prior = scan.sessions;
    let mut new = prior.last().unwrap().clone();
    new.timestamp = SystemTime::now();
    new.dir_name = session_dir_name(new.timestamp) + "-record";
    let f = new.files.iter_mut().find(|f| f.name == file).unwrap();
    f.data = change(String::from_utf8(f.data.clone()).unwrap()).into_bytes();
    let (tx, rx) = mpsc::channel();
    write_session(&dev, Target::Disc(scan.id), &prior, new, false, tx);
    let burned = rx.iter().any(|m| matches!(m, BurnProgress::Done(Ok(()))));
    assert!(burned);
}

/// Reboot. Setup must stop because of `file`, and must not touch the disc.
#[track_caller]
fn assert_stops(rig: &mut Rig, file: &str) -> String {
    let disc = rig.drive.disc();
    let session = rig.sessions().last().unwrap().dir_name.clone();
    rig.reboot();
    rig.on("Time is correct", '1');
    rig.on("Detect HSM and continue", '1');
    let screen = rig.wait(&format!("STOP: {file} CANNOT BE USED"));
    assert!(screen.contains(&session), "{screen}");
    assert!(!screen.contains("Confirm disc"), "{screen}");
    for key in [KeyCode::Char('1'), KeyCode::Char('c'), KeyCode::F(2)] {
        rig.key(key);
        rig.wait("CANNOT BE USED");
    }
    assert_eq!(rig.drive.disc(), disc);
    screen
}

#[test]
fn a_disc_from_a_newer_release_is_not_used_from_an_older_state() {
    let Some((mut rig, _)) = with_root() else {
        return;
    };
    let good = rig.drive.disc();
    let changes: [fn(String) -> String; 2] = [
        |s| s.replacen('{', r#"{"new_field": 1,"#, 1),
        |_| r#"{"version": 2, "nothing": "like before"}"#.into(),
    ];
    for change in changes {
        rig.drive.eject();
        rig.drive.insert(good.clone());
        burn_changed(&rig, "STATE.JSON", change);
        let screen = assert_stops(&mut rig, "STATE.JSON");
        assert!(
            screen.contains("A newer release of this program"),
            "{screen}"
        );
    }
}

#[test]
fn a_damaged_state_is_not_replaced_by_an_older_one() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    let good = rig.drive.disc();
    burn_changed(&rig, "STATE.JSON", |s| s[..s.len() / 2].into());
    let screen = assert_stops(&mut rig, "STATE.JSON");
    assert!(screen.contains("The file is damaged"), "{screen}");

    // The backup disc is fine.
    rig.drive.eject();
    rig.drive.insert(good);
    rig.on("Disc ready in", '1');
    rig.issue_crl(&cards[..2]);
}

#[test]
fn a_damaged_revocation_list_is_not_replaced_by_an_older_one() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    revoke_manually(&mut rig, "abc");
    rig.wait("Reason (optional");
    rig.key(KeyCode::Enter);
    rig.on("Revoke and sign CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    burn_changed(&rig, "REVOKED.TOML", |s| s.replace("serial", "cereal"));
    assert_stops(&mut rig, "REVOKED.TOML");
}

#[test]
fn only_validation_works_from_the_menu() {
    let Some((mut rig, _)) = with_root() else {
        return;
    };
    burn_changed(&rig, "STATE.JSON", |_| "{}".into());
    // Any finished ceremony leads back to the disc check, and F2 to the menu.
    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.wait("Disc validation");
    rig.key(KeyCode::Esc);
    rig.wait("STOP: STATE.JSON CANNOT BE USED");
    rig.key(KeyCode::F(2));
    // InitRoot too: the disc is not one without a CA.
    for operation in ['1', '2', '3', '4', '5', '6', '7'] {
        rig.on("Select Operation", operation);
        rig.wait("Not now: STATE.JSON on the disc cannot be used");
    }
    rig.press('8');
    let screen = rig.wait("Disc Validation Report");
    assert!(screen.contains("[ERROR] state.parse"), "{screen}");
}
