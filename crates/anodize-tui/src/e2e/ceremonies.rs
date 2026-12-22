//! Every operation, driven from the keyboard.

use std::time::SystemTime;

use crossterm::event::KeyCode;
use der::Decode;
use x509_cert::certificate::Certificate;
use x509_cert::crl::CertificateList;

use super::rig::{csr, Card, Rig};
use crate::helpers::serial_to_hex;
use crate::media::emu::{Disc, Faults, PROFILE_BD_R};
use crate::media::{IsoFile, SessionEntry};

const CUSTODIANS: &[&str] = &["Alice", "Bob", "Carol"];

/// A machine whose root CA exists, sitting at the operation menu.
pub(super) fn with_root() -> Option<(Rig, Vec<Card>)> {
    let mut rig = Rig::new()?;
    rig.setup_blank_disc();
    let cards = rig.init_root(CUSTODIANS, 2);
    rig.back_to_menu();
    Some((rig, cards))
}

fn put_csr(rig: &Rig) {
    std::fs::write(
        rig.shuttle.join("ops.csr"),
        csr("CN=Ops CA,O=Example Corp,C=US"),
    )
    .unwrap();
}

/// The properties every disc must have after every operation.
#[track_caller]
pub(super) fn assert_disc_sound(rig: &Rig) {
    let sessions = rig.sessions();
    let profile = rig.shuttle_file("profile.toml");
    let genesis = hex::encode(anodize_audit::genesis_hash(&profile));

    for pair in sessions.windows(2) {
        for f in &pair[0].files {
            assert!(
                pair[1].files.iter().any(|g| g.name == f.name),
                "{} dropped {}",
                pair[1].dir_name,
                f.name
            );
        }
    }

    let mut previous_log: Vec<u8> = Vec::new();
    for s in &sessions {
        let Some(log) = s.files.iter().find(|f| f.name == "AUDIT.LOG") else {
            assert!(previous_log.is_empty(), "{} lost AUDIT.LOG", s.dir_name);
            continue;
        };
        assert!(
            log.data.starts_with(&previous_log),
            "{} rewrote audit history",
            s.dir_name
        );
        previous_log = log.data.clone();
    }
    let mut expected_prev = genesis;
    for line in String::from_utf8(previous_log).unwrap().lines() {
        let r: anodize_audit::Record = serde_json::from_str(line).unwrap();
        assert_eq!(r.prev_hash, expected_prev, "audit chain broken at {line}");
        expected_prev = r.entry_hash;
    }

    let last = sessions.last().unwrap();
    if last.dir_name.ends_with("-record") {
        assert_eq!(rig.state().last_audit_hash, expected_prev);
    }
}

// ── InitRoot and SignCsr ─────────────────────────────────────────────────────

/// A disc with only its landing pad is new, not one of an old release.
#[test]
fn the_menu_says_when_a_disc_has_no_ca_yet() {
    let Some(mut rig) = Rig::new() else { return };
    rig.setup_blank_disc();
    let menu = rig.wait("Select Operation");
    assert!(menu.contains("No CA on this disc yet"), "{menu}");
    assert!(!menu.contains("legacy"), "{menu}");
    rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();
    let menu = rig.screen();
    assert!(menu.contains("STATE.JSON: v1, 2/2 SSS"), "{menu}");
}

#[test]
fn init_root_leaves_a_verifiable_ca() {
    let Some((rig, _)) = with_root() else { return };
    assert_eq!(rig.session_kinds(), ["landing", "intent", "record"]);
    assert_eq!(
        rig.events(),
        ["cert.root.intent", "cert.root.issue", "crl.issue"]
    );
    assert_disc_sound(&rig);

    let root_der = rig.disc_file("ROOT.CRT");
    let root = Certificate::from_der(&root_der).unwrap();
    anodize_ca::verify_root_cert_self_signed(&root).unwrap();
    anodize_ca::verify_crl_issued_by(&rig.disc_file("ROOT-CRL-001.CRL"), &root).unwrap();

    let state = rig.state();
    assert_eq!((state.sss.threshold, state.sss.total), (2, 3));
    assert_eq!(state.crl_number, 1);
    assert_eq!(state.fleet.devices.len(), 1);
    assert_eq!(state.fleet.devices[0].device_id, rig.token_label);

    // The shuttle got the same bytes as the disc.
    assert_eq!(rig.shuttle_file("root.crt"), root_der);
    assert_eq!(
        rig.shuttle_file("root-crl-001.crl"),
        rig.disc_file("ROOT-CRL-001.CRL")
    );
    assert_eq!(rig.shuttle_file("audit.log"), rig.disc_file("AUDIT.LOG"));
}

#[test]
fn sign_csr_after_reboot_with_any_quorum() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    put_csr(&rig);
    rig.reboot();
    rig.setup();
    // Shares may be entered in any order.
    rig.sign_csr(&[cards[2].clone(), cards[0].clone()]);

    let root = Certificate::from_der(&rig.disc_file("ROOT.CRT")).unwrap();
    let ops_der = rig.disc_file("OPS.CRT");
    let ops = Certificate::from_der(&ops_der).unwrap();
    anodize_ca::verify_cert_issued_by(&ops, &root).unwrap();
    assert_eq!(rig.shuttle_file("ops.crt"), ops_der);
    assert_eq!(
        rig.events()[3..],
        ["cert.csr.intent", "cert.intermediate.issue"]
    );
    assert_disc_sound(&rig);

    // Signing the same file again must not replace the first certificate.
    rig.back_to_menu();
    rig.sign_csr(&cards[..2]);
    assert_eq!(rig.disc_file("OPS.CRT"), ops_der);
    assert_ne!(rig.disc_file("OPS_1.CRT"), ops_der);
    assert_disc_sound(&rig);
}

// ── Revocation ───────────────────────────────────────────────────────────────

/// Serials in the newest CRL.
pub(super) fn revoked(rig: &Rig, n: u64) -> Vec<String> {
    let der = rig.disc_file(&format!("ROOT-CRL-{n:03}.CRL"));
    let root = Certificate::from_der(&rig.disc_file("ROOT.CRT")).unwrap();
    anodize_ca::verify_crl_issued_by(&der, &root).unwrap();
    assert_eq!(anodize_ca::extract_crl_number(&der).unwrap(), Some(n));
    CertificateList::from_der(&der)
        .unwrap()
        .tbs_cert_list
        .revoked_certificates
        .unwrap_or_default()
        .iter()
        .map(|r| serial_to_hex(&r.serial_number))
        .collect()
}

#[test]
fn revoke_then_refresh_crl() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    put_csr(&rig);
    rig.sign_csr(&cards[..2]);
    rig.back_to_menu();
    let ops = Certificate::from_der(&rig.disc_file("OPS.CRT")).unwrap();
    let serial = serial_to_hex(ops.tbs_certificate().serial_number());

    rig.on("Select Operation", '3');
    let screen = rig.wait("Revoke Certificate");
    let row = screen.lines().find(|l| l.contains(&serial)).unwrap();
    let key = row.split('[').nth(1).unwrap().chars().next().unwrap();
    rig.press(key);
    rig.wait("Reason (optional");
    rig.type_text("keyCompromise");
    rig.key(KeyCode::Enter);
    rig.on("Revoke and sign CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(revoked(&rig, 2), [serial.as_str()]);
    assert_eq!(rig.state().revocation_list[0].serial, serial);
    assert!(
        rig.disc_file("ROOT-CRL-002.CRL")
            .windows(5)
            .any(|w| w == [0x55, 0x1D, 0x15, 0x04, 0x03]),
        "the reason code must be in the CRL"
    );
    assert_eq!(
        rig.shuttle_file("revoked.toml"),
        rig.disc_file("REVOKED.TOML")
    );
    rig.back_to_menu();

    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #3 written");
    assert_eq!(revoked(&rig, 3), [serial.as_str()]);
    assert_eq!(rig.state().crl_number, 3);
    assert_disc_sound(&rig);
}

/// Type a serial by hand and return the screen after confirming the reason.
pub(super) fn revoke_manually(rig: &mut Rig, serial: &str) {
    rig.on("Select Operation", '3');
    rig.on("Revoke Certificate", 'm');
    rig.wait("Serial number (hex)");
    rig.type_text(serial);
    rig.key(KeyCode::Enter);
}

#[test]
fn manually_entered_serial_always_reaches_the_crl() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    revoke_manually(&mut rig, "xyz");
    rig.wait("Not a serial number");
    // An odd number of digits is how people write serials with a leading zero
    // nibble; it must not vanish from the signed CRL.
    rig.on("Revoke Certificate", 'm');
    rig.wait("Serial number (hex)");
    rig.type_text("abc");
    rig.key(KeyCode::Enter);
    rig.wait("Reason (optional");
    rig.key(KeyCode::Enter);
    rig.on("Revoke and sign CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(revoked(&rig, 2), ["0ABC"]);
}

// ── Re-key ───────────────────────────────────────────────────────────────────

#[test]
fn rekey_retires_old_shares() {
    let Some((mut rig, old)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&old[..2]);
    let new_names = &["Dan", "Erin"];
    rig.enter_custodians(new_names, 2);
    let new = rig.copy_shares(new_names);
    rig.enter_shares(&new);
    rig.wait("Shares re-keyed");
    let sss = rig.state().sss;
    assert_eq!((sss.generation, sss.threshold, sss.total), (2, 2, 2));
    assert_disc_sound(&rig);

    rig.reboot();
    rig.setup();
    // An old share is refused at entry…
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&old[..1]);
    assert!(rig.screen().contains("1/2 shares"), "{}", rig.screen());
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    rig.key(KeyCode::Esc);
    rig.on("Disc ready in", '1');
    // …and the new ones unlock the same CA key.
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&new);
    rig.wait("CRL #2 written");
    revoked(&rig, 2);
    assert_disc_sound(&rig);
}

#[test]
fn rekey_aborted_after_reveal_keeps_the_old_shares() {
    let Some((mut rig, old)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&old[..2]);
    let new_names = &["Dan", "Erin"];
    rig.enter_custodians(new_names, 2);
    rig.copy_shares(new_names);
    rig.wait("Share Input");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    rig.key(KeyCode::Esc);
    rig.on("Disc ready in", '1');

    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&old[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(rig.state().sss.generation, 1);
}

// ── Disc handling ────────────────────────────────────────────────────────────

#[test]
fn migrate_copies_everything_and_the_ca_carries_on() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    let before = rig.sessions().pop().unwrap();
    rig.on("Select Operation", '6');
    let screen = rig.on("Disc Migration", '1');
    assert!(screen.contains("Audit chain : OK"), "{screen}");
    rig.wait("Swap Disc");
    let old = rig.drive.eject();
    rig.drive.insert(Disc::blank(PROFILE_BD_R));
    rig.press('1');
    rig.wait("Disc migrated");

    let after = rig.sessions().pop().unwrap();
    for f in &before.files {
        let copy = after.files.iter().find(|g| g.name == f.name).unwrap();
        assert_eq!(copy.data, f.data, "{}", f.name);
    }
    assert_eq!(old.tracks.len(), 3, "source disc untouched");

    rig.back_to_menu();
    put_csr(&rig);
    rig.sign_csr(&cards[..2]);
    assert_disc_sound(&rig);
}

/// Add sessions to the disc until it has `n`. They repeat the files of the
/// newest one, but not the earlier sessions, which would take gigabytes.
fn fill_disc(rig: &Rig, n: usize) {
    let newest = rig.sessions().pop().unwrap();
    let mut disc = rig.drive.eject();
    let (date, rest) = newest.dir_name.split_once('_').unwrap();
    let nanos: u32 = rest[..9].parse().unwrap();
    for i in 1.. {
        if disc.tracks.len() == n {
            break;
        }
        let mut session = newest.clone();
        session.dir_name = format!("{date}_{:09}Z-record", nanos + i);
        let last = disc.tracks.last().unwrap();
        let sectors = last.data.len().div_ceil(crate::media::iso9660::SECTOR);
        let start = last.start + sectors as u32;
        let data = crate::media::iso9660::build_iso(&[session], start);
        disc.tracks.push(crate::media::emu::Track { start, data });
    }
    rig.drive.insert(disc);
}

/// The last ceremony that fits on a BD-R, and the way to the next disc.
#[test]
fn a_disc_can_be_filled_up_and_then_migrated() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    fill_disc(&rig, 253);
    rig.reboot();
    let screen = rig.setup_until_disc();
    assert!(screen.contains("only 2 sessions are left"), "{screen}");
    rig.press('1');
    rig.issue_crl(&cards[..2]);
    assert_eq!(rig.drive.disc().tracks.len(), 255);
    assert_eq!(rig.state().crl_number, 2);

    // Nothing more fits, but the CA is not stuck on the disc.
    rig.key(KeyCode::Esc);
    let screen = rig.wait("Disc ready in");
    assert!(screen.contains("THIS DISC IS FULL"), "{screen}");
    rig.press('1');
    rig.on("Select Operation", '4');
    assert!(rig.screen().contains("The disc is full. Move the CA"));
    assert_eq!(rig.drive.disc().tracks.len(), 255);

    rig.press('6');
    rig.on("Disc Migration", '1');
    rig.wait("Swap Disc");
    rig.drive.eject();
    rig.drive.insert(Disc::blank(PROFILE_BD_R));
    rig.press('1');
    rig.wait("Disc migrated");
    // The new disc has all the old directories, but in a single session.
    rig.key(KeyCode::Esc);
    rig.wait("254 sessions remaining");
    rig.press('1');
    rig.issue_crl(&cards[..2]);
    assert_eq!(rig.state().crl_number, 3);
    assert_disc_sound(&rig);
}

#[test]
fn slow_verification_after_migration_can_be_retried() {
    let Some((mut rig, _)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '6');
    rig.on("Disc Migration", '1');
    rig.wait("Swap Disc");
    rig.drive.eject();
    rig.drive.insert(Disc::blank(PROFILE_BD_R));
    rig.drive.set_faults(Faults {
        stale_disc_info: 4,
        ..Default::default()
    });
    rig.press('1');
    rig.on("Post-burn verification failed", '1');
    rig.wait("Disc migrated");
}

#[test]
fn validate_passes_on_a_healthy_disc_and_exports_the_report() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    put_csr(&rig);
    rig.sign_csr(&cards[..2]);
    rig.reboot();
    rig.setup();
    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.wait("Disc validation");
    let report = String::from_utf8(rig.shuttle_file("VALIDATE.LOG")).unwrap();
    assert!(!report.contains("[ERROR]"), "{report}");
    assert!(!report.contains("[WARN]"), "{report}");
    assert!(report.contains("Hash chain valid"), "{report}");
}

#[test]
fn validation_finds_tampering_on_a_real_disc() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    put_csr(&rig);
    rig.sign_csr(&cards[..2]);
    let clean = rig.sessions();
    let profile = rig.shuttle_file("profile.toml");
    let errors = |sessions: &[SessionEntry]| -> Vec<String> {
        crate::validation::validate_sessions(sessions, Some(&profile))
            .iter()
            .filter(|f| f.severity != anodize_audit::validate::Severity::Pass)
            .map(|f| f.check.clone())
            .collect()
    };
    assert_eq!(errors(&clean), [] as [String; 0]);

    let tamper = |name: &str, edit: &dyn Fn(&mut Vec<u8>)| {
        let mut s = clean.clone();
        let last = s.last_mut().unwrap();
        edit(&mut last.files.iter_mut().find(|f| f.name == name).unwrap().data);
        errors(&s)
    };
    let caught = tamper("AUDIT.LOG", &|log| {
        // Drop the last record: the log is shorter but still consistent.
        let cut = log[..log.len() - 1]
            .iter()
            .rposition(|&b| b == b'\n')
            .unwrap();
        log.truncate(cut + 1);
    });
    assert_eq!(caught, ["audit.state_hash[session 4]"]);

    let caught = tamper("OPS.CRT", &|der| *der.last_mut().unwrap() ^= 1);
    assert_eq!(caught, ["cert.intermediate_chain"]);

    let caught = tamper("ROOT.CRT", &|der| *der.last_mut().unwrap() ^= 1);
    assert!(
        caught.contains(&"session.continuity[3→4]".to_string()),
        "{caught:?}"
    );
    assert!(
        caught.contains(&"cert.root_self_signed".to_string()),
        "{caught:?}"
    );
}

/// Sign once more after copying the disc, and have Disc Sync ready to bring the
/// copy, which is now in the drive, up to date. Returns the master.
pub(super) fn ready_to_sync() -> Option<(Rig, Disc)> {
    let (mut rig, cards) = with_root()?;
    let backup = rig.drive.disc();
    put_csr(&rig);
    rig.sign_csr(&cards[..2]);
    rig.back_to_menu();

    rig.key(KeyCode::F(3));
    rig.wait("Utilities");
    rig.press('5');
    rig.on("Insert the master disc", '1');
    rig.wait("Insert a backup disc");
    let master = rig.drive.eject();
    rig.drive.insert(backup);
    rig.press('1');
    rig.wait("Will write 2 new track(s)");
    Some((rig, master))
}

fn assert_synced(rig: &Rig, master: &Disc) {
    assert_eq!(rig.drive.disc().tracks.len(), master.tracks.len());
    assert_disc_sound(rig);
    let sessions = rig.sessions();
    let files = &sessions.last().unwrap().files;
    assert!(files.iter().any(|f| f.name == "OPS.CRT"));
}

#[test]
fn disc_sync_brings_a_paired_backup_up_to_date() {
    let Some((mut rig, master)) = ready_to_sync() else {
        return;
    };
    rig.key(KeyCode::Enter);
    rig.wait("Sync complete");
    assert_synced(&rig, &master);
}

/// The drive takes long to report the new session, as some do after a close.
fn slow_to_report(rig: &Rig) {
    rig.drive.set_faults(Faults {
        stale_disc_info: 1000,
        ..Default::default()
    });
}

#[test]
fn disc_sync_waits_until_a_track_is_confirmed() {
    let Some((mut rig, master)) = ready_to_sync() else {
        return;
    };
    let before = rig.drive.disc().tracks.len();
    slow_to_report(&rig);
    rig.key(KeyCode::Enter);
    rig.wait("Track 1/2 is not confirmed");
    // Still not there: ask again, and do not write the next one.
    rig.press('1');
    rig.wait("Writing");
    rig.wait("Track 1/2 is not confirmed");
    assert_eq!(rig.drive.disc().tracks.len(), before + 1);

    rig.drive.set_faults(Faults::default());
    rig.press('1');
    rig.wait("Sync complete");
    assert_synced(&rig, &master);
}

#[test]
fn disc_sync_that_was_given_up_is_incomplete_and_can_go_on() {
    let Some((mut rig, master)) = ready_to_sync() else {
        return;
    };
    slow_to_report(&rig);
    rig.key(KeyCode::Enter);
    rig.wait("Track 1/2 is not confirmed");
    rig.key(KeyCode::Esc);
    let screen = rig.screen();
    assert!(
        screen.contains("Sync incomplete — 0 of 2 track(s) confirmed"),
        "{screen}"
    );
    assert!(!screen.contains("Sync complete"), "{screen}");

    rig.drive.set_faults(Faults::default());
    rig.press('r');
    rig.on("Insert a backup disc", '1');
    rig.wait("Will write 1 new track(s)");
    rig.key(KeyCode::Enter);
    rig.wait("Sync complete");
    assert_synced(&rig, &master);
}

/// The disc is swapped while the drive has yet to confirm the track.
#[test]
fn disc_sync_never_goes_on_with_another_disc() {
    let Some((mut rig, _)) = ready_to_sync() else {
        return;
    };
    slow_to_report(&rig);
    rig.key(KeyCode::Enter);
    rig.wait("Track 1/2 is not confirmed");
    rig.drive.eject();
    let mut other = Disc::blank(PROFILE_BD_R);
    let mut start = 0;
    for i in 0..9 {
        let session = SessionEntry {
            dir_name: format!("HOLIDAY{i}"),
            timestamp: SystemTime::now(),
            files: Vec::new(),
        };
        let data = crate::media::iso9660::build_iso(&[session], start);
        let track = crate::media::emu::Track { start, data };
        start += track.data.len().div_ceil(crate::media::iso9660::SECTOR) as u32;
        other.tracks.push(track);
    }
    rig.drive.insert(other.clone());
    rig.drive.set_faults(Faults::default());
    rig.press('1');
    let started = std::time::Instant::now();
    while !rig.screen().contains("Backup disc has no AUDIT.LOG") {
        assert!(started.elapsed().as_secs() < 8, "{}", rig.screen());
        rig.tick();
    }
    assert_eq!(rig.drive.disc(), other);
}

#[test]
fn foreign_disc_is_refused_and_left_alone() {
    let Some(mut rig) = Rig::new() else { return };
    let image = crate::media::iso9660::build_iso(
        &[SessionEntry {
            dir_name: "HOLIDAY".into(),
            timestamp: SystemTime::now(),
            files: vec![IsoFile {
                name: "PHOTO.JPG".into(),
                data: vec![1; 10],
            }],
        }],
        0,
    );
    let mut disc = Disc::blank(PROFILE_BD_R);
    disc.tracks.push(crate::media::emu::Track {
        start: 0,
        data: image,
    });
    rig.drive.eject();
    rig.drive.insert(disc.clone());

    let screen = rig.setup_until_disc();
    assert!(screen.contains("UNRECOGNIZED DISC"), "{screen}");
    rig.press('1');
    rig.tick();
    assert!(!rig.screen().contains("Select Operation"));
    assert_eq!(rig.drive.disc(), disc);
}

#[test]
fn init_root_works_beside_an_already_initialised_token() {
    // `with_root` leaves its token behind in the shared store, so the second
    // machine sees an initialised token before the free slot.
    let Some((first, _)) = with_root() else {
        return;
    };
    drop(first);
    with_root().unwrap();
}

// ── Aborts and faults ────────────────────────────────────────────────────────

#[test]
fn escape_before_commit_leaves_no_trace() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    put_csr(&rig);
    let before = rig.drive.disc();
    for (op, prompt) in [
        ('2', "Select certificate profile"),
        ('3', "Revoke Certificate"),
        ('4', "Sign and write CRL"),
        ('5', "Re-key Shares"),
        ('6', "Disc Migration"),
        ('7', "Share Input"),
    ] {
        rig.on("Select Operation", op);
        rig.wait(prompt);
        rig.key(KeyCode::Esc);
        rig.wait("Ceremony Aborted");
        rig.key(KeyCode::Esc);
        rig.on("Disc ready in", '1');
    }
    assert_eq!(rig.drive.disc(), before);

    // The CA still works afterwards.
    rig.sign_csr(&cards[..2]);
    assert_disc_sound(&rig);
}

#[test]
fn abort_at_quorum_records_the_attempt_and_nothing_else() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.wait("Share Input");
    rig.key(KeyCode::Esc);
    rig.wait("Ceremony Aborted");
    assert_eq!(rig.session_kinds()[3..], ["intent"]);
    assert_eq!(rig.events().last().unwrap(), "crl.intent");
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));
    assert_disc_sound(&rig);

    // The next operation continues the same chain and reuses the number.
    rig.key(KeyCode::Esc);
    rig.on("Disc ready in", '1');
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_disc_sound(&rig);
}

#[test]
fn nothing_reaches_the_shuttle_when_the_record_burn_fails() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    let log_before = rig.shuttle_file("audit.log");
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.wait("Share Input");
    rig.drive.set_faults(Faults {
        fail_writes_after: Some(1),
        ..Default::default()
    });
    rig.unlock(&cards[..2]);
    rig.wait("Ceremony Aborted");
    assert!(rig.screen().contains("Disc burn failed"));
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));
    assert_eq!(rig.shuttle_file("audit.log"), log_before);
}

/// A burn dies after `chunks` 64 KiB writes; power off, power on, try again.
fn recover_from_half_written_intent(chunks: u32, readable: usize) {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    let before = rig.sessions().len();
    rig.on("Select Operation", '4');
    rig.drive.set_faults(Faults {
        fail_writes_after: Some(chunks),
        ..Default::default()
    });
    rig.on("Sign and write CRL", '1');
    rig.wait("Ceremony Aborted");
    assert!(rig.screen().contains("Disc burn failed"));

    rig.drive.set_faults(Faults::default());
    rig.reboot();
    rig.setup();
    assert_eq!(rig.sessions().len(), before + readable);

    // The new intent must be on the disc as soon as it is burned.
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.wait("Share Input");
    assert_eq!(rig.sessions().len(), before + readable + 1);
    rig.unlock(&cards[..2]);
    rig.wait("CRL #2 written");
    assert_eq!(rig.sessions().len(), before + readable + 2);
    assert_disc_sound(&rig);
}

#[test]
fn recovers_from_a_burn_cut_off_inside_the_files() {
    recover_from_half_written_intent(1, 0);
}

#[test]
fn recovers_from_a_burn_cut_off_after_the_files() {
    recover_from_half_written_intent(5, 1);
}

#[test]
fn a_doubled_keypress_does_not_answer_the_next_prompt() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    let sessions = rig.sessions().len();
    // The next prompt is a retry question that '1' would also answer.
    rig.drive.set_faults(Faults {
        stale_disc_info: 4,
        ..Default::default()
    });
    rig.press('1');
    rig.press('1');
    rig.press('1');
    rig.wait("Post-burn verification failed");
    for _ in 0..50 {
        rig.tick();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        rig.screen().contains("Post-burn verification failed"),
        "an early keypress answered this prompt"
    );
    rig.press('1');
    rig.wait("CRL #2 written");
    assert_eq!(rig.sessions().len(), sessions + 1);
}

#[test]
fn pulled_shuttle_stops_export_after_the_disc_is_safe() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    rig.unmount_shuttle();
    rig.press('1');
    rig.wait("Ceremony Aborted");
    assert!(rig.screen().contains("not an active mount"));
    revoked(&rig, 2);
    assert_disc_sound(&rig);
    assert!(!rig.shuttle_files().contains(&"root-crl-002.crl".into()));
}

#[test]
fn slow_verification_is_retried_on_request() {
    let Some((mut rig, cards)) = with_root() else {
        return;
    };
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.enter_shares(&cards[..2]);
    rig.wait("Clock Re-confirm");
    rig.drive.set_faults(Faults {
        stale_disc_info: 4,
        ..Default::default()
    });
    rig.press('1');
    rig.on("Post-burn verification failed", '1');
    rig.wait("CRL #2 written");
    assert_disc_sound(&rig);
}
