//! Current code against what earlier releases left behind.
//!
//! The fixtures were written by those releases, not by this code imitating
//! them. If one of these tests fails, the change under test would lock somebody
//! out of their CA. Fix the change; do not regenerate the fixture.

use std::path::PathBuf;

use anodize_audit::validate::Severity;
use crossterm::event::KeyCode;
use der::Decode;
use x509_cert::certificate::Certificate;

use super::rig::{csr, fixture_dir, fixture_names, Rig, HAS_CA};
use crate::media::emu::{Disc, Drive, PROFILE_BD_R};
use crate::media::{scan_disc, SessionEntry};
use crate::validation::validate_sessions;

/// Newest version of `name` anywhere on the disc.
fn newest(sessions: &[SessionEntry], name: &str) -> Vec<u8> {
    sessions
        .iter()
        .rev()
        .find_map(|s| s.files.iter().find(|f| f.name == name))
        .unwrap_or_else(|| panic!("{name} is not on the disc"))
        .data
        .clone()
}

/// Open the CA a release left behind, and keep running it.
fn carry_on(name: &str) {
    let Some((mut rig, cards)) = Rig::from_fixture(name) else {
        return;
    };
    let before = rig.drive.disc();
    let old = rig.sessions();
    let root_der = newest(&old, "ROOT.CRT");
    let root = Certificate::from_der(&root_der).unwrap();
    let old_state =
        anodize_config::state::SessionState::from_json(&newest(&old, "STATE.JSON")).unwrap();
    // Ask the CRLs: v0.1.0 left crl_number at 0 in STATE.JSON after issuing #1.
    let next_crl = 1 + old
        .iter()
        .flat_map(|s| &s.files)
        .filter(|f| f.name.ends_with(".CRL"))
        .filter_map(|f| anodize_ca::extract_crl_number(&f.data).unwrap())
        .max()
        .unwrap();

    // It is not to be replaced by a new CA.
    rig.setup();
    rig.on("Select Operation", '1');
    rig.wait(HAS_CA);
    assert_eq!(rig.drive.disc(), before);

    // The old shares unlock the old HSM, and the root key signs a new CRL.
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&cards[1..]);
    rig.wait(&format!("CRL #{next_crl} written"));
    let crl = rig.disc_file(&format!("ROOT-CRL-{next_crl:03}.CRL"));
    anodize_ca::verify_crl_issued_by(&crl, &root).unwrap();
    assert_eq!(rig.state().crl_number, next_crl);
    assert_eq!(
        rig.state().revocation_list.len(),
        old_state.revocation_list.len()
    );
    rig.back_to_menu();

    // The next certificate chains to the same root.
    std::fs::write(
        rig.shuttle.join("next.csr"),
        csr("CN=Next CA,O=Example Corp,C=US"),
    )
    .unwrap();
    rig.sign_csr(&cards[..2]);
    let next = Certificate::from_der(&rig.disc_file("NEXT.CRT")).unwrap();
    anodize_ca::verify_cert_issued_by(&next, &root).unwrap();
    rig.back_to_menu();

    // Everything the release recorded is still there, and the newest session
    // is complete on its own.
    let disc = rig.drive.disc();
    assert_eq!(disc.tracks[..before.tracks.len()], before.tracks[..]);
    for (a, b) in rig.sessions().iter().zip(&old) {
        assert_eq!(a.dir_name, b.dir_name);
    }
    assert_eq!(rig.disc_file("ROOT.CRT"), root_der);
    for s in &old {
        for f in &s.files {
            rig.disc_file(&f.name);
        }
    }

    // New custodians can take over from the old ones.
    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&cards[..2]);
    rig.enter_custodians(&["Dan", "Erin"], 2);
    let new_cards = rig.copy_shares(&["Dan", "Erin"]);
    rig.enter_shares(&new_cards);
    rig.wait("Shares re-keyed");
    assert_eq!(rig.state().sss.generation, old_state.sss.generation + 1);

    // And the CA can move to a new disc.
    rig.back_to_menu();
    rig.on("Select Operation", '6');
    rig.on("Disc Migration", '1');
    rig.wait("Swap Disc");
    rig.drive.eject();
    rig.drive.insert(Disc::blank(PROFILE_BD_R));
    rig.press('1');
    rig.wait("Disc migrated");
    assert_eq!(rig.disc_file("ROOT.CRT"), root_der);
    rig.back_to_menu();
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&new_cards);
    rig.wait(&format!("CRL #{} written", next_crl + 1));
}

#[test]
fn a_v0_1_0_ca_carries_on() {
    carry_on("v0.1.0");
}

#[test]
fn a_june_2026_ca_carries_on() {
    carry_on("2026-06");
}

/// Migrating is the first thing anyone does with a full disc.
#[test]
fn old_discs_migrate_without_loss() {
    for name in fixture_names() {
        let Some((mut rig, _)) = Rig::from_fixture(&name) else {
            return;
        };
        let old = rig.sessions();
        rig.setup();
        rig.on("Select Operation", '6');
        rig.on("Disc Migration", '1');
        rig.wait("Swap Disc");
        rig.drive.eject();
        rig.drive.insert(Disc::blank(PROFILE_BD_R));
        rig.press('1');
        rig.wait("Disc migrated");
        for s in &old {
            for f in &s.files {
                assert_eq!(
                    rig.disc_file(&f.name),
                    newest(&old, &f.name),
                    "{name}: {}",
                    f.name
                );
            }
        }
        rig.key(KeyCode::Esc);
    }
}

/// What the validator says about each release's discs.
///
/// v0.1.0 dropped files between sessions, restarted the audit chain at every
/// boot, and wrote no landing pad. Those are the marks of tampering on a newer
/// disc, so the validator keeps reporting them; this pins exactly which.
#[test]
fn old_discs_validate_as_expected() {
    let known = |name: &str| -> &[&str] {
        match name {
            "v0.1.0" => &[
                "session.landing_pad",
                "session.continuity[1→2]",
                "session.root_cert[1→2]",
                "session.continuity[2→3]",
                "audit.superset[1→2]",
                "state.crl_number[session 1]",
            ],
            _ => &[],
        }
    };
    for name in fixture_names() {
        let path = PathBuf::from(format!("/emulated/validate-{name}"));
        let disc = Disc::load(&fixture_dir(&name).join("disc")).unwrap();
        Drive::install(&path).insert(disc);
        let scan = scan_disc(&path).unwrap();
        assert_eq!(
            scan.bad_tracks,
            [],
            "{name}: a sound disc must not worry anybody"
        );
        let sessions = scan.sessions;
        let profile = std::fs::read(fixture_dir(&name).join("shuttle/profile.toml")).unwrap();
        let errors: Vec<String> = validate_sessions(&sessions, Some(&profile))
            .into_iter()
            .filter(|f| f.severity == Severity::Error)
            .map(|f| f.check)
            .collect();
        assert_eq!(errors, known(&name), "{name}");
    }
}

/// A migrated disc holds the old disc's sessions plus the copy, in one track.
#[test]
fn a_disc_migrated_in_june_2026_reads_back() {
    let dir = fixture_dir("2026-06");
    let read = |sub: &str| {
        let path = PathBuf::from(format!("/emulated/migrated-{sub}"));
        Drive::install(&path).insert(Disc::load(&dir.join(sub)).unwrap());
        let scan = scan_disc(&path).unwrap();
        assert_eq!(scan.bad_tracks, [], "{sub}");
        scan.sessions
    };
    let (source, migrated) = (read("disc"), read("disc-migrated"));
    assert_eq!(migrated.len(), source.len() + 1);
    for f in &source.last().unwrap().files {
        assert_eq!(newest(&migrated, &f.name), f.data, "{}", f.name);
    }
}

// ── What we write ────────────────────────────────────────────────────────────

/// A certificate with everything that must differ between two issuances blanked
/// out: serial, dates (but not their distance or encoding), keys and signature.
fn cert_shape(der: &[u8]) -> Vec<String> {
    use der::{Encode, Tagged};
    let cert = Certificate::from_der(der).unwrap();
    let tbs = cert.tbs_certificate();
    let v = tbs.validity();
    let key = tbs.subject_public_key_info();
    let mut out = vec![
        format!("version {:?}", tbs.version()),
        format!("serial {} octets", tbs.serial_number().as_bytes().len()),
        format!("signature {:?}", tbs.signature()),
        format!("issuer {}", hex::encode(tbs.issuer().to_der().unwrap())),
        format!("subject {}", hex::encode(tbs.subject().to_der().unwrap())),
        format!("times {:?} {:?}", v.not_before.tag(), v.not_after.tag()),
        format!(
            "lifetime {:?}",
            v.not_after.to_unix_duration() - v.not_before.to_unix_duration()
        ),
        format!(
            "key {:?} {} bits",
            key.algorithm,
            key.subject_public_key.bit_len()
        ),
        format!("outer signature {:?}", cert.signature_algorithm()),
    ];
    for e in tbs.extensions().into_iter().flatten() {
        // Key identifiers are SHA-1 of a key. Keep only their encoding.
        let value = e.extn_value.as_bytes();
        let value = match e.extn_id.to_string().as_str() {
            "2.5.29.14" | "2.5.29.35" => hex::encode(&value[..value.len() - 20]),
            _ => hex::encode(value),
        };
        out.push(format!("extension {} {} {value}", e.extn_id, e.critical));
    }
    out
}

fn crl_shape(der: &[u8]) -> Vec<String> {
    use der::{Encode, Tagged};
    let crl: x509_cert::crl::CertificateList =
        x509_cert::crl::CertificateList::from_der(der).unwrap();
    let tbs = &crl.tbs_cert_list;
    let next = tbs.next_update.as_ref().unwrap();
    let mut out = vec![
        format!("version {:?}", tbs.version),
        format!(
            "signature {:?} {:?}",
            tbs.signature, crl.signature_algorithm
        ),
        format!("issuer {}", hex::encode(tbs.issuer.to_der().unwrap())),
        format!(
            "lifetime {:.0} days",
            (next.to_unix_duration() - tbs.this_update.to_unix_duration()).as_secs_f64() / 86_400.0
        ),
    ];
    // The one deliberate change: up to September 2026 CRLs used GeneralizedTime,
    // but RFC 5280 §5.1.2.4 requires UTCTime through 2049.
    assert!(matches!(
        (tbs.this_update.tag(), next.tag()),
        (der::Tag::UtcTime, der::Tag::UtcTime)
            | (der::Tag::GeneralizedTime, der::Tag::GeneralizedTime)
    ));
    for r in tbs.revoked_certificates.iter().flatten() {
        out.push(format!("revoked {:?}", r.crl_entry_extensions));
    }
    for e in tbs.crl_extensions.iter().flatten() {
        let value = e.extn_value.as_bytes();
        let value = match e.extn_id.to_string().as_str() {
            "2.5.29.35" => hex::encode(&value[..value.len() - 20]),
            "2.5.29.20" => "number".into(),
            _ => hex::encode(value),
        };
        out.push(format!("extension {} {} {value}", e.extn_id, e.critical));
    }
    out
}

/// Relying parties pin and parse what this CA issues, so its shape may only
/// change on purpose.
#[test]
fn issued_certificates_and_crls_have_not_changed_shape() {
    let shuttle = |name: &str, file: &str| {
        std::fs::read(fixture_dir(name).join("shuttle").join(file)).unwrap()
    };
    use der::Tagged;
    // The fixture CA signs the CSR it signed back then.
    let Some((mut rig, cards)) = Rig::from_fixture("2026-06") else {
        return;
    };
    rig.setup();
    std::fs::write(rig.shuttle.join("ops.csr"), shuttle("2026-06", "ops.csr")).unwrap();
    rig.sign_csr(&cards[..2]);
    let then = shuttle("2026-06", "ops.crt");
    let now = rig.disc_file("OPS_1.CRT");
    assert_eq!(cert_shape(&now), cert_shape(&then));
    // Same CA key and subject key, so the key identifiers match exactly.
    let ids = |der: &[u8]| {
        let c = Certificate::from_der(der).unwrap();
        c.tbs_certificate().extensions().unwrap().clone()
    };
    assert_eq!(ids(&now), ids(&then));
    rig.back_to_menu();
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&cards[..2]);
    rig.wait("CRL #4 written");
    assert_eq!(
        crl_shape(&rig.disc_file("ROOT-CRL-004.CRL")),
        crl_shape(&shuttle("2026-06", "root-crl-003.crl"))
    );
    assert_eq!(
        x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(
            &rig.disc_file("ROOT-CRL-004.CRL")
        )
        .unwrap()
        .tbs_cert_list
        .this_update
        .tag(),
        der::Tag::UtcTime
    );
    drop(rig);

    // A new root looks like the ones both releases made.
    let mut rig = Rig::new().unwrap();
    rig.setup_blank_disc();
    rig.init_root(&["Alice", "Bob"], 2);
    let root = cert_shape(&rig.disc_file("ROOT.CRT"));
    let crl = crl_shape(&rig.disc_file("ROOT-CRL-001.CRL"));
    for (release, crl_name) in [("v0.1.0", "root.crl"), ("2026-06", "root-crl-001.crl")] {
        assert_eq!(root, cert_shape(&shuttle(release, "root.crt")), "{release}");
        assert_eq!(crl, crl_shape(&shuttle(release, crl_name)), "{release}");
    }
}
