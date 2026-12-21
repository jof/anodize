//! Whole ceremonies on the production HSM backend, against simulated devices.

use crossterm::event::KeyCode;
use der::Decode;
use x509_cert::certificate::Certificate;

use super::rig::{csr, Card, Rig, HAS_CA};

const PRIMARY: &str = "0011112222";
const SPARE: &str = "0033334444";

/// The reason for a second HSM: the first one dies.
#[test]
fn a_spare_hsm_takes_over_from_a_dead_one() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let cards = rig.init_root(&["Alice", "Bob", "Carol"], 2);
    let root = Certificate::from_der(&rig.disc_file("ROOT.CRT")).unwrap();
    rig.back_to_menu();

    for (action, done) in [('1', "hsm.backup.pair"), ('2', "hsm.backup.key")] {
        rig.on("Select Operation", '7');
        rig.enter_shares(&cards[..2]);
        rig.on("Select SOURCE device", '1');
        rig.on("Select DESTINATION device", '2');
        rig.on("Device Overview", '1');
        rig.on("Choose Action", action);
        rig.on("Confirm HSM Operation", '1');
        rig.wait("Ceremony Complete");
        assert_eq!(rig.events().last().unwrap(), done);
        rig.back_to_menu();
    }
    let fleet = rig.state().fleet;
    let ids: Vec<_> = fleet.devices.iter().map(|d| &d.device_id).collect();
    assert_eq!(ids, [PRIMARY, SPARE]);

    rig.yubihsms.as_ref().unwrap().unplug(PRIMARY);
    rig.reboot();
    rig.setup();
    std::fs::write(
        rig.shuttle.join("ops.csr"),
        csr("CN=Ops CA,O=Example Corp,C=US"),
    )
    .unwrap();
    rig.sign_csr(&cards[1..]);
    let ops = Certificate::from_der(&rig.disc_file("OPS.CRT")).unwrap();
    anodize_ca::verify_cert_issued_by(&ops, &root).unwrap();
}

/// A second HSM that is still factory-fresh is all that InitRoot needs, but a
/// second CA on the disc would hide the first one.
#[test]
fn init_root_refuses_a_disc_that_has_a_ca() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let cards = rig.init_root(&["Alice", "Bob"], 2);
    let root = rig.disc_file("ROOT.CRT");
    rig.back_to_menu();
    let before = rig.drive.disc();

    rig.on("Select Operation", '1');
    let screen = rig.wait(HAS_CA);
    assert!(screen.contains("Select Operation"), "{screen}");
    assert_eq!(rig.drive.disc(), before);

    rig.issue_crl(&cards);
    assert_eq!(rig.disc_file("ROOT.CRT"), root);
}

/// The intent is on the disc and the first HSM has been set up, but there is no
/// CA yet.
#[test]
fn an_init_root_stopped_before_the_record_can_be_run_again() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    rig.on("Select Operation", '1');
    rig.enter_custodians(&["Alice", "Bob"], 2);
    let cards = rig.copy_shares(&["Alice", "Bob"]);
    rig.enter_shares(&cards);
    rig.on("Clock Re-confirm", '1');
    rig.wait("Certificate Preview");
    rig.key(KeyCode::Esc);
    rig.back_from_abort();
    assert_eq!(rig.session_kinds(), ["landing", "intent"]);

    let cards = rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();
    let fleet = rig.state().fleet;
    let ids: Vec<_> = fleet.devices.iter().map(|d| &d.device_id).collect();
    assert_eq!(ids, [SPARE]);
    rig.issue_crl(&cards);
}

/// Re-keying changes the PIN on every HSM in the fleet, so that no device is
/// left behind that the old shares still open.
#[test]
fn rekey_reaches_every_hsm() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let old = rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();
    rig.back_up_key(&old);

    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&old);
    rig.enter_custodians(&["Dan", "Erin"], 2);
    let new = rig.copy_shares(&["Dan", "Erin"]);
    rig.enter_shares(&new);
    rig.wait("Shares re-keyed");

    rig.back_to_menu();
    // The disc knows where the log of either HSM stood after the Re-key.
    let log = validate(&mut rig, &new);
    assert_eq!(log.matches("=== Log of HSM").count(), 2, "{log}");
    assert_eq!(log.matches("[PASS] hsm.continuity").count(), 2, "{log}");
    // Leave only the spare, which was never logged in to directly.
    rig.yubihsms.as_ref().unwrap().unplug(PRIMARY);
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&new);
    rig.wait("CRL #2 written");
}

/// Run validation, compare the HSMs' logs, and return VALIDATE.LOG.
fn validate(rig: &mut Rig, quorum: &[Card]) -> String {
    let _ = std::fs::remove_file(rig.shuttle.join("VALIDATE.LOG"));
    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.on("HSM Audit Log", '1');
    rig.enter_shares(quorum);
    rig.on("Combined Validation Report", 'q');
    rig.wait("Disc validation");
    let log = String::from_utf8(rig.shuttle_file("VALIDATE.LOG")).unwrap();
    rig.back_to_menu();
    log
}

/// A CA that is only used by the book passes after every kind of ceremony, with
/// either HSM. A single signature on the side does not.
#[test]
fn use_of_an_hsm_outside_a_ceremony_is_found() {
    use anodize_hsm::yubihsm_usb::mock::Code::{ExportWrapped, SignEcdsa};
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let cards = rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();
    let passes = |rig: &mut Rig, cards: &[Card], hsms: usize| {
        let log = validate(rig, cards);
        assert!(!log.contains("[ERROR]"), "{log}");
        assert!(!log.contains("[WARN]"), "{log}");
        assert_eq!(log.matches("=== Log of HSM").count(), hsms, "{log}");
        assert!(!log.contains("not compared"), "{log}");
    };
    passes(&mut rig, &cards, 1);

    // The spare joins, and the first HSM leaves a trace of that in its log.
    rig.back_up_key(&cards);
    passes(&mut rig, &cards, 2);

    // The two take turns, so their numbers do not go up from one session to
    // the next.
    let bus = |rig: &Rig| rig.yubihsms.as_ref().unwrap().unplug(PRIMARY).unwrap();
    rig.issue_crl(&cards);
    rig.back_to_menu();
    let primary = bus(&rig);
    rig.issue_crl(&cards);
    rig.back_to_menu();
    let log = validate(&mut rig, &cards);
    assert!(!log.contains("[ERROR]"), "{log}");
    let missing = format!("The log of HSM {PRIMARY} was not compared: ");
    assert!(log.contains(&missing), "{log}");
    rig.yubihsms.as_ref().unwrap().plug_back_in(primary);
    passes(&mut rig, &cards, 2);

    // Somebody signs with the spare.
    let bus = rig.yubihsms.as_ref().unwrap();
    bus.log(SPARE, SignEcdsa, 2, 0x0100);
    let log = validate(&mut rig, &cards);
    let (first, spare) = log.split_once("=== Log of HSM 0033334444").unwrap();
    assert!(!first.contains("[ERROR]"), "{log}");
    assert!(spare.contains("signature, object 0x0100: not on the disc"));

    // Whoever copies the key out of the first one is found as well.
    let bus = rig.yubihsms.as_ref().unwrap();
    bus.log(PRIMARY, ExportWrapped, 2, 0x0100);
    let log = validate(&mut rig, &cards);
    assert!(log.contains("key copied out, object 0x0100: not on the disc"));
}

/// A report that passes must not suggest that the HSM was looked at.
#[test]
fn a_comparison_that_was_not_made_is_mentioned() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY]);
    rig.setup_blank_disc();
    rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();

    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.on("HSM Audit Log", '2');
    rig.wait("Disc validation PASSED");
    rig.wait("not compared: skipped by the operator");
    rig.back_to_menu();

    rig.yubihsms.as_ref().unwrap().unplug(PRIMARY);
    rig.on("Select Operation", '8');
    rig.on("Disc Validation Report", 'q');
    rig.wait("not compared: no HSM is connected");
}
