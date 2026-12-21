//! Whole ceremonies on the production HSM backend, against simulated devices.

use der::Decode;
use x509_cert::certificate::Certificate;

use super::rig::{csr, Rig};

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

/// Re-keying changes the PIN on every HSM in the fleet, so that no device is
/// left behind that the old shares still open.
#[test]
fn rekey_reaches_every_hsm() {
    let mut rig = Rig::with_yubihsms(&[PRIMARY, SPARE]);
    rig.setup_blank_disc();
    let old = rig.init_root(&["Alice", "Bob"], 2);
    rig.back_to_menu();
    for action in ['1', '2'] {
        rig.on("Select Operation", '7');
        rig.enter_shares(&old);
        rig.on("Select SOURCE device", '1');
        rig.on("Select DESTINATION device", '2');
        rig.on("Device Overview", '1');
        rig.on("Choose Action", action);
        rig.on("Confirm HSM Operation", '1');
        rig.back_to_menu();
    }

    rig.on("Select Operation", '5');
    rig.on("Re-key Shares", '1');
    rig.unlock(&old);
    rig.enter_custodians(&["Dan", "Erin"], 2);
    let new = rig.copy_shares(&["Dan", "Erin"]);
    rig.enter_shares(&new);
    rig.wait("Shares re-keyed");

    rig.back_to_menu();
    // Leave only the spare, which was never logged in to directly.
    rig.yubihsms.as_ref().unwrap().unplug(PRIMARY);
    rig.on("Select Operation", '4');
    rig.on("Sign and write CRL", '1');
    rig.unlock(&new);
    rig.wait("CRL #2 written");
}
