//! The YubiHSM backend against simulated devices.
//!
//! The object IDs, labels and capabilities here are the contract with every
//! YubiHSM already in a safe: a ceremony finds its keys by these IDs, years
//! after they were made. They must not change.

use anodize_config::HsmBackendKind::Yubihsm;
use anodize_hsm::yubihsm_usb::mock::Bus;
use anodize_hsm::{create_backend, create_backup, create_inventory, KeySpec, SignMech};
use p384::ecdsa::signature::Verifier;
use p384::pkcs8::DecodePublicKey;
use secrecy::SecretString;
use yubihsm::object::Type;
use yubihsm::Capability;

const A: &str = "0000000001";
const B: &str = "0000000002";

fn pin(s: &str) -> SecretString {
    SecretString::from(s)
}

fn bus(serials: &[&str]) -> Bus {
    let bus = Bus::new();
    for s in serials {
        bus.plug_in(s);
    }
    bus
}

#[test]
fn bootstrap_replaces_the_factory_key() {
    let bus = bus(&[A]);
    let backend = create_backend(Yubihsm).unwrap();
    assert!(!backend.list_tokens().unwrap()[0].user_pin_initialized);
    let session = backend.bootstrap(0, &pin(""), &pin("secret"), "x").unwrap();
    assert_eq!(session.list_slot_details().unwrap()[0].serial_number, A);

    assert!(bus.object(A, 1, Type::AuthenticationKey).is_none());
    let auth = bus.object(A, 2, Type::AuthenticationKey).unwrap();
    assert_eq!(auth.label.to_string(), "anodize-auth");
    assert_eq!(auth.capabilities, Capability::all());
    assert_eq!(auth.delegated_capabilities, Capability::all());
    assert_eq!(auth.domains, yubihsm::Domain::all());

    assert!(backend.list_tokens().unwrap()[0].user_pin_initialized);
    assert!(backend.open_session("x", &pin("secret")).is_ok());
    assert!(backend.open_session("x", &pin("wrong")).is_err());
    assert!(backend.open_session_by_id(A, &pin("secret")).is_ok());
    assert!(backend.open_session_by_id(B, &pin("secret")).is_err());
}

#[test]
fn bootstrap_goes_to_the_chosen_device() {
    let bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    backend.bootstrap(1, &pin(""), &pin("secret"), "x").unwrap();
    assert!(bus.object(A, 2, Type::AuthenticationKey).is_none());
    assert!(bus.object(B, 2, Type::AuthenticationKey).is_some());
    // The label is not a filter here: the first device that takes the PIN wins.
    assert!(backend.open_session("x", &pin("secret")).is_ok());
}

#[test]
fn signing_key_layout_and_signatures() {
    let bus = bus(&[A]);
    let backend = create_backend(Yubihsm).unwrap();
    let mut hsm = backend.bootstrap(0, &pin(""), &pin("secret"), "x").unwrap();
    assert!(hsm.find_key("root-key").is_err());
    let made = hsm
        .generate_keypair("root-key", KeySpec::EcdsaP384)
        .unwrap();

    let key = bus.object(A, 0x0100, Type::AsymmetricKey).unwrap();
    assert_eq!(key.label.to_string(), "root-key");
    assert_eq!(
        key.capabilities,
        Capability::SIGN_ECDSA | Capability::EXPORTABLE_UNDER_WRAP
    );
    assert_eq!(key.domains, yubihsm::Domain::all());

    // The key is found by ID, whatever label the profile has by now.
    let found = hsm.find_key("another label").unwrap();
    assert_eq!(
        hsm.public_key_der(found).unwrap(),
        hsm.public_key_der(made).unwrap()
    );

    // YubiHSM signatures are DER, SoftHSM ones are r || s. The CA takes both.
    let signature = hsm.sign(found, SignMech::EcdsaSha384, b"message").unwrap();
    let public =
        p384::ecdsa::VerifyingKey::from_public_key_der(&hsm.public_key_der(found).unwrap())
            .unwrap();
    let signature = p384::ecdsa::Signature::from_der(&signature).unwrap();
    public.verify(b"message", &signature).unwrap();
}

#[test]
fn changing_the_pin_keeps_the_keys() {
    let _bus = bus(&[A]);
    let backend = create_backend(Yubihsm).unwrap();
    let mut hsm = backend.bootstrap(0, &pin(""), &pin("old"), "x").unwrap();
    let key = hsm
        .generate_keypair("root-key", KeySpec::EcdsaP384)
        .unwrap();
    let public = hsm.public_key_der(key).unwrap();
    hsm.change_pin(&pin("old"), &pin("new")).unwrap();
    drop(hsm);

    assert!(backend.open_session_by_id(A, &pin("old")).is_err());
    let hsm = backend.open_session_by_id(A, &pin("new")).unwrap();
    let key = hsm.find_key("root-key").unwrap();
    assert_eq!(hsm.public_key_der(key).unwrap(), public);

    let backup = create_backup(Yubihsm).unwrap();
    assert!(backup
        .change_pin_on_device(A, &pin("old"), &pin("x"))
        .is_err());
    backup
        .change_pin_on_device(A, &pin("new"), &pin("newer"))
        .unwrap();
    assert!(backend.open_session_by_id(A, &pin("newer")).is_ok());
}

#[test]
fn backup_copies_the_signing_key() {
    let bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    let backup = create_backup(Yubihsm).unwrap();
    let secret = pin("secret");
    let mut hsm = backend.bootstrap(0, &pin(""), &secret, "x").unwrap();
    let key = hsm
        .generate_keypair("root-key", KeySpec::EcdsaP384)
        .unwrap();
    let public = hsm.public_key_der(key).unwrap();

    // Without a shared wrap key there is nothing to export under.
    assert!(backup.backup_key(A, B, &secret, "").is_err());

    assert_eq!(backup.pair_devices(A, B, &secret).unwrap(), "0x0200");
    for serial in [A, B] {
        let wrap = bus.object(serial, 0x0200, Type::WrapKey).unwrap();
        assert_eq!(wrap.label.to_string(), "anodize-wrap");
        assert_eq!(
            wrap.algorithm,
            yubihsm::Algorithm::Wrap(yubihsm::wrap::Algorithm::Aes256Ccm)
        );
        assert_eq!(wrap.delegated_capabilities, Capability::all());
    }
    // Pairing also locked the spare down with the same PIN.
    assert!(bus.object(B, 1, Type::AuthenticationKey).is_none());

    let result = backup.backup_key(A, B, &secret, "").unwrap();
    assert!(result.public_keys_match);
    let targets = backup.enumerate_backup_targets(Some(&secret)).unwrap();
    assert!(targets.iter().all(|t| t.has_wrap_key && t.has_signing_key));

    bus.unplug(A);
    let spare = backend.open_session("x", &secret).unwrap();
    let key = spare.find_key("root-key").unwrap();
    assert_eq!(spare.public_key_der(key).unwrap(), public);
    assert!(spare.sign(key, SignMech::EcdsaSha384, b"message").is_ok());
    // The copy can itself be copied, to replace the dead primary.
    let copy = bus.object(B, 0x0100, Type::AsymmetricKey).unwrap();
    assert!(copy
        .capabilities
        .contains(Capability::EXPORTABLE_UNDER_WRAP));
}

#[test]
fn inventory_tells_fresh_and_used_devices_apart() {
    let _bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    backend.bootstrap(0, &pin(""), &pin("secret"), "x").unwrap();
    let devices = create_inventory(Yubihsm)
        .unwrap()
        .enumerate_devices()
        .unwrap();
    let states: Vec<_> = devices
        .iter()
        .map(|d| (d.serial.as_str(), d.auth_state.as_str()))
        .collect();
    assert_eq!(states, [(A, "bootstrapped"), (B, "factory-default")]);
}

/// Re-key decides what to do with a device by this distinction, so an unplugged
/// device must never look like one that refused the PIN.
#[test]
fn a_refused_pin_is_not_just_any_failure() {
    use anodize_hsm::HsmError;
    let bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    let backup = create_backup(Yubihsm).unwrap();
    backend.bootstrap(0, &pin(""), &pin("secret"), "x").unwrap();

    let open = |serial| backend.open_session_by_id(serial, &pin("wrong")).err();
    assert!(matches!(open(A), Some(HsmError::PinRejected(s)) if s == A));
    let change = backup.change_pin_on_device(A, &pin("wrong"), &pin("x"));
    assert!(matches!(change, Err(HsmError::PinRejected(_))));
    // Factory-fresh: there is no key of ours to compare the PIN with.
    assert!(matches!(open(B), Some(HsmError::BackendError(_))));
    bus.unplug(A);
    assert!(matches!(open(A), Some(HsmError::BackendError(_))));
}

/// One device with another PIN must not keep the rest of the fleet from being
/// used.
#[test]
fn fleet_login_goes_on_after_a_refusal() {
    use anodize_hsm::{open_session_any_recognized, HsmError};
    let _bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    let inventory = create_inventory(Yubihsm).unwrap();
    backend.bootstrap(0, &pin(""), &pin("a"), "x").unwrap();
    backend.bootstrap(1, &pin(""), &pin("b"), "x").unwrap();
    let login = |p| open_session_any_recognized(&*backend, &*inventory, &[A, B], &pin(p));
    assert_eq!(login("a").unwrap().0, A);
    assert_eq!(login("b").unwrap().0, B);
    assert!(matches!(login("c"), Err(HsmError::PinRejected(_))));
}

/// Every device in a fleet has the same root key, so each of them has to keep
/// the same record of its use, and nobody may be able to turn that off.
#[test]
fn a_spare_enforces_its_log_like_the_first_device() {
    use yubihsm::audit::AuditOption::{Fix, On};
    use yubihsm::command::Code;
    let bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    let backup = create_backup(Yubihsm).unwrap();
    let secret = pin("secret");
    let options = |serial| {
        bus.client(serial, |c| {
            let commands = c.get_commands_audit_options().unwrap();
            (c.get_force_audit_option().unwrap(), commands)
        })
    };
    let fresh = options(B);
    let session = backend.bootstrap(0, &pin(""), &secret, "x").unwrap();
    drop(session);
    let (force, commands) = options(A);
    assert_eq!(force, Fix);
    let level = |code| {
        let found = commands.iter().find(|c| c.command_type() == code);
        found.unwrap().audit_option()
    };
    for code in [
        Code::SignEcdsa,
        Code::ExportWrapped,
        Code::PutAuthenticationKey,
        Code::ChangeAuthenticationKey,
        Code::SetOption,
    ] {
        assert_eq!(level(code), Fix, "{code:?}");
    }
    assert_eq!(level(Code::CreateSession), On);

    assert_ne!(options(B), options(A));
    backup.pair_devices(A, B, &secret).unwrap();
    assert_eq!(options(B), options(A));

    // A spare from an earlier release has our key, but not these settings.
    bus.client(B, |c| {
        c.set_force_audit_option(fresh.0).unwrap();
        for command in &fresh.1 {
            c.set_command_audit_option(command.command_type(), command.audit_option())
                .unwrap();
        }
    });
    assert_ne!(options(B), options(A));
    backup.pair_devices(A, B, &secret).unwrap();
    assert_eq!(options(B), options(A));
}

/// A device that enforces its log stops working when the log is full.
#[test]
fn a_full_log_is_emptied_before_the_device_is_used() {
    use yubihsm::command::Code::Echo;
    let bus = bus(&[A, B]);
    let backend = create_backend(Yubihsm).unwrap();
    let backup = create_backup(Yubihsm).unwrap();
    let secret = pin("secret");
    let mut hsm = backend.bootstrap(0, &pin(""), &secret, "x").unwrap();
    hsm.generate_keypair("root-key", KeySpec::EcdsaP384)
        .unwrap();
    backup.pair_devices(A, B, &secret).unwrap();
    let fill = |n| {
        for serial in [A, B] {
            for _ in 0..n {
                bus.log(serial, Echo, 2, 0xffff);
            }
        }
    };

    // While there is room, the log stays: disc validation wants to see it.
    fill(20);
    let before = bus.log_len(A);
    hsm.find_key("root-key").unwrap();
    assert_eq!(bus.log_len(A), before);

    fill(40);
    hsm.find_key("root-key").unwrap();
    assert!(bus.log_len(A) < 5);

    fill(60);
    backup.backup_key(A, B, &secret, "").unwrap();
    assert!(bus.log_len(A) < 5 && bus.log_len(B) < 5);

    fill(60);
    let targets = backup.enumerate_backup_targets(Some(&secret)).unwrap();
    assert!(targets.iter().all(|t| t.has_signing_key));
    assert!(bus.log_len(A) < 5 && bus.log_len(B) < 5);
}
