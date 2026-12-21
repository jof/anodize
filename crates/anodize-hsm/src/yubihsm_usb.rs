//! What the YubiHSM backend needs from USB: which devices are plugged in, an
//! authenticated client for one of them, and the log it keeps.
//!
//! With the test-only `mockhsm` feature all of it is answered by a virtual bus of
//! simulated devices, and the real USB bus is never touched. A test run can
//! therefore not reach an HSM that happens to be plugged in.

use crate::HsmError;
#[cfg(not(feature = "mockhsm"))]
use yubihsm::device::SerialNumber;

/// Why a session could not be opened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenError {
    /// The device has the auth key, but not with this password.
    #[error("{0}")]
    WrongPassword(String),
    #[error("{0}")]
    Other(String),
}

impl From<yubihsm::client::Error> for OpenError {
    fn from(e: yubihsm::client::Error) -> Self {
        match e.kind() {
            yubihsm::client::ErrorKind::AuthenticationError => Self::WrongPassword(e.to_string()),
            _ => Self::Other(e.to_string()),
        }
    }
}

impl OpenError {
    /// The error for callers outside this backend. `serial` is the device and
    /// `what` the attempted step.
    pub(crate) fn into_hsm(self, serial: &str, what: &str) -> HsmError {
        match self {
            Self::WrongPassword(_) => HsmError::PinRejected(serial.to_string()),
            Self::Other(e) => HsmError::BackendError(format!("{what} {serial}: {e}")),
        }
    }
}

/// Serial numbers of the connected devices, in bus order.
#[cfg(not(feature = "mockhsm"))]
pub(crate) fn serial_numbers() -> crate::Result<Vec<SerialNumber>> {
    yubihsm::connector::usb::Devices::serial_numbers()
        .map_err(|e| HsmError::BackendError(format!("USB enumerate: {e}")))
}

/// Open a session on `serial` with the auth key `key_id`. `reconnect` lets the
/// client open a new session by itself after a timeout.
#[cfg(not(feature = "mockhsm"))]
pub(crate) fn open(
    serial: SerialNumber,
    key_id: yubihsm::object::Id,
    password: &[u8],
    reconnect: bool,
) -> Result<yubihsm::Client, OpenError> {
    let connector = yubihsm::Connector::usb(&yubihsm::UsbConfig {
        serial: Some(serial),
        ..Default::default()
    });
    let credentials = yubihsm::Credentials::from_password(key_id, password);
    Ok(yubihsm::Client::open(connector, credentials, reconnect)?)
}

/// The device's own log, oldest entry first. `enforced` is left at `false`.
#[cfg(not(feature = "mockhsm"))]
pub(crate) fn read_log(
    _serial: SerialNumber,
    client: &yubihsm::Client,
) -> crate::Result<crate::HsmAuditSnapshot> {
    let log = client
        .get_log_entries()
        .map_err(|e| HsmError::BackendError(format!("get_log_entries: {e}")))?;
    Ok(crate::HsmAuditSnapshot {
        unlogged_boot_events: log.unlogged_boot_events,
        unlogged_auth_events: log.unlogged_auth_events,
        enforced: false,
        entries: log
            .entries
            .iter()
            .map(|e| crate::HsmAuditEntry {
                item: e.item,
                command: e.cmd as u8,
                session_key: e.session_key,
                target_key: e.target_key,
                second_key: e.second_key,
                result: match e.result.0 {
                    yubihsm::response::Code::Success(_) => 0,
                    _ => 0xff,
                },
                tick: e.tick,
                digest: e.digest.0,
            })
            .collect(),
    })
}

/// Let the device drop the log entries up to and including `item`.
#[cfg(not(feature = "mockhsm"))]
pub(crate) fn free_log(
    _serial: SerialNumber,
    client: &yubihsm::Client,
    item: u16,
) -> crate::Result<()> {
    client
        .set_log_index(item)
        .map_err(|e| HsmError::BackendError(format!("set_log_index: {e}")))
}

#[cfg(feature = "mockhsm")]
pub(crate) use mock::{free_log, open, read_log, serial_numbers};

/// A virtual USB bus of simulated YubiHSM 2 devices, for tests.
///
/// The simulation is the `yubihsm` crate's own. It refuses to compile without
/// debug assertions, so it cannot end up in a release build. What it leaves
/// out: it does not check capabilities or domains, and it keeps no log. The bus
/// keeps one for it, with every login and what a test adds with [`Bus::log`].
/// A full log never blocks anything.
#[cfg(feature = "mockhsm")]
pub mod mock {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    pub use yubihsm::command::Code;
    use yubihsm::device::SerialNumber;
    use yubihsm::object;

    use super::OpenError;
    use crate::{HsmAuditEntry, HsmAuditSnapshot, HsmError};

    /// Auth key through which the bus looks into a device. The backend never
    /// uses this ID.
    const PROBE_KEY_ID: object::Id = 0xfffe;

    /// A simulated device, with the keys in it.
    pub struct Device {
        serial: SerialNumber,
        connector: yubihsm::Connector,
        probe: yubihsm::Client,
        log: Vec<HsmAuditEntry>,
        last_item: u16,
    }

    impl Device {
        fn log(&mut self, command: u8, session_key: u16, target_key: u16, ok: bool) {
            self.last_item = self.last_item.wrapping_add(1);
            self.log.push(HsmAuditEntry {
                item: self.last_item,
                command,
                session_key,
                target_key,
                second_key: 0xffff,
                result: if ok { 0 } else { 0xff },
                tick: 0,
                digest: [0; 16],
            });
        }
    }

    static BUS: Mutex<Vec<Device>> = Mutex::new(Vec::new());
    static IN_USE: Mutex<()> = Mutex::new(());

    fn devices() -> MutexGuard<'static, Vec<Device>> {
        BUS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Exclusive use of the virtual bus, which starts and ends up empty.
    pub struct Bus {
        _in_use: MutexGuard<'static, ()>,
    }

    impl Bus {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            let guard = IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
            devices().clear();
            Self { _in_use: guard }
        }

        /// Plug in a factory-fresh device.
        pub fn plug_in(&self, serial: &str) {
            let connector = yubihsm::Connector::mockhsm();
            let factory = yubihsm::Client::open(
                connector.clone(),
                yubihsm::Credentials::from_password(1, b"password"),
                true,
            )
            .expect("a fresh device accepts the factory password");
            factory
                .put_authentication_key(
                    PROBE_KEY_ID,
                    object::Label::from_bytes(b"test-probe").unwrap(),
                    yubihsm::Domain::all(),
                    yubihsm::Capability::all(),
                    yubihsm::Capability::all(),
                    yubihsm::authentication::Algorithm::default(),
                    yubihsm::authentication::Key::derive_from_password(b"probe"),
                )
                .unwrap();
            let probe = yubihsm::Client::open(
                connector.clone(),
                yubihsm::Credentials::from_password(PROBE_KEY_ID, b"probe"),
                true,
            )
            .unwrap();
            devices().push(Device {
                serial: serial.parse().expect("a ten-digit serial"),
                connector,
                probe,
                log: Vec::new(),
                last_item: 0,
            });
        }

        /// Pull a device out. Its keys are gone, unless it is plugged in again.
        pub fn unplug(&self, serial: &str) -> Option<Device> {
            let mut devices = devices();
            let at = devices
                .iter()
                .position(|d| d.serial.to_string() == serial)?;
            Some(devices.remove(at))
        }

        /// Plug a device in that was pulled out before.
        pub fn plug_back_in(&self, device: Device) {
            devices().push(device);
        }

        /// What the device says about one of its objects, whoever may see it.
        pub fn object(
            &self,
            serial: &str,
            id: object::Id,
            kind: object::Type,
        ) -> Option<object::Info> {
            self.with(serial, |d| d.probe.get_object_info(id, kind).ok())
        }

        /// Talk to a plugged in device past the backend, with all capabilities.
        pub fn client<T>(&self, serial: &str, f: impl FnOnce(&yubihsm::Client) -> T) -> T {
            self.with(serial, |d| f(&d.probe))
        }

        /// Have the device log a command, as if somebody had sent it.
        pub fn log(&self, serial: &str, command: yubihsm::command::Code, by: u16, target: u16) {
            self.with(serial, |d| d.log(command as u8, by, target, true));
        }

        /// How many entries are in the device's log.
        pub fn log_len(&self, serial: &str) -> usize {
            self.with(serial, |d| d.log.len())
        }

        fn with<T>(&self, serial: &str, f: impl FnOnce(&mut Device) -> T) -> T {
            let mut devices = devices();
            let device = devices
                .iter_mut()
                .find(|d| d.serial.to_string() == serial)
                .expect("plugged in");
            f(device)
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            devices().clear();
        }
    }

    pub(crate) fn serial_numbers() -> crate::Result<Vec<SerialNumber>> {
        Ok(devices().iter().map(|d| d.serial).collect())
    }

    pub(crate) fn open(
        serial: SerialNumber,
        key_id: object::Id,
        password: &[u8],
        reconnect: bool,
    ) -> Result<yubihsm::Client, OpenError> {
        let mut devices = devices();
        let device = devices
            .iter_mut()
            .find(|d| d.serial == serial)
            .ok_or_else(|| OpenError::Other("device not found".into()))?;
        // The simulation panics when asked for an auth key it does not have.
        const NO_KEY: u16 = 0xffff;
        let known = device
            .probe
            .get_object_info(key_id, object::Type::AuthenticationKey);
        device.log(Code::CreateSession as u8, NO_KEY, key_id, known.is_ok());
        known.map_err(|e| OpenError::Other(format!("authentication key {key_id}: {e}")))?;
        let credentials = yubihsm::Credentials::from_password(key_id, password);
        let client = yubihsm::Client::open(device.connector.clone(), credentials, reconnect);
        let done = client.is_ok();
        device.log(Code::AuthenticateSession as u8, NO_KEY, key_id, done);
        Ok(client?)
    }

    pub(crate) fn read_log(
        serial: SerialNumber,
        _client: &yubihsm::Client,
    ) -> crate::Result<HsmAuditSnapshot> {
        let devices = devices();
        let device = devices
            .iter()
            .find(|d| d.serial == serial)
            .ok_or_else(|| HsmError::BackendError("device not found".into()))?;
        Ok(HsmAuditSnapshot {
            unlogged_boot_events: 0,
            unlogged_auth_events: 0,
            enforced: false,
            entries: device.log.clone(),
        })
    }

    pub(crate) fn free_log(
        serial: SerialNumber,
        _client: &yubihsm::Client,
        item: u16,
    ) -> crate::Result<()> {
        if let Some(device) = devices().iter_mut().find(|d| d.serial == serial) {
            device.log.retain(|e| e.item > item);
            // The device logs this command as well.
            device.log(Code::SetLogIndex as u8, 2, 0xffff, true);
        }
        Ok(())
    }
}
