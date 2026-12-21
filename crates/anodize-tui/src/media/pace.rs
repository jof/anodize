//! Waits for slow optical hardware.
//!
//! Burning and verifying involve tens of seconds of deliberate waiting. All of
//! it goes through here so unit tests, which run against an emulated drive, can
//! keep the same retry structure at a thousandth of the time.

use std::time::Duration;

/// The wait actually performed for a nominal duration.
pub fn scaled(nominal: Duration) -> Duration {
    if cfg!(test) {
        nominal / 1000
    } else {
        nominal
    }
}

pub fn sleep(nominal: Duration) {
    std::thread::sleep(scaled(nominal));
}
