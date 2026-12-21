//! A complete ceremony machine inside the test process.
//!
//! [`Rig`] runs the real [`App`] on an 120×60 screen with the real ceremony
//! threads, adapters, MMC and ISO 9660 code. Three things are substituted, all
//! outside the application: the optical drive ([`emu`]), the HSM (SoftHSM2 or a
//! simulated YubiHSM 2), and the host paths ([`HostEnv`]).
//!
//! Tests drive it the way an operator does: press keys, read the screen. They
//! never reach into `App` state. What a ceremony *left behind* is checked by
//! re-reading the disc and the shuttle directory.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anodize_hsm::yubihsm_usb::mock::Bus;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{backend::TestBackend, Terminal};

use crate::app::App;
use crate::host::HostEnv;
use crate::media::emu::{Disc, Drive, PROFILE_BD_R};
use crate::media::{scan_disc, SessionEntry};

/// How long a test waits for something to appear before giving up. Generous:
/// it only elapses on failure.
const PATIENCE: Duration = Duration::from_secs(8);

/// What the status line says when InitRoot is refused.
pub const HAS_CA: &str = "The disc already has a CA. A new CA needs a blank disc.";

/// The words of one share, as copied off the screen by its custodian.
pub type Card = Vec<String>;

/// PKCS#11 state is process-global, so rigs run one at a time.
fn hsm_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn token_store() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-softhsm/anodize-tui")
}

/// Put every fixture token into the store as its release left it.
fn restore_fixture_tokens() {
    for name in fixture_names() {
        copy_dir(
            &fixture_dir(&name).join("softhsm"),
            &token_store().join("tokens"),
        );
    }
}

/// Point SoftHSM2 at this crate's token store, once per process. Tests share
/// the store and are kept apart by token label.
fn softhsm() -> Option<()> {
    static READY: OnceLock<bool> = OnceLock::new();
    READY
        .get_or_init(|| {
            if anodize_testkit::softhsm::module().is_none() {
                return false;
            }
            anodize_testkit::softhsm::fresh_store(&token_store());
            // SoftHSM2 looks for tokens only once, so they go in up front.
            restore_fixture_tokens();
            true
        })
        .then_some(())
}

fn next_seq() -> u32 {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fixture_dir(name: &str) -> PathBuf {
    fixtures_root().join(name)
}

/// Every release with a fixture.
pub fn fixture_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(fixtures_root())
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

pub struct Rig {
    root: PathBuf,
    pub shuttle: PathBuf,
    pub host: HostEnv,
    pub drive: Drive,
    pub token_label: String,
    app: App,
    term: Terminal<TestBackend>,
    /// The virtual USB bus, when the profile asks for YubiHSMs.
    pub yubihsms: Option<Bus>,
    _hsm: MutexGuard<'static, ()>,
}

impl Rig {
    /// A machine with a blank BD-R, a shuttle holding `profile.toml`, and a
    /// SoftHSM2 token that does not exist yet. `None` when SoftHSM2 is missing.
    pub fn new() -> Option<Self> {
        let hsm = hsm_lock();
        softhsm()?;
        let n = next_seq();
        let label = format!("rig-{}-{n}", std::process::id());
        Some(Self::with_profile(
            hsm,
            n,
            label.clone(),
            &profile_toml(&label),
        ))
    }

    /// A machine like the one from `new`, but with factory-fresh YubiHSMs
    /// plugged in and selected in the profile, as in production.
    pub fn with_yubihsms(serials: &[&str]) -> Self {
        let hsm = hsm_lock();
        let bus = Bus::new();
        for s in serials {
            bus.plug_in(s);
        }
        let profile = profile_toml("anodize").replace("\"softhsm\"", "\"yubihsm\"");
        let mut rig = Self::with_profile(hsm, next_seq(), "anodize".into(), &profile);
        rig.yubihsms = Some(bus);
        rig
    }

    /// The machine a release left behind: its disc, HSM token and shuttle, and
    /// the share cards its custodians kept. See `tests/fixtures/README.md`.
    pub fn from_fixture(name: &str) -> Option<(Self, Vec<Card>)> {
        let hsm = hsm_lock();
        softhsm()?;
        // An earlier test may have re-keyed it.
        restore_fixture_tokens();
        let dir = fixture_dir(name);
        let profile = std::fs::read_to_string(dir.join("shuttle/profile.toml")).unwrap();
        let rig = Self::with_profile(hsm, next_seq(), format!("fixture-{name}"), &profile);
        rig.drive.eject();
        rig.drive.insert(Disc::load(&dir.join("disc")).unwrap());
        let shares = std::fs::read_to_string(dir.join("shares.txt")).unwrap();
        let cards = shares
            .lines()
            .map(|l| l.split(' ').map(String::from).collect())
            .collect();
        Some((rig, cards))
    }

    fn with_profile(
        hsm: MutexGuard<'static, ()>,
        n: u32,
        token_label: String,
        profile: &str,
    ) -> Self {
        let root = std::env::temp_dir().join(format!("anodize-rig-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = |name: &str| {
            let p = root.join(name);
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        let shuttle = dir("shuttle");
        let host = HostEnv {
            sys_block: dir("sys-block"),
            dev: dir("dev"),
            mount_table: root.join("mounts"),
            staging: root.join("staging"),
            provenance: dir("etc"),
        };
        std::fs::create_dir_all(host.sys_block.join("sr0")).unwrap();
        std::fs::write(shuttle.join("profile.toml"), profile).unwrap();
        std::fs::write(host.provenance.join("source.tar.gz"), b"source tarball").unwrap();
        std::fs::write(host.provenance.join("build-info.txt"), "commit: test\n").unwrap();

        let drive = Drive::install(&host.dev.join("sr0"));
        drive.insert(Disc::blank(PROFILE_BD_R));

        let rig = Self {
            app: App::new(shuttle.clone(), host.clone()),
            term: Terminal::new(TestBackend::new(120, 60)).unwrap(),
            root,
            shuttle,
            host,
            drive,
            token_label,
            yubihsms: None,
            _hsm: hsm,
        };
        rig.mount_shuttle();
        rig
    }

    /// Reboot: the app restarts and the volatile staging directory is lost.
    /// Disc, shuttle and HSM keep their contents.
    pub fn reboot(&mut self) {
        let _ = std::fs::remove_dir_all(&self.host.staging);
        self.app = App::new(self.shuttle.clone(), self.host.clone());
    }

    pub fn mount_shuttle(&self) {
        let line = format!("/dev/sdb1 {} vfat rw 0 0\n", self.shuttle.display());
        std::fs::write(&self.host.mount_table, line).unwrap();
    }

    /// The mount disappears, as when the USB stick is pulled.
    pub fn unmount_shuttle(&self) {
        std::fs::write(&self.host.mount_table, "").unwrap();
    }

    // ── Keyboard and screen ──────────────────────────────────────────────────

    pub fn key(&mut self, code: KeyCode) {
        let action = self
            .app
            .handle_key_event(KeyEvent::new(code, KeyModifiers::NONE));
        self.app.update(action);
    }

    pub fn press(&mut self, c: char) {
        self.key(KeyCode::Char(c));
    }

    pub fn type_text(&mut self, s: &str) {
        for c in s.chars() {
            self.press(c);
        }
    }

    pub fn tick(&mut self) {
        let action = self.app.handle_tick();
        self.app.update(action);
    }

    /// The screen as text, one line per row.
    pub fn screen(&mut self) -> String {
        self.term.draw(|f| self.app.render(f)).unwrap();
        let buf = self.term.backend().buffer();
        let width = buf.area.width as usize;
        buf.content()
            .chunks(width)
            .map(|row| {
                let line: String = row.iter().map(|c| c.symbol()).collect();
                line.trim_end().to_string() + "\n"
            })
            .collect()
    }

    /// Tick until `text` is on screen. Panics with the screen if it never is,
    /// or as soon as a ceremony aborts or a utility reports an error instead.
    #[track_caller]
    pub fn wait(&mut self, text: &str) -> String {
        let start = Instant::now();
        loop {
            self.tick();
            let screen = self.screen();
            if screen.contains(text) {
                return screen;
            }
            let aborted = screen.contains("Aborted: ") || screen.contains("  Error:");
            if aborted || start.elapsed() > PATIENCE {
                panic!("waiting for {text:?}, but the screen shows:\n{screen}");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Wait for `text`, then press `c`.
    #[track_caller]
    pub fn on(&mut self, text: &str, c: char) -> String {
        let screen = self.wait(text);
        self.press(c);
        screen
    }

    // ── Operator procedures ──────────────────────────────────────────────────

    /// Clock, shuttle, HSM and disc checks, up to "Confirm disc".
    #[track_caller]
    pub fn setup_until_disc(&mut self) -> String {
        self.on("Time is correct", '1');
        self.on("Detect HSM and continue", '1');
        if self.screen().contains("does not exist yet") {
            self.press('1');
        }
        self.wait("Disc ready in")
    }

    /// Setup on an initialized disc, up to the operation menu.
    #[track_caller]
    pub fn setup(&mut self) {
        self.setup_until_disc();
        self.press('1');
        self.wait("Select Operation");
    }

    /// Setup on a blank disc: write the landing pad, then run setup again.
    #[track_caller]
    pub fn setup_blank_disc(&mut self) {
        self.setup_until_disc();
        self.press('1');
        self.on("Initialize Anodize Disc", '1');
        self.wait("Disc initialized as anodize audit disc");
        self.key(KeyCode::Esc);
        self.setup();
    }

    /// Dismiss a finished ceremony and go back through the disc check.
    #[track_caller]
    pub fn back_to_menu(&mut self) {
        self.wait("Ceremony Complete");
        self.key(KeyCode::Esc);
        self.wait("Disc ready in");
        self.press('1');
        self.wait("Select Operation");
    }

    #[track_caller]
    pub fn enter_custodians(&mut self, names: &[&str], threshold: usize) {
        self.wait("Custodian Setup");
        for n in names {
            self.type_text(n);
            self.key(KeyCode::Enter);
        }
        self.key(KeyCode::Tab);
        let majority = (names.len() / 2 + 1).max(2);
        for _ in majority..threshold {
            self.key(KeyCode::Up);
        }
        for _ in threshold..majority {
            self.key(KeyCode::Down);
        }
        let want = format!("Threshold: {threshold}-of-{}", names.len());
        assert!(self.screen().contains(&want), "{want}");
        self.key(KeyCode::Enter);
    }

    /// Each custodian in turn reveals their share and writes the words down.
    #[track_caller]
    pub fn copy_shares(&mut self, names: &[&str]) -> Vec<Card> {
        let mut cards = Vec::new();
        for (i, name) in names.iter().enumerate() {
            self.wait(&format!("HAND DEVICE TO: #{} {name}", i + 1));
            self.press('s');
            let screen = self.wait("Transcribe all words carefully");
            let card = words_on(&screen);
            assert_eq!(card.len(), 34, "whole share must fit on screen:\n{screen}");
            cards.push(card);
            self.key(KeyCode::Enter);
        }
        cards
    }

    /// Type shares in at a "Share Input" prompt.
    #[track_caller]
    pub fn enter_shares(&mut self, cards: &[Card]) {
        self.wait("Share Input");
        for card in cards {
            for word in card {
                self.type_text(word);
                // The last word completes itself as soon as it is unambiguous.
                if !self.screen().contains("checksum OK") {
                    self.press(' ');
                }
            }
            assert!(self.screen().contains("checksum OK"), "{}", self.screen());
            self.key(KeyCode::Enter);
        }
    }

    /// Generate the root CA from the operation menu. Returns the share cards.
    #[track_caller]
    pub fn init_root(&mut self, names: &[&str], threshold: usize) -> Vec<Card> {
        self.on("Select Operation", '1');
        self.enter_custodians(names, threshold);
        let cards = self.copy_shares(names);
        self.enter_shares(&cards);
        self.on("Clock Re-confirm", '1');
        self.on("Certificate Preview", '1');
        self.wait("Root CA initialised");
        cards
    }

    /// Unlock with a quorum and re-confirm the clock.
    #[track_caller]
    pub fn unlock(&mut self, cards: &[Card]) {
        self.enter_shares(cards);
        self.on("Clock Re-confirm", '1');
    }

    /// Copy the signing key from the first HSM to the second, which joins the
    /// fleet.
    #[track_caller]
    pub fn back_up_key(&mut self, quorum: &[Card]) {
        for action in ['1', '2'] {
            self.on("Select Operation", '7');
            self.enter_shares(quorum);
            self.on("Select SOURCE device", '1');
            self.on("Select DESTINATION device", '2');
            self.on("Device Overview", '1');
            self.on("Choose Action", action);
            self.on("Confirm HSM Operation", '1');
            self.back_to_menu();
        }
    }

    /// Leave an aborted ceremony and go back through the disc check. Returns
    /// the screen with the reason, unwrapped into one line.
    #[track_caller]
    pub fn back_from_abort(&mut self) -> String {
        let screen = self.wait("Ceremony Aborted");
        self.key(KeyCode::Esc);
        self.on("Disc ready in", '1');
        self.wait("Select Operation");
        let words: Vec<_> = screen
            .split(|c: char| c.is_whitespace() || c == '│')
            .filter(|w| !w.is_empty())
            .collect();
        words.join(" ")
    }

    /// Issue a CRL, which takes a working HSM, disc and quorum.
    #[track_caller]
    pub fn issue_crl(&mut self, quorum: &[Card]) {
        self.on("Select Operation", '4');
        self.on("Sign and write CRL", '1');
        self.unlock(quorum);
        self.wait("CRL #");
        self.wait("Ceremony Complete");
    }

    /// Sign the only CSR on the shuttle with the first profile.
    #[track_caller]
    pub fn sign_csr(&mut self, quorum: &[Card]) {
        self.on("Select Operation", '2');
        self.on("Select certificate profile", '1');
        self.on("Sign CSR", '1');
        self.unlock(quorum);
        self.on("Verify public key", '1');
        self.wait("Certificate written as");
    }

    // ── What was left behind ─────────────────────────────────────────────────

    /// Sessions on the disc, oldest first, as a fresh scan sees them.
    pub fn sessions(&self) -> Vec<SessionEntry> {
        scan_disc(&self.host.dev.join("sr0"))
            .expect("scan")
            .sessions
    }

    /// Session directory names without their timestamps, e.g. `intent`.
    pub fn session_kinds(&self) -> Vec<String> {
        self.sessions()
            .iter()
            .map(|s| s.dir_name.rsplit_once('-').unwrap().1.to_string())
            .collect()
    }

    /// A file from the newest session.
    #[track_caller]
    pub fn disc_file(&self, name: &str) -> Vec<u8> {
        let sessions = self.sessions();
        let last = sessions.last().expect("no sessions");
        last.files
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("{name} not in {}", last.dir_name))
            .data
            .clone()
    }

    pub fn state(&self) -> anodize_config::state::SessionState {
        anodize_config::state::SessionState::from_json(&self.disc_file("STATE.JSON"))
            .expect("STATE.JSON")
    }

    #[track_caller]
    pub fn shuttle_file(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.shuttle.join(name)).unwrap_or_else(|e| panic!("shuttle {name}: {e}"))
    }

    /// Names on the shuttle, sorted.
    pub fn shuttle_files(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.shuttle)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Event names in the newest session's audit log.
    pub fn events(&self) -> Vec<String> {
        String::from_utf8(self.disc_file("AUDIT.LOG"))
            .unwrap()
            .lines()
            .map(|l| {
                let r: anodize_audit::Record = serde_json::from_str(l).unwrap();
                r.event
            })
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Share words visible on a screen: kebab-case groups of up to four.
fn words_on(screen: &str) -> Card {
    screen
        .lines()
        .map(|l| l.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|l| l.contains('-') && l.split('-').all(is_share_word))
        .flat_map(|l| l.split('-').map(String::from))
        .collect()
}

fn is_share_word(w: &str) -> bool {
    !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase())
}

pub fn profile_toml(token_label: &str) -> String {
    format!(
        r#"[ca]
common_name  = "Example Root CA"
organization = "Example Corp"
country      = "US"
cdp_url      = "http://crl.example.com/root.crl"

[hsm]
backend     = "softhsm"
token_label = "{token_label}"
key_label   = "root-key"
key_spec    = "ecdsa-p384"

[[cert_profiles]]
name          = "sub-ca"
validity_days = 1825
path_len      = 0
"#
    )
}

/// A CSR for `subject`, signed by a throwaway P-256 key.
pub fn csr(subject: &str) -> Vec<u8> {
    crate::helpers::tests::build_test_csr_der(subject)
}
