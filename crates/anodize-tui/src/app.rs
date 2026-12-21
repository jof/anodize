use std::path::PathBuf;
use std::time::SystemTime;

use anodize_config::Profile;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

use crate::action::{Action, Mode, Operation};
use crate::components::confirm_dialog::ConfirmDialog;
use crate::components::mode_bar::ModeBar;
use crate::components::phase_bar::PhaseBar;
use crate::components::status_bar::StatusBar;
use crate::components::Component;
use crate::disc::DiscContext;
use crate::hardware::HardwareManager;
use crate::host::HostEnv;
use crate::modes;
use crate::modes::ceremony::CeremonyMode;
use crate::modes::ceremony::CeremonyPhase;
use crate::modes::setup::{SetupMode, SetupPhase};
use crate::modes::utilities::UtilitiesMode;

/// Top-level application state.
pub struct App {
    pub running: bool,
    pub mode: Mode,
    pub status: String,
    pub log_lines: Vec<String>,
    pub log_view: bool,
    pub log_scroll: u16,

    // Sub-contexts
    pub hw: HardwareManager,
    pub disc: DiscContext,

    // Mode components
    pub setup: SetupMode,
    pub ceremony: CeremonyMode,
    pub utilities: UtilitiesMode,

    // Setup completion flag — gates Ceremony mode
    pub setup_complete: bool,

    // CLI flags
    pub shuttle_mount: PathBuf,
    pub host: HostEnv,

    // Clock
    pub confirmed_time: Option<SystemTime>,

    // Shuttle / Profile
    pub profile: Option<Profile>,
    pub profile_toml_bytes: Option<Vec<u8>>,

    // Two-key confirmation dialog (modal overlay)
    pub confirm_dialog: Option<ConfirmDialog>,

    // Content area vertical scroll offset
    pub content_scroll: u16,

    // When `Some`, the Ceremony mode is driving a coroutine-based ceremony.
    pub ceremony_run: Option<crate::ceremony::run::CeremonyRun>,

    // Set when the active run is a Track 1 landing-pad write; on dismissal the
    // TUI does a full setup restart so prerequisites re-run and the disc is
    // re-scanned (now recognized as an anodize disc).
    pub pending_setup_restart: bool,
}

impl App {
    pub fn new(shuttle_mount: PathBuf, host: HostEnv) -> Self {
        Self {
            running: true,
            mode: Mode::Setup,
            status: "Welcome to Anodize Root CA Ceremony.".into(),
            log_lines: Vec::new(),
            log_view: false,
            log_scroll: 0,

            hw: HardwareManager::new(),
            disc: DiscContext::new(),

            setup: SetupMode::new(),
            ceremony: CeremonyMode::new(),
            utilities: UtilitiesMode::new(),

            setup_complete: false,
            shuttle_mount,
            host,

            confirmed_time: None,
            profile: None,
            profile_toml_bytes: None,
            confirm_dialog: None,
            content_scroll: 0,
            ceremony_run: None,
            pending_setup_restart: false,
        }
    }

    /// Start the InitRoot ceremony. No existing
    /// STATE.JSON is required — this is the genesis operation.
    pub fn start_init_root(&mut self) {
        use crate::ceremony::io::{Env, InitRootPlan, RootCertParams};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};
        use anodize_config::state::SssMetadata;

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };

        let env = Env {
            sss: SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: Vec::new(),
                pin_verify_hash: String::new(),
                share_commitments: Vec::new(),
            },
            plan: InitRootPlan {
                ca: RootCertParams {
                    common_name: profile.ca.common_name.clone(),
                    organization: profile.ca.organization.clone(),
                    country: profile.ca.country.clone(),
                    state: profile.ca.state.clone(),
                    validity_days: 7305,
                },
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: Vec::new(), // no existing fleet
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_init_root(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("InitRoot ceremony started.");
    }

    /// Start the IssueCrl ceremony. Builds the read-only `Env` plus
    /// vault/archive configs from live setup + disc state, then spawns the
    /// coroutine.
    pub fn start_issue_crl(&mut self) {
        use crate::ceremony::io::{CrlPlan, Env};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};
        use crate::helpers::{
            load_revocation_from_sessions, load_root_cert_der_from_sessions,
            next_crl_number_from_sessions,
        };

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };
        let Some(state) = self.disc.session_state.as_ref() else {
            self.set_status("No STATE.JSON on disc \u{2014} run InitRoot first.");
            return;
        };
        let Some(root_cert_der) = load_root_cert_der_from_sessions(&self.disc.prior_sessions)
        else {
            self.set_status("No ROOT.CRT found on disc. Generate root CA first.");
            return;
        };

        let revocation_list = match load_revocation_from_sessions(&self.disc.prior_sessions) {
            Ok(list) => list,
            Err(e) => {
                self.set_status(e.to_string());
                return;
            }
        };

        let env = Env {
            sss: state.sss.clone(),
            plan: CrlPlan {
                crl_number: next_crl_number_from_sessions(&self.disc.prior_sessions),
                revocation_list,
                root_cert_der,
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: state
                .fleet
                .active_device_ids()
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_issue_crl(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("IssueCrl ceremony started.");
    }

    /// Start the RevokeCert ceremony.
    pub fn start_revoke_cert(&mut self) {
        use crate::ceremony::io::{Env, RevokePlan};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};
        use crate::helpers::{
            gather_cert_list_from_sessions, load_revocation_from_sessions,
            load_root_cert_der_from_sessions, next_crl_number_from_sessions,
        };

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };
        let Some(state) = self.disc.session_state.as_ref() else {
            self.set_status("No STATE.JSON on disc \u{2014} run InitRoot first.");
            return;
        };
        let Some(root_cert_der) = load_root_cert_der_from_sessions(&self.disc.prior_sessions)
        else {
            self.set_status("No ROOT.CRT found on disc. Generate root CA first.");
            return;
        };

        let revocation_list = match load_revocation_from_sessions(&self.disc.prior_sessions) {
            Ok(list) => list,
            Err(e) => {
                self.set_status(e.to_string());
                return;
            }
        };
        let cert_list = gather_cert_list_from_sessions(&self.disc.prior_sessions, &revocation_list);
        let env = Env {
            sss: state.sss.clone(),
            plan: RevokePlan {
                cert_list,
                revocation_list,
                crl_number: next_crl_number_from_sessions(&self.disc.prior_sessions),
                root_cert_der,
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: state
                .fleet
                .active_device_ids()
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_revoke_cert(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("RevokeCert ceremony started.");
    }

    /// Start the SignCsr ceremony. Discovers CSR files (DER or PEM) on the
    /// shuttle, validates each, and pre-renders profile previews per candidate.
    pub fn start_sign_csr(&mut self) {
        use crate::ceremony::io::{CsrCandidate, CsrProfileChoice, Env, SignCsrPlan};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};
        use crate::helpers::{
            build_cert_preview, collect_serial_numbers_from_sessions, discover_csr_files,
            load_root_cert_der_from_sessions,
        };

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };
        let Some(state) = self.disc.session_state.as_ref() else {
            self.set_status("No STATE.JSON on disc \u{2014} run InitRoot first.");
            return;
        };
        if profile.cert_profiles.is_empty() {
            self.set_status("No [[cert_profiles]] defined in profile.toml.");
            return;
        }
        let Some(root_cert_der) = load_root_cert_der_from_sessions(&self.disc.prior_sessions)
        else {
            self.set_status("No ROOT.CRT found on disc. Generate root CA first.");
            return;
        };

        let discovered = discover_csr_files(&self.shuttle_mount);
        if discovered.is_empty() {
            self.set_status("No CSR files found on shuttle (looked for *.der, *.pem, *.csr).");
            return;
        }

        let cdp_url = profile.ca.cdp_url.clone();
        let existing_serials = collect_serial_numbers_from_sessions(&self.disc.prior_sessions);

        let candidates: Vec<CsrCandidate> = discovered
            .into_iter()
            .map(|(filename, csr_der)| {
                let subject = crate::helpers::csr_subject(&csr_der)
                    .unwrap_or_else(|| "(unknown subject)".into());
                let label = format!("{filename} ({subject})");
                let profiles: Vec<CsrProfileChoice> = profile
                    .cert_profiles
                    .iter()
                    .enumerate()
                    .map(|(i, prof)| {
                        let path_str = prof
                            .path_len
                            .map(|n| format!("  path_len={n}"))
                            .unwrap_or_default();
                        CsrProfileChoice {
                            name: prof.name.clone(),
                            label: format!(
                                "[{}] {}  (validity={} days{})",
                                i + 1,
                                prof.name,
                                prof.validity_days,
                                path_str
                            ),
                            validity_days: prof.validity_days,
                            path_len: prof.path_len,
                            preview: build_cert_preview(
                                &csr_der,
                                prof,
                                &profile.ca.common_name,
                                &profile.ca.organization,
                                &profile.ca.country,
                                profile.ca.state.as_deref(),
                                cdp_url.as_deref(),
                                Some(root_cert_der.as_slice()),
                            ),
                        }
                    })
                    .collect();
                CsrCandidate {
                    filename,
                    csr_der,
                    label,
                    profiles,
                }
            })
            .collect();

        let env = Env {
            sss: state.sss.clone(),
            plan: SignCsrPlan {
                candidates,
                root_cert_der,
                cdp_url,
                existing_serials,
                existing_artifact_names: self
                    .disc
                    .prior_sessions
                    .iter()
                    .flat_map(|s| s.files.iter().map(|f| f.name.to_ascii_uppercase()))
                    .collect::<std::collections::HashSet<_>>()
                    .into_iter()
                    .collect(),
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: state
                .fleet
                .active_device_ids()
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_sign_csr(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("SignCsr ceremony started.");
    }

    /// Start the RekeyShares ceremony, or the one that finishes or undoes it if
    /// the disc says that the last one stopped half-way.
    pub fn start_rekey_shares(&mut self) {
        use crate::ceremony::io::{Env, RekeyPlan, ResumeRekeyPlan};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };
        let Some(state) = self.disc.session_state.as_ref() else {
            self.set_status("No STATE.JSON on disc \u{2014} run InitRoot first.");
            return;
        };

        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: state
                .fleet
                .active_device_ids()
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let archive = self.archive_config();

        let sss = state.sss.clone();
        if let Some(pending) = state.pending_sss.clone() {
            let fleet = state.fleet.clone();
            let plan = ResumeRekeyPlan { pending, fleet };
            let env = Env { sss, plan };
            self.ceremony_run = Some(CeremonyRun::spawn_resume_rekey(env, vault, archive));
            self.set_status("The last Re-key was not finished.");
        } else {
            let generation =
                crate::helpers::next_share_generation(&self.disc.prior_sessions, sss.generation);
            let plan = RekeyPlan { generation };
            let env = Env { sss, plan };
            self.ceremony_run = Some(CeremonyRun::spawn_rekey_shares(env, vault, archive));
            self.set_status("RekeyShares ceremony started.");
        }
        self.ceremony.state = CeremonyPhase::OperationSelect;
    }

    /// Start the KeyBackup ceremony.
    pub fn start_key_backup(&mut self) {
        use crate::ceremony::io::{Env, KeyBackupPlan};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };
        let Some(state) = self.disc.session_state.as_ref() else {
            self.set_status("No STATE.JSON \u{2014} run InitRoot first.");
            return;
        };

        let env = Env {
            sss: state.sss.clone(),
            plan: KeyBackupPlan {
                backend: profile.hsm.backend,
                base_fleet: state.fleet.clone(),
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: state
                .fleet
                .active_device_ids()
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_key_backup(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("KeyBackup ceremony started.");
    }

    /// Start the RefreshDisc ceremony (dev-burn only).
    #[cfg(feature = "dev-burn")]
    pub fn start_refresh_disc(&mut self) {
        use crate::ceremony::io::{Env, RefreshDiscPlan};
        use crate::ceremony::run::CeremonyRun;
        use anodize_config::state::SssMetadata;

        let dir_name = crate::media::session_dir_name(std::time::SystemTime::now());

        let sss = self
            .disc
            .session_state
            .as_ref()
            .map(|s| s.sss.clone())
            .unwrap_or_else(|| SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: Vec::new(),
                pin_verify_hash: String::new(),
                share_commitments: Vec::new(),
            });

        let env = Env {
            sss,
            plan: RefreshDiscPlan { dir_name },
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_refresh_disc(env, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("RefreshDisc ceremony started.");
    }

    /// Start the MigrateDisc ceremony.
    pub fn start_migrate_disc(&mut self) {
        use crate::ceremony::io::{Env, MigrateDiscPlan, MigrationFile};
        use crate::ceremony::run::CeremonyRun;
        use crate::helpers::verify_audit_chain;
        use anodize_config::state::SssMetadata;

        let sessions = &self.disc.prior_sessions;
        if sessions.is_empty() {
            self.set_status("No sessions on disc to migrate.");
            return;
        }

        let chain_ok = verify_audit_chain(sessions);
        let session_count = sessions.len();
        let source_fingerprint = sessions
            .last()
            .and_then(|s| s.files.iter().find(|f| f.name == "AUDIT.LOG"))
            .and_then(|f| {
                f.data
                    .split(|&b| b == b'\n')
                    .rev()
                    .find(|line| !line.is_empty())
                    .and_then(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
                    .and_then(|v| v.get("entry_hash")?.as_str().map(String::from))
            });
        let mut newest = sessions[sessions.len() - 1].clone();
        crate::media::backfill_from_all(sessions, &mut newest);
        let files: Vec<MigrationFile> = newest
            .files
            .into_iter()
            .map(|f| MigrationFile {
                name: f.name,
                data: f.data,
            })
            .collect();
        let total_bytes: u64 = files.iter().map(|f| f.data.len() as u64).sum();

        let sss = self
            .disc
            .session_state
            .as_ref()
            .map(|s| s.sss.clone())
            .unwrap_or_else(|| SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: Vec::new(),
                pin_verify_hash: String::new(),
                share_commitments: Vec::new(),
            });

        let env = Env {
            sss,
            plan: MigrateDiscPlan {
                session_count,
                chain_ok,
                source_fingerprint,
                total_bytes,
                files,
            },
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_migrate_disc(env, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("MigrateDisc ceremony started.");
    }

    /// Start the LandingPad ceremony: initialize a blank disc as a known
    /// anodize audit disc by writing the self-describing Track 1 session. The
    /// bundled source/provenance is read from `/etc/anodize` here (main thread)
    /// so an absent bundle degrades gracefully rather than failing mid-burn.
    pub fn start_landing_pad(&mut self) {
        use crate::ceremony::io::{Env, LandingPadPlan};
        use crate::ceremony::run::CeremonyRun;
        use anodize_config::state::SssMetadata;

        let dir_name = crate::media::session_dir_name(std::time::SystemTime::now());
        let source_archive = std::fs::read(self.host.provenance.join("source.tar.gz")).ok();
        let build_info = std::fs::read_to_string(self.host.provenance.join("build-info.txt")).ok();

        let env = Env {
            sss: SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: Vec::new(),
                pin_verify_hash: String::new(),
                share_commitments: Vec::new(),
            },
            plan: LandingPadPlan {
                dir_name,
                source_archive,
                build_info,
            },
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_landing_pad(env, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.mode = Mode::Ceremony;
        self.pending_setup_restart = true;
        self.set_status("Initializing disc — writing Track 1 landing pad…");
    }

    /// Start the ceremony that puts on record that the CA goes on without the
    /// newest session.
    fn start_give_up_sessions(&mut self) {
        use crate::ceremony::io::{Env, GiveUpSessionsPlan};
        use crate::ceremony::run::CeremonyRun;
        use anodize_config::state::SssMetadata;

        // One for the record, and two for the operation after it.
        if self.disc.sessions_remaining.is_some_and(|r| r < 3) {
            self.set_status("The disc is too full to go on with it. Use the backup disc.");
            return;
        }
        let sessions = &self.disc.prior_sessions;
        let revocations = match crate::helpers::load_revocation_from_sessions(sessions) {
            Ok(list) => list.len(),
            Err(e) => {
                self.set_status(e.to_string());
                return;
            }
        };
        let state = self.disc.session_state.as_ref();
        let tracks: Vec<_> = crate::media::lost_newest(&self.disc.bad_tracks)
            .cloned()
            .collect();
        let env = Env {
            sss: state.map(|s| s.sss.clone()).unwrap_or(SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: Vec::new(),
                pin_verify_hash: String::new(),
                share_commitments: Vec::new(),
            }),
            plan: GiveUpSessionsPlan {
                newest_readable: sessions
                    .last()
                    .map(|s| s.dir_name.clone())
                    .unwrap_or_default(),
                last_event: crate::helpers::last_audit_event(sessions)
                    .unwrap_or_else(|| "(no audit log)".into()),
                last_crl_number: crate::helpers::next_crl_number_from_sessions(sessions) - 1,
                revocations,
                tracks,
            },
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_give_up_sessions(env, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.mode = Mode::Ceremony;
        self.set_status("The newest session cannot be read. Going on without it needs a decision.");
    }

    /// Full setup restart after a landing-pad write: reset to a fresh setup
    /// state so the operator re-runs every prerequisite (clock → shuttle → HSM
    /// → disc). The disc re-scan then finds the new landing pad and recognizes
    /// the disc. In-process (not a re-exec) so the ceremony log is continuous.
    fn restart_setup(&mut self) {
        if let Some(run) = self.ceremony_run.take() {
            run.join();
        }
        self.pending_setup_restart = false;
        self.disc = DiscContext::new();
        self.profile = None;
        self.profile_toml_bytes = None;
        self.confirmed_time = None;
        self.setup_complete = false;
        self.hw = HardwareManager::new();
        self.setup = SetupMode::new();
        self.mode = Mode::Setup;
        self.set_status("Disc initialized. Restarting ceremony — re-verify prerequisites.");
    }

    /// Start the ValidateDisc ceremony.
    pub fn start_validate_disc(&mut self) {
        use anodize_audit::validate::{format_report, validate_disc_status, DiscStatus};

        use crate::ceremony::io::{Env, ValidateDiscPlan};
        use crate::ceremony::run::{CeremonyRun, VaultConfig};

        let Some(profile) = self.profile.as_ref() else {
            self.set_status("No profile loaded.");
            return;
        };

        let mut findings = validate_disc_status(if self.disc.optical_dev.is_some() {
            DiscStatus::Incomplete
        } else {
            DiscStatus::Blank
        });
        findings.extend(crate::validation::validate_tracks(&self.disc.bad_tracks));
        findings.extend(crate::validation::validate_sessions(
            &self.disc.prior_sessions,
            self.profile_toml_bytes.as_deref(),
        ));

        let initial_report = format_report(&findings);
        let no_hsm_check = self.no_hsm_check(profile);
        let disc_audit_bytes = self
            .disc
            .prior_sessions
            .last()
            .and_then(|s| s.files.iter().find(|f| f.name == "AUDIT.LOG"))
            .map(|f| f.data.clone());
        let last_hsm_log_seq = self
            .disc
            .session_state
            .as_ref()
            .filter(|s| s.fleet.devices.len() <= 1)
            .and_then(|s| s.last_hsm_log_seq);

        let sss = self
            .disc
            .session_state
            .as_ref()
            .map(|s| s.sss.clone())
            .unwrap_or_else(|| anodize_config::state::SssMetadata {
                generation: 0,
                threshold: 0,
                total: 0,
                custodians: vec![],
                pin_verify_hash: String::new(),
                share_commitments: vec![],
            });

        let env = Env {
            sss,
            plan: ValidateDiscPlan {
                initial_report,
                no_hsm_check,
                disc_audit_bytes,
                last_hsm_log_seq,
            },
        };
        let vault = VaultConfig {
            backend: profile.hsm.backend,
            token_label: profile.hsm.token_label.clone(),
            key_label: profile.hsm.key_label.clone(),
            fleet_ids: self
                .disc
                .session_state
                .as_ref()
                .map(|s| {
                    s.fleet
                        .active_device_ids()
                        .into_iter()
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
        };
        let archive = self.archive_config();

        self.ceremony_run = Some(CeremonyRun::spawn_validate_disc(env, vault, archive));
        self.ceremony.state = CeremonyPhase::OperationSelect;
        self.set_status("ValidateDisc ceremony started.");
    }

    /// Why validation cannot compare the HSMs' own logs with the disc, if so.
    fn no_hsm_check(&self, profile: &anodize_config::Profile) -> Option<String> {
        let reason = if profile.hsm.backend == anodize_config::HsmBackendKind::Softhsm {
            "SoftHSM2 keeps no log"
        } else if self.disc.session_state.is_none() {
            "the disc has no usable CA state, so there are no shares to ask for"
        } else if self.rekey_unfinished() {
            // There is no telling which shares open which HSM.
            "a Re-key is unfinished"
        } else {
            let connected = anodize_hsm::create_backend(profile.hsm.backend)
                .and_then(|b| b.probe_token(&profile.hsm.token_label));
            match connected {
                Ok(true) => return None,
                Ok(false) => "no HSM is connected",
                Err(e) => return Some(e.to_string()),
            }
        };
        Some(reason.into())
    }

    /// A Re-key stopped half-way: the disc knows two sets of shares, and each
    /// HSM has the PIN of one of them.
    pub fn rekey_unfinished(&self) -> bool {
        self.disc
            .session_state
            .as_ref()
            .is_some_and(|s| s.pending_sss.is_some())
    }

    /// Build the disc/shuttle archive configuration from live disc state.
    fn archive_config(&self) -> crate::ceremony::run::ArchiveConfig {
        crate::ceremony::run::ArchiveConfig {
            dev: self.disc.optical_dev.clone(),
            disc_id: self.disc.disc_id.clone(),
            prior_sessions: self.disc.prior_sessions.clone(),
            shuttle_mount: self.shuttle_mount.clone(),
            staging: self.host.staging.clone(),
            mount_table: self.host.mount_table.clone(),
            profile_bytes: self.profile_toml_bytes.clone().unwrap_or_default(),
            timestamp: SystemTime::now(),
            sessions_remaining: self.disc.sessions_remaining,
            base_state: self.disc.session_state.clone(),
        }
    }

    /// Dismiss a finished ceremony run and replay setup (HSM + disc) checks.
    fn finish_ceremony_run(&mut self) {
        if let Some(run) = self.ceremony_run.take() {
            run.join();
        }
        self.disc = DiscContext::new();
        self.do_detect_hsm();
        self.mode = Mode::Setup;
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        let s: String = msg.into();
        if self.log_lines.last().map(|l| l.as_str()) != Some(s.as_str()) {
            self.log_lines.push(s.clone());
        }
        self.status = s;
        self.content_scroll = 0;
    }

    /// Process a crossterm key event at the app level.
    pub fn handle_key_event(&mut self, key: KeyEvent) -> Action {
        // Confirm dialog intercepts all keys when active
        if let Some(dialog) = &mut self.confirm_dialog {
            if let Some(action) = dialog.handle_key(key) {
                self.confirm_dialog = None;
                return action;
            }
            return Action::Noop; // dialog stays open
        }

        // Ctrl+C: quit with confirmation (blocked during ephemeral ceremony phases)
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            let blocked = if self.mode == Mode::Ceremony {
                // A live script ceremony holds ephemeral state (PIN, HSM
                // session) until it reaches a terminal prompt.
                self.ceremony_run
                    .as_ref()
                    .is_some_and(|run| !run.is_finished())
            } else {
                false
            };
            if blocked {
                self.set_status("Ctrl+C blocked: press Esc to go back to the menu first.");
                return Action::Noop;
            }
            self.show_quit_confirm();
            return Action::Noop;
        }

        // F12: toggle log view (always available, even during text entry)
        if key.code == KeyCode::F(12) {
            self.log_view = !self.log_view;
            if self.log_view {
                self.log_scroll = u16::MAX;
            }
            return Action::Noop;
        }

        // Log view scrolling
        if self.log_view {
            match key.code {
                KeyCode::Esc => {
                    self.log_view = false;
                    return Action::Noop;
                }
                KeyCode::Up => {
                    self.log_scroll = self.log_scroll.saturating_sub(1);
                    return Action::Noop;
                }
                KeyCode::Down => {
                    self.log_scroll = self.log_scroll.saturating_add(1);
                    return Action::Noop;
                }
                KeyCode::PageUp => {
                    self.log_scroll = self.log_scroll.saturating_sub(10);
                    return Action::Noop;
                }
                KeyCode::PageDown => {
                    self.log_scroll = self.log_scroll.saturating_add(10);
                    return Action::Noop;
                }
                _ => return Action::Noop,
            }
        }

        // Disc inspector has its own scroll/navigation — intercept before global scroll
        if self.mode == Mode::Utilities
            && self.utilities.screen == crate::modes::utilities::UtilScreen::DiscInspector
        {
            use crate::modes::utilities::disc_inspector::KeyAction;
            let (consumed, deferred) = self.utilities.disc_inspector.handle_key(key);
            // Deferred populates need data from self.disc / self.data which are
            // disjoint from self.utilities, so we extract references first.
            match deferred {
                KeyAction::Refresh => {
                    let banner = crate::modes::utilities::disc_inspector::gather_banner_from(
                        &self.disc, None,
                    );
                    let list = crate::modes::utilities::disc_inspector::gather_session_list_from(
                        &self.disc,
                    );
                    let count = self.disc.prior_sessions.len();
                    let di = &mut self.utilities.disc_inspector;
                    di.banner_lines = banner;
                    di.list_lines = list;
                    di.session_count = count;
                    di.selected_session = 0;
                    di.selected_cert = 0;
                    di.scroll = 0;
                    di.view = crate::modes::utilities::disc_inspector::InspectorView::SessionList;
                    di.detail_lines.clear();
                    di.cert_modal_lines.clear();
                    di.cert_count = 0;
                }
                KeyAction::PopulateDetail => {
                    let idx = self.utilities.disc_inspector.selected_session;
                    if idx < self.disc.prior_sessions.len() {
                        let session = &self.disc.prior_sessions[idx];
                        let revocations = self
                            .disc
                            .session_state
                            .as_ref()
                            .map(|s| s.revocation_list.as_slice())
                            .unwrap_or(&[]);
                        let (lines, ders) =
                            crate::modes::utilities::disc_inspector::gather_session_detail_pub(
                                session,
                                revocations,
                            );
                        let di = &mut self.utilities.disc_inspector;
                        di.detail_lines = lines;
                        di.cert_count = ders.len();
                        di.set_cert_ders(ders);
                    }
                    self.utilities.disc_inspector.selected_cert = 0;
                    self.utilities.disc_inspector.scroll = 0;
                }
                KeyAction::PopulateCertModal => {
                    let revocations = self
                        .disc
                        .session_state
                        .as_ref()
                        .map(|s| s.revocation_list.as_slice())
                        .unwrap_or(&[]);
                    let di = &mut self.utilities.disc_inspector;
                    if di.selected_cert < di.cert_der_count() {
                        di.cert_modal_lines =
                            crate::modes::utilities::disc_inspector::gather_cert_detail_pub(
                                di.cert_der(di.selected_cert),
                                revocations,
                            );
                    }
                    di.scroll = 0;
                }
                KeyAction::None => {}
            }
            if consumed {
                return Action::Noop;
            }
            // Esc not consumed → back to menu
            if key.code == KeyCode::Esc {
                self.utilities.screen = crate::modes::utilities::UtilScreen::Menu;
                return Action::Noop;
            }
        }

        // Disc sync has its own scroll/navigation — intercept before global scroll
        if self.mode == Mode::Utilities
            && self.utilities.screen == crate::modes::utilities::UtilScreen::DiscSync
        {
            use crate::modes::utilities::disc_sync::SyncAction;
            let (consumed, deferred) = self.utilities.disc_sync.handle_key(key);
            match deferred {
                SyncAction::ScanSource => {
                    if let Some(ref dev) = self.disc.optical_dev {
                        if let Err(e) = self.utilities.disc_sync.do_scan_source(dev) {
                            self.utilities.disc_sync.phase =
                                crate::modes::utilities::disc_sync::SyncPhase::Error(e);
                        }
                    } else {
                        self.utilities.disc_sync.phase =
                            crate::modes::utilities::disc_sync::SyncPhase::Error(
                                "No optical device detected".into(),
                            );
                    }
                }
                SyncAction::ScanTarget => {
                    if let Some(ref dev) = self.disc.optical_dev {
                        if let Err(e) = self.utilities.disc_sync.do_scan_target(dev) {
                            self.utilities.disc_sync.phase =
                                crate::modes::utilities::disc_sync::SyncPhase::Error(e);
                        }
                    } else {
                        self.utilities.disc_sync.phase =
                            crate::modes::utilities::disc_sync::SyncPhase::Error(
                                "No optical device detected".into(),
                            );
                    }
                }
                SyncAction::StartWrite => {
                    if let Some(ref dev) = self.disc.optical_dev {
                        self.utilities.disc_sync.start_writing(dev);
                    } else {
                        self.utilities.disc_sync.phase =
                            crate::modes::utilities::disc_sync::SyncPhase::Error(
                                "No optical device detected".into(),
                            );
                    }
                }
                SyncAction::Recheck => {
                    if let Some(ref dev) = self.disc.optical_dev {
                        self.utilities.disc_sync.recheck(dev);
                    }
                }
                SyncAction::None => {}
            }
            if consumed {
                return Action::Noop;
            }
            // Esc not consumed → back to menu, reset sync state
            if key.code == KeyCode::Esc {
                self.utilities.disc_sync.reset();
                self.utilities.screen = crate::modes::utilities::UtilScreen::Menu;
                return Action::Noop;
            }
        }

        // Content scrolling (arrow keys when not in text entry).
        // Skip when a ceremony run is active — it handles its own scroll.
        let in_text_entry = self.mode == Mode::Ceremony
            && if let Some(run) = self.ceremony_run.as_ref() {
                run.wants_text_input()
            } else {
                self.ceremony.in_text_entry()
            };
        if !in_text_entry && self.ceremony_run.is_none() {
            match key.code {
                KeyCode::Up => {
                    self.content_scroll = self.content_scroll.saturating_sub(1);
                    return Action::Noop;
                }
                KeyCode::Down => {
                    self.content_scroll = self.content_scroll.saturating_add(1);
                    return Action::Noop;
                }
                KeyCode::PageUp => {
                    self.content_scroll = self.content_scroll.saturating_sub(10);
                    return Action::Noop;
                }
                KeyCode::PageDown => {
                    self.content_scroll = self.content_scroll.saturating_add(10);
                    return Action::Noop;
                }
                _ => {}
            }
        }

        // F-keys switch modes (F1=Setup, F2=Ceremony, F3=Utilities)
        match key.code {
            KeyCode::F(1) => return Action::SwitchMode(Mode::Setup),
            KeyCode::F(2) => {
                if self.setup_complete {
                    return Action::SwitchMode(Mode::Ceremony);
                } else {
                    self.set_status("Complete Setup before starting Ceremony.");
                    return Action::Noop;
                }
            }
            KeyCode::F(3) => return Action::SwitchMode(Mode::Utilities),
            _ => {}
        }

        // Delegate to the active mode's component
        match self.mode {
            Mode::Setup => self.setup.handle_key_event(key),
            Mode::Ceremony => {
                // When a ceremony run is active, keys go to the coroutine
                // or dismiss a finished run.
                if self.ceremony_run.is_some() {
                    let finished = self
                        .ceremony_run
                        .as_ref()
                        .map(|r| r.is_finished())
                        .unwrap_or(true);
                    if finished {
                        if matches!(
                            key.code,
                            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char('Q')
                        ) {
                            if self.pending_setup_restart {
                                self.restart_setup();
                            } else {
                                self.finish_ceremony_run();
                            }
                        }
                    } else if let Some(run) = self.ceremony_run.as_mut() {
                        run.on_key(key);
                    }
                    return Action::Noop;
                }

                self.ceremony.handle_key_event(key)
            }
            Mode::Utilities => self.utilities.handle_key_event(key),
        }
    }

    /// Process tick events — delegate to active component for background work.
    pub fn handle_tick(&mut self) -> Action {
        // Background polling happens at app level too
        self.background_tick();

        match self.mode {
            Mode::Setup => self.setup.handle_tick(),
            Mode::Ceremony => {
                if let Some(run) = self.ceremony_run.as_mut() {
                    let notes = run.on_tick();
                    for msg in notes {
                        self.set_status(msg);
                    }
                    return Action::Noop;
                }
                self.ceremony.handle_tick()
            }
            Mode::Utilities => self.utilities.handle_tick(),
        }
    }

    /// Background polling for disc/shuttle state + burn completion.
    fn background_tick(&mut self) {
        // Always update shuttle presence for the status bar.
        self.hw.tick_shuttle(&self.shuttle_mount);

        // Full shuttle scan (profile load) during WaitShuttle
        if self.mode == Mode::Setup && self.setup.phase == SetupPhase::WaitShuttle {
            self.tick_wait_shuttle();
        }

        // Disc scan during WaitDisc
        if self.mode == Mode::Setup && self.setup.phase == SetupPhase::WaitDisc {
            self.tick_wait_disc(false);
        }

        // Disc sync burn polling
        if self.mode == Mode::Utilities
            && self.utilities.screen == crate::modes::utilities::UtilScreen::DiscSync
            && self.utilities.disc_sync.phase
                == crate::modes::utilities::disc_sync::SyncPhase::Writing
        {
            if let Some(ref dev) = self.disc.optical_dev.clone() {
                self.utilities.disc_sync.poll_burn(dev);
            }
        }
    }

    /// Process an action, updating app state.
    pub fn update(&mut self, action: Action) {
        match action {
            Action::Noop => {}
            Action::Quit => self.running = false,
            Action::SwitchMode(mode) => {
                self.mode = mode;
                self.content_scroll = 0;
            }
            // Setup flow
            Action::ConfirmClock => {
                self.confirmed_time = Some(SystemTime::now());
                self.setup.phase = SetupPhase::WaitShuttle;
                self.set_status("Scanning for shuttle USB with profile.toml…");
            }
            Action::HsmDetected => {
                self.setup.phase = SetupPhase::HsmDetect;
                self.do_detect_hsm();
            }
            Action::HsmWarnAcknowledged => {
                self.setup.phase = SetupPhase::WaitDisc;
                self.set_status(
                    "Token missing acknowledged. Insert write-once disc and press [1].",
                );
            }
            Action::SetupComplete => {
                self.setup_complete = true;
                self.mode = Mode::Ceremony;
                self.set_status(
                    "[1] Init Root  [2] Sign CSR  [3] Revoke  [4] CRL  [5] Re-key  [6] Migrate",
                );
            }
            // The disc was read again since the menu was opened.
            Action::SelectOperation(op)
                if self.disc.stop_reason().is_some() && op != Operation::ValidateDisc =>
            {
                let reason = self.disc.stop_reason().unwrap_or_default();
                self.set_status(format!("Not now: {reason}. See [F1] Setup."));
            }
            Action::SelectOperation(op)
                if self.disc.is_full()
                    && !matches!(op, Operation::ValidateDisc | Operation::MigrateDisc) =>
            {
                self.set_status("The disc is full. Move the CA to a new disc first, with [6].");
            }
            Action::ConfirmDisc if self.disc.stop_reason().is_some() => {
                let reason = self.disc.stop_reason().unwrap_or_default();
                self.set_status(format!("This disc cannot be used: {reason}."));
            }
            Action::GiveUpNewestSession => {
                if self.disc.can_give_up_newest() {
                    self.start_give_up_sessions();
                }
            }
            Action::ConfirmDisc => {
                if self.disc.optical_dev.is_some() {
                    if self.disc.prior_sessions.is_empty() {
                        // Blank disc → initialize it as an anodize audit disc by
                        // writing the Track 1 landing pad, then restart setup.
                        self.start_landing_pad();
                    } else if crate::helpers::is_anodize_disc(&self.disc.prior_sessions) {
                        // Recognized anodize disc → proceed into the operation menu.
                        self.update(Action::SetupComplete);
                    } else {
                        // Strict: refuse a disc that has sessions we did not write.
                        let msg = "Not a recognized anodize disc: it has data, but no landing pad and no \
                             audit log written by this program.";
                        self.disc.disc_error = Some(msg.into());
                        self.set_status(
                            "Disc rejected: not a recognized anodize disc. See details above.",
                        );
                    }
                }
            }

            // Ceremony operations
            Action::SelectOperation(op) if self.rekey_unfinished() && op.uses_hsm_pin() => {
                self.set_status("Not now: finish or undo the interrupted Re-key first, with [5].");
            }
            // Another CA on the disc would hide the one it has.
            Action::SelectOperation(Operation::InitRoot)
                if crate::helpers::disc_has_ca(&self.disc.prior_sessions) =>
            {
                self.set_status("The disc already has a CA. A new CA needs a blank disc.");
            }
            Action::SelectOperation(op) => match op {
                Operation::InitRoot => self.start_init_root(),
                Operation::IssueCrl => self.start_issue_crl(),
                Operation::RevokeCert => self.start_revoke_cert(),
                Operation::SignCsr => self.start_sign_csr(),
                Operation::RekeyShares => self.start_rekey_shares(),
                Operation::KeyBackup => self.start_key_backup(),
                Operation::MigrateDisc => self.start_migrate_disc(),
                Operation::ValidateDisc => self.start_validate_disc(),
                #[cfg(feature = "dev-burn")]
                Operation::RefreshDisc => self.start_refresh_disc(),
            },
            // Utilities sub-screens
            Action::UtilScreen(idx) => {
                use crate::modes::utilities::{UtilScreen, UtilitiesMode};
                let screen = match idx {
                    1 => UtilScreen::SystemInfo,
                    2 => UtilScreen::AuditLog,
                    3 => UtilScreen::HsmInventory,
                    4 => UtilScreen::DiscInspector,
                    5 => UtilScreen::DiscSync,
                    _ => UtilScreen::Menu,
                };
                if screen == UtilScreen::DiscSync {
                    // Disc sync has its own FSM; reset on entry.
                    self.utilities.disc_sync.reset();
                    self.utilities.screen = screen;
                } else if screen == UtilScreen::DiscInspector {
                    // Disc inspector has its own state; populate from disjoint fields.
                    use crate::modes::utilities::disc_inspector::{
                        gather_banner_from, gather_session_list_from,
                    };
                    let banner = gather_banner_from(&self.disc, None);
                    let list = gather_session_list_from(&self.disc);
                    let count = self.disc.prior_sessions.len();
                    self.utilities.screen = screen;
                    let di = &mut self.utilities.disc_inspector;
                    di.banner_lines = banner;
                    di.list_lines = list;
                    di.session_count = count;
                    di.selected_session = 0;
                    di.selected_cert = 0;
                    di.scroll = 0;
                    di.view = crate::modes::utilities::disc_inspector::InspectorView::SessionList;
                    di.detail_lines.clear();
                    di.cert_modal_lines.clear();
                    di.cert_count = 0;
                } else {
                    let lines = UtilitiesMode::gather_for_screen(screen, self);
                    self.utilities.screen = screen;
                    self.utilities.set_cached_lines(lines);
                }
                self.content_scroll = 0;
            }
        }
    }

    /// Render the full application frame.
    pub fn render(&self, frame: &mut Frame) {
        // Log view overlay
        if self.log_view {
            let content = self.log_lines.join("\n");
            let block = Block::default()
                .borders(Borders::ALL)
                .title("Status Log  [F12/Esc] close  [\u{2191}/\u{2193}/PgUp/PgDn] scroll")
                .style(crate::theme::BLOCK)
                .border_style(crate::theme::BORDER)
                .title_style(crate::theme::TITLE);
            let inner_height = frame.area().height.saturating_sub(2);
            let max_scroll = (self.log_lines.len() as u16).saturating_sub(inner_height);
            let scroll = self.log_scroll.min(max_scroll);
            let para = ratatui::widgets::Paragraph::new(content.as_str())
                .block(block)
                .wrap(ratatui::widgets::Wrap { trim: false })
                .scroll((scroll, 0));
            frame.render_widget(para, frame.area());
            return;
        }

        let area = frame.area();

        // Build header lines
        let is_dev = cfg!(feature = "dev-softhsm-usb");
        let is_burn = cfg!(feature = "dev-burn");
        let mut header_lines: Vec<Line> = vec![Line::from("ANODIZE ROOT CA CEREMONY")];
        if is_dev {
            header_lines.push(Line::from(Span::styled(
                if is_burn {
                    "*** DEV-BURN BUILD — REAL DISC, NOT FOR PRODUCTION ***"
                } else {
                    "*** DEV BUILD — NOT FOR PRODUCTION USE ***"
                },
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )));
        }
        let header_height = header_lines.len() as u16 + 2;

        // Layout: header | mode bar | phase bar | content | status bar | status line
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(header_height), // header
                Constraint::Length(1),             // mode bar
                Constraint::Length(1),             // phase bar
                Constraint::Min(6),                // content area
                Constraint::Length(2),             // hardware status bar
                Constraint::Length(3),             // status line
            ])
            .split(area);

        // Header
        let border_style = if is_dev {
            Style::default().fg(Color::Red)
        } else {
            Style::default()
        };
        let header = Paragraph::new(header_lines)
            .alignment(Alignment::Center)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .style(crate::theme::BLOCK)
                    .border_style(border_style)
                    .title_style(crate::theme::TITLE),
            );
        frame.render_widget(header, chunks[0]);

        // Mode bar
        let mode_bar = ModeBar {
            active: self.mode,
            ceremony_unlocked: self.setup_complete,
        };
        frame.render_widget(mode_bar, chunks[1]);

        // Phase bar
        let phase_steps = match self.mode {
            Mode::Setup => modes::setup_phases(self.setup.phase.index()),
            Mode::Ceremony => modes::ceremony_phases(0),
            Mode::Utilities => modes::utility_phases(&self.utilities.screen),
        };
        let phase_bar = PhaseBar {
            steps: &phase_steps,
        };
        frame.render_widget(phase_bar, chunks[2]);

        // Content area — rendered via App methods to avoid borrow splitting
        match self.mode {
            Mode::Setup => self.render_setup_content(frame, chunks[3]),
            Mode::Ceremony => self.render_ceremony_content(frame, chunks[3]),
            Mode::Utilities => self.utilities.render_with_app(frame, chunks[3], self),
        }

        // Hardware status bar
        let status_bar = StatusBar {
            hsm: &self.hw.hsm_state,
            disc: &self.hw.disc_state,
            usb: &self.hw.shuttle_state,
        };
        frame.render_widget(status_bar, chunks[4]);

        // Status line
        let status = Paragraph::new(self.status.as_str())
            .style(Style::default().fg(Color::Yellow))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Status")
                    .style(crate::theme::BLOCK)
                    .border_style(crate::theme::BORDER)
                    .title_style(crate::theme::TITLE),
            );
        frame.render_widget(status, chunks[5]);

        // Confirm dialog overlay (rendered last, on top)
        if let Some(dialog) = &self.confirm_dialog {
            dialog.render(frame, area);
        }
    }

    /// Show a two-key confirmation dialog for a critical action.
    pub fn show_confirm(&mut self, title: impl Into<String>, body: Vec<String>, action: Action) {
        self.confirm_dialog = Some(ConfirmDialog::new(title, body, action));
    }

    /// Show a quit-confirmation dialog (two-key: [1] then [Enter]).
    fn show_quit_confirm(&mut self) {
        self.show_confirm(
            "Quit Anodize?",
            vec!["All unsaved state will be lost.".into()],
            Action::Quit,
        );
    }
}
