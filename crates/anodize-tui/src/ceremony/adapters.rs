//! Production adapters that back the ceremony effect traits with real
//! subsystems.
//!
//! - [`HsmVault`] / [`HsmSession`] — the real [`Vault`], wrapping
//!   `anodize-hsm` + `anodize-ca`.
//! - [`DiscArchive`] — the real [`Archive`], wrapping the `media` optical-disc
//!   layer + `anodize-audit`. The disc burn, which used to be an asynchronous
//!   cross-layer state machine (`Commit` → poll → `BurningDisc` → poll →
//!   `DiscDone`), is now an ordinary blocking call on the ceremony thread.
//!
//! The operator adapter (`ChannelOperator`) lives in [`super::harness`].

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::SystemTime;

use anodize_config::HsmBackendKind;
use secrecy::SecretString;

use super::harness::Bridge;
use super::io::{
    Abort, Archive, BackupResult, BackupTarget, CrlPlan, DeviceInfo, HsmAuditEntry, HsmAuditLog,
    HsmLogPositions, HsmLogs, IntentCommitted, IntentEvent, IntermediateReq, MigrationFile, Pin,
    PinCheck, RecordCommitted, RecordSession, RekeyPrepared, RootCertParams, Session, SignedCert,
    SignedCrl, SssChange, StateDelta, Timestamp, Vault,
};
use super::prompt::Prompt;
use super::scripts::recover_rekey::LOST_REKEY_HINT;
use crate::media::{self, BurnProgress, DiscId, IsoFile, Refusal, SessionEntry, Target};
use anodize_audit::{genesis_hash, AuditLog};
use anodize_config::state::{SessionState, SssMetadata, STATE_FILENAME};
use anodize_hsm::{
    create_backend, create_inventory, open_session_any_recognized, HsmActor, HsmError,
    SlotTokenInfo,
};

fn login_failed(what: &str, e: HsmError) -> Abort {
    let hint = match e {
        HsmError::PinRejected(_) => format!(". {LOST_REKEY_HINT}"),
        _ => String::new(),
    };
    Abort::new(format!("{what}: {e}{hint}"))
}

/// Real HSM-backed [`Vault`]. Holds just enough config to log in; the
/// reconstructed PIN arrives via [`Vault::login`], having already been verified
/// against `pin_verify_hash` by the operator adapter.
pub struct HsmVault {
    backend: HsmBackendKind,
    token_label: String,
    key_label: String,
    fleet_ids: Vec<String>,
}

impl HsmVault {
    pub fn new(
        backend: HsmBackendKind,
        token_label: impl Into<String>,
        key_label: impl Into<String>,
        fleet_ids: Vec<String>,
    ) -> Self {
        Self {
            backend,
            token_label: token_label.into(),
            key_label: key_label.into(),
            fleet_ids,
        }
    }
}

impl HsmVault {
    /// Every HSM that holds the CA key and answers to the ceremony PIN.
    fn device_ids(&self) -> Result<Vec<String>, Abort> {
        let ids = if !self.fleet_ids.is_empty() {
            self.fleet_ids.clone()
        } else if self.backend == HsmBackendKind::Softhsm {
            vec![self.token_label.clone()]
        } else {
            // No fleet on record: every connected device that is in use.
            create_inventory(self.backend)
                .and_then(|i| i.enumerate_devices())
                .map_err(|e| Abort::new(format!("HSM inventory: {e}")))?
                .into_iter()
                .filter(|d| d.auth_state != "factory-default")
                .map(|d| d.serial)
                .collect()
        };
        if ids.is_empty() {
            return Err(Abort::new("No HSM found"));
        }
        Ok(ids)
    }
}

/// The device to initialise: the first one no CA has claimed yet.
///
/// An initialised device already holds somebody's key and PIN. Bootstrapping it
/// could only fail, so it is never picked.
fn bootstrap_target(tokens: &[SlotTokenInfo]) -> Result<&SlotTokenInfo, Abort> {
    if tokens.is_empty() {
        return Err(Abort::new(
            "No HSM token slots found. Insert an HSM device.",
        ));
    }
    tokens
        .iter()
        .find(|t| !t.user_pin_initialized)
        .ok_or_else(|| {
            Abort::new(
                "Every connected HSM is already initialised. Insert a factory-fresh HSM device.",
            )
        })
}

impl Vault for HsmVault {
    fn login<'a>(&'a mut self, pin: Pin) -> Result<Box<dyn Session + 'a>, Abort> {
        let pin: SecretString = pin;
        let backend =
            create_backend(self.backend).map_err(|e| Abort::new(format!("HSM backend: {e}")))?;

        let (device_id, hsm) = if self.fleet_ids.is_empty() {
            let hsm = backend
                .open_session(&self.token_label, &pin)
                .map_err(|e| login_failed("HSM open/login failed", e))?;
            (self.token_label.clone(), hsm)
        } else {
            let inventory = create_inventory(self.backend)
                .map_err(|e| Abort::new(format!("HSM inventory: {e}")))?;
            let id_refs: Vec<&str> = self.fleet_ids.iter().map(String::as_str).collect();
            open_session_any_recognized(&*backend, &*inventory, &id_refs, &pin)
                .map_err(|e| login_failed("Fleet login failed", e))?
        };
        tracing::info!(device_id = %device_id, "ceremony: authenticated to HSM");

        Ok(Box::new(HsmSession {
            actor: HsmActor::spawn(hsm),
            key_label: self.key_label.clone(),
            device: Some(DeviceInfo {
                device_id,
                model: format!("{:?}", self.backend),
                backend: self.backend,
            }),
        }))
    }

    fn bootstrap<'a>(&'a mut self, pin: Pin) -> Result<Box<dyn Session + 'a>, Abort> {
        let pin: SecretString = pin;
        let backend =
            create_backend(self.backend).map_err(|e| Abort::new(format!("HSM backend: {e}")))?;

        let tokens = backend
            .list_tokens()
            .map_err(|e| Abort::new(format!("HSM enumerate failed: {e}")))?;
        let target = bootstrap_target(&tokens)?;

        let hsm = backend
            .bootstrap(target.slot_id, &pin, &pin, &self.token_label)
            .map_err(|e| Abort::new(format!("HSM bootstrap failed: {e}")))?;

        let device_id = if target.serial_number.is_empty() {
            self.token_label.clone()
        } else {
            target.serial_number.clone()
        };
        let model = if target.model.is_empty() {
            format!("{:?}", self.backend)
        } else {
            target.model.clone()
        };

        Ok(Box::new(HsmSession {
            actor: HsmActor::spawn(hsm),
            key_label: self.key_label.clone(),
            device: Some(DeviceInfo {
                device_id,
                model,
                backend: self.backend,
            }),
        }))
    }

    fn check_pin(&self, pin: &Pin) -> Result<Vec<(String, PinCheck)>, Abort> {
        let backend =
            create_backend(self.backend).map_err(|e| Abort::new(format!("HSM backend: {e}")))?;
        Ok(self
            .device_ids()?
            .into_iter()
            .map(|id| {
                let check = match backend.open_session_by_id(&id, pin) {
                    Ok(_) => PinCheck::Accepted,
                    Err(HsmError::PinRejected(_)) => PinCheck::Rejected,
                    Err(e) => PinCheck::Unavailable(e.to_string()),
                };
                tracing::info!(device = %id, ?check, "PIN check");
                (id, check)
            })
            .collect())
    }

    fn change_pin(
        &self,
        _prepared: &RekeyPrepared,
        device_id: &str,
        from: &Pin,
        to: &Pin,
    ) -> Result<(), Abort> {
        anodize_hsm::create_backup(self.backend)
            .and_then(|b| b.change_pin_on_device(device_id, from, to))
            .map_err(|e| {
                tracing::error!(device = %device_id, "PIN change failed: {e}");
                Abort::new(format!("PIN change failed: {e}"))
            })
    }

    fn settle_logs(&self, devices: &[&str], pin: &Pin) -> HsmLogPositions {
        let open = |id: &str| create_backend(self.backend)?.open_session_by_id(id, pin);
        let devices = if devices.is_empty() {
            self.device_ids().unwrap_or_default()
        } else {
            devices.iter().map(|d| d.to_string()).collect()
        };
        devices
            .into_iter()
            .filter_map(|id| match open(&id) {
                Ok(hsm) => settle_log(&*hsm, &id).map(|item| (id, item)),
                Err(e) => {
                    tracing::warn!(device = %id, "could not open the HSM to read its log: {e}");
                    None
                }
            })
            .collect()
    }

    fn hsm_logs(&self, pin: &Pin) -> Result<HsmLogs, Abort> {
        let backend =
            create_backend(self.backend).map_err(|e| Abort::new(format!("HSM backend: {e}")))?;
        let read = |id: &str| {
            let log = backend.open_session_by_id(id, pin)?.get_audit_log()?;
            Ok::<_, HsmError>(HsmAuditLog {
                unlogged_boot_events: log.unlogged_boot_events,
                unlogged_auth_events: log.unlogged_auth_events,
                enforced: log.enforced,
                entries: log
                    .entries
                    .iter()
                    .map(|e| HsmAuditEntry {
                        item: e.item,
                        command: e.command,
                        session_key: e.session_key,
                        target_key: e.target_key,
                        second_key: e.second_key,
                        result: e.result,
                        tick: e.tick,
                        digest: e.digest,
                    })
                    .collect(),
            })
        };
        Ok(self
            .device_ids()?
            .into_iter()
            .map(|id| {
                let log = read(&id).map_err(|e| e.to_string());
                (id, log)
            })
            .collect())
    }

    fn discover_backup_targets(&self, pin: &Pin) -> Result<Vec<BackupTarget>, Abort> {
        let backup_impl = anodize_hsm::create_backup(self.backend)
            .map_err(|e| Abort::new(format!("Backup backend init: {e}")))?;
        let targets = backup_impl
            .enumerate_backup_targets(Some(pin))
            .map_err(|e| Abort::new(format!("Device enumeration failed: {e}")))?;
        Ok(targets
            .into_iter()
            .map(|t| BackupTarget {
                identifier: t.identifier,
                description: t.description,
                has_wrap_key: t.has_wrap_key,
                has_signing_key: t.has_signing_key,
                needs_bootstrap: t.needs_bootstrap,
            })
            .collect())
    }

    fn pair_devices(&self, src: &str, dst: &str, pin: &Pin) -> Result<String, Abort> {
        let backup_impl = anodize_hsm::create_backup(self.backend)
            .map_err(|e| Abort::new(format!("Backup backend init: {e}")))?;
        backup_impl
            .pair_devices(src, dst, pin)
            .map_err(|e| Abort::new(format!("Pair devices failed: {e}")))
    }

    fn backup_key(&self, src: &str, dst: &str, pin: &Pin) -> Result<BackupResult, Abort> {
        let backup_impl = anodize_hsm::create_backup(self.backend)
            .map_err(|e| Abort::new(format!("Backup backend init: {e}")))?;
        let result = backup_impl
            .backup_key(src, dst, pin, "")
            .map_err(|e| Abort::new(format!("Backup key failed: {e}")))?;
        Ok(BackupResult {
            source_id: result.source_id,
            dest_id: result.dest_id,
            public_keys_match: result.public_keys_match,
        })
    }
}

/// An authenticated HSM session. Dropping it drops the [`HsmActor`], which ends
/// the actor thread and closes the underlying session — the RAII logout.
pub struct HsmSession {
    actor: HsmActor,
    key_label: String,
    device: Option<DeviceInfo>,
}

impl Session for HsmSession {
    fn issue_crl(&mut self, plan: &CrlPlan, when: Timestamp) -> Result<SignedCrl, Abort> {
        use crate::helpers::{mechanism_error_msg, parse_rfc3339_to_system_time, parse_serial_hex};
        use anodize_ca::{issue_crl, P384HsmSigner};
        use anodize_hsm::Hsm as _;
        use der::Decode;
        use x509_cert::certificate::Certificate;

        let root_key = self
            .actor
            .find_key(&self.key_label)
            .map_err(|e| Abort::new(format!("Root key not found: {e}")))?;
        let signer = P384HsmSigner::new(self.actor.clone(), root_key)
            .map_err(|e| Abort::new(format!("Signer error: {e}")))?;

        let root_cert = Certificate::from_der(&plan.root_cert_der)
            .map_err(|e| Abort::new(format!("Root cert DER decode: {e}")))?;

        let revoked: Vec<(
            x509_cert::serial_number::SerialNumber,
            std::time::SystemTime,
            Option<anodize_ca::CrlReason>,
        )> = plan
            .revocation_list
            .iter()
            .filter_map(|e| {
                // Entries that are not a possible serial can sit on old discs and
                // cannot be removed. They match no certificate, so leave them out
                // rather than block every future CRL.
                let Some(sn) = parse_serial_hex(&e.serial) else {
                    tracing::warn!(serial = %e.serial, "not a valid serial; left out of the CRL");
                    return None;
                };
                let t = parse_rfc3339_to_system_time(&e.revocation_time)
                    .unwrap_or_else(std::time::SystemTime::now);
                let reason = e
                    .reason
                    .as_deref()
                    .map(anodize_ca::reason_str_to_crl_reason);
                Some((sn, t, reason))
            })
            .collect();

        let next_update = when + std::time::Duration::from_secs(365 * 24 * 3600);

        let crl_der = issue_crl(&signer, &root_cert, &revoked, next_update, plan.crl_number)
            .map_err(|e| Abort::new(mechanism_error_msg("CRL signing failed", &e)))?;

        Ok(SignedCrl::new(crl_der))
    }

    fn sign_intermediate(
        &mut self,
        req: &IntermediateReq,
        _when: Timestamp,
    ) -> Result<SignedCert, Abort> {
        use crate::helpers::mechanism_error_msg;
        use anodize_ca::{sign_intermediate_csr, CaError, P384HsmSigner};
        use anodize_hsm::Hsm as _;
        use der::{Decode, Encode};
        use x509_cert::certificate::Certificate;

        let root_key = self
            .actor
            .find_key(&self.key_label)
            .map_err(|e| Abort::new(format!("Root key not found: {e}")))?;
        let signer = P384HsmSigner::new(self.actor.clone(), root_key)
            .map_err(|e| Abort::new(format!("Signer error: {e}")))?;
        let root_cert = Certificate::from_der(&req.root_cert_der)
            .map_err(|e| Abort::new(format!("Root cert DER decode: {e}")))?;

        let cert = sign_intermediate_csr(
            &signer,
            &root_cert,
            &req.csr_der,
            req.path_len,
            req.validity_days,
            req.cdp_url.as_deref(),
            &req.existing_serials,
        )
        .map_err(|e| {
            Abort::new(match e {
                CaError::CsrSignatureInvalid => {
                    "CSR signature verification failed \u{2014} CSR may be corrupt".to_string()
                }
                CaError::CsrAlgorithmUnsupported(alg) => format!(
                    "CSR uses unsupported signature algorithm ({alg}). \
                     Accepted: ECDSA P-256/SHA-256 or P-384/SHA-384."
                ),
                CaError::CsrExtensionRejected(oid) => {
                    format!("CSR contains rejected extension OID: {oid}")
                }
                other => mechanism_error_msg("CSR signing failed", &other),
            })
        })?;
        let der = cert
            .to_der()
            .map_err(|e| Abort::new(format!("DER encode failed: {e}")))?;
        Ok(SignedCert::new(der))
    }

    fn generate_root_key(&mut self) -> Result<(), Abort> {
        use anodize_hsm::{Hsm as _, KeySpec};
        self.actor
            .generate_keypair(&self.key_label, KeySpec::EcdsaP384)
            .map_err(|e| Abort::new(format!("Root key generation failed: {e}")))?;
        Ok(())
    }

    fn build_root_cert(
        &mut self,
        params: &RootCertParams,
        _when: Timestamp,
    ) -> Result<SignedCert, Abort> {
        use anodize_ca::{build_root_cert, P384HsmSigner};
        use anodize_hsm::Hsm as _;
        use der::Encode;

        let root_key = self
            .actor
            .find_key(&self.key_label)
            .map_err(|e| Abort::new(format!("Root key not found after keygen: {e}")))?;
        let signer = P384HsmSigner::new(self.actor.clone(), root_key)
            .map_err(|e| Abort::new(format!("Signer error: {e}")))?;

        let cert = build_root_cert(
            &signer,
            &params.common_name,
            &params.organization,
            &params.country,
            params.state.as_deref(),
            params.validity_days,
        )
        .map_err(|e| Abort::new(format!("Root cert build failed: {e}")))?;

        let der = cert
            .to_der()
            .map_err(|e| Abort::new(format!("DER encode failed: {e}")))?;
        Ok(SignedCert::new(der))
    }

    fn device_info(&self) -> Option<DeviceInfo> {
        self.device.clone()
    }

    fn settle_log(&mut self) -> HsmLogPositions {
        let device = match &self.device {
            Some(d) => d.device_id.clone(),
            None => return HsmLogPositions::new(),
        };
        settle_log(&self.actor, &device)
            .map(|item| (device, item))
            .into_iter()
            .collect()
    }
}

/// Empty the log of an HSM, and return its last entry.
fn settle_log(hsm: &dyn anodize_hsm::Hsm, device: &str) -> Option<u64> {
    match hsm.get_audit_log() {
        Ok(snapshot) => {
            let last = snapshot.entries.last()?.item;
            if let Err(e) = hsm.drain_audit_log(last) {
                tracing::warn!(%device, seq = last, "drain_audit_log failed: {e}");
            }
            Some(last.into())
        }
        Err(e) => {
            tracing::warn!(%device, "could not read HSM audit log: {e}");
            None
        }
    }
}

/// Return a path under `shuttle_mount` for `name` that does not collide with
/// existing files. If `name` already exists, appends `_1`, `_2`, ... before
/// the extension until a unique name is found.
fn unique_shuttle_path(shuttle_mount: &Path, name: &str) -> PathBuf {
    let candidate = shuttle_mount.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s, Some(e)),
        None => (name, None),
    };
    for n in 1u32.. {
        let suffixed = match ext {
            Some(e) => format!("{stem}_{n}.{e}"),
            None => format!("{stem}_{n}"),
        };
        let path = shuttle_mount.join(&suffixed);
        if !path.exists() {
            return path;
        }
    }
    unreachable!()
}

// ── DiscArchive ──────────────────────────────────────────────────────────────

/// Real append-only [`Archive`]: write-once optical disc (via `media`) plus the
/// shuttle USB. Runs entirely on the ceremony thread, so each burn is a
/// blocking call — the old `Commit`/`BurningDisc`/`DiscDone` ping-pong is gone.
pub struct DiscArchive<'a> {
    bridge: &'a Bridge,
    dev: Option<PathBuf>,
    /// The disc from the setup scan, with what was burned since.
    disc_id: DiscId,
    prior_sessions: Vec<SessionEntry>,
    shuttle_mount: PathBuf,
    staging: PathBuf,
    mount_table: PathBuf,
    profile_bytes: Vec<u8>,
    timestamp: SystemTime,
    sessions_remaining: Option<u16>,
    /// Base STATE.JSON to update when a record session carries a `StateDelta`.
    base_state: Option<SessionState>,
}

impl<'a> DiscArchive<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bridge: &'a Bridge,
        dev: Option<PathBuf>,
        disc_id: DiscId,
        prior_sessions: Vec<SessionEntry>,
        shuttle_mount: PathBuf,
        staging: PathBuf,
        mount_table: PathBuf,
        profile_bytes: Vec<u8>,
        timestamp: SystemTime,
        sessions_remaining: Option<u16>,
        base_state: Option<SessionState>,
    ) -> Self {
        Self {
            bridge,
            dev,
            disc_id,
            prior_sessions,
            shuttle_mount,
            staging,
            mount_table,
            profile_bytes,
            timestamp,
            sessions_remaining,
            base_state,
        }
    }

    fn log_path(&self) -> PathBuf {
        self.staging.join("audit.log")
    }

    /// Blocking disc burn. Emits a single `Burning` prompt (the spinner animates
    /// from the main thread's ticks) and drains the background writer's progress
    /// channel to completion. On success the burned session becomes a prior
    /// session for the next burn (the superset invariant).
    ///
    /// If `target` is not in the drive, the operator can put it there and try
    /// again: the HSM may already have done its part.
    fn burn(&mut self, session: SessionEntry, target: Target) -> Result<String, Abort> {
        let dev = self
            .dev
            .clone()
            .ok_or_else(|| Abort::new("No optical device \u{2014} cannot burn"))?;
        // Apply the superset backfill up front so the bytes we burn and the
        // session we retain as a prior are one and the same. `write_session`
        // backfills a private clone on its writer thread; if we retained the
        // un-backfilled `session` here, the next burn in this ceremony would
        // carry forward from an impoverished prior (an AUDIT.LOG-only intent
        // session) and silently drop earlier artifacts — violating the
        // superset invariant. Backfill is idempotent, so the writer
        // re-applying it against the same prior is a no-op.
        let session = superset_session(&self.prior_sessions, session);
        let dir = session.dir_name.clone();
        let mut burn_log: Vec<String> = Vec::new();
        self.bridge.tell(Prompt::Burning {
            what: dir.clone(),
            log: burn_log.clone(),
        });

        let start = || {
            let (tx, rx) = mpsc::channel();
            let (prior, session) = (&self.prior_sessions, session.clone());
            media::write_session(&dev, target.clone(), prior, session, false, tx);
            rx
        };
        let mut rx = start();
        let mut verify_failed: Option<(String, u16)> = None;
        loop {
            match rx.recv() {
                Ok(BurnProgress::Written(id)) => self.disc_id = id,
                Ok(BurnProgress::Refused(why)) => {
                    self.wait_for_disc(&why, &target)?;
                    rx = start();
                }
                Ok(BurnProgress::Step(s)) => {
                    tracing::info!(step = %s, "disc burn");
                    self.bridge.log(format!("[burn {dir}] {s}"));
                    burn_log.push(s);
                    self.bridge.tell(Prompt::Burning {
                        what: dir.clone(),
                        log: burn_log.clone(),
                    });
                }
                Ok(BurnProgress::VerifyFailed {
                    reason,
                    expected_sessions,
                }) => {
                    verify_failed = Some((reason, expected_sessions));
                    break;
                }
                Ok(BurnProgress::Done(Ok(()))) => break,
                Ok(BurnProgress::Done(Err(e))) => {
                    return Err(Abort::new(format!("Disc burn failed: {e:#}")))
                }
                Err(_) => return Err(Abort::new("Burn progress channel closed unexpectedly")),
            }
        }

        // If initial verification failed, offer the operator unlimited retries.
        // The write+sync+close succeeded — the data is physically on the disc.
        // Only the DMA/TOC readback hasn't confirmed yet, which is recoverable.
        if let Some((msg, expected)) = verify_failed {
            loop {
                let resp = self.bridge.ask(Prompt::Confirm {
                    title: "Post-burn verification failed".into(),
                    body: vec![
                        format!("  {msg}"),
                        String::new(),
                        "  The write itself succeeded — data is on the disc.".into(),
                        "  The drive's session count hasn't updated yet.".into(),
                        String::new(),
                        "  [1]  Retry verification (close device, settle, reopen)".into(),
                        "  [Esc]  Abort ceremony".into(),
                    ],
                })?;
                if matches!(resp, super::prompt::Response::Abort) {
                    return Err(Abort::new(format!(
                        "Operator aborted after verification failure: {msg}"
                    )));
                }
                self.bridge.tell(Prompt::Burning {
                    what: dir.clone(),
                    log: {
                        burn_log.push("Retrying post-burn verification…".into());
                        burn_log.clone()
                    },
                });
                self.bridge
                    .log(format!("[burn {dir}] retrying post-burn verification"));
                match media::verify_burn_standalone(&dev, expected) {
                    Ok(()) => {
                        self.bridge.log(format!(
                            "[burn {dir}] post-burn verification succeeded on retry"
                        ));
                        break;
                    }
                    Err(e) => {
                        let retry_msg = format!("{e:#}");
                        self.bridge.log(format!(
                            "[burn {dir}] verification retry failed: {retry_msg}"
                        ));
                        // Loop back to the Confirm prompt.
                    }
                }
            }
        }

        self.prior_sessions.push(session);
        Ok(dir)
    }

    /// Burn on the disc that this ceremony started with.
    fn burn_here(&mut self, session: SessionEntry) -> Result<String, Abort> {
        let target = Target::Disc(self.disc_id.clone());
        self.burn(session, target)
    }

    /// Nothing was written. Have the operator change the disc, or abort.
    fn wait_for_disc(&self, why: &Refusal, target: &Target) -> Result<(), Abort> {
        let problem = match why {
            Refusal::OtherDisc => "This is not the disc that this ceremony started with.".into(),
            other => other.to_string(),
        };
        self.bridge.log(format!("[burn] refused: {problem}"));
        let mut body = vec![format!("  {problem}")];
        if *why != Refusal::NoDisc {
            body.push("  Nothing was written to it.".into());
        }
        body.push(String::new());
        body.extend(match target {
            Target::Blank => vec!["  Insert a blank disc.".into()],
            Target::Disc(_) => vec![
                "  Insert the disc that this ceremony started with. If it is already in,".into(),
                "  wait a moment before you try again.".into(),
            ],
        });
        body.extend([
            String::new(),
            "  [1]  Try again".into(),
            "  [Esc]  Abort ceremony".into(),
        ]);
        let title = "Check the Disc".into();
        match self.bridge.ask(Prompt::Confirm { title, body })? {
            super::prompt::Response::Abort => Err(Abort::new(problem)),
            _ => Ok(()),
        }
    }

    /// One session with these files, and nothing in the audit log.
    fn files_session(&self, files: &[MigrationFile], suffix: &str) -> SessionEntry {
        SessionEntry {
            dir_name: media::session_dir_name(self.timestamp) + suffix,
            timestamp: self.timestamp,
            files: files
                .iter()
                .map(|f| IsoFile {
                    name: f.name.clone(),
                    data: f.data.clone(),
                })
                .collect(),
        }
    }
}

/// Return `session` as it will be persisted to disc: every earlier
/// session's files carried forward (the superset invariant). The burned image
/// and the prior retained for the next burn MUST both derive from this value —
/// see [`DiscArchive::burn`].
fn superset_session(prior_sessions: &[SessionEntry], mut session: SessionEntry) -> SessionEntry {
    media::backfill_from_all(prior_sessions, &mut session);
    session
}

/// Put the audit log in staging: the one from the most recent prior session, or
/// a fresh chain for the first operation on a blank disc.
fn open_audit_log(
    staging: &std::path::Path,
    profile_bytes: &[u8],
    prior_sessions: &[SessionEntry],
) -> Result<AuditLog, Abort> {
    std::fs::create_dir_all(staging)
        .map_err(|e| Abort::new(format!("Cannot create staging dir: {e}")))?;
    let log_path = staging.join("audit.log");

    if let Some(prior_bytes) = crate::helpers::load_audit_log_from_sessions(prior_sessions) {
        // Continue the existing chain: write prior bytes to staging so
        // AuditLog::open can verify every link before we append.
        std::fs::write(&log_path, &prior_bytes)
            .map_err(|e| Abort::new(format!("Cannot seed audit log from prior session: {e}")))?;
        AuditLog::open(&log_path)
            .map_err(|e| Abort::new(format!("Prior audit log verification failed: {e}")))
    } else {
        // First operation on this disc (InitRoot) — create fresh chain
        // anchored to SHA-256(profile.toml).
        let genesis = genesis_hash(profile_bytes);
        AuditLog::create(&log_path, &genesis)
            .map_err(|e| Abort::new(format!("Audit log create failed: {e}")))
    }
}

/// Assemble the intent session: continue the audit log, append the intent
/// event, and bundle the full log as `AUDIT.LOG`.  No disc I/O — unit-testable
/// against a tmpdir.
fn assemble_intent_session(
    staging: &std::path::Path,
    profile_bytes: &[u8],
    timestamp: SystemTime,
    event: &IntentEvent,
    prior_sessions: &[SessionEntry],
) -> Result<SessionEntry, Abort> {
    let log_path = staging.join("audit.log");
    let mut log = open_audit_log(staging, profile_bytes, prior_sessions)?;
    log.append(&event.name, event.data.clone())
        .map_err(|e| Abort::new(format!("Audit intent append failed: {e}")))?;
    drop(log);
    let log_bytes =
        std::fs::read(&log_path).map_err(|e| Abort::new(format!("Cannot read audit log: {e}")))?;
    Ok(SessionEntry {
        dir_name: media::session_dir_name(timestamp) + "-intent",
        timestamp,
        files: vec![IsoFile {
            name: "AUDIT.LOG".into(),
            data: log_bytes,
        }],
    })
}

/// Assemble the record session: append the record event to the existing audit
/// log (verifying the chain on open), then bundle the full log, artifacts, and
/// (if a `StateDelta` is present) the updated STATE.JSON anchored to the new
/// audit-chain head.
fn assemble_record_session(
    staging: &std::path::Path,
    timestamp: SystemTime,
    base_state: Option<&SessionState>,
    record: &RecordSession,
) -> Result<SessionEntry, Abort> {
    let log_path = staging.join("audit.log");
    let mut log = AuditLog::open(&log_path)
        .map_err(|e| Abort::new(format!("Audit log open/verify failed: {e}")))?;
    let positions = record.state.as_ref().map(|s| &s.hsm_log);
    let last = record.audit_events.len().saturating_sub(1);
    for (i, (name, data)) in record.audit_events.iter().enumerate() {
        let mut data = data.clone();
        if let (Some(p), true) = (positions.filter(|p| !p.is_empty()), i == last) {
            data[anodize_audit::validate::HSM_LOG_FIELD] = serde_json::json!(p);
        }
        log.append(name, data)
            .map_err(|e| Abort::new(format!("Audit record append failed: {e}")))?;
    }
    drop(log);
    let log_bytes =
        std::fs::read(&log_path).map_err(|e| Abort::new(format!("Cannot read audit log: {e}")))?;

    let mut files = vec![IsoFile {
        name: "AUDIT.LOG".into(),
        data: log_bytes.clone(),
    }];
    for artifact in &record.artifacts {
        files.push(IsoFile {
            name: artifact.name.clone(),
            data: artifact.bytes.clone(),
        });
    }

    // Fold the requested STATE.JSON update onto the base state, anchoring it to
    // the just-written audit-chain head.
    if let Some(delta) = record.state.as_ref() {
        // Fresh state (InitRoot) takes precedence over delta-on-base.
        let state = if let Some(fresh) = &delta.fresh_state {
            let mut s = fresh.clone();
            s.last_audit_hash = last_entry_hash(&log_bytes);
            if let Some(&seq) = delta.hsm_log.values().max() {
                s.last_hsm_log_seq = Some(seq);
            }
            Some(s)
        } else {
            base_state.map(|base| {
                let mut s = base.clone();
                s.last_audit_hash = last_entry_hash(&log_bytes);
                if let Some(n) = delta.crl_number {
                    s.crl_number = n;
                }
                if !delta.revocation_list.is_empty() {
                    s.revocation_list = delta.revocation_list.clone();
                }
                if let Some(&seq) = delta.hsm_log.values().max() {
                    s.last_hsm_log_seq = Some(seq);
                }
                match &delta.sss {
                    Some(SssChange::Prepare(new)) => s.pending_sss = Some(new.clone()),
                    Some(SssChange::Activate(new)) => {
                        s.sss = new.clone();
                        s.pending_sss = None;
                    }
                    Some(SssChange::Abandon) => s.pending_sss = None,
                    None => {}
                }
                if let Some(ref fleet) = delta.fleet {
                    s.fleet = fleet.clone();
                }
                s
            })
        };
        if let Some(s) = state {
            files.push(IsoFile {
                name: STATE_FILENAME.into(),
                data: s.to_json(),
            });
        }
    }

    Ok(SessionEntry {
        dir_name: media::session_dir_name(timestamp) + "-record",
        timestamp,
        files,
    })
}

/// Extract the `entry_hash` of the last non-empty line of an audit log.
fn last_entry_hash(log_bytes: &[u8]) -> String {
    log_bytes
        .split(|&b| b == b'\n')
        .rev()
        .find(|line| !line.is_empty())
        .and_then(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
        .and_then(|v| {
            v.get("entry_hash")
                .and_then(|h| h.as_str().map(String::from))
        })
        .unwrap_or_default()
}

impl Archive for DiscArchive<'_> {
    fn commit_intent(&mut self, event: IntentEvent) -> Result<IntentCommitted, Abort> {
        if self.sessions_remaining.map(|r| r < 2).unwrap_or(false) {
            return Err(Abort::new(
                "Disc full \u{2014} cannot write intent session. Migrate to a new disc first.",
            ));
        }
        self.bridge
            .log(format!("Committing intent: {}", event.name));
        let session = assemble_intent_session(
            &self.staging,
            &self.profile_bytes,
            self.timestamp,
            &event,
            &self.prior_sessions,
        )?;
        let dir = self.burn_here(session)?;
        self.bridge.log(format!("Intent committed: {dir}"));
        Ok(IntentCommitted::new(dir))
    }

    fn require_room(&self, sessions: u16) -> Result<(), Abort> {
        match self.sessions_remaining {
            Some(left) if left < sessions => Err(Abort::new(format!(
                "This needs room for {sessions} more sessions, but the disc only has {left}. \
                 Migrate to a new disc first."
            ))),
            _ => Ok(()),
        }
    }

    fn commit_prepared(
        &mut self,
        _intent: &IntentCommitted,
        pending: &SssMetadata,
    ) -> Result<RekeyPrepared, Abort> {
        if self.base_state.is_none() {
            return Err(Abort::new("No STATE.JSON to add the new shares to"));
        }
        self.bridge.log("Committing the new shares…");
        let mut session = assemble_record_session(
            &self.staging,
            self.timestamp,
            self.base_state.as_ref(),
            &RecordSession::single(
                "sss.rekey.prepared",
                super::scripts::rekey_shares::shares_event(pending),
                Vec::new(),
                Some(StateDelta {
                    sss: Some(SssChange::Prepare(pending.clone())),
                    ..Default::default()
                }),
            ),
        )?;
        // Sorts after "-intent" and before "-record", which share its timestamp.
        session.dir_name = media::session_dir_name(self.timestamp) + "-prepared";
        let dir = self.burn_here(session)?;
        self.bridge.log(format!("New shares committed: {dir}"));
        Ok(RekeyPrepared::new())
    }

    fn already_prepared(&self, _intent: &IntentCommitted) -> Result<RekeyPrepared, Abort> {
        match &self.base_state {
            Some(s) if s.pending_sss.is_some() => Ok(RekeyPrepared::new()),
            _ => Err(Abort::new("The disc has no unfinished Re-key")),
        }
    }

    fn commit_record(
        &mut self,
        _intent: IntentCommitted,
        record: RecordSession,
    ) -> Result<RecordCommitted, Abort> {
        self.bridge.log("Committing record session…");
        let session = assemble_record_session(
            &self.staging,
            self.timestamp,
            self.base_state.as_ref(),
            &record,
        )?;
        let dir = self.burn_here(session)?;
        self.bridge.log(format!("Record committed: {dir}"));
        Ok(RecordCommitted::new(dir))
    }

    fn export_shuttle(
        &mut self,
        _record: &RecordCommitted,
        files: &[(&str, &[u8])],
    ) -> Result<(), Abort> {
        self.bridge.log("Exporting artifacts to shuttle…");
        media::verify_shuttle_mount(&self.shuttle_mount, &self.mount_table)
            .map_err(|e| Abort::new(format!("Shuttle USB not available: {e:#}")))?;
        for (name, bytes) in files {
            let path = unique_shuttle_path(&self.shuttle_mount, name);
            let actual_name = path.file_name().and_then(|n| n.to_str()).unwrap_or(name);
            self.bridge.log(format!("  shuttle: {actual_name}"));
            media::write_and_sync(&path, bytes)
                .map_err(|e| Abort::new(format!("Shuttle write {actual_name} failed: {e:#}")))?;
        }
        let log_bytes = std::fs::read(self.staging.join("audit.log"))
            .map_err(|e| Abort::new(format!("Audit log read failed: {e}")))?;
        self.bridge.log("  shuttle: audit.log");
        media::write_and_sync(&self.shuttle_mount.join("audit.log"), &log_bytes)
            .map_err(|e| Abort::new(format!("Audit log copy to shuttle failed: {e:#}")))?;
        self.bridge.log("Shuttle export complete.");
        Ok(())
    }

    fn write_shuttle_direct(&mut self, files: &[(&str, &[u8])]) -> Result<Vec<String>, Abort> {
        media::verify_shuttle_mount(&self.shuttle_mount, &self.mount_table)
            .map_err(|e| Abort::new(format!("Shuttle USB not available: {e:#}")))?;
        let mut actual_names = Vec::with_capacity(files.len());
        for (name, bytes) in files {
            let path = unique_shuttle_path(&self.shuttle_mount, name);
            let actual = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(name)
                .to_string();
            media::write_and_sync(&path, bytes)
                .map_err(|e| Abort::new(format!("Shuttle write {actual} failed: {e:#}")))?;
            actual_names.push(actual);
        }
        Ok(actual_names)
    }

    fn commit_note(&mut self, event: IntentEvent) -> Result<(), Abort> {
        self.bridge.log(format!("Committing note: {}", event.name));
        drop(open_audit_log(
            &self.staging,
            &self.profile_bytes,
            &self.prior_sessions,
        )?);
        // An empty delta still anchors STATE.JSON to the new end of the log.
        let session = assemble_record_session(
            &self.staging,
            self.timestamp,
            self.base_state.as_ref(),
            &RecordSession::single(
                &event.name,
                event.data,
                Vec::new(),
                Some(StateDelta::default()),
            ),
        )?;
        let dir = self.burn_here(session)?;
        self.bridge.log(format!("Note committed: {dir}"));
        Ok(())
    }

    fn write_migration(&mut self, files: &[MigrationFile]) -> Result<(), Abort> {
        let session = self.files_session(files, "-migrate");
        self.burn(session, Target::Blank)?;
        Ok(())
    }

    fn write_landing_pad(&mut self, files: &[MigrationFile]) -> Result<(), Abort> {
        let session = self.files_session(files, "-landing");
        self.burn(session, Target::Blank)?;
        Ok(())
    }

    #[cfg(feature = "dev-burn")]
    fn write_seed(&mut self, files: &[MigrationFile]) -> Result<(), Abort> {
        let session = self.files_session(files, "-migrate");
        self.burn_here(session)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceremony::io::Artifact;

    fn tmpdir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("anodize-archive-test-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn token(serial: &str, initialised: bool) -> SlotTokenInfo {
        SlotTokenInfo {
            slot_id: 0,
            token_label: String::new(),
            model: String::new(),
            serial_number: serial.into(),
            login_required: true,
            user_pin_initialized: initialised,
            user_pin_locked: false,
            min_pin_len: 0,
            max_pin_len: 0,
            token_initialized: true,
        }
    }

    #[test]
    fn bootstrap_skips_initialised_devices() {
        let fleet = [token("claimed", true), token("fresh", false)];
        assert_eq!(bootstrap_target(&fleet).unwrap().serial_number, "fresh");
        assert!(bootstrap_target(&fleet[..1]).is_err());
        assert!(bootstrap_target(&[]).is_err());
    }

    #[test]
    fn intent_then_record_builds_a_verifiable_audit_chain() {
        let staging = tmpdir("chain");
        let ts = SystemTime::now();

        let intent = assemble_intent_session(
            &staging,
            b"profile-toml-bytes",
            ts,
            &IntentEvent {
                name: "crl.intent".into(),
                data: serde_json::json!({ "operation": "issue-crl" }),
            },
            &[], // first operation — no prior sessions
        )
        .expect("assemble intent");

        assert!(intent.dir_name.ends_with("-intent"));
        assert_eq!(intent.files.len(), 1);
        assert_eq!(intent.files[0].name, "AUDIT.LOG");

        let record = assemble_record_session(
            &staging,
            ts,
            None,
            &RecordSession {
                audit_events: vec![("crl.issue".into(), serde_json::json!({ "crl_number": 7 }))],
                artifacts: vec![Artifact {
                    name: "ROOT.CRL".into(),
                    bytes: vec![0xDE, 0xAD],
                }],
                state: None,
            },
        )
        .expect("assemble record");

        assert!(record.dir_name.ends_with("-record"));
        let names: Vec<&str> = record.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["AUDIT.LOG", "ROOT.CRL"]);

        // The on-disk log must still open + verify (genesis -> intent -> record).
        AuditLog::open(&staging.join("audit.log")).expect("audit chain verifies");

        std::fs::remove_dir_all(&staging).ok();
    }

    #[test]
    fn record_without_intent_fails_chain_open() {
        // Without a prior intent (no genesis log), assembling a record must fail
        // rather than silently produce an unanchored chain.
        let staging = tmpdir("no-intent");
        let err = assemble_record_session(
            &staging,
            SystemTime::now(),
            None,
            &RecordSession {
                audit_events: vec![("crl.issue".into(), serde_json::json!({}))],
                artifacts: vec![],
                state: None,
            },
        );
        assert!(err.is_err());
        std::fs::remove_dir_all(&staging).ok();
    }

    fn sample_state() -> SessionState {
        SessionState {
            version: 1,
            root_cert_sha256: "ab".repeat(32),
            root_cert_der_b64: String::new(),
            sss: anodize_config::state::SssMetadata {
                generation: 1,
                threshold: 2,
                total: 2,
                custodians: vec![
                    anodize_config::state::Custodian {
                        name: "Alice".into(),
                        index: 1,
                    },
                    anodize_config::state::Custodian {
                        name: "Bob".into(),
                        index: 2,
                    },
                ],
                pin_verify_hash: "ab".repeat(32),
                share_commitments: vec!["c1".into(), "c2".into()],
            },
            pending_sss: None,
            revocation_list: vec![],
            crl_number: 1,
            last_audit_hash: "old-hash".into(),
            last_hsm_log_seq: None,
            fleet: anodize_config::state::HsmFleet::default(),
        }
    }

    #[test]
    fn record_with_state_delta_writes_updated_state_json() {
        let staging = tmpdir("state");
        let ts = SystemTime::now();
        assemble_intent_session(
            &staging,
            b"profile",
            ts,
            &IntentEvent {
                name: "crl.intent".into(),
                data: serde_json::json!({}),
            },
            &[], // first operation
        )
        .expect("intent");

        let base = sample_state();
        let record = assemble_record_session(
            &staging,
            ts,
            Some(&base),
            &RecordSession {
                audit_events: vec![("crl.issue".into(), serde_json::json!({ "crl_number": 5 }))],
                artifacts: vec![],
                state: Some(StateDelta {
                    crl_number: Some(5),
                    revocation_list: vec![],
                    hsm_log: [("HSM-A".to_string(), 42)].into(),
                    fresh_state: None,
                    sss: None,
                    fleet: None,
                }),
            },
        )
        .expect("record");

        let state_file = record
            .files
            .iter()
            .find(|f| f.name == STATE_FILENAME)
            .expect("STATE.JSON present");
        let parsed = SessionState::from_json(&state_file.data).expect("valid STATE.JSON");
        assert_eq!(parsed.crl_number, 5);
        assert_eq!(parsed.last_hsm_log_seq, Some(42));
        assert_ne!(
            parsed.last_audit_hash, "old-hash",
            "audit head must advance"
        );

        std::fs::remove_dir_all(&staging).ok();
    }

    /// Regression: a record burn that follows an intent burn within one
    /// ceremony must still carry forward artifacts written by a *prior*
    /// ceremony. The earlier bug had `burn()` retain the un-backfilled session,
    /// so after the AUDIT.LOG-only intent burn the in-memory prior was
    /// impoverished, and the record burn backfilled from it and dropped
    /// ROOT.CRT/ROOT.CRL. `superset_session` (used by `burn` for both the
    /// burned image and the retained prior) must keep the chain a true
    /// superset across the intent → record boundary.
    #[test]
    fn retained_prior_stays_superset_across_intent_then_record() {
        let file = |n: &str, d: &[u8]| IsoFile {
            name: n.into(),
            data: d.to_vec(),
        };
        let ts = SystemTime::now();
        // A prior ceremony (InitRoot) already burned the root artifacts.
        let first = superset_session(
            &[],
            SessionEntry {
                dir_name: "t0-record".into(),
                timestamp: ts,
                files: vec![
                    file("AUDIT.LOG", b"log0"),
                    file("ROOT.CRT", b"rootcert"),
                    file("ROOT.CRL", b"rootcrl"),
                    file("STATE.JSON", b"state0"),
                ],
            },
        );

        // This ceremony's intent session carries the growing AUDIT.LOG.
        let second = superset_session(
            std::slice::from_ref(&first),
            SessionEntry {
                dir_name: "t1-intent".into(),
                timestamp: ts,
                files: vec![file("AUDIT.LOG", b"log1")],
            },
        );

        let prior: Vec<SessionEntry> = vec![first, second];

        // This ceremony's record session adds a new artifact + fresh STATE.JSON.
        let record = superset_session(
            &prior,
            SessionEntry {
                dir_name: "t1-record".into(),
                timestamp: ts,
                files: vec![
                    file("AUDIT.LOG", b"log2"),
                    file("INTERMEDIATE.CRT", b"inter"),
                    file("STATE.JSON", b"state1"),
                ],
            },
        );

        let names: Vec<&str> = record.files.iter().map(|f| f.name.as_str()).collect();
        for required in [
            "ROOT.CRT",
            "ROOT.CRL",
            "INTERMEDIATE.CRT",
            "STATE.JSON",
            "AUDIT.LOG",
        ] {
            assert!(
                names.contains(&required),
                "record session must retain {required}; got {names:?}"
            );
        }
        // The carried-forward artifacts must keep the prior session's bytes.
        let root = record.files.iter().find(|f| f.name == "ROOT.CRT").unwrap();
        assert_eq!(root.data, b"rootcert");
    }

    #[test]
    fn second_operation_continues_audit_chain() {
        let profile = b"profile-toml-bytes";

        // ── First operation (InitRoot) ──────────────────────────────────────
        let staging1 = tmpdir("chain-op1");
        let ts1 = SystemTime::now();
        let intent1 = assemble_intent_session(
            &staging1,
            profile,
            ts1,
            &IntentEvent {
                name: "cert.root.intent".into(),
                data: serde_json::json!({ "operation": "init-root" }),
            },
            &[], // blank disc
        )
        .expect("op1 intent");

        let record1 = assemble_record_session(
            &staging1,
            ts1,
            None,
            &RecordSession {
                audit_events: vec![(
                    "cert.root.issue".into(),
                    serde_json::json!({ "fingerprint": "AA:BB" }),
                )],
                artifacts: vec![Artifact {
                    name: "ROOT.CRT".into(),
                    bytes: vec![0x30],
                }],
                state: None,
            },
        )
        .expect("op1 record");

        // Verify first operation: 2 entries, seq 0 and 1.
        let log1: Vec<anodize_audit::Record> = record1
            .files
            .iter()
            .find(|f| f.name == "AUDIT.LOG")
            .map(|f| {
                f.data
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .filter_map(|l| serde_json::from_slice(l).ok())
                    .collect()
            })
            .unwrap();
        assert_eq!(log1.len(), 2);
        assert_eq!(log1[0].seq, 0);
        assert_eq!(log1[1].seq, 1);

        // ── Second operation (SignCsr) ──────────────────────────────────────
        // Simulate prior sessions as they would appear on disc after op1.
        let prior_sessions = vec![intent1, record1];

        let staging2 = tmpdir("chain-op2");
        let ts2 = SystemTime::now();
        let intent2 = assemble_intent_session(
            &staging2,
            profile,
            ts2,
            &IntentEvent {
                name: "cert.csr.intent".into(),
                data: serde_json::json!({ "operation": "sign-csr" }),
            },
            &prior_sessions,
        )
        .expect("op2 intent");

        // The intent session's AUDIT.LOG must contain 3 entries (2 prior + 1 new).
        let log2_intent: Vec<anodize_audit::Record> = intent2
            .files
            .iter()
            .find(|f| f.name == "AUDIT.LOG")
            .map(|f| {
                f.data
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .filter_map(|l| serde_json::from_slice(l).ok())
                    .collect()
            })
            .unwrap();
        assert_eq!(log2_intent.len(), 3, "intent should have 2 prior + 1 new");
        assert_eq!(log2_intent[0].seq, 0);
        assert_eq!(log2_intent[1].seq, 1);
        assert_eq!(log2_intent[2].seq, 2);

        // Hash chain must be unbroken: each entry's prev_hash == prior entry's entry_hash.
        assert_eq!(log2_intent[1].prev_hash, log2_intent[0].entry_hash);
        assert_eq!(log2_intent[2].prev_hash, log2_intent[1].entry_hash);

        // The record session appends to the same staging log.
        let record2 = assemble_record_session(
            &staging2,
            ts2,
            None,
            &RecordSession {
                audit_events: vec![(
                    "cert.intermediate.issue".into(),
                    serde_json::json!({ "fingerprint": "CC:DD" }),
                )],
                artifacts: vec![Artifact {
                    name: "INTERMEDIATE.CRT".into(),
                    bytes: vec![0x30],
                }],
                state: None,
            },
        )
        .expect("op2 record");

        let log2_record: Vec<anodize_audit::Record> = record2
            .files
            .iter()
            .find(|f| f.name == "AUDIT.LOG")
            .map(|f| {
                f.data
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .filter_map(|l| serde_json::from_slice(l).ok())
                    .collect()
            })
            .unwrap();
        assert_eq!(log2_record.len(), 4, "record should have 3 prior + 1 new");
        assert_eq!(log2_record[3].seq, 3);
        assert_eq!(log2_record[3].prev_hash, log2_record[2].entry_hash);

        // Full chain must verify via AuditLog::open.
        AuditLog::open(&staging2.join("audit.log")).expect("full chain verifies");

        std::fs::remove_dir_all(&staging1).ok();
        std::fs::remove_dir_all(&staging2).ok();
    }
}
