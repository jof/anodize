//! Ceremony device management — shuttle USB access and optical disc session lifecycle.
//!
//! The shuttle USB (labelled ANODIZE) is mounted/unmounted by systemd
//! (mount-anodize-shuttle.service + BindsTo= the udev device unit).
//! The ceremony binary is a pure consumer of /run/anodize/shuttle/.
//! Disc operations use SG_IO MMC commands via the sgdev/mmc modules.
//! No external tool subprocesses.

pub mod iso9660;
pub mod mmc;
pub mod pace;
pub mod sgdev;

#[cfg(test)]
pub mod emu;

#[allow(unused_imports)]
pub use iso9660::{IsoFile, SessionEntry};

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::SystemTime;

/// Progress updates sent from the background disc-write thread.
pub enum BurnProgress {
    /// Human-readable step description, e.g. "Reading disc info…"
    Step(String),
    /// The session is on the disc, which is now to be recognised by this. The
    /// drive may still have to confirm it.
    Written(DiscId),
    /// Terminal message: the write finished (success or failure).
    Done(Result<()>),
    /// Terminal message: nothing was written, because the right disc is not in
    /// the drive.
    Refused(Refusal),
    /// The write+sync+close succeeded but post-burn verification failed.
    /// The data is physically on the disc; only the DMA/TOC readback didn't
    /// confirm. The caller should offer the operator a retry through
    /// [`verify_burn_standalone`] with the same `expected_sessions`.
    VerifyFailed {
        reason: String,
        expected_sessions: u16,
    },
}

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use mmc::{
    close_track_session, get_current_profile, max_sessions_for_profile, profile_is_cd,
    profile_is_rewritable, profile_name, read_disc_info, read_sectors, read_track_info,
    reserve_track, resolve_open_track, send_opc, set_write_parameters, synchronize_cache,
    wait_drive_ready, write_sectors, CloseTarget, DiscInfo, DiscStatus, MultiSession, WriteParams,
    WriteType,
};
use sgdev::{SgDev, CDS_DISC_OK, CDS_NO_DISC, CDS_TRAY_OPEN};

// ── USB diagnostics ──────────────────────────────────────────────────────────

/// Return a human-readable summary of sd* devices visible in /sys/block, including
/// their removable flag value. Used by the TUI to show the operator what's happening
/// during USB discovery even when no matching device is found.
///
/// Examples:
///   "No sd* devices in /sys/block"
///   "sda (removable=1)"
///   "sda (removable=0), sdb (removable=1)"
#[allow(dead_code)]
pub fn usb_scan_diagnostics() -> String {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return "Cannot read /sys/block".into();
    };

    let mut found: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with("sd") {
                return None;
            }
            let removable = std::fs::read_to_string(e.path().join("removable"))
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|_| "?".into());
            Some(format!("{name_str} (removable={removable})"))
        })
        .collect();

    if found.is_empty() {
        "No sd* devices in /sys/block".into()
    } else {
        found.sort();
        found.join(", ")
    }
}

// ── Shuttle mount verification ─────────────────────────────────────────────────

/// Verify that `mountpoint` is an active, readable mount.
///
/// Checks two conditions:
/// 1. The mountpoint appears in `mount_table` (`/proc/mounts` in production).
/// 2. `profile.toml` is readable on the mounted filesystem.
///
/// Condition 2 catches "zombie mounts": when a USB device is physically
/// yanked, the kernel keeps the VFS mount entry in `/proc/mounts` but the
/// backing block device is gone.  All file access returns ENOENT even
/// though the mount entry persists.  Hardware testing (NixOS 25.11,
/// kernel 6.x, vfat) confirmed this behaviour.
#[allow(dead_code)]
pub fn verify_shuttle_mount(mountpoint: &Path, mount_table: &Path) -> Result<()> {
    if !mountpoint.exists() {
        anyhow::bail!("shuttle mountpoint {} does not exist", mountpoint.display());
    }

    let mounts = std::fs::read_to_string(mount_table).with_context(|| {
        format!(
            "cannot read {} to verify shuttle mount",
            mount_table.display()
        )
    })?;

    let target = mountpoint
        .canonicalize()
        .unwrap_or_else(|_| mountpoint.to_path_buf());
    let target_str = target.to_string_lossy();

    let mut found_in_mounts = false;
    for line in mounts.lines() {
        // /proc/mounts format: device mountpoint fstype options dump pass
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        if let Some(mp) = fields.next() {
            if mp == target_str.as_ref() {
                found_in_mounts = true;
                break;
            }
        }
    }

    if !found_in_mounts {
        anyhow::bail!(
            "shuttle path {} is not an active mount — USB may have been \
             unmounted or remounted elsewhere. Re-insert the shuttle USB.",
            mountpoint.display()
        );
    }

    // Zombie mount detection: the mount entry exists in /proc/mounts but
    // the backing block device was physically removed.  Stat a file that
    // must always be present on a valid shuttle.
    let probe = mountpoint.join("profile.toml");
    if probe.metadata().is_err() {
        anyhow::bail!(
            "shuttle mount {} appears in /proc/mounts but profile.toml is \
             not readable — USB was likely removed. Re-insert the shuttle USB.",
            mountpoint.display()
        );
    }

    Ok(())
}

/// Write `data` to `path`, then fsync the file to ensure the data actually
/// reached the underlying device.  Returns a descriptive error on failure
/// instead of silently succeeding on a stale mount.
#[allow(dead_code)]
pub fn write_and_sync(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut f =
        std::fs::File::create(path).with_context(|| format!("create {}", path.display()))?;
    f.write_all(data)
        .with_context(|| format!("write {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync {}", path.display()))?;
    Ok(())
}

// ── Optical disc discovery ────────────────────────────────────────────────────

/// Scan `sys_block` (`/sys/block`) for `sr*` optical drives and return their
/// device nodes under `dev` (`/dev`).
#[allow(dead_code)]
pub fn scan_optical_drives(sys_block: &Path, dev: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let Ok(entries) = std::fs::read_dir(sys_block) else {
        return result;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("sr") {
            result.push(dev.join(name_str.as_ref()));
        }
    }
    result
}

// ── Single-pass disc scan ─────────────────────────────────────────────────────

/// Everything the caller needs after scanning a disc.
pub struct DiscScan {
    /// Parsed session entries read back from disc (authoritative count).
    pub sessions: Vec<SessionEntry>,
    /// Human-readable capacity line, e.g. "BD-R: 2 used, 253 remaining (max 255)".
    pub capacity_summary: String,
    /// How many more sessions the disc can accept.
    pub sessions_remaining: u16,
    /// Tracks whose session could not be read back, oldest first.
    pub bad_tracks: Vec<BadTrack>,
    /// For [`write_session`], to recognise this disc by.
    pub id: DiscId,
}

/// A track whose session could not be read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadTrack {
    pub number: u8,
    pub kind: BadTrackKind,
    /// What went wrong while reading it.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadTrackKind {
    /// The burn never finished, so nothing on the disc was ever relied on.
    CutOff,
    /// A later track holds its session too.
    Repeated,
    /// Later tracks were written by a program that did not know its session.
    NotRepeated,
    /// It was closed, and no later track can be read: the latest state of the
    /// CA may be in here.
    Newest,
}

impl BadTrack {
    pub fn describe(&self) -> String {
        let n = self.number;
        match self.kind {
            BadTrackKind::CutOff => {
                format!("Track {n} is from a burn that was cut off. Its session never counted.")
            }
            BadTrackKind::Repeated => {
                format!("Track {n} cannot be read. A later track repeats its session.")
            }
            BadTrackKind::NotRepeated => {
                format!("Track {n} cannot be read, and no later track repeats its session.")
            }
            BadTrackKind::Newest => {
                format!("Track {n}, the newest, cannot be read. The latest state may be in it.")
            }
        }
    }
}

/// What reading one track gave.
enum TrackRead {
    /// Names of the session directories in its image.
    Sessions(Vec<String>),
    CutOff(String),
    Unreadable(String),
}

/// Say what each bad track means, given all tracks from the first to the last.
///
/// An image holds the directories of all sessions known when it was written,
/// and one of its own. So the first readable track after a bad one shows
/// whether the program that wrote it could still read the bad one.
fn judge_tracks(tracks: Vec<(u8, TrackRead)>) -> Vec<BadTrack> {
    let mut bad: Vec<BadTrack> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (number, read) in tracks {
        let (kind, reason) = match read {
            TrackRead::Sessions(names) => {
                let new = names.into_iter().filter(|n| seen.insert(n.clone())).count();
                let open: Vec<_> = bad
                    .iter_mut()
                    .filter(|b| b.kind == BadTrackKind::Newest)
                    .collect();
                let kind = if new > open.len() {
                    BadTrackKind::Repeated
                } else {
                    BadTrackKind::NotRepeated
                };
                open.into_iter().for_each(|b| b.kind = kind);
                continue;
            }
            TrackRead::CutOff(reason) => (BadTrackKind::CutOff, reason),
            TrackRead::Unreadable(reason) => (BadTrackKind::Newest, reason),
        };
        bad.push(BadTrack {
            number,
            kind,
            reason,
        });
    }
    bad
}

/// The bad tracks that may hold the latest state of the CA. While there are any,
/// what was read from the disc must not be taken for its current state.
pub fn lost_newest(bad_tracks: &[BadTrack]) -> impl Iterator<Item = &BadTrack> {
    bad_tracks.iter().filter(|b| b.kind == BadTrackKind::Newest)
}

/// Open a device, verify it holds an appendable write-once disc, read back all
/// sessions, and compute the capacity summary — all in a single device open.
///
/// Returns `Err(reason)` (human-readable) if the disc is absent, rewritable,
/// or finalized.
pub fn scan_disc(dev: &Path) -> Result<DiscScan, String> {
    let sg = SgDev::open(dev).map_err(|e| format!("cannot open {}: {e}", dev.display()))?;

    // Wait for drive readiness — the disc may have just been inserted or a
    // previous session close may still be finalising lead-out / DMS update.
    wait_drive_ready(&sg, std::time::Duration::from_secs(60))
        .map_err(|e| format!("drive not ready: {e}"))?;

    // Drive-status gate
    match sg.drive_status() {
        Ok(s) if s != CDS_DISC_OK => return Err("no disc present".into()),
        Err(e) => return Err(format!("drive status error: {e}")),
        _ => {}
    }

    // Reject rewritable media
    let profile = get_current_profile(&sg).unwrap_or(0);
    if profile_is_rewritable(profile) {
        return Err(format!(
            "rewritable media (profile {profile:#06x}) not allowed — \
             use write-once disc (BD-R, DVD-R, CD-R, or M-Disc)"
        ));
    }

    // Read disc info
    let info = read_disc_info(&sg).map_err(|e| format!("cannot read disc info: {e}"))?;
    if !info.status.is_appendable() {
        return Err("disc is finalized — insert a blank or appendable write-once disc".into());
    }

    let is_reported_blank = info.status == DiscStatus::Blank;
    let recorded = recorded_tracks(&sg, &info, profile);
    let mut sessions: Vec<SessionEntry> = Vec::new();
    let mut tracks: Vec<(u8, TrackRead)> = Vec::new();
    let mut newest = None;
    for track in &recorded {
        let read = match read_track(&sg, track) {
            Ok(image) => {
                let names = image.sessions.iter().map(|e| e.dir_name.clone()).collect();
                sessions.extend(image.sessions);
                newest = Some((image.lba, image.data));
                TrackRead::Sessions(names)
            }
            Err(bad) => bad,
        };
        if let TrackRead::CutOff(reason) | TrackRead::Unreadable(reason) = &read {
            tracing::warn!(
                "cannot read the session in track {}: {reason}",
                track.number
            );
        }
        tracks.push((track.number, read));
    }
    let id = match newest {
        Some((lba, data)) => DiscId {
            later_tracks: tracks_after(&recorded, lba).len(),
            newest: Some(ImageId::new(lba, &data)),
        },
        None => DiscId {
            later_tracks: recorded.len(),
            newest: None,
        },
    };
    let bad_tracks = judge_tracks(tracks);
    sessions.sort_by(|a, b| a.dir_name.cmp(&b.dir_name));
    sessions.dedup_by(|a, b| a.dir_name == b.dir_name);
    if is_reported_blank && !sessions.is_empty() {
        tracing::warn!(
            "disc reports Blank but found {} parseable track(s) — \
             DMA may not reflect actual disc state",
            sessions.len()
        );
    }

    // Capacity — the medium limits its own sessions, which are the tracks,
    // readable or not. A track can hold any number of session directories:
    // after a migration the first one has all those of the old disc.
    let max = max_sessions_for_profile(profile);
    let used = info.sessions.max(recorded.len() as u16);
    let remaining = max.saturating_sub(used);
    let name = profile_name(profile);
    let capacity_summary = format!("{name}: {used} used, {remaining} remaining (max {max})");

    Ok(DiscScan {
        sessions,
        capacity_summary,
        sessions_remaining: remaining,
        bad_tracks,
        id,
    })
}

/// A track that has data, as the drive describes it.
struct Track {
    number: u8,
    /// `Err` if the drive could not say where it is.
    place: Result<TrackPlace, String>,
}

struct TrackPlace {
    /// Negative on a CD whose first track begins with its pregap.
    start: i32,
    sectors: usize,
    /// Where the image may be: address and number of sectors.
    candidates: Vec<(u32, usize)>,
    never_closed: bool,
}

/// Ask the drive for all tracks with data. Nothing is read from them.
fn recorded_tracks(sg: &SgDev, info: &DiscInfo, profile: u16) -> Vec<Track> {
    // Always probe tracks 1..255 regardless of disc_status — the DMA may not
    // have been updated after a CLOSE SESSION (BUG-3), causing read_disc_info
    // to report Blank even when data is present.  On a truly blank disc,
    // read_track_info will fail or tracks will be marked blank, breaking the
    // loop naturally.
    let is_cd = profile_is_cd(profile);
    let mut tracks = Vec::new();
    for number in 1..=255u8 {
        // Each closed session has a track, so these must exist. The count may
        // lag behind after a burn, but it never runs ahead.
        let in_closed_session = u16::from(number) <= info.sessions;
        let track = match read_track_info(sg, number) {
            Ok(t) if !t.blank => t,
            other if in_closed_session => {
                let reason = match other {
                    Ok(_) => "the drive reports it as blank".into(),
                    Err(e) => format!("the drive cannot locate it: {e:#}"),
                };
                tracks.push(Track {
                    number,
                    place: Err(reason),
                });
                continue;
            }
            // No more tracks, or the blank/invisible one after the data.
            _ => break,
        };
        // CD-R tracks may have a 150-sector (2-second) Red Book pregap
        // before the data area.  DVD and BD do not have pregaps.  Only
        // attempt the pregap-skip probe on CD profiles to avoid issuing
        // a wasteful (and potentially confusing) extra READ on BD/DVD.
        // A track that was never closed reports the rest of the disc as its size;
        // only what lies before the next writable address was recorded.
        let data_sectors = if track.nwa > track.start_lba {
            track.size_sectors.min(track.nwa - track.start_lba).max(1)
        } else {
            track.size_sectors.max(1)
        } as usize;
        let candidates = if track.start_lba >= 0x8000_0000 {
            // Negative LBA (e.g. -150): data starts at absolute LBA 0
            let gap = 0u32.wrapping_sub(track.start_lba);
            vec![(0u32, data_sectors.saturating_sub(gap as usize).max(1))]
        } else if is_cd && data_sectors > 150 {
            // CD: try with 150-sector pregap skip, then without
            vec![
                (track.start_lba + 150, data_sectors - 150),
                (track.start_lba, data_sectors),
            ]
        } else {
            // BD-R / DVD-R / small CD tracks: read from track start directly
            vec![(track.start_lba, data_sectors)]
        };
        tracks.push(Track {
            number,
            place: Ok(TrackPlace {
                start: track.start_lba as i32,
                sectors: data_sectors,
                candidates,
                never_closed: !in_closed_session && track.nwa_valid && track.nwa > track.start_lba,
            }),
        });
    }
    tracks
}

/// An image that was read back from a track.
struct Image {
    lba: u32,
    data: Vec<u8>,
    sessions: Vec<SessionEntry>,
}

/// Read the image in a track. The error is `CutOff` or `Unreadable`.
fn read_track(sg: &SgDev, track: &Track) -> Result<Image, TrackRead> {
    let place = match &track.place {
        Ok(place) => place,
        Err(reason) => return Err(TrackRead::Unreadable(reason.clone())),
    };
    let mut cut_off = place.never_closed;
    let mut reason = String::from("no data");
    for &(lba, sectors) in &place.candidates {
        let mut data = vec![0u8; sectors * iso9660::SECTOR];
        let parsed = read_sectors(sg, lba, &mut data).and_then(|()| {
            iso9660::parse_iso(&data, lba).inspect_err(|_| {
                cut_off |= iso9660::is_cut_off(&data);
            })
        });
        match parsed {
            Ok(sessions) => {
                return Ok(Image {
                    lba,
                    data,
                    sessions,
                })
            }
            Err(e) => reason = format!("{e:#}"),
        }
    }
    Err(if cut_off {
        TrackRead::CutOff(reason)
    } else {
        TrackRead::Unreadable(reason)
    })
}

// ── Recognising a disc ────────────────────────────────────────────────────────

/// What a disc is recognised by: the image in its newest readable track, and
/// that no readable one follows it.
///
/// An image has the names and times of all sessions before it, so no two discs
/// have the same one unless one is a copy of the other. The number of sessions
/// is not looked at. The default is a disc without any track.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscId {
    newest: Option<ImageId>,
    /// Tracks after it. None of them could be read.
    later_tracks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImageId {
    lba: u32,
    sectors: usize,
    sha256: [u8; 32],
}

impl ImageId {
    fn new(lba: u32, data: &[u8]) -> Self {
        Self {
            lba,
            sectors: data.len() / iso9660::SECTOR,
            sha256: Sha256::digest(data).into(),
        }
    }
}

/// The disc that a session is meant for.
#[derive(Debug, Clone)]
pub enum Target {
    /// One without any session. A burn that was cut off does not count.
    Blank,
    /// The one that was scanned, or last written to.
    Disc(DiscId),
}

/// Why nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NoDisc,
    /// A blank disc is needed.
    NotBlank,
    OtherDisc,
    /// It is not known whether it is the right disc, or it cannot be written to.
    Unusable(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDisc => write!(f, "There is no disc in the drive."),
            Self::NotBlank => write!(f, "The disc in the drive is not blank."),
            Self::OtherDisc => write!(f, "The disc in the drive is not the right one."),
            Self::Unusable(e) => write!(f, "The disc in the drive cannot be used: {e}"),
        }
    }
}

/// The tracks after the one that has the sector `lba`.
fn tracks_after(tracks: &[Track], lba: u32) -> &[Track] {
    let with_it = tracks
        .iter()
        .rposition(|t| t.place.as_ref().is_ok_and(|p| p.start <= lba as i32));
    &tracks[with_it.map_or(0, |i| i + 1)..]
}

/// Open the drive if `target` is in it. Changes nothing on any disc.
fn open_target(dev: &Path, target: &Target) -> Result<(SgDev, DiscInfo, u16), Refusal> {
    let unusable = |e: anyhow::Error| Refusal::Unusable(format!("{e:#}"));
    let sg = SgDev::open(dev).map_err(unusable)?;
    let status = || sg.drive_status().map_err(unusable);
    if matches!(status()?, CDS_NO_DISC | CDS_TRAY_OPEN) {
        return Err(Refusal::NoDisc);
    }
    // The disc may have just been inserted, and after CLOSE SESSION the drive
    // may still be writing lead-out / updating the Disc Management Structure.
    // Physical USB drives (BUFFALO, etc.) can stay busy for tens of seconds.
    // libburn uses the same TUR polling pattern before every write sequence.
    wait_drive_ready(&sg, std::time::Duration::from_secs(120)).map_err(unusable)?;
    if status()? != CDS_DISC_OK {
        return Err(Refusal::NoDisc);
    }

    // No scan accepts a rewritable or finalized disc, so it is another one.
    let if_blank_needed = |why| match target {
        Target::Blank => why,
        Target::Disc(_) => Refusal::OtherDisc,
    };
    let profile = get_current_profile(&sg).unwrap_or(0);
    if profile_is_rewritable(profile) {
        let reason = format!("it is rewritable (profile {profile:#06x})");
        return Err(if_blank_needed(Refusal::Unusable(reason)));
    }
    let info = read_disc_info(&sg).map_err(unusable)?;
    if !info.status.is_appendable() {
        return Err(if_blank_needed(Refusal::NotBlank));
    }

    let tracks = recorded_tracks(&sg, &info, profile);
    match target {
        Target::Blank => {
            for t in tracks.iter().rev() {
                if !matches!(read_track(&sg, t), Err(TrackRead::CutOff(_))) {
                    return Err(Refusal::NotBlank);
                }
            }
        }
        Target::Disc(id) => recognise(&sg, &tracks, id)?,
    }
    Ok((sg, info, profile))
}

/// Check that a disc with these `tracks` is the one that `id` was taken from,
/// and that nobody has added a session since.
///
/// Reads the newest image, and tracks after it only if there were any.
fn recognise(sg: &SgDev, tracks: &[Track], id: &DiscId) -> Result<(), Refusal> {
    let later = match &id.newest {
        Some(image) => tracks_after(tracks, image.lba),
        None => tracks,
    };
    if later.len() != id.later_tracks {
        return Err(Refusal::OtherDisc);
    }
    if let Some(image) = &id.newest {
        let mut data = vec![0u8; image.sectors * iso9660::SECTOR];
        if let Err(e) = read_sectors(sg, image.lba, &mut data) {
            let end = image.lba as usize + image.sectors;
            let recorded = tracks[..tracks.len() - later.len()]
                .last()
                .and_then(|t| t.place.as_ref().ok())
                .is_some_and(|p| (i64::from(p.start) + p.sectors as i64) >= end as i64);
            return Err(if recorded {
                Refusal::Unusable(format!("its newest session cannot be read: {e:#}"))
            } else {
                Refusal::OtherDisc
            });
        }
        if ImageId::new(image.lba, &data) != *image {
            return Err(Refusal::OtherDisc);
        }
    }
    match later.iter().find(|t| read_track(sg, t).is_ok()) {
        Some(t) => Err(Refusal::Unusable(format!(
            "track {} could not be read before, but now it can. Start again from Setup",
            t.number
        ))),
        None => Ok(()),
    }
}

// ── Session superset invariant ─────────────────────────────────────────────────

/// Carry forward files from `prior` that are missing in `new`.
/// All files (including AUDIT.LOG and STATE.JSON) are carried forward when
/// absent from the new session, preserving the superset invariant.
///
/// This is the single definition of the superset rule.  `write_session` applies
/// it to the image it burns; callers that retain a burned session as a future
/// prior (see `DiscArchive::burn`) must apply the *same* transform to what they
/// retain, or the next burn would carry forward from an impoverished prior.
/// The operation is idempotent, so applying it twice against the same prior is
/// a harmless no-op.
pub(crate) fn backfill_session(prior: &SessionEntry, new: &mut SessionEntry) {
    const ALWAYS_FRESH: &[&str] = &[];
    for prev_file in &prior.files {
        let already = new
            .files
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(&prev_file.name));
        if !already {
            let is_fresh = ALWAYS_FRESH
                .iter()
                .any(|m| prev_file.name.eq_ignore_ascii_case(m));
            if is_fresh {
                tracing::debug!(
                    file = %prev_file.name,
                    "backfill_session: skipping always-fresh file not present in new session"
                );
            } else {
                tracing::warn!(
                    file = %prev_file.name,
                    prior_session = %prior.dir_name,
                    new_session = %new.dir_name,
                    "backfill_session: carrying forward missing file from prior session"
                );
                new.files.push(prev_file.clone());
            }
        }
    }
}

/// Carry forward every file on the disc into `new`, preferring the newest
/// version of each.
///
/// Since the superset invariant the last session has everything, and this does
/// what [`backfill_session`] does. v0.1.0 discs are not supersets: their last
/// session may lack even `ROOT.CRT`, and this makes the next one whole again.
pub(crate) fn backfill_from_all(prior: &[SessionEntry], new: &mut SessionEntry) {
    for session in prior.iter().rev() {
        backfill_session(session, new);
    }
}

// ── Session write ─────────────────────────────────────────────────────────────

/// Write a new TAO session to `dev`, but only if `target` is in it. Otherwise
/// the result is `Refused`, and no disc was changed.
/// `prior_sessions` are the sessions that the image repeats; `new_session` is
/// the one being added.  Missing files from the immediately preceding session are
/// automatically carried forward into `new_session` (the superset invariant).
/// Set `is_final` to close the disc after this session.
pub fn write_session(
    dev: &Path,
    target: Target,
    prior_sessions: &[SessionEntry],
    new_session: SessionEntry,
    is_final: bool,
    progress: Sender<BurnProgress>,
) {
    let dev = dev.to_path_buf();
    let prior = prior_sessions.to_vec();
    std::thread::spawn(move || {
        let result = write_session_inner(&dev, &target, &prior, new_session, is_final, &progress);
        match result {
            Ok(WriteOutcome::Verified) => {
                progress.send(BurnProgress::Done(Ok(()))).ok();
            }
            Ok(WriteOutcome::VerifyFailed {
                reason,
                expected_sessions,
            }) => {
                progress
                    .send(BurnProgress::VerifyFailed {
                        reason,
                        expected_sessions,
                    })
                    .ok();
            }
            Ok(WriteOutcome::Refused(why)) => {
                tracing::warn!("write_session: nothing written: {why}");
                progress.send(BurnProgress::Refused(why)).ok();
            }
            Err(e) => {
                progress.send(BurnProgress::Done(Err(e))).ok();
            }
        }
    });
}

/// Internal result from `write_session_inner` that distinguishes a real write
/// failure (the disc may be damaged) from a verification-only failure (data is
/// on disc but the DMA/TOC readback hasn't caught up).
enum WriteOutcome {
    Refused(Refusal),
    Verified,
    VerifyFailed {
        reason: String,
        expected_sessions: u16,
    },
}

/// Send a progress step, ignoring send failures (receiver may have dropped).
fn step(progress: &Sender<BurnProgress>, msg: impl Into<String>) {
    progress.send(BurnProgress::Step(msg.into())).ok();
}

fn write_session_inner(
    dev: &Path,
    target: &Target,
    prior_sessions: &[SessionEntry],
    mut new_session: SessionEntry,
    is_final: bool,
    progress: &Sender<BurnProgress>,
) -> Result<WriteOutcome> {
    // Only reads. The write then uses the same open device.
    step(progress, format!("Checking the disc in {}…", dev.display()));
    tracing::info!(
        "write_session_inner: checking the disc in {}",
        dev.display()
    );
    let (sg, mut info, profile) = match open_target(dev, target) {
        Ok(opened) => opened,
        Err(why) => return Ok(WriteOutcome::Refused(why)),
    };
    let is_bdr = matches!(profile, 0x0041 | 0x0042);
    tracing::info!(
        profile = format_args!("{profile:#06x}"),
        media = profile_name(profile),
        status = ?info.status,
        sessions = info.sessions,
        "write_session_inner: this is the right disc"
    );

    // Resolve NWA using the portable strategy from libburn:
    // query by last_track_l (primary), 0xFF invisible track (fallback),
    // then validate the result.
    step(progress, "Resolving next writable address…");
    let mut open = resolve_open_track(&sg, &info).context("NWA resolution")?;
    if open.unfinished {
        // An earlier burn died partway. Writing on would put two images in one
        // track, and readers would only ever find the dead one at its start.
        // Close it off so this session gets a track of its own.
        step(
            progress,
            "Closing unfinished track left by an interrupted burn…",
        );
        tracing::warn!(
            nwa = open.nwa,
            "write_session_inner: unfinished track found"
        );
        let closed = close_track_session(&sg, CloseTarget::Track)
            .and_then(|()| close_track_session(&sg, CloseTarget::Session))
            .and_then(|()| wait_drive_ready(&sg, std::time::Duration::from_secs(120)));
        if let Err(e) = closed {
            // Appending to the track still preserves the data: the next session
            // after this one carries it forward.
            tracing::warn!("cannot close the unfinished track, appending to it: {e:#}");
            step(progress, "Drive refused; appending to the unfinished track");
        }
        info = read_disc_info(&sg).context("READ DISC INFORMATION")?;
        open = resolve_open_track(&sg, &info).context("NWA resolution")?;
    }
    let nwa = open.nwa;
    step(
        progress,
        format!("Disc OK — {} session(s), NWA={nwa}", info.sessions),
    );
    tracing::info!(nwa, "write_session_inner: NWA resolved");

    // OPC calibration — optional; virtual drives (cdemu) return ILLEGAL_REQUEST for this
    // physical laser calibration command. Real M-Disc drives either support it or handle
    // power calibration internally. Silently ignore failures.
    step(progress, "Laser power calibration (OPC)…");
    tracing::debug!("write_session_inner: SEND OPC");
    let _ = send_opc(&sg);

    // MODE SELECT page 0x05 (CD/DVD Write Parameters) — only applicable to CD-R/RW and
    // DVD±R/RW media.  BD-R uses Sequential Recording Mode (SRM) natively and does not
    // define page 0x05; sending it can put some drives (including cdemu) into an
    // inconsistent state that causes subsequent WRITE(10) to fail.
    if !is_bdr {
        step(progress, "Setting write parameters (TAO mode)…");
        let multi = if is_final {
            MultiSession::FinalSession
        } else {
            MultiSession::Open
        };
        tracing::debug!("write_session_inner: SET WRITE PARAMETERS");
        let _ = set_write_parameters(
            &sg,
            &WriteParams {
                write_type: WriteType::Tao,
                multi_session: multi,
                bufe: true,
            },
        );
    } else {
        tracing::debug!("write_session_inner: skipping SET WRITE PARAMETERS (BD-R SRM)");
    }

    // Reserve track — optional; cdemu virtual drives may not require this.
    step(progress, "Reserving track…");
    tracing::debug!("write_session_inner: RESERVE TRACK");
    let _ = reserve_track(&sg);

    // Enforce the superset invariant: carry forward any files from the
    // immediately preceding session that are missing from the new one.
    backfill_from_all(prior_sessions, &mut new_session);

    // Build ISO image in memory (all sessions including new one)
    step(progress, "Building ISO 9660 image…");
    let mut all_sessions = prior_sessions.to_vec();
    all_sessions.push(new_session);
    let image = iso9660::build_iso(&all_sessions, nwa);
    let total_sectors = image.len().div_ceil(iso9660::SECTOR);
    let image_kib = image.len() / 1024;
    tracing::info!(
        image_bytes = image.len(),
        total_sectors,
        "write_session_inner: ISO built, starting write at LBA {nwa}"
    );

    // Dev only: persist each session ISO to the 9p share so the host can
    // inspect the multi-session disc structure without fighting cdemu's
    // in-memory-only storage.
    #[cfg(feature = "dev-softhsm-usb")]
    {
        let session_num = info.sessions + 1; // next session number
        let share = std::path::Path::new("/run/anodize/share");
        if share.is_dir() {
            let path = share.join(format!("session-{session_num:02}.iso"));
            if let Err(e) = std::fs::write(&path, &image) {
                tracing::warn!("dev: failed to save session ISO to {}: {e}", path.display());
            } else {
                tracing::info!("dev: saved session ISO to {}", path.display());
            }
        }
    }

    // Write in 32-sector (64 KiB) chunks
    const CHUNK_SECTORS: usize = 32;
    let chunk_bytes = CHUNK_SECTORS * iso9660::SECTOR;
    let mut written_sectors = 0u32;
    let mut written = Sha256::new();

    for (i, chunk) in image.chunks(chunk_bytes).enumerate() {
        // Pad last chunk to sector boundary if needed
        let padded: Vec<u8> = if chunk.len() % iso9660::SECTOR == 0 {
            chunk.to_vec()
        } else {
            let mut p = chunk.to_vec();
            p.resize(p.len().div_ceil(iso9660::SECTOR) * iso9660::SECTOR, 0);
            p
        };
        let lba = nwa + written_sectors;
        step(
            progress,
            format!("WRITE sector {written_sectors}/{total_sectors} ({image_kib} KiB, LBA {lba})…"),
        );
        tracing::debug!(
            chunk = i,
            lba,
            sectors = padded.len() / iso9660::SECTOR,
            "WRITE(10)"
        );
        write_sectors(&sg, lba, &padded).context("WRITE(10)")?;
        written.update(&padded);
        written_sectors += (padded.len() / iso9660::SECTOR) as u32;
    }
    step(
        progress,
        format!("Write complete — {written_sectors} sector(s)"),
    );
    tracing::info!(written_sectors, "write_session_inner: write complete");

    step(progress, "SYNCHRONIZE CACHE — flushing to media…");
    tracing::info!("write_session_inner: SYNCHRONIZE CACHE");
    match synchronize_cache(&sg) {
        Ok(()) => {}
        Err(first_err) => {
            let msg = format!("{first_err:#}");
            if msg.contains("transport error") || msg.contains("host=") {
                // USB bridge chips (ASMedia, Realtek, etc.) impose their own
                // command timeout (~30-60 s) independent of SG_IO.  On BD-R
                // back-to-back sessions the DMA update from the previous
                // CLOSE SESSION may still be running, causing the bridge to
                // reset.  The data is already on the disc surface — wait for
                // the drive to re-enumerate and retry.
                tracing::warn!(
                    "SYNCHRONIZE CACHE transport error (likely USB bridge timeout), \
                     waiting for drive recovery: {first_err:#}"
                );
                step(
                    progress,
                    "SYNCHRONIZE CACHE — USB transport error, waiting for drive recovery…",
                );
                pace::sleep(std::time::Duration::from_secs(5));
                step(
                    progress,
                    "SYNCHRONIZE CACHE — polling drive readiness (this may take a minute)…",
                );
                wait_drive_ready(&sg, std::time::Duration::from_secs(120))
                    .context("drive not ready after SYNCHRONIZE CACHE transport error")?;
                step(progress, "SYNCHRONIZE CACHE — drive recovered, retrying…");
                synchronize_cache(&sg).context("SYNCHRONIZE CACHE (retry after USB recovery)")?;
            } else {
                return Err(first_err).context("SYNCHRONIZE CACHE");
            }
        }
    }
    tracing::info!("write_session_inner: SYNCHRONIZE CACHE done");

    // Always close track + session so the drive commits a proper session
    // boundary.
    //
    // BD-R SRM note: real BD-R drives commit data on SYNCHRONIZE CACHE
    // and closing the session is optional.  However cdemu needs the
    // explicit CLOSE SESSION to commit the in-memory session into its
    // disc model so subsequent reads and new sessions work.  Our patched
    // cdemu no longer auto-finalizes BD-R on CLOSE SESSION (it only
    // does so for CD media via mode page 0x05), so this is safe.
    step(progress, "CLOSE TRACK…");
    tracing::info!("write_session_inner: CLOSE TRACK");
    close_track_session(&sg, CloseTarget::Track).context("CLOSE TRACK")?;
    tracing::info!("write_session_inner: CLOSE TRACK done");

    // When is_final=true, close the disc (finalize) so no further sessions
    // can be written.  For BD-R this is the only way to finalize — page 0x05
    // MultiSession is CD/DVD only.  For CD-R/DVD-R, this acts as belt-and-
    // suspenders alongside the FinalSession write parameter set earlier.
    let close = if is_final {
        CloseTarget::Disc
    } else {
        CloseTarget::Session
    };
    let label = if is_final {
        "CLOSE DISC — finalizing…"
    } else {
        "CLOSE SESSION — committing session boundary…"
    };
    step(progress, label);
    tracing::info!(is_final, ?close, "write_session_inner: closing");
    close_track_session(&sg, close).context("CLOSE SESSION/DISC")?;
    tracing::info!("write_session_inner: close done");
    progress
        .send(BurnProgress::Written(DiscId {
            newest: Some(ImageId {
                lba: nwa,
                sectors: written_sectors as usize,
                sha256: written.finalize().into(),
            }),
            later_tracks: 0,
        }))
        .ok();

    // ── Post-burn verification ────────────────────────────────────────────
    //
    // After CLOSE SESSION the drive updates its DMA / TOC in the background.
    // USB bridge chips may reset the bus, and the kernel may briefly lose the
    // device.  To handle all of this robustly we close the fd, let the drive
    // settle, then reopen and check.  If the first round of attempts fails,
    // `VerifyFailed` is sent instead of `Done(Err(…))` so the caller can
    // offer the operator a retry — the data IS on disc, only the readback
    // hasn't confirmed yet.

    let expected_sessions = info.sessions + 1;

    step(
        progress,
        "Post-burn verification — closing device, letting drive settle…",
    );
    tracing::info!("write_session_inner: dropping SgDev for post-burn settle");
    drop(sg);

    match verify_burn(dev, expected_sessions, progress) {
        Ok(()) => {
            step(progress, "Session committed successfully.");
            tracing::info!("write_session_inner: session write complete");
            Ok(WriteOutcome::Verified)
        }
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::warn!("write_session_inner: initial verification failed: {msg}");
            Ok(WriteOutcome::VerifyFailed {
                reason: msg,
                expected_sessions,
            })
        }
    }
}

// ── Post-burn verification ────────────────────────────────────────────────────

/// Settle delays (seconds) for each verification attempt within one round.
/// Each attempt closes the device, sleeps, reopens, polls TUR, then reads
/// disc info. The escalating delays give USB bridges and BD-R firmware
/// progressively more time to update the DMA.
const VERIFY_SETTLE_SECS: &[u64] = &[5, 10, 20, 30];

/// Verify that the drive's session count has reached `expected_sessions`.
///
/// The device at `dev` must NOT be open — this function opens, checks, and
/// closes it on each attempt, giving the drive and USB bridge a clean slate.
/// Reports progress via `progress` if provided.
fn verify_burn(dev: &Path, expected_sessions: u16, progress: &Sender<BurnProgress>) -> Result<()> {
    verify_burn_core(dev, expected_sessions, Some(progress))
}

/// Same as [`verify_burn`] but callable without a progress channel — used
/// by the adapter retry loop which reports status through the Bridge instead.
#[allow(dead_code)] // used by ceremony adapters but not by seed-disc binary
pub fn verify_burn_standalone(dev: &Path, expected_sessions: u16) -> Result<()> {
    verify_burn_core(dev, expected_sessions, None)
}

/// Same as [`verify_burn_standalone`] in a background thread. Ends with
/// `Done(Ok(()))` or `VerifyFailed`.
#[allow(dead_code)] // used by Disc Sync but not by seed-disc binary
pub fn verify_burn_again(dev: &Path, expected_sessions: u16, progress: Sender<BurnProgress>) {
    let dev = dev.to_owned();
    std::thread::spawn(move || {
        let result = match verify_burn(&dev, expected_sessions, &progress) {
            Ok(()) => BurnProgress::Done(Ok(())),
            Err(e) => BurnProgress::VerifyFailed {
                reason: format!("{e:#}"),
                expected_sessions,
            },
        };
        progress.send(result).ok();
    });
}

fn verify_burn_core(
    dev: &Path,
    expected_sessions: u16,
    progress: Option<&Sender<BurnProgress>>,
) -> Result<()> {
    let step = |msg: &str| {
        if let Some(tx) = progress {
            let _ = tx.send(BurnProgress::Step(msg.to_string()));
        }
        tracing::info!("verify_burn: {msg}");
    };

    for (attempt, &settle_secs) in VERIFY_SETTLE_SECS.iter().enumerate() {
        step(&format!(
            "Post-burn verification — settling {settle_secs} s before reopen (attempt {})…",
            attempt + 1
        ));
        pace::sleep(std::time::Duration::from_secs(settle_secs));

        step(&format!(
            "Reopening {} and polling drive readiness…",
            dev.display()
        ));
        let sg = match SgDev::open(dev) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    attempt,
                    "verify_burn: cannot reopen device (USB re-enumeration?): {e:#}"
                );
                continue;
            }
        };

        if let Err(e) = wait_drive_ready(&sg, std::time::Duration::from_secs(120)) {
            tracing::warn!(attempt, "verify_burn: drive not ready: {e:#}");
            drop(sg);
            continue;
        }

        match read_disc_info(&sg) {
            Ok(post_info) => {
                tracing::info!(
                    attempt,
                    after = post_info.sessions,
                    expected = expected_sessions,
                    "verify_burn: session count"
                );
                if post_info.sessions >= expected_sessions {
                    step("Post-burn verification succeeded.");
                    return Ok(());
                }
            }
            Err(e) => {
                tracing::warn!(attempt, "verify_burn: READ DISC INFORMATION failed: {e:#}");
            }
        }
        drop(sg);
    }

    let total: u64 = VERIFY_SETTLE_SECS.iter().sum();
    anyhow::bail!(
        "drive reports fewer sessions than expected (expected {expected_sessions}) \
         after {total}s of retries across {} attempts",
        VERIFY_SETTLE_SECS.len()
    )
}

// ── Utility: session directory name from SystemTime ───────────────────────────

/// Format a SystemTime as "YYYYMMDDTHHMMSS_NNNNNNNNNZ" (26 chars, UTC).
/// Nanoseconds prevent directory collision when two sessions start in the same second.
pub fn session_dir_name(ts: SystemTime) -> String {
    let odt = time::OffsetDateTime::from(ts);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}_{:09}Z",
        odt.year(),
        odt.month() as u8,
        odt.day(),
        odt.hour(),
        odt.minute(),
        odt.second(),
        odt.nanosecond(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_shuttle_mount_rejects_nonexistent_path() {
        let result = verify_shuttle_mount(
            Path::new("/tmp/anodize-no-such-dir-42"),
            Path::new("/proc/mounts"),
        );
        assert!(result.is_err());
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("does not exist"),
            "expected 'does not exist', got: {msg}"
        );
    }

    #[test]
    fn verify_shuttle_mount_rejects_plain_directory() {
        let dir = std::env::temp_dir().join("anodize-test-verify-mount");
        let _ = std::fs::create_dir_all(&dir);
        let result = verify_shuttle_mount(&dir, Path::new("/proc/mounts"));
        let _ = std::fs::remove_dir_all(&dir);
        // On macOS: /proc/mounts doesn't exist → Err("cannot read /proc/mounts")
        // On Linux: dir exists but is not a mount → Err("not an active mount")
        assert!(
            result.is_err(),
            "plain directory should not pass mount check"
        );
    }

    #[test]
    fn write_and_sync_roundtrips() {
        let dir = std::env::temp_dir().join("anodize-test-write-sync");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.bin");
        let data = b"hello shuttle";

        let result = write_and_sync(&path, data);
        assert!(result.is_ok(), "write_and_sync failed: {result:?}");

        let read_back = std::fs::read(&path).unwrap();
        assert_eq!(read_back, data);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_and_sync_fails_on_bad_path() {
        let result = write_and_sync(Path::new("/no/such/dir/file.bin"), b"data");
        assert!(result.is_err());
    }

    // ── backfill_session tests ────────────────────────────────────────

    fn make_session(name: &str, files: Vec<(&str, &[u8])>) -> iso9660::SessionEntry {
        iso9660::SessionEntry {
            dir_name: name.into(),
            timestamp: std::time::SystemTime::now(),
            files: files
                .into_iter()
                .map(|(n, d)| iso9660::IsoFile {
                    name: n.into(),
                    data: d.to_vec(),
                })
                .collect(),
        }
    }

    #[test]
    fn backfill_adds_missing_files() {
        let prior = make_session("s1", vec![("ROOT.CRT", b"cert"), ("AUDIT.LOG", b"log1")]);
        let mut new = make_session("s2", vec![("AUDIT.LOG", b"log2")]);

        backfill_session(&prior, &mut new);

        assert_eq!(new.files.len(), 2);
        assert!(
            new.files
                .iter()
                .any(|f| f.name == "ROOT.CRT" && f.data == b"cert"),
            "ROOT.CRT should be carried forward from prior session"
        );
        // AUDIT.LOG should keep the new version
        let audit = new.files.iter().find(|f| f.name == "AUDIT.LOG").unwrap();
        assert_eq!(audit.data, b"log2");
    }

    #[test]
    fn backfill_noop_when_superset() {
        let prior = make_session("s1", vec![("ROOT.CRT", b"cert")]);
        let mut new = make_session("s2", vec![("ROOT.CRT", b"cert"), ("INTER.CRT", b"inter")]);

        backfill_session(&prior, &mut new);

        assert_eq!(new.files.len(), 2, "no files should be added");
    }

    #[test]
    fn backfill_carries_audit_log_and_state_json() {
        let prior = make_session(
            "s1",
            vec![
                ("ROOT.CRT", b"cert"),
                ("AUDIT.LOG", b"log1"),
                ("STATE.JSON", b"state1"),
            ],
        );
        let mut new = make_session("s2", vec![("ROOT.CRT", b"cert")]);

        backfill_session(&prior, &mut new);

        // ROOT.CRT already present.  Both AUDIT.LOG and STATE.JSON should
        // be carried forward by the superset invariant.
        assert_eq!(new.files.len(), 3);
        assert!(new.files.iter().any(|f| f.name == "ROOT.CRT"));
        assert!(
            new.files
                .iter()
                .any(|f| f.name == "AUDIT.LOG" && f.data == b"log1"),
            "AUDIT.LOG should be carried forward from prior session"
        );
        assert!(
            new.files
                .iter()
                .any(|f| f.name == "STATE.JSON" && f.data == b"state1"),
            "STATE.JSON should be carried forward from prior session"
        );
    }

    #[test]
    fn backfill_multi_session_cascade() {
        let s1 = make_session("s1", vec![("A.TXT", b"a")]);
        let mut s2 = make_session("s2", vec![("B.TXT", b"b")]);
        backfill_session(&s1, &mut s2);

        let mut s3 = make_session("s3", vec![("C.TXT", b"c")]);
        backfill_session(&s2, &mut s3);

        assert_eq!(s3.files.len(), 3);
        let names: Vec<&str> = s3.files.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"A.TXT"));
        assert!(names.contains(&"B.TXT"));
        assert!(names.contains(&"C.TXT"));
    }

    #[test]
    fn backfill_single_session_noop() {
        // When there's no prior session, backfill is never called.
        // Verify that write_session_inner's guard works by just checking
        // that backfill on an empty prior doesn't panic.
        let prior = make_session("s0", vec![]);
        let mut new = make_session("s1", vec![("ROOT.CRT", b"cert")]);

        backfill_session(&prior, &mut new);

        assert_eq!(new.files.len(), 1);
    }
}
