//! An emulated MMC write-once drive, for tests only.
//!
//! It sits *below* [`SgDev`](super::sgdev::SgDev), answering the same CDBs a
//! real drive does, so `mmc.rs`, `iso9660.rs` and the burn/verify/scan logic all
//! run unmodified. The module is `#[cfg(test)]`, so it cannot be compiled into a
//! ceremony binary.
//!
//! The drive is strict where the physics are strict. A recorded sector can
//! never be written again: `WRITE(10)` is accepted only at the next writable
//! address. Unrecorded sectors cannot be read. A finalized disc refuses all
//! writes. Unknown commands are rejected, not ignored.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use anyhow::{bail, Context, Result};

use super::iso9660::SECTOR;
use super::sgdev::{CDS_DISC_OK, CDS_NO_DISC};

pub const PROFILE_CD_R: u16 = 0x0009;
pub const PROFILE_DVD_R: u16 = 0x0011;
pub const PROFILE_BD_R: u16 = 0x0041;
pub const PROFILE_BD_RE: u16 = 0x0043;

/// One recorded (or still open) track.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Track {
    pub start: u32,
    pub data: Vec<u8>,
}

impl Track {
    pub fn sectors(&self) -> u32 {
        (self.data.len() / SECTOR) as u32
    }
}

/// A piece of optical media. Outlives the drive: eject it, keep it, reinsert it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disc {
    pub profile: u16,
    /// Closed tracks, one per session.
    pub tracks: Vec<Track>,
    /// Track being recorded, if any.
    open: Option<Track>,
    /// The open track was closed but its session was not.
    track_closed: bool,
    pub finalized: bool,
}

impl Disc {
    pub fn blank(profile: u16) -> Self {
        Self {
            profile,
            tracks: Vec::new(),
            open: None,
            track_closed: false,
            finalized: false,
        }
    }

    /// Next writable address.
    fn nwa(&self) -> u32 {
        if let Some(t) = &self.open {
            return t.start + t.sectors();
        }
        let Some(last) = self.tracks.last() else {
            return 0;
        };
        let end = last.start + last.sectors();
        match self.profile {
            // Lead-out plus lead-in: 11400 sectors after the first session of a
            // CD, 6900 after later ones.
            PROFILE_CD_R => {
                end + if self.tracks.len() == 1 {
                    11_400
                } else {
                    6_900
                }
            }
            // DVD-R border zone.
            PROFILE_DVD_R => end + 28_672,
            // BD-R: next 32-sector cluster.
            _ => end.div_ceil(32) * 32,
        }
    }

    fn read(&self, lba: u32, out: &mut [u8]) -> bool {
        let n = (out.len() / SECTOR) as u32;
        let all = self.tracks.iter().chain(self.open.as_ref());
        for t in all {
            if lba >= t.start && lba + n <= t.start + t.sectors() {
                let off = (lba - t.start) as usize * SECTOR;
                out.copy_from_slice(&t.data[off..off + out.len()]);
                return true;
            }
        }
        false
    }

    // ── Fixture format ───────────────────────────────────────────────────────

    /// Save as `disc.json` (media type and track table) plus `sectors.dat`
    /// (every sector that is not all zeros, as big-endian LBA then 2048 bytes).
    pub fn save(&self, dir: &Path) -> Result<()> {
        assert!(self.open.is_none(), "cannot save a half-written disc");
        std::fs::create_dir_all(dir)?;
        let mut sectors = Vec::new();
        for t in &self.tracks {
            for (i, s) in t.data.chunks(SECTOR).enumerate() {
                if s.iter().any(|&b| b != 0) {
                    sectors.extend_from_slice(&(t.start + i as u32).to_be_bytes());
                    sectors.extend_from_slice(s);
                }
            }
        }
        let meta = serde_json::json!({
            "profile": self.profile,
            "finalized": self.finalized,
            "tracks": self.tracks.iter()
                .map(|t| serde_json::json!({"start": t.start, "sectors": t.sectors()}))
                .collect::<Vec<_>>(),
        });
        std::fs::write(dir.join("disc.json"), serde_json::to_vec_pretty(&meta)?)?;
        std::fs::write(dir.join("sectors.dat"), sectors)?;
        Ok(())
    }

    /// Load a disc written by [`Disc::save`].
    pub fn load(dir: &Path) -> Result<Self> {
        let meta: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("disc.json"))
                .with_context(|| format!("read disc fixture {}", dir.display()))?,
        )?;
        let num = |v: &serde_json::Value| v.as_u64().context("disc.json: expected a number");
        let mut disc = Disc::blank(num(&meta["profile"])? as u16);
        disc.finalized = meta["finalized"].as_bool().unwrap_or(false);
        for t in meta["tracks"].as_array().context("disc.json: tracks")? {
            disc.tracks.push(Track {
                start: num(&t["start"])? as u32,
                data: vec![0; num(&t["sectors"])? as usize * SECTOR],
            });
        }
        for rec in std::fs::read(dir.join("sectors.dat"))?.chunks(4 + SECTOR) {
            let lba = u32::from_be_bytes(rec[..4].try_into()?);
            let t = disc
                .tracks
                .iter_mut()
                .find(|t| lba >= t.start && lba < t.start + t.sectors())
                .with_context(|| format!("sector {lba} is outside every track"))?;
            let off = (lba - t.start) as usize * SECTOR;
            t.data[off..off + SECTOR].copy_from_slice(&rec[4..]);
        }
        Ok(disc)
    }
}

/// Misbehaviour to inject. All counters tick down to zero.
#[derive(Default, Debug)]
pub struct Faults {
    /// Accept this many more WRITE(10) commands, then fail every one.
    pub fail_writes_after: Option<u32>,
    /// Fail every write to this track and any after it, counting from 0.
    pub fail_from_track: Option<usize>,
    /// Number of upcoming READ DISC INFORMATION replies after a session close
    /// that still report the old session count.
    pub stale_disc_info: u32,
    /// Number of TEST UNIT READY polls answered "becoming ready".
    pub busy_polls: u32,
    /// Closed tracks that give a read error, counting from 0, as if scratched.
    pub scratched: Vec<usize>,
    /// READ TRACK INFORMATION fails for this track, counting from 0.
    pub unlocatable: Option<usize>,
    /// Refuse this many CLOSE TRACK SESSION commands.
    pub refused_closes: u32,
    /// Report the last *closed* track as the last track, as cdemu does.
    pub last_track_excludes_open: bool,
}

struct State {
    disc: Option<Disc>,
    faults: Faults,
    /// Sessions reported while `faults.stale_disc_info` is in effect.
    stale_sessions: Option<usize>,
}

/// A drive in the registry. Clones refer to the same drive.
#[derive(Clone)]
pub struct Drive {
    state: Arc<Mutex<State>>,
}

fn registry() -> MutexGuard<'static, HashMap<PathBuf, Drive>> {
    static DRIVES: OnceLock<Mutex<HashMap<PathBuf, Drive>>> = OnceLock::new();
    DRIVES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The emulated drive registered at `path`, if there is one.
pub fn lookup(path: &Path) -> Option<Drive> {
    registry().get(path).cloned()
}

/// SCSI sense triple: key, additional code, qualifier.
type Sense = (u8, u8, u8);
const NOT_READY_BECOMING: Sense = (0x02, 0x04, 0x01);
const NO_MEDIUM: Sense = (0x02, 0x3A, 0x00);
const READ_ERROR: Sense = (0x03, 0x11, 0x00);
const WRITE_ERROR: Sense = (0x03, 0x0C, 0x00);
const BAD_OPCODE: Sense = (0x05, 0x20, 0x00);
const LBA_OUT_OF_RANGE: Sense = (0x05, 0x21, 0x00);
const BAD_WRITE_ADDRESS: Sense = (0x05, 0x21, 0x02);
const BAD_FIELD: Sense = (0x05, 0x24, 0x00);
const WRITE_PROTECTED: Sense = (0x07, 0x27, 0x00);
const BLANK_CHECK: Sense = (0x08, 0x00, 0x00);

/// Data phase of one command.
pub enum Xfer<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

impl Drive {
    /// Register an empty drive at `path`.
    pub fn install(path: &Path) -> Self {
        let d = Drive {
            state: Arc::new(Mutex::new(State {
                disc: None,
                faults: Faults::default(),
                stale_sessions: None,
            })),
        };
        registry().insert(path.to_path_buf(), d.clone());
        d
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert(&self, disc: Disc) {
        let mut st = self.state();
        st.stale_sessions = None;
        let old = st.disc.replace(disc);
        assert!(old.is_none(), "drive already holds a disc");
    }

    pub fn eject(&self) -> Disc {
        self.state().disc.take().expect("no disc to eject")
    }

    /// Copy of the loaded disc, as another drive would read it.
    pub fn disc(&self) -> Disc {
        self.state().disc.clone().expect("no disc loaded")
    }

    pub fn set_faults(&self, f: Faults) {
        self.state().faults = f;
    }

    pub fn status(&self) -> i32 {
        if self.state().disc.is_some() {
            CDS_DISC_OK
        } else {
            CDS_NO_DISC
        }
    }

    /// Execute one CDB. Errors are worded like `SgDev`'s.
    pub fn command(&self, cdb: &[u8], xfer: Xfer) -> Result<usize> {
        self.state().command(cdb, xfer).or_else(|(key, asc, ascq)| {
            bail!(
                "SCSI CHECK CONDITION: sense_key={key:#04x} ASC={asc:#04x} ASCQ={ascq:#04x} \
                 (cdb[0]={:#04x})",
                cdb[0]
            )
        })
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

/// Copy as much of `reply` as the host asked for.
fn reply(buf: &mut [u8], reply: &[u8]) -> usize {
    let n = buf.len().min(reply.len());
    buf[..n].copy_from_slice(&reply[..n]);
    n
}

impl State {
    fn command(&mut self, cdb: &[u8], xfer: Xfer) -> Result<usize, Sense> {
        if cdb[0] == 0x00 && self.faults.busy_polls > 0 {
            self.faults.busy_polls -= 1;
            return Err(NOT_READY_BECOMING);
        }
        let faults = &mut self.faults;
        let disc = self.disc.as_mut().ok_or(NO_MEDIUM)?;
        match (cdb[0], xfer) {
            (0x00, Xfer::None) => Ok(0),
            (0x46, Xfer::In(buf)) => {
                let p = disc.profile.to_be_bytes();
                Ok(reply(buf, &[0, 0, 0, 4, 0, 0, p[0], p[1]]))
            }
            (0x51, Xfer::In(buf)) => {
                let sessions = match self.stale_sessions {
                    Some(n) if faults.stale_disc_info > 0 => {
                        faults.stale_disc_info -= 1;
                        n
                    }
                    _ => {
                        self.stale_sessions = None;
                        disc.tracks.len()
                    }
                };
                Ok(reply(
                    buf,
                    &disc_info(disc, sessions, faults.last_track_excludes_open),
                ))
            }
            (0x52, Xfer::In(buf)) => {
                if cdb[1] & 0x03 != 1 {
                    return Err(BAD_FIELD);
                }
                if faults.unlocatable == Some(cdb[5] as usize - 1) {
                    return Err(READ_ERROR);
                }
                Ok(reply(buf, &track_info(disc, be32(&cdb[2..6]))?))
            }
            (0x28, Xfer::In(buf)) => {
                let n = u16::from_be_bytes([cdb[7], cdb[8]]) as usize;
                assert_eq!(buf.len(), n * SECTOR, "READ(10) length mismatch");
                let scratched = |i: &usize| {
                    disc.tracks.get(*i).is_some_and(|t| {
                        (t.start..t.start + t.sectors()).contains(&be32(&cdb[2..6]))
                    })
                };
                if faults.scratched.iter().any(scratched) {
                    return Err(READ_ERROR);
                }
                if disc.read(be32(&cdb[2..6]), buf) {
                    Ok(buf.len())
                } else if be32(&cdb[2..6]) < disc.nwa() {
                    Err(LBA_OUT_OF_RANGE)
                } else {
                    Err(BLANK_CHECK)
                }
            }
            (0x2A, Xfer::Out(data)) => {
                let n = u16::from_be_bytes([cdb[7], cdb[8]]) as usize;
                assert_eq!(data.len(), n * SECTOR, "WRITE(10) length mismatch");
                if disc.finalized || disc.track_closed {
                    return Err(WRITE_PROTECTED);
                }
                if be32(&cdb[2..6]) != disc.nwa() {
                    return Err(BAD_WRITE_ADDRESS);
                }
                if faults
                    .fail_from_track
                    .is_some_and(|t| disc.tracks.len() >= t)
                {
                    return Err(WRITE_ERROR);
                }
                match &mut faults.fail_writes_after {
                    Some(0) => return Err(WRITE_ERROR),
                    Some(n) => *n -= 1,
                    None => {}
                }
                let start = disc.nwa();
                disc.open
                    .get_or_insert_with(|| Track {
                        start,
                        data: Vec::new(),
                    })
                    .data
                    .extend_from_slice(data);
                Ok(data.len())
            }
            (0x35 | 0x54, Xfer::None) => Ok(0),
            // MODE SELECT: the write-parameters page exists on CD and DVD only.
            (0x55, Xfer::Out(data)) => match disc.profile {
                PROFILE_CD_R | PROFILE_DVD_R => Ok(data.len()),
                _ => Err(BAD_FIELD),
            },
            // RESERVE TRACK with a zero size is not a valid request. The app
            // sends it anyway and must tolerate the refusal.
            (0x53, Xfer::None) => Err(BAD_FIELD),
            (0x5B, Xfer::None) => {
                if disc.finalized {
                    return Err(WRITE_PROTECTED);
                }
                if faults.refused_closes > 0 {
                    faults.refused_closes -= 1;
                    return Err(BAD_FIELD);
                }
                match cdb[2] & 0x07 {
                    1 if disc.open.is_some() => disc.track_closed = true,
                    func @ (2 | 3) if disc.track_closed => {
                        self.stale_sessions = Some(disc.tracks.len());
                        disc.tracks.extend(disc.open.take());
                        disc.track_closed = false;
                        disc.finalized = func == 3;
                    }
                    _ => return Err(BAD_FIELD),
                }
                Ok(0)
            }
            _ => Err(BAD_OPCODE),
        }
    }
}

/// READ DISC INFORMATION reply (MMC-6 §6.22).
fn disc_info(disc: &Disc, closed: usize, last_track_excludes_open: bool) -> [u8; 34] {
    let mut b = [0u8; 34];
    b[1] = 32;
    b[2] = match (disc.finalized, closed) {
        (true, _) => 2,
        (false, 0) if disc.open.is_none() => 0,
        (false, _) => 1,
    };
    // An appendable disc counts the empty session still to be written.
    let open = usize::from(!disc.finalized);
    let sessions = (closed + open) as u16;
    let last_track = if last_track_excludes_open {
        closed.max(1) as u16
    } else {
        sessions
    };
    b[3] = 1;
    [b[9], b[4]] = sessions.to_be_bytes();
    [b[10], b[5]] = last_track.to_be_bytes();
    [b[11], b[6]] = last_track.to_be_bytes();
    b
}

/// READ TRACK INFORMATION reply (MMC-6 §6.26).
fn track_info(disc: &Disc, track: u32) -> Result<[u8; 36], Sense> {
    let mut b = [0u8; 36];
    b[1] = 34;
    b[2] = track as u8;
    b[3] = track as u8;
    let i = (track as usize).checked_sub(1).ok_or(BAD_FIELD)?;
    if let Some(t) = disc.tracks.get(i) {
        b[8..12].copy_from_slice(&t.start.to_be_bytes());
        b[24..28].copy_from_slice(&t.sectors().to_be_bytes());
        return Ok(b);
    }
    if i > disc.tracks.len() || disc.finalized {
        return Err(BAD_FIELD);
    }
    // The open track.
    let start = disc.open.as_ref().map_or(disc.nwa(), |t| t.start);
    let recorded = disc.open.as_ref().map_or(0, Track::sectors);
    if disc.open.is_none() {
        b[6] |= 0x40; // blank
    }
    b[7] |= 0x01; // NWA valid
    let free = 12_000_000u32.saturating_sub(disc.nwa());
    b[8..12].copy_from_slice(&start.to_be_bytes());
    b[12..16].copy_from_slice(&disc.nwa().to_be_bytes());
    b[16..20].copy_from_slice(&free.to_be_bytes());
    // As on real drives, an open track is as large as it could still become.
    b[24..28].copy_from_slice(&(recorded + free).to_be_bytes());
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::sgdev::SgDev;
    use crate::media::{
        mmc, scan_disc, write_session, BadTrackKind, BurnProgress, DiscId, IsoFile, SessionEntry,
        Target,
    };
    use std::sync::mpsc;
    use std::time::SystemTime;

    fn drive(name: &str, profile: u16) -> (PathBuf, Drive) {
        let path = PathBuf::from(format!("/emulated/{name}"));
        let d = Drive::install(&path);
        d.insert(Disc::blank(profile));
        (path, d)
    }

    fn session(n: u32, files: &[(&str, &[u8])]) -> SessionEntry {
        SessionEntry {
            dir_name: format!("20260101T0000{n:02}_000000000Z-record"),
            timestamp: SystemTime::now(),
            files: files
                .iter()
                .map(|(name, data)| IsoFile {
                    name: name.to_string(),
                    data: data.to_vec(),
                })
                .collect(),
        }
    }

    /// Burn on the disc in the drive, whatever it is. Returns the terminal
    /// message: `Ok`, a write error, or `verify: …`.
    fn burn(
        path: &Path,
        prior: &[SessionEntry],
        s: SessionEntry,
        last: bool,
    ) -> Result<(), String> {
        let target = scan_disc(path).map_or(Target::Blank, |s| Target::Disc(s.id));
        burn_on(target, path, prior, s, last).map(drop)
    }

    /// Burn on `target`, and return what it is recognised by afterwards. The
    /// error may also be `refused: …`.
    fn burn_on(
        target: Target,
        path: &Path,
        prior: &[SessionEntry],
        s: SessionEntry,
        last: bool,
    ) -> Result<DiscId, String> {
        let (tx, rx) = mpsc::channel();
        write_session(path, target, prior, s, last, tx);
        let mut written = None;
        for m in rx {
            match m {
                BurnProgress::Step(_) => {}
                BurnProgress::Written(id) => written = Some(id),
                BurnProgress::Refused(why) => return Err(format!("refused: {why}")),
                BurnProgress::Done(r) => {
                    return r
                        .map(|()| written.expect("no id"))
                        .map_err(|e| format!("{e:#}"))
                }
                BurnProgress::VerifyFailed { reason, .. } => {
                    return Err(format!("verify: {reason}"))
                }
            }
        }
        Err("no terminal message".into())
    }

    #[test]
    fn three_sessions_read_back_on_every_write_once_medium() {
        for (name, profile) in [
            ("bdr", PROFILE_BD_R),
            ("dvdr", PROFILE_DVD_R),
            ("cdr", PROFILE_CD_R),
        ] {
            let (path, _d) = drive(name, profile);
            for n in 0..3u32 {
                let prior = scan_disc(&path).unwrap().sessions;
                assert_eq!(prior.len(), n as usize, "{name}");
                let file = format!("F{n}.BIN");
                burn(
                    &path,
                    &prior,
                    session(n, &[(&file, &[n as u8; 3000])]),
                    false,
                )
                .unwrap();
            }
            let scan = scan_disc(&path).unwrap();
            assert_eq!(scan.sessions.len(), 3, "{name}");
            let names: Vec<_> = scan.sessions[2].files.iter().map(|f| &f.name[..]).collect();
            assert_eq!(names, ["F2.BIN", "F1.BIN", "F0.BIN"], "{name}: superset");
        }
    }

    #[test]
    fn a_recorded_sector_cannot_be_overwritten() {
        let (path, _d) = drive("overwrite", PROFILE_BD_R);
        burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap();
        let sg = SgDev::open(&path).unwrap();
        let err = mmc::write_sectors(&sg, 0, &[0u8; SECTOR]).unwrap_err();
        assert!(format!("{err:#}").contains("ASC=0x21"), "{err:#}");
    }

    #[test]
    fn finalized_disc_is_refused() {
        let (path, _d) = drive("final", PROFILE_BD_R);
        burn(&path, &[], session(0, &[("A", b"a")]), true).unwrap();
        assert!(scan_disc(&path).err().unwrap().contains("finalized"));
        let err = burn(&path, &[], session(1, &[("B", b"b")]), false).unwrap_err();
        assert!(err.contains("not blank"), "{err}");
    }

    #[test]
    fn rewritable_disc_is_refused() {
        let (path, d) = drive("rw", PROFILE_BD_RE);
        assert!(scan_disc(&path).err().unwrap().contains("rewritable"));
        let err = burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap_err();
        assert!(err.contains("rewritable"), "{err}");
        assert!(d.disc().tracks.is_empty(), "nothing may be written");
    }

    #[test]
    fn empty_drive_is_reported() {
        let (path, d) = drive("empty", PROFILE_BD_R);
        assert!(scan_disc(&path).is_ok());
        d.eject();
        assert!(scan_disc(&path).is_err());
    }

    #[test]
    fn write_error_is_reported_and_leaves_no_session() {
        let (path, d) = drive("werr", PROFILE_BD_R);
        d.set_faults(Faults {
            fail_writes_after: Some(2),
            ..Default::default()
        });
        let err = burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap_err();
        assert!(err.contains("WRITE(10)"), "{err}");
        assert!(d.disc().tracks.is_empty());
    }

    #[test]
    fn busy_drive_is_waited_for() {
        let (path, d) = drive("busy", PROFILE_BD_R);
        d.set_faults(Faults {
            busy_polls: 3,
            ..Default::default()
        });
        burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap();
    }

    #[test]
    fn slow_session_count_is_retried_then_reported_separately_from_write_failure() {
        let (path, d) = drive("stale", PROFILE_BD_R);
        d.set_faults(Faults {
            stale_disc_info: 2,
            ..Default::default()
        });
        burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap();

        let prior = scan_disc(&path).unwrap().sessions;
        d.set_faults(Faults {
            stale_disc_info: 100,
            ..Default::default()
        });
        let err = burn(&path, &prior, session(1, &[("B", b"b")]), false).unwrap_err();
        assert!(err.starts_with("verify: "), "{err}");
        assert_eq!(d.disc().tracks.len(), 2, "the data is on the disc");
    }

    #[test]
    fn nwa_is_found_when_last_track_excludes_the_open_one() {
        let (path, d) = drive("cdemu-quirk", PROFILE_BD_R);
        d.set_faults(Faults {
            last_track_excludes_open: true,
            ..Default::default()
        });
        burn(&path, &[], session(0, &[("A", b"a")]), false).unwrap();
        let prior = scan_disc(&path).unwrap().sessions;
        burn(&path, &prior, session(1, &[("B", b"b")]), false).unwrap();
        assert_eq!(scan_disc(&path).unwrap().sessions.len(), 2);
    }

    /// Burn `n` sessions, each knowing all earlier ones.
    fn burn_sessions(path: &Path, n: u32) {
        for i in 0..n {
            let prior = scan_disc(path).unwrap().sessions;
            burn(path, &prior, session(i, &[("A", b"a")]), false).unwrap();
        }
    }

    /// Number and kind of every bad track, and the number of sessions read.
    fn bad_tracks(path: &Path) -> (Vec<(u8, BadTrackKind)>, usize) {
        let scan = scan_disc(path).unwrap();
        let bad = scan.bad_tracks.iter().map(|b| (b.number, b.kind)).collect();
        (bad, scan.sessions.len())
    }

    fn scratch(d: &Drive, tracks: &[usize]) {
        d.set_faults(Faults {
            scratched: tracks.to_vec(),
            ..Default::default()
        });
    }

    #[test]
    fn a_later_track_makes_up_for_a_bad_one() {
        for (name, profile) in [("rep-bdr", PROFILE_BD_R), ("rep-cdr", PROFILE_CD_R)] {
            let (path, d) = drive(name, profile);
            burn_sessions(&path, 4);
            assert_eq!(bad_tracks(&path), (vec![], 4));
            scratch(&d, &[0, 2]);
            let bad = vec![(1, BadTrackKind::Repeated), (3, BadTrackKind::Repeated)];
            assert_eq!(bad_tracks(&path), (bad, 4), "{name}");
            scratch(&d, &[1, 2]);
            let bad = vec![(2, BadTrackKind::Repeated), (3, BadTrackKind::Repeated)];
            assert_eq!(bad_tracks(&path), (bad, 4), "{name}");
        }
    }

    #[test]
    fn the_newest_tracks_have_no_later_one() {
        let (path, d) = drive("newest", PROFILE_BD_R);
        burn_sessions(&path, 4);
        scratch(&d, &[2, 3]);
        let bad = vec![(3, BadTrackKind::Newest), (4, BadTrackKind::Newest)];
        assert_eq!(bad_tracks(&path), (bad, 2));
        assert_eq!(scan_disc(&path).unwrap().sessions_remaining, 251);

        // What v0.1.0 and later did: go on without a word.
        burn_sessions(&path, 1);
        let bad = vec![
            (3, BadTrackKind::NotRepeated),
            (4, BadTrackKind::NotRepeated),
        ];
        assert_eq!(bad_tracks(&path).0, bad);
    }

    #[test]
    fn a_track_the_drive_cannot_locate_does_not_end_the_scan() {
        let (path, d) = drive("unlocatable", PROFILE_BD_R);
        burn_sessions(&path, 3);
        for (i, kind) in [(1, BadTrackKind::Repeated), (2, BadTrackKind::Newest)] {
            d.set_faults(Faults {
                unlocatable: Some(i),
                ..Default::default()
            });
            assert_eq!(bad_tracks(&path).0, [(i as u8 + 1, kind)]);
        }
    }

    #[test]
    fn a_burn_that_was_cut_off_is_told_from_a_scratch() {
        for (name, profile, chunks) in [
            ("cut-1", PROFILE_BD_R, 1),
            ("cut-4", PROFILE_BD_R, 4),
            ("cut-cd", PROFILE_CD_R, 1),
        ] {
            let (path, d) = drive(name, profile);
            burn_sessions(&path, 1);
            d.set_faults(Faults {
                fail_writes_after: Some(chunks),
                ..Default::default()
            });
            let prior = scan_disc(&path).unwrap().sessions;
            let big = [7; 700_000];
            burn(&path, &prior, session(1, &[("B", &big)]), false).unwrap_err();
            d.set_faults(Faults::default());
            let bad = vec![(2, BadTrackKind::CutOff)];
            assert_eq!(bad_tracks(&path), (bad.clone(), 1), "{name}: still open");

            // The next burn closes it first, and may fail right after.
            let sg = SgDev::open(&path).unwrap();
            mmc::close_track_session(&sg, mmc::CloseTarget::Track).unwrap();
            mmc::close_track_session(&sg, mmc::CloseTarget::Session).unwrap();
            assert_eq!(bad_tracks(&path), (bad, 1), "{name}: closed");

            // It does not hide that the track before it is scratched.
            scratch(&d, &[0]);
            let bad = vec![(1, BadTrackKind::Newest), (2, BadTrackKind::CutOff)];
            assert_eq!(bad_tracks(&path), (bad, 0), "{name}: scratched");
        }
    }

    /// Try to burn on `target`. Returns why it was refused; the disc is then as
    /// it was.
    fn refusal(d: &Drive, target: &Target, path: &Path) -> Option<String> {
        let before = d.disc();
        let new = session(50, &[("NEW", b"n")]);
        let result = burn_on(target.clone(), path, &[], new, false);
        let why = result.err()?.strip_prefix("refused: ").unwrap().to_string();
        assert!(d.disc() == before, "the disc was changed");
        Some(why)
    }

    fn scanned(path: &Path) -> Target {
        Target::Disc(scan_disc(path).unwrap().id)
    }

    #[test]
    fn a_disc_is_recognised_by_its_newest_image() {
        for (name, profile) in [
            ("id-bdr", PROFILE_BD_R),
            ("id-dvdr", PROFILE_DVD_R),
            ("id-cdr", PROFILE_CD_R),
        ] {
            let (path, d) = drive(name, profile);
            burn_sessions(&path, 2);
            let two = d.disc();
            let target = scanned(&path);
            let prior = scan_disc(&path).unwrap().sessions;
            let mut id = burn_on(
                target.clone(),
                &path,
                &prior,
                session(2, &[("A", b"a")]),
                false,
            )
            .unwrap();
            let three = d.disc();

            // The burn says what a scan would find, and one can follow another.
            assert_eq!(scan_disc(&path).unwrap().id.newest, id.newest, "{name}");
            for n in 3..5 {
                let prior = scan_disc(&path).unwrap().sessions;
                let new = session(n, &[("A", b"a")]);
                id = burn_on(Target::Disc(id), &path, &prior, new, false).unwrap();
            }

            // As many sessions, but other content; one more; and one less.
            let (other, o) = drive(&format!("{name}-other"), profile);
            burn_sessions(&other, 1);
            let prior = scan_disc(&other).unwrap().sessions;
            burn(&other, &prior, session(1, &[("A", b"b")]), false).unwrap();
            assert_eq!(o.disc().tracks.len(), two.tracks.len());
            let mut one = two.clone();
            one.tracks.pop();
            for disc in [o.disc(), three, one, Disc::blank(profile)] {
                d.eject();
                d.insert(disc);
                let why = refusal(&d, &target, &path).unwrap();
                assert_eq!(why, "The disc in the drive is not the right one.", "{name}");
            }
            d.eject();
            assert_eq!(
                burn_on(target.clone(), &path, &[], session(9, &[]), false).unwrap_err(),
                "refused: There is no disc in the drive."
            );
            d.insert(two);
            assert_eq!(refusal(&d, &target, &path), None, "{name}");
        }
    }

    #[test]
    fn a_disc_with_an_unreadable_newest_track_is_only_used_if_that_was_known() {
        let (path, d) = drive("id-scratched", PROFILE_BD_R);
        burn_sessions(&path, 3);
        let whole = scanned(&path);
        scratch(&d, &[2]);
        let why = refusal(&d, &whole, &path).unwrap();
        assert!(why.contains("newest session cannot be read"), "{why}");

        let known = scanned(&path);
        // The same disc, but now there is a newer session on it than was known.
        scratch(&d, &[]);
        let why = refusal(&d, &known, &path).unwrap();
        assert!(why.contains("track 3 could not be read before"), "{why}");
        scratch(&d, &[2]);
        assert_eq!(refusal(&d, &known, &path), None);
    }

    #[test]
    fn a_disc_is_recognised_after_a_burn_that_was_cut_off() {
        let big = [7; 700_000];
        for (name, profile) in [("id-cut-bdr", PROFILE_BD_R), ("id-cut-cdr", PROFILE_CD_R)] {
            let (path, d) = drive(name, profile);
            for earlier in 0..2 {
                burn_sessions(&path, earlier);
                let before = scanned(&path);
                let prior = scan_disc(&path).unwrap().sessions;
                d.set_faults(Faults {
                    fail_writes_after: Some(1),
                    ..Default::default()
                });
                burn(&path, &prior, session(7, &[("B", &big)]), false).unwrap_err();
                d.set_faults(Faults::default());

                // A burn since the scan, even a dead one, is not from here.
                assert!(refusal(&d, &before, &path).is_some(), "{name}");
                assert_eq!(refusal(&d, &scanned(&path), &path), None, "{name}");
                d.eject();
                d.insert(Disc::blank(profile));
            }

            // Such a track does not make a disc a used one, but a session does.
            d.set_faults(Faults {
                fail_writes_after: Some(1),
                ..Default::default()
            });
            burn(&path, &[], session(0, &[("B", &big)]), false).unwrap_err();
            d.set_faults(Faults::default());
            assert_eq!(refusal(&d, &Target::Blank, &path), None, "{name}");
            let why = refusal(&d, &Target::Blank, &path).unwrap();
            assert_eq!(why, "The disc in the drive is not blank.");
            scratch(&d, &[0, 1]);
            assert!(refusal(&d, &Target::Blank, &path).is_some());
        }
    }

    #[test]
    fn a_disc_is_recognised_after_appending_to_a_cut_off_track() {
        let (path, d) = drive("id-append", PROFILE_BD_R);
        burn_sessions(&path, 1);
        let prior = scan_disc(&path).unwrap().sessions;
        d.set_faults(Faults {
            fail_writes_after: Some(1),
            ..Default::default()
        });
        let big = [7; 700_000];
        burn(&path, &prior, session(1, &[("B", &big)]), false).unwrap_err();
        d.set_faults(Faults {
            refused_closes: 1,
            ..Default::default()
        });
        let new = session(2, &[("C", b"c")]);
        let id = burn_on(scanned(&path), &path, &prior, new, false).unwrap();
        assert_eq!(d.disc().tracks.len(), 2, "appended");
        assert_eq!(refusal(&d, &Target::Disc(id), &path), None);
    }

    #[test]
    fn a_session_count_that_lags_behind_does_not_hide_the_right_disc() {
        let (path, d) = drive("id-lag", PROFILE_BD_R);
        burn_sessions(&path, 1);
        let prior = scan_disc(&path).unwrap().sessions;
        let id = burn_on(
            scanned(&path),
            &path,
            &prior,
            session(1, &[("A", b"a")]),
            false,
        )
        .unwrap();
        let sg = SgDev::open(&path).unwrap();
        for target in [scanned(&path), Target::Disc(id)] {
            // As if the drive had not caught up with the last close.
            d.state().stale_sessions = Some(1);
            d.set_faults(Faults {
                stale_disc_info: 2,
                ..Default::default()
            });
            assert_eq!(mmc::read_disc_info(&sg).unwrap().sessions, 1);
            assert!(crate::media::open_target(&path, &target).is_ok());
        }
    }

    #[test]
    fn disc_fixture_roundtrips() {
        let (path, d) = drive("fixture", PROFILE_BD_R);
        burn(&path, &[], session(0, &[("A", &[7; 5000])]), false).unwrap();
        let dir = std::env::temp_dir().join(format!("anodize-emu-{}", std::process::id()));
        d.disc().save(&dir).unwrap();
        let loaded = Disc::load(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(loaded, d.disc());
    }
}
