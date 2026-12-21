use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::Rect,
    text::Text,
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

use crate::action::Action;
use crate::components::Component;

/// Sub-phases of the Setup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupPhase {
    ClockCheck,
    WaitShuttle,
    ProfileLoaded,
    HsmDetect,
    HsmWarnTokenMissing,
    WaitDisc,
}

impl SetupPhase {
    pub fn index(&self) -> usize {
        match self {
            Self::ClockCheck => 0,
            Self::WaitShuttle => 1,
            Self::ProfileLoaded => 2,
            Self::HsmDetect => 3,
            Self::HsmWarnTokenMissing => 3,
            Self::WaitDisc => 4,
        }
    }
}

/// Setup mode component: walks through clock verification, shuttle detection,
/// profile loading, HSM detection, and disc readiness.
pub struct SetupMode {
    pub phase: SetupPhase,
}

impl SetupMode {
    pub fn new() -> Self {
        Self {
            phase: SetupPhase::ClockCheck,
        }
    }

    /// Render with access to parent App state (for profile info, PIN display, disc state).
    pub fn render_with_app(&self, frame: &mut Frame, area: Rect, app: &crate::app::App) {
        let title = match self.phase {
            SetupPhase::ClockCheck => "Clock Verification",
            SetupPhase::WaitShuttle => "Waiting for Shuttle",
            SetupPhase::ProfileLoaded => "Profile Loaded",
            SetupPhase::HsmDetect => "HSM Detection",
            SetupPhase::HsmWarnTokenMissing => "HSM Detection",
            SetupPhase::WaitDisc => "Insert Disc",
        };

        let content = match self.phase {
            SetupPhase::ClockCheck => {
                let now = std::time::SystemTime::now();
                let odt = time::OffsetDateTime::from(now);
                vec![
                    String::new(),
                    format!(
                        "  System clock (UTC):  {:04}-{:02}-{:02}  {:02}:{:02}:{:02}",
                        odt.year(),
                        odt.month() as u8,
                        odt.day(),
                        odt.hour(),
                        odt.minute(),
                        odt.second()
                    ),
                    String::new(),
                    "  Timestamps derived from this value appear permanently in the".into(),
                    "  optical disc archive and audit log. Verify against a reference clock."
                        .into(),
                    String::new(),
                    "  [1]  Time is correct — continue".into(),
                    "  [q]  Exit to correct clock, then relaunch".into(),
                ]
            }
            SetupPhase::WaitShuttle => vec![
                String::new(),
                "  Insert shuttle USB containing profile.toml.".into(),
                String::new(),
                "  Scanning automatically…".into(),
            ],
            SetupPhase::ProfileLoaded => {
                if let Some(p) = &app.profile {
                    {
                        let mut lines = vec![
                            String::new(),
                            format!("  CA Subject  : {}", p.ca.common_name),
                            format!("  Org         : {}", p.ca.organization),
                            format!("  Country     : {}", p.ca.country),
                        ];
                        if let Some(st) = &p.ca.state {
                            lines.push(format!("  State       : {st}"));
                        }
                        lines.extend([
                            format!("  HSM token   : {}", p.hsm.token_label),
                            format!("  Shuttle     : {}", app.shuttle_mount.display()),
                            String::new(),
                            "  [1]  Detect HSM and continue".into(),
                            "  [Ctrl+C]  Quit".into(),
                        ]);
                        lines
                    }
                } else {
                    vec![
                        String::new(),
                        "  Profile loaded. Press [1] to continue.".into(),
                    ]
                }
            }
            SetupPhase::HsmDetect => {
                let hsm_info = match &app.hw.hsm_state {
                    crate::components::status_bar::HwState::Absent => {
                        "  Detecting PKCS#11 module and HSM token…".into()
                    }
                    crate::components::status_bar::HwState::Present(info) => {
                        format!("  HSM detected: {info}")
                    }
                    crate::components::status_bar::HwState::Ready(info) => {
                        format!("  HSM ready: {info}")
                    }
                    crate::components::status_bar::HwState::Error(msg) => {
                        format!("  HSM error: {msg}")
                    }
                };
                vec![
                    String::new(),
                    hsm_info,
                    String::new(),
                    "  The HSM will be authenticated later via SSS quorum.".into(),
                    "  No PIN entry is required at this stage.".into(),
                ]
            }
            SetupPhase::HsmWarnTokenMissing => {
                let label = app
                    .profile
                    .as_ref()
                    .map(|p| p.hsm.token_label.as_str())
                    .unwrap_or("(unknown)");
                vec![
                    String::new(),
                    format!("  WARNING: HSM token '{label}' does not exist yet."),
                    String::new(),
                    "  The PKCS#11 module was loaded successfully, but the expected".into(),
                    "  token slot was not found. This is normal for a first-time".into(),
                    "  InitRoot ceremony — the token will be created during that step.".into(),
                    String::new(),
                    "  Only the InitRoot operation will be available.".into(),
                    String::new(),
                    "  [1]  Acknowledge and continue".into(),
                    "  [Ctrl+C]  Quit".into(),
                ]
            }
            SetupPhase::WaitDisc => {
                let disc_info = match &app.disc.optical_dev {
                    Some(dev) if app.disc.newest_lost() => format!(
                        "  Disc in {}: {} session(s) can be read, but not the newest",
                        dev.display(),
                        app.disc.prior_sessions.len()
                    ),
                    Some(dev) if app.disc.unusable_file.is_some() => format!(
                        "  Disc in {}: {} session(s) can be read",
                        dev.display(),
                        app.disc.prior_sessions.len()
                    ),
                    Some(dev) => {
                        let cap = app
                            .disc
                            .sessions_remaining
                            .map(|r| format!(", {r} sessions remaining"))
                            .unwrap_or_default();
                        format!(
                            "  Disc ready in {}  ({} prior session(s){cap})",
                            dev.display(),
                            app.disc.prior_sessions.len()
                        )
                    }
                    None => "  No appendable disc detected. Insert write-once disc.".into(),
                };
                let mut lines = vec![String::new(), disc_info];
                if let Some(ref err) = app.disc.disc_error {
                    lines.push(String::new());
                    lines.push("  ╔══════════════════════════════════════════════════════╗".into());
                    lines.push("  ║  ERROR: UNRECOGNIZED DISC                            ║".into());
                    lines.push("  ╚══════════════════════════════════════════════════════╝".into());
                    lines.push(String::new());
                    lines.push(format!("  {err}"));
                    lines.push(String::new());
                    lines.push(
                        "  Remove this disc and insert a blank or anodize-initialized disc.".into(),
                    );
                    lines.push(String::new());
                    lines.push("  [Ctrl+C]  Quit".into());
                } else if app.disc.optical_dev.is_some() && app.disc.newest_lost() {
                    lines.extend(newest_lost_lines(app));
                } else if let (Some(_), Some(file)) =
                    (&app.disc.optical_dev, &app.disc.unusable_file)
                {
                    lines.extend(unusable_file_lines(file));
                } else {
                    if app.disc.optical_dev.is_some() {
                        if !app.disc.bad_tracks.is_empty() {
                            lines.push(String::new());
                        }
                        for bad in &app.disc.bad_tracks {
                            lines.push(format!("  Note: {}", bad.describe()));
                        }
                        lines.push(String::new());
                        lines.extend(room_lines(&app.disc));
                        lines.push("  [1]  Confirm disc and select operation".into());
                    }
                    lines.push("  [Ctrl+C]  Quit".into());
                }
                lines
            }
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .title(title)
            .style(crate::theme::BLOCK)
            .border_style(crate::theme::BORDER)
            .title_style(crate::theme::TITLE);
        let para = Paragraph::new(Text::from(content.join("\n")))
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((app.content_scroll, 0));
        frame.render_widget(para, area);
    }
}

/// Fewer free sessions than this, and the operator should plan for a new disc.
/// An operation takes 2 of them, and up to 5 for a Re-key.
const PLENTY_OF_SESSIONS: u16 = 20;

/// What to do about a disc that is full, or soon will be.
fn room_lines(disc: &crate::disc::DiscContext) -> Vec<String> {
    match disc.sessions_remaining {
        _ if disc.prior_sessions.is_empty() => vec![],
        _ if disc.is_full() => vec![
            "  THIS DISC IS FULL. Validate Disc and Migrate Disc still work.".into(),
            "  Get a blank disc ready, and use Migrate Disc to move the CA to it.".into(),
            String::new(),
        ],
        Some(left) if left < PLENTY_OF_SESSIONS => vec![
            format!(
                "  Note: only {left} sessions are left on this disc. An operation takes 2 to 5."
            ),
            "  Move the CA to a new disc soon, with Migrate Disc.".into(),
            String::new(),
        ],
        _ => vec![],
    }
}

/// Why setup stops at a disc whose newest session cannot be read.
fn newest_lost_lines(app: &crate::app::App) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        "  STOP: THE NEWEST SESSION CANNOT BE READ".into(),
        String::new(),
    ];
    for bad in crate::media::lost_newest(&app.disc.bad_tracks) {
        lines.push(format!("  Track {}: {}", bad.number, bad.reason));
    }
    lines.extend([
        String::new(),
        "  The latest revocation, certificate or change of shares may be in it.".into(),
        "  Without it, this program would go on from an older state.".into(),
        String::new(),
        "  Try, in this order (the disc is read again all the time):".into(),
        "    1. Clean the disc.".into(),
        "    2. Use another drive.".into(),
        "    3. Use the backup disc.".into(),
        String::new(),
    ]);
    if app.disc.can_give_up_newest() {
        lines.push("  [c]  None of that helps: go on without it (asks first)".into());
    }
    lines.push("  [Ctrl+C]  Quit".into());
    lines
}

/// Why setup stops at a disc whose newest STATE.JSON or REVOKED.TOML is of no use.
fn unusable_file_lines(file: &crate::helpers::UnusableFile) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        format!("  STOP: {} CANNOT BE USED", file.file),
        String::new(),
        format!("  Session: {}", file.session),
        format!("  Reason : {}", file.reason),
        String::new(),
    ];
    if file.newer_release {
        lines.extend([
            "  A newer release of this program wrote this disc.".into(),
            "  Use that release, or one after it.".into(),
        ]);
    } else {
        lines.extend([
            "  The file is damaged, or a newer release of this program wrote it.".into(),
            "  Try the newest release, another drive, or the backup disc.".into(),
        ]);
    }
    lines.extend([
        String::new(),
        "  An older version of the file may be on the disc, but going on from it could".into(),
        "  forget a revocation or ask for shares that no longer open the HSM.".into(),
        String::new(),
        "  [Ctrl+C]  Quit".into(),
    ]);
    lines
}

impl Component for SetupMode {
    fn handle_key_event(&mut self, key: KeyEvent) -> Action {
        match self.phase {
            SetupPhase::ClockCheck => {
                if key.code == KeyCode::Char('1') {
                    return Action::ConfirmClock;
                }
            }
            SetupPhase::WaitShuttle => {} // auto-advance in background_tick
            SetupPhase::ProfileLoaded => {
                if key.code == KeyCode::Char('1') {
                    return Action::HsmDetected; // triggers HSM detection in app.update()
                }
            }
            SetupPhase::HsmDetect => {} // auto-advance after detection completes
            SetupPhase::HsmWarnTokenMissing => {
                if key.code == KeyCode::Char('1') {
                    return Action::HsmWarnAcknowledged;
                }
            }
            SetupPhase::WaitDisc => {
                if key.code == KeyCode::Char('1') {
                    return Action::ConfirmDisc;
                }
                if key.code == KeyCode::Char('c') {
                    return Action::GiveUpNewestSession;
                }
            }
        }
        Action::Noop
    }

    fn handle_tick(&mut self) -> Action {
        Action::Noop
    }
}
