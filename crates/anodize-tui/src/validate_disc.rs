//! Standalone disc validator binary.
//!
//! Reads a directory with one subdirectory per disc session, as copied from or
//! mounted off an audit disc, runs every offline check, and prints a
//! human-readable report to stdout.
//!
//! Usage:
//!   anodize-validate [--staging /run/anodize/staging] [--profile profile.toml]
//!
//! Exit code 0 = PASS, 1 = WARN, 2 = ERROR.

#[allow(dead_code)]
mod media;
mod validation;

use std::path::{Path, PathBuf};
use std::process;
use std::time::SystemTime;

use anyhow::{Context, Result};
use clap::Parser;

use anodize_audit::validate::{format_report, validate_disc_status, DiscStatus, Finding, Severity};
use media::{IsoFile, SessionEntry};

#[derive(Parser)]
#[command(name = "anodize-validate", about = "Offline disc validation")]
struct Cli {
    /// Path to the ceremony staging directory (contains session subdirs).
    #[arg(long, default_value = "/run/anodize/staging")]
    staging: PathBuf,

    /// Check that the audit log starts from this profile.toml.
    #[arg(long)]
    profile: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if !cli.staging.is_dir() {
        eprintln!(
            "error: staging directory does not exist: {}",
            cli.staging.display()
        );
        process::exit(2);
    }
    let profile = match &cli.profile {
        Some(p) => Some(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?),
        None => None,
    };
    let findings = validate_directory(&cli.staging, profile.as_deref())?;
    print!("{}", format_report(&findings));

    match findings.iter().map(|f| f.severity).max() {
        None | Some(Severity::Pass) => process::exit(0),
        Some(Severity::Warn) => process::exit(1),
        Some(Severity::Error) => process::exit(2),
    }
}

fn validate_directory(staging: &Path, profile: Option<&[u8]>) -> Result<Vec<Finding>> {
    let sessions = read_sessions(staging)?;
    // Hardware cannot be probed from here, so assume an appendable disc.
    let mut findings = validate_disc_status(if sessions.is_empty() {
        DiscStatus::Blank
    } else {
        DiscStatus::Incomplete
    });
    findings.extend(validation::validate_sessions(&sessions, profile));

    let combined = staging.join("audit.log");
    if combined.exists() {
        findings.push(match anodize_audit::verify_log(&combined) {
            Ok(n) => Finding {
                severity: Severity::Pass,
                check: "audit.combined_chain".into(),
                message: format!("Combined audit.log hash chain verified ({n} entries)"),
            },
            Err(e) => Finding {
                severity: Severity::Error,
                check: "audit.combined_chain".into(),
                message: format!("Combined audit.log hash chain FAILED: {e}"),
            },
        });
    }
    Ok(findings)
}

/// Session subdirectories, sorted by name, which is chronological.
fn read_sessions(staging: &Path) -> Result<Vec<SessionEntry>> {
    let mut sessions = Vec::new();
    for entry in std::fs::read_dir(staging).context("reading staging dir")? {
        let dir = entry?.path();
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        for f in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = f?.path();
            if path.is_file() {
                files.push(IsoFile {
                    name: file_name(&path).to_uppercase(),
                    data: std::fs::read(&path)
                        .with_context(|| format!("reading {}", path.display()))?,
                });
            }
        }
        sessions.push(SessionEntry {
            dir_name: file_name(&dir),
            timestamp: SystemTime::UNIX_EPOCH,
            files,
        });
    }
    sessions.sort_by(|a, b| a.dir_name.cmp(&b.dir_name));
    Ok(sessions)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
