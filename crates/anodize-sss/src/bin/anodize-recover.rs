//! Standalone CLI to reconstruct a YubiHSM PIN from a STATE.JSON file
//! and a quorum of Shamir's Secret Sharing wordlist shares.
//!
//! Usage:
//!     anodize-recover --state /path/to/STATE.JSON
//!
//! The tool interactively prompts for shares, verifies each against the
//! commitments in STATE.JSON, reconstructs the PIN, and prints the
//! hex string suitable for `yubihsm-shell --authkey 2 --password <output>`.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process;

use anodize_config::state::{SessionState, SssMetadata};
use anodize_sss::{reconstruct, verify_commitment, verify_pin_hash, Share};

fn main() {
    let state_path = parse_args();

    // Load and validate STATE.JSON.
    let data = match std::fs::read(&state_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", state_path.display());
            process::exit(1);
        }
    };
    let state = match SessionState::from_json(&data) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: invalid STATE.JSON: {e}");
            if e.is_from_newer_release() {
                eprintln!("A newer release wrote it. Use the anodize-recover of that release.");
            }
            process::exit(1);
        }
    };

    // During a Re-key there are two sets of shares. Which one a custodian holds
    // is settled by the first share.
    let mut sets: Vec<&SssMetadata> = vec![&state.sss];
    sets.extend(&state.pending_sss);
    // Share data length = total share bytes - 1 (index) - 1 (checksum).
    // The PIN is 32 bytes, so secret_len = 32.
    let secret_len = 32;

    if sets.len() > 1 {
        eprintln!("A Re-key was interrupted. The HSM has the PIN of ONE of these sets of shares.");
        eprintln!("If the PIN of one set is refused, run this again with the other.");
    }
    for sss in &sets {
        eprintln!(
            "Generation {}: {}-of-{} SSS scheme. Custodians:",
            sss.generation, sss.threshold, sss.total
        );
        for c in &sss.custodians {
            eprintln!("  #{} {}", c.index, c.name);
        }
    }
    eprintln!();

    // Collect shares interactively.
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut collected: Vec<Share> = Vec::new();

    loop {
        match sets[..] {
            [sss] => {
                let threshold = sss.threshold as usize;
                if collected.len() >= threshold {
                    break;
                }
                let remaining = threshold - collected.len();
                eprint!("Enter share ({remaining} more needed), paste wordlist: ");
            }
            _ => eprint!("Enter the first share of either set, paste wordlist: "),
        }
        io::stderr().flush().ok();

        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            eprintln!("\nerror: unexpected end of input");
            process::exit(1);
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Decode wordlist → Share.
        let share = match Share::from_words(line, secret_len) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("  decode error: {e}");
                continue;
            }
        };

        // Reject duplicates.
        if collected.iter().any(|s| s.index == share.index) {
            eprintln!("  error: share #{} already collected", share.index);
            continue;
        }

        match find_set(&share, &sets) {
            Ok((sss, name)) => {
                eprintln!(
                    "  ✓ accepted #{} ({name}), generation {}",
                    share.index, sss.generation
                );
                sets = vec![sss];
                collected.push(share);
            }
            Err(e) => {
                eprintln!("  {e}");
                eprintln!("  Re-enter this share carefully.");
            }
        }
    }
    let sss = sets[0];

    // Reconstruct PIN.
    let pin_bytes = match reconstruct(&collected, sss.threshold) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: PIN reconstruction failed: {e}");
            process::exit(1);
        }
    };

    // Verify against pin_verify_hash.
    if !verify_pin_hash(&pin_bytes, &sss.pin_verify_hash) {
        eprintln!("error: reconstructed PIN does not match pin_verify_hash");
        eprintln!("Shares may be corrupted or from a different ceremony.");
        process::exit(1);
    }

    eprintln!();
    eprintln!("PIN verified. Use with: yubihsm-shell --authkey 2 --password <pin>");
    eprintln!();

    // Print the hex-encoded PIN to stdout (the only stdout output).
    println!("{}", hex::encode(&pin_bytes));
}

/// The set of shares that `share` belongs to, and its custodian.
fn find_set<'a>(
    share: &Share,
    sets: &[&'a SssMetadata],
) -> Result<(&'a SssMetadata, &'a str), String> {
    let mut reason = String::new();
    for sss in sets {
        let Some(at) = sss.custodians.iter().position(|c| c.index == share.index) else {
            reason = format!(
                "error: share index #{} not in custodian roster",
                share.index
            );
            continue;
        };
        let name = &sss.custodians[at].name;
        let mut expected = [0u8; 32];
        if hex::decode_to_slice(&sss.share_commitments[at], &mut expected).is_err() {
            reason = format!(
                "error: malformed commitment in STATE.JSON for #{}",
                share.index
            );
            continue;
        }
        match verify_commitment(share, name, &expected) {
            Ok(()) => return Ok((sss, name)),
            Err(e) => reason = format!("COMMITMENT MISMATCH for #{} ({name}): {e}", share.index),
        }
    }
    Err(reason)
}

fn parse_args() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();

    // Simple arg parsing: --state <path> or -s <path>
    let mut state_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--state" | "-s" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --state requires a path argument");
                    process::exit(1);
                }
                state_path = Some(PathBuf::from(&args[i]));
            }
            "--help" | "-h" => {
                eprintln!("anodize-recover: reconstruct YubiHSM PIN from SSS shares");
                eprintln!();
                eprintln!("Usage: anodize-recover --state <STATE.JSON>");
                eprintln!();
                eprintln!("Interactively prompts for a quorum of wordlist shares,");
                eprintln!("reconstructs the PIN, and prints the hex string to stdout.");
                eprintln!("The output is suitable for yubihsm-shell --authkey 2 --password <pin>.");
                process::exit(0);
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                eprintln!("Usage: anodize-recover --state <STATE.JSON>");
                process::exit(1);
            }
        }
        i += 1;
    }

    match state_path {
        Some(p) => p,
        None => {
            eprintln!("error: --state <path> is required");
            eprintln!("Usage: anodize-recover --state <STATE.JSON>");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anodize_config::state::Custodian;

    fn set(generation: u64, pin: [u8; 32], names: [&str; 2]) -> (SssMetadata, Vec<Share>) {
        let shares = anodize_sss::split(&pin, 2, 2).unwrap();
        let sss = SssMetadata {
            generation,
            threshold: 2,
            total: 2,
            custodians: names
                .iter()
                .zip(1u8..)
                .map(|(name, index)| Custodian {
                    name: name.to_string(),
                    index,
                })
                .collect(),
            pin_verify_hash: hex::encode(anodize_sss::pin_verify_hash(&pin)),
            share_commitments: shares
                .iter()
                .zip(names)
                .map(|(s, n)| hex::encode(s.commitment(n)))
                .collect(),
        };
        (sss, shares)
    }

    #[test]
    fn a_share_is_matched_to_its_own_set() {
        // The same people may hold shares of both.
        let (old, old_shares) = set(1, [1; 32], ["Alice", "Bob"]);
        let (new, new_shares) = set(2, [2; 32], ["Alice", "Bob"]);
        let both = [&old, &new];
        for (share, generation) in [(&old_shares[1], 1), (&new_shares[1], 2)] {
            let (sss, name) = find_set(share, &both).unwrap();
            assert_eq!((sss.generation, name), (generation, "Bob"));
        }
        // After the first share, the other set no longer counts.
        let e = find_set(&new_shares[0], &[&old]).unwrap_err();
        assert!(e.contains("MISMATCH"), "{e}");
    }
}
