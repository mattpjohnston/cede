#[cfg(target_os = "linux")]
mod linux;
mod receipt;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use receipt::Receipt;
use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};
use uuid::Uuid;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Own commands for clients in the same bounded Linux cgroup.
    Serve,
    /// Run a command if it fits in the Linux memory budget.
    Run {
        /// Estimate how much memory the command needs in MiB. This sets no limit.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        need_mib: u64,
        /// Create and verify a Linux systemd memory scope with this limit in MiB.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        limit_mib: Option<u64>,
        /// Let a running Cede service collect the exit even if this client disconnects.
        #[arg(long)]
        service: bool,
        #[arg(last = true, required = true, num_args=1..)]
        command: Vec<OsString>,
    },
    /// Read a saved receipt. It does not show live status.
    Inspect {
        id: Uuid,
        #[arg(long)]
        json: bool,
    },
    #[command(name = "__enter-scope", hide = true)]
    EnterScope,
}

fn execute() -> Result<u8> {
    let cli = Cli::parse();
    let state = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::home_dir().map(|p| p.join(".local/state")))
        .context("Cede cannot find the state directory. Set XDG_STATE_HOME.")?
        .join("cede");

    match cli.action {
        Action::Inspect { id, json } => {
            let data = std::fs::read(state.join(format!("{id}.json")))
                .context("Cede cannot read this receipt. Check the ID and state directory.")?;
            let receipt: Receipt = serde_json::from_slice(&data)?;
            receipt.validate(id)?;
            if json {
                println!("{}", serde_json::to_string(&receipt)?);
            } else {
                println!("{receipt}");
            }
            Ok(0)
        }
        Action::Serve => {
            #[cfg(target_os = "linux")]
            {
                linux::service::serve(&state)
            }
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("The Cede service requires Linux.")
        }
        Action::Run {
            need_mib,
            limit_mib,
            command,
            service,
        } => {
            #[cfg(target_os = "linux")]
            {
                let bytes = need_mib
                    .checked_mul(1024 * 1024)
                    .and_then(std::num::NonZeroU64::new)
                    .context("The memory request exceeds the supported range.")?;
                let limit_bytes = match limit_mib {
                    Some(mib) => Some(
                        mib.checked_mul(1024 * 1024)
                            .and_then(std::num::NonZeroU64::new)
                            .context("The memory limit exceeds the supported range.")?,
                    ),
                    None => None,
                };
                if service {
                    linux::service::submit(&state, bytes, limit_bytes, &command)
                } else {
                    linux::run(&state, bytes, limit_bytes, &command)
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (need_mib, limit_mib, command, service);
                anyhow::bail!(
                    "Cede needs Linux and a bounded cgroup v2 to run commands. Nothing started."
                )
            }
        }
        Action::EnterScope => {
            #[cfg(target_os = "linux")]
            {
                linux::scope::enter_scope()
            }
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("The Linux scope helper requires Linux.")
        }
    }
}

fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("cede: {error:#}");
            ExitCode::FAILURE
        }
    }
}
