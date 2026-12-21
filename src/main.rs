#[cfg(target_os = "linux")]
mod linux;
mod receipt;

use anyhow::{Context, Result, ensure};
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
    /// Run in the current bounded Linux cgroup, or defer without executing.
    Run {
        /// Estimated memory demand in MiB, not a new kernel limit.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        need_mib: u64,
        #[arg(last = true, required = true, num_args=1..)]
        command: Vec<OsString>,
    },
    /// Read a saved observation, not live process status.
    Inspect {
        id: Uuid,
        #[arg(long)]
        json: bool,
    },
}

fn execute() -> Result<u8> {
    let cli = Cli::parse();
    let state = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::home_dir().map(|p| p.join(".local/state")))
        .context("no state directory; set XDG_STATE_HOME")?
        .join("cede");

    match cli.action {
        Action::Inspect { id, json } => {
            let data = std::fs::read(state.join(format!("{id}.json")))
                .context("cannot read receipt; check the ID and state directory")?;
            let receipt: Receipt = serde_json::from_slice(&data)?;
            ensure!(
                receipt.id == id && receipt.schema == 1,
                "unexpected receipt ID or schema"
            );
            if json {
                println!("{}", serde_json::to_string(&receipt)?);
            } else {
                println!("{receipt}");
            }
            Ok(0)
        }
        Action::Run { need_mib, command } => {
            #[cfg(target_os = "linux")]
            {
                let bytes = need_mib
                    .checked_mul(1024 * 1024)
                    .context("request too large")?;
                linux::run(&state, bytes, &command)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (need_mib, command);
                anyhow::bail!("run requires Linux with a bounded cgroup v2; nothing started")
            }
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
