#[cfg(target_os = "linux")]
mod linux;
mod receipt;
mod view;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use receipt::Receipt;
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};
use uuid::Uuid;
use view::{ExplainReport, InspectOutput};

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
    /// Check host cgroup controllers, state directory and service health.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Show live service status, enforced limits and active workloads.
    Status {
        #[arg(long)]
        json: bool,
    },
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
    /// Inspect a saved receipt and live status if the service is reachable.
    Inspect {
        id: Uuid,
        #[arg(long)]
        json: bool,
    },
    /// Explain a workload decision, limits, staleness and permitted next steps.
    Explain {
        id: Uuid,
        #[arg(long)]
        json: bool,
    },
    /// Request authorised cancellation of an active workload in the live service.
    Cancel {
        id: Uuid,
        #[arg(long)]
        json: bool,
        /// Require the live workload to match this process ID before signalling.
        #[arg(long)]
        expect_pid: Option<u32>,
        /// Require the live workload to match this /proc/<pid>/stat start time in ticks.
        #[arg(long)]
        expect_start_ticks: Option<u64>,
    },
    #[command(name = "__enter-scope", hide = true)]
    EnterScope,
}

fn read_validated_receipt(state: &Path, id: Uuid) -> Result<Receipt> {
    let data = std::fs::read(state.join(format!("{id}.json")))
        .context("Cede cannot read this receipt. Check the ID and state directory.")?;
    let receipt: Receipt = serde_json::from_slice(&data)?;
    receipt.validate(id)?;
    Ok(receipt)
}

fn load_inspect(state: &Path, id: Uuid) -> Result<InspectOutput> {
    let mut receipt = read_validated_receipt(state, id)?;
    #[cfg(target_os = "linux")]
    let live = if matches!(receipt.outcome, receipt::Outcome::Uncollected) {
        let live = linux::service::query_inspect(state, id).ok().flatten();
        if live.is_none()
            && let Ok(refreshed) = read_validated_receipt(state, id)
        {
            receipt = refreshed;
        }
        live
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let live = None;
    Ok(InspectOutput::from_receipt(receipt, live))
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
        Action::Doctor { json } => execute_doctor(&state, json),
        Action::Status { json } => execute_status(&state, json),
        Action::Inspect { id, json } => {
            let output = load_inspect(&state, id)?;
            if json {
                println!("{}", serde_json::to_string(&output)?);
            } else {
                println!("{output}");
            }
            Ok(0)
        }
        Action::Explain { id, json } => {
            let output = load_inspect(&state, id)?;
            let report = ExplainReport::from_inspect(&output);
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{report}");
            }
            Ok(0)
        }
        Action::Cancel {
            id,
            json,
            expect_pid,
            expect_start_ticks,
        } => {
            #[cfg(target_os = "linux")]
            {
                let report =
                    linux::service::request_cancel(&state, id, expect_pid, expect_start_ticks)?;
                if json {
                    println!("{}", serde_json::to_string(&report)?);
                } else {
                    println!("{report}");
                }
                Ok(0)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (id, json, expect_pid, expect_start_ticks);
                anyhow::bail!("Cancelling a workload requires the Linux Cede service.")
            }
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
        } => execute_run(&state, need_mib, limit_mib, &command, service),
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

fn execute_run(
    state: &Path,
    need_mib: u64,
    limit_mib: Option<u64>,
    command: &[OsString],
    service: bool,
) -> Result<u8> {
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
            linux::service::submit(state, bytes, limit_bytes, command)
        } else {
            linux::run(state, bytes, limit_bytes, command)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, need_mib, limit_mib, command, service);
        anyhow::bail!("Cede needs Linux and a bounded cgroup v2 to run commands. Nothing started.")
    }
}

fn execute_doctor(state: &Path, json: bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let report = linux::doctor(state)?;
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!("{report}");
        }
        Ok(u8::from(!report.memory_controller_ok))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let report = view::DoctorReport {
            host: env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_owned()),
            actor: None,
            observed_at_unix_ms: 0,
            stale: true,
            platform: env::consts::OS.to_owned(),
            state_dir: state.display().to_string(),
            state_dir_ok: state.is_dir(),
            cgroup: None,
            memory_controller_ok: false,
            swap_controller_ok: false,
            systemd_user_ok: false,
            service_state: view::ServiceHealth::Unsupported,
            enforced_limits: Vec::new(),
            receipt_scan_ok: false,
            receipt_scan_error: Some("Receipt scanning is supported on Linux only.".to_owned()),
            unresolved_receipts: Vec::new(),
            permissions: vec![
                view::ActionPermission::Doctor,
                view::ActionPermission::Inspect,
                view::ActionPermission::Explain,
            ],
        };
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!("{report}");
        }
        Ok(0)
    }
}

fn execute_status(state: &Path, json: bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let report = linux::status(state)?;
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!("{report}");
        }
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let report = view::StatusReport {
            host: env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_owned()),
            actor: None,
            observed_at_unix_ms: 0,
            stale: true,
            service_state: view::ServiceHealth::Unsupported,
            service_cgroup: None,
            enforced_limits: Vec::new(),
            total_reserved_bytes: 0,
            receipt_scan_ok: false,
            receipt_scan_error: Some("Receipt scanning is supported on Linux only.".to_owned()),
            permissions: vec![
                view::ActionPermission::Doctor,
                view::ActionPermission::Inspect,
                view::ActionPermission::Explain,
            ],
            workloads: Vec::new(),
        };
        if json {
            println!("{}", serde_json::to_string(&report)?);
        } else {
            println!("{report}");
        }
        Ok(0)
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
