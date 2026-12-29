//! Wait for a service job to end. This only reads, so ending the wait never
//! touches the job.
use super::{job_scope_empty, runtime::boottime_nanos, service, settle_if_ended};
use crate::receipt::{Outcome, Receipt, read_receipt_file_if_present, receipt_path};
use anyhow::{Result, ensure};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const POLL: Duration = Duration::from_millis(250);
/// A service that is stopping takes no more requests while it saves its last
/// results. Give those this long before calling a result lost.
const LAST_SAVE: Duration = Duration::from_secs(5);

enum Look {
    Ended(Box<Receipt>),
    Active,
    /// Neither a result nor a sign that the job is still there. The receipt may be
    /// missing too.
    NoResult(Option<Box<Receipt>>),
}

/// Wait until the job has ended. The receipt stays uncollected if the result is
/// lost. `None` means that the time ran out, or that Cede has no trace of the job.
pub fn until_ended(
    state: &Path,
    id: Uuid,
    timeout_ms: Option<u64>,
    on_wait: impl Fn(),
) -> Result<Option<Receipt>> {
    let started = boottime_nanos();
    let mut seen_active = false;
    let mut no_result_since = None;
    loop {
        match look(state, id)? {
            Look::Ended(receipt) => return Ok(Some(*receipt)),
            Look::Active => {
                let waited_ms = boottime_nanos().saturating_sub(started) / 1_000_000;
                if timeout_ms.is_some_and(|limit| waited_ms >= limit) {
                    return Ok(None);
                }
                if !seen_active {
                    on_wait();
                }
                seen_active = true;
                no_result_since = None;
            }
            // The timeout does not cut this short, because the job is not running.
            Look::NoResult(receipt) => {
                let unknown_id = receipt.is_none() && !seen_active;
                let since = *no_result_since.get_or_insert_with(Instant::now);
                if unknown_id || since.elapsed() >= LAST_SAVE {
                    return Ok(receipt.map(|receipt| *receipt));
                }
            }
        }
        thread::sleep(POLL);
    }
}

fn look(state: &Path, id: Uuid) -> Result<Look> {
    let mut saved = read_receipt_file_if_present(&receipt_path(state, id), id)?.map(Box::new);
    if let Some(receipt) = saved.take_if(|receipt| receipt.outcome != Outcome::Uncollected) {
        return Ok(Look::Ended(receipt));
    }
    if let Some(receipt) = &saved {
        ensure!(
            receipt.service,
            "Job {id} was started without --service, so wait for it where you started it. Run cede inspect {id} to see what Cede knows."
        );
        // Files alone show this, so it works with any service, or none.
        if job_scope_empty(id, &receipt.host, receipt.uid, receipt.boundary.as_ref()) == Some(false)
        {
            return Ok(Look::Active);
        }
    }
    // A waiting job has no receipt yet, and one that has just ended may not have
    // its last one.
    let silent = match service::query_inspect(state, id) {
        Ok(Some(_)) => return Ok(Look::Active),
        Ok(None) => false,
        Err(error) if service::is_protocol_version_mismatch(&error) => return Err(error),
        Err(error) => !service::nobody_listens(&error),
    };
    if let Some(receipt) = &mut saved {
        settle_if_ended(state, receipt);
    }
    if let Some(receipt) = saved.take_if(|receipt| receipt.outcome != Outcome::Uncollected) {
        return Ok(Look::Ended(receipt));
    }
    // A busy service that does not answer may still hold the job or its result.
    Ok(if silent {
        Look::Active
    } else {
        Look::NoResult(saved)
    })
}
