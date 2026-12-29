//! Wait for a service job to end. This only reads, so ending the wait never
//! touches the job.
use super::{
    job_scope_empty,
    runtime::boottime_nanos,
    service::{self, JobAnswer},
    settle_if_ended,
    workload::InspectReply,
};
use crate::{
    receipt::{Outcome, Receipt, now_unix_ms, read_receipt_file_if_present, receipt_path},
    view::{InspectOutput, WorkloadState},
};
use anyhow::{Result, ensure};
use std::{path::Path, thread, time::Duration};
use uuid::Uuid;

const POLL: Duration = Duration::from_millis(250);
/// Only the service knows a waiting job, so even `--timeout 0` asks it once.
const FIRST_QUESTION: Duration = Duration::from_millis(250);

pub struct TimeLimit {
    end_boot_ns: Option<u64>,
}

impl TimeLimit {
    pub fn start(timeout_ms: Option<u64>) -> Self {
        Self {
            end_boot_ns: timeout_ms
                .map(|ms| boottime_nanos().saturating_add(ms.saturating_mul(1_000_000))),
        }
    }

    fn left(&self) -> Duration {
        self.end_boot_ns.map_or(Duration::MAX, |end| {
            Duration::from_nanos(end.saturating_sub(boottime_nanos()))
        })
    }

    pub fn for_first_question(&self) -> Duration {
        self.left().max(FIRST_QUESTION)
    }
}

pub enum End {
    /// The job is over. Its receipt stays uncollected if the result is lost.
    Over(Box<InspectOutput>),
    /// What Cede last knew of the job, if anything.
    TimedOut(Option<Box<InspectOutput>>),
    NoReceipt,
}

enum Look {
    Over(Box<InspectOutput>),
    MaybeActive(Option<Box<InspectOutput>>),
    NoReceipt,
}

pub fn until_over(state: &Path, id: Uuid, limit: &TimeLimit, on_wait: impl Fn()) -> Result<End> {
    let mut known = None;
    let mut ask_for = limit.for_first_question();
    let mut announced = false;
    loop {
        match look(state, id, ask_for)? {
            Look::Over(output) => return Ok(End::Over(output)),
            Look::NoReceipt => return Ok(End::NoReceipt),
            Look::MaybeActive(output) => known = output.or(known),
        }
        let left = limit.left();
        if left.is_zero() {
            return Ok(End::TimedOut(known));
        }
        if !announced {
            on_wait();
            announced = true;
        }
        thread::sleep(POLL.min(left));
        // Once the time has run out, the last look only reads files.
        ask_for = limit.left();
    }
}

fn look(state: &Path, id: Uuid, ask_for: Duration) -> Result<Look> {
    let read = || read_receipt_file_if_present(&receipt_path(state, id), id);
    let is_final = |receipt: &Receipt| receipt.outcome != Outcome::Uncollected;
    let over = |receipt| {
        Ok(Look::Over(Box::new(InspectOutput::from_receipt(
            receipt, None,
        ))))
    };
    let first = read()?;
    let had_receipt = first.is_some();
    if let Some(receipt) = first {
        if is_final(&receipt) {
            return over(receipt);
        }
        ensure!(
            receipt.service,
            "Job {id} was started without --service, so wait for it where you started it. Run cede inspect {id} to see what Cede knows."
        );
        // Files alone show this, so it works with any service, or none.
        if job_scope_empty(id, &receipt.host, receipt.uid, receipt.boundary.as_ref()) == Some(false)
        {
            let mut output = InspectOutput::from_receipt(receipt, None);
            output.view.state = WorkloadState::Running;
            output.view.stale = false;
            output.view.observed_at_unix_ms = now_unix_ms()?;
            return Ok(Look::MaybeActive(Some(Box::new(output))));
        }
    }
    // Look for a service before reading the receipt again. One that is gone by now
    // has saved all it ever will.
    let service_runs = service::is_running(state)?;
    let answer = if ask_for.is_zero() {
        Ok(JobAnswer::Unclear)
    } else {
        service::ask_about_job(state, id, ask_for)
    };
    let Some(mut receipt) = read()? else {
        return Ok(match answer? {
            JobAnswer::Holds(reply) => {
                let InspectReply { view, snapshot } = *reply;
                Look::MaybeActive(
                    snapshot
                        .map(|receipt| Box::new(InspectOutput::from_live_snapshot(receipt, view))),
                )
            }
            JobAnswer::Unclear => Look::MaybeActive(None),
            JobAnswer::NoService if service_runs => Look::MaybeActive(None),
            JobAnswer::NoService | JobAnswer::NotHeld => Look::NoReceipt,
        });
    };
    if is_final(&receipt) {
        return over(receipt);
    }
    if let Ok(JobAnswer::Holds(reply)) = answer {
        // The service still has to save the last receipt, which says more.
        let output = InspectOutput::from_receipt(receipt, Some(reply.view));
        return Ok(Look::MaybeActive(Some(Box::new(output))));
    }
    let lost = settle_if_ended(state, &mut receipt);
    if is_final(&receipt) {
        return over(receipt);
    }
    let service_may_know = match answer? {
        JobAnswer::NotHeld => false,
        JobAnswer::NoService => service_runs,
        JobAnswer::Unclear | JobAnswer::Holds(_) => true,
    };
    let output =
        Box::new(InspectOutput::from_receipt(receipt, None).with_confirmed_not_running(lost));
    // A receipt that has only just appeared belongs to a job that has just started.
    Ok(if service_may_know || !had_receipt {
        Look::MaybeActive(Some(output))
    } else {
        Look::Over(output)
    })
}
