//! Find the one job that a full ID, or the start of an ID, names.
use anyhow::{Result, bail};
use std::{collections::BTreeSet, path::Path, str::FromStr, time::Duration};
use uuid::Uuid;

const MIN_CHARS: usize = 8;

#[derive(Clone)]
pub enum JobId {
    Full(Uuid),
    /// Lowercase hexadecimal digits without hyphens.
    Short(String),
}

impl FromStr for JobId {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let plain = input.bytes().all(|b| b.is_ascii_hexdigit());
        // A misplaced hyphen can mean a missing digit, and so another job.
        let hyphenated = input.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
        if plain || hyphenated {
            if let Ok(id) = Uuid::parse_str(input) {
                return Ok(Self::Full(id));
            }
            let short = input.replace('-', "").to_ascii_lowercase();
            if (MIN_CHARS..32).contains(&short.len()) {
                return Ok(Self::Short(short));
            }
        }
        Err("Use a job ID as Cede prints it, or at least its first 8 characters.")
    }
}

impl JobId {
    pub fn resolve(&self, state: &Path) -> Result<Uuid> {
        self.resolve_within(state, Duration::MAX)
    }

    /// Give the service no longer than `limit` to list its jobs.
    pub fn resolve_within(&self, state: &Path, limit: Duration) -> Result<Uuid> {
        #[cfg(not(target_os = "linux"))]
        let _ = limit;
        let short = match self {
            Self::Full(id) => return Ok(*id),
            Self::Short(short) => short,
        };
        let mut ids = BTreeSet::new();
        // Ask for live jobs before listing receipts. A waiting job has no
        // receipt yet, and one that ends in between has saved it by then.
        #[cfg(target_os = "linux")]
        ids.extend(crate::linux::service::live_ids(state, limit)?);
        if state.try_exists()? {
            // Damaged and old receipts count too, so none is passed over.
            let listing = crate::receipt::receipt_files(state)?;
            ids.extend(listing.files.iter().map(|(_, _, id)| *id));
            ids.extend(listing.errors.iter().map(|bad| bad.id));
        }
        ids.retain(|id| id.simple().to_string().starts_with(short));
        match Vec::from_iter(ids).as_slice() {
            [id] => Ok(*id),
            [] => {
                bail!(
                    "No job ID starts with {short}. Run cede status --recent to list recent jobs."
                )
            }
            many => {
                let list = many.iter().map(Uuid::to_string).collect::<Vec<_>>();
                let list = list.join(", ");
                bail!(
                    "More than one job ID starts with {short}. Use more characters. The matches are {list}."
                )
            }
        }
    }
}
