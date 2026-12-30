//! The saved output of a service job, and which part of it still exists.
//!
//! The file grows to the full length of the output, but only its end takes up disk
//! space. The offset of a byte in the file is its offset in the output, so the
//! length alone says how much is gone.
use anyhow::{Context, Result};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// The most disk space the output of one job takes.
const KEPT_BYTES: u64 = 8 * 1024 * 1024;
/// Old output goes in pieces of this size.
const PIECE_BYTES: u64 = 1024 * 1024;
pub const EXTENSION: &str = "out";

pub fn output_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.{EXTENSION}"))
}

/// Where the part that still exists starts, once this much output was saved.
pub const fn kept_from(len: u64) -> u64 {
    len.saturating_sub(KEPT_BYTES).div_ceil(PIECE_BYTES) * PIECE_BYTES
}

pub struct Printed {
    /// Bytes from before the kept part, or that went while this was printing.
    pub dropped: u64,
    /// Saving failed before the command ended, for example on a full disk.
    pub cut_short: bool,
}

/// Pass the saved output of a job to `write` until it returns false, because nobody
/// reads any more. `None` means that there is no saved output.
pub fn print(
    state: &Path,
    id: Uuid,
    write: impl Fn(&[u8]) -> Result<bool>,
) -> Result<Option<Printed>> {
    let path = output_path(state, id);
    match path.symlink_metadata() {
        Ok(meta) => anyhow::ensure!(
            meta.is_file(),
            "{} is not a regular file, so Cede did not read it.",
            path.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Cede cannot read the saved output."),
    }
    let mut file = File::open(&path).context("Cede cannot read the saved output.")?;
    let mut printed = Printed {
        dropped: 0,
        cut_short: false,
    };
    let mut at = 0;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        file.seek(SeekFrom::Start(at))?;
        let count = file.read(&mut buffer)?;
        // A running job may have dropped this part before or during the read.
        let from = kept_from(file.metadata()?.len());
        if from > at {
            printed.dropped += from - at;
            at = from;
            continue;
        }
        if count == 0 || !write(&buffer[..count])? {
            break;
        }
        at += count as u64;
    }
    printed.cut_short = is_cut_short(&file.metadata()?);
    Ok(Some(printed))
}

/// The job's parent process takes away the write permission when it stops saving
/// too early. That works on a full disk, where a note in a file may not.
fn is_cut_short(meta: &fs::Metadata) -> bool {
    meta.permissions().readonly()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_everything_up_to_the_limit_and_then_the_end() {
        assert_eq!(kept_from(0), 0);
        assert_eq!(kept_from(KEPT_BYTES), 0);
        for len in [
            KEPT_BYTES + 1,
            KEPT_BYTES + PIECE_BYTES,
            1 << 40,
            (1 << 40) + 7,
        ] {
            let kept = len - kept_from(len);
            assert!(
                kept <= KEPT_BYTES && kept > KEPT_BYTES - PIECE_BYTES,
                "{len}"
            );
        }
    }
}
