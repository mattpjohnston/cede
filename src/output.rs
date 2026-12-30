//! The saved output of a service job, and which part of it still exists.
//!
//! The file grows to the full length of the output, but only its end takes up disk
//! space. The offset of a byte in the file is its offset in the output, so the
//! length alone says how much is gone.
use anyhow::{Context, Result};
use std::{
    fs::File,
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

pub struct Saved {
    pub bytes: Vec<u8>,
    /// How much output came before these bytes.
    pub dropped: u64,
    /// Whether the file has everything the command printed.
    pub complete: bool,
}

/// What a job has printed until now. `None` means that there is no saved output.
pub fn read(state: &Path, id: Uuid) -> Result<Option<Saved>> {
    const FAILED: &str = "Cede cannot read the saved output.";
    let path = output_path(state, id);
    match path.symlink_metadata() {
        Ok(meta) => anyhow::ensure!(
            meta.is_file(),
            "{} is not a regular file, so Cede did not read it.",
            path.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context(FAILED),
    }
    let mut file = File::open(&path).context(FAILED)?;
    loop {
        let meta = file.metadata().context(FAILED)?;
        // The job's parent process takes the write permission away at the end.
        let complete = meta.permissions().readonly();
        let from = kept_from(meta.len());
        file.seek(SeekFrom::Start(from)).context(FAILED)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(meta.len() - from)
            .read_to_end(&mut bytes)
            .context(FAILED)?;
        // A running job may have dropped the start of this in the meantime.
        let dropped = kept_from(file.metadata().context(FAILED)?.len());
        let gone = usize::try_from(dropped - from)?;
        if gone == 0 || gone < bytes.len() {
            bytes.drain(..gone);
            return Ok(Some(Saved {
                bytes,
                dropped,
                complete,
            }));
        }
    }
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
