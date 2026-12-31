//! A name for one request, so that asking again finds the same job.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

const MAX_NAME_BYTES: usize = 100;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct JobKey {
    pub name: String,
    /// Of the working directory and the command. It tells two requests apart
    /// without saving either.
    pub request_sha256: String,
}

impl JobKey {
    #[cfg(target_os = "linux")]
    pub fn new(name: &str, dir: &std::path::Path, command: &[std::ffi::OsString]) -> Result<Self> {
        use sha2::{Digest, Sha256};
        use std::os::unix::ffi::OsStrExt;
        let mut hash = Sha256::new();
        // Neither a path nor an argument can contain NUL, so it marks each end.
        for part in std::iter::once(dir.as_os_str()).chain(command.iter().map(AsRef::as_ref)) {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        let hash = hash.finalize();
        let hex = std::fmt::from_fn(|f| hash.iter().try_for_each(|byte| write!(f, "{byte:02x}")));
        Ok(Self {
            name: parse_name(name)?,
            request_sha256: hex.to_string(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        parse_name(&self.name)?;
        ensure!(
            self.request_sha256.len() == 64
                && self.request_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "The job key record is damaged."
        );
        Ok(())
    }
}

pub fn parse_name(name: &str) -> Result<String> {
    check_name("A key", name)
}

/// A label groups jobs of one kind. Unlike a key, many jobs can share it.
pub fn parse_label(name: &str) -> Result<String> {
    check_name("A label", name)
}

fn check_name(what: &str, name: &str) -> Result<String> {
    ensure!(
        (1..=MAX_NAME_BYTES).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic()),
        "{what} has 1 to {MAX_NAME_BYTES} ASCII letters, digits or symbols, and no spaces."
    );
    Ok(name.to_owned())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn only_the_same_directory_and_arguments_give_the_same_hash() {
        let hash = |dir: &str, command: &[&str]| {
            let command: Vec<_> = command.iter().map(Into::into).collect();
            let key = JobKey::new("k", Path::new(dir), &command).unwrap();
            key.validate().unwrap();
            key.request_sha256
        };
        let first = hash("/a", &["make", "all"]);
        // printf '/a\0make\0all\0' | sha256sum. A saved key must outlive an upgrade.
        assert_eq!(
            first,
            "bac1fc14a3dc2f3af90b86ecd5101cbd138e2452dedc0d99a3990d4e7321506a"
        );
        for (dir, command) in [
            ("/a", &["make", "all", ""][..]),
            ("/a", &["makeall"]),
            ("/a", &["make all"]),
            ("/amake", &["all"]),
            ("/b", &["make", "all"]),
        ] {
            assert_ne!(first, hash(dir, command));
        }
    }
}
