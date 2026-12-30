//! Copies what a command prints to its caller and to a file.
//!
//! The command writes to a pipe that its parent process reads. If the caller goes
//! away, the command does not notice and the file still gets everything.
use crate::output::kept_from;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{FallocateFlags, Mode, fallocate, fchmod, fstat},
    pipe::{PipeFlags, fcntl_getpipe_size, pipe_with},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
    process::Command,
    sync::{Arc, Mutex, PoisonError},
    thread::{self, JoinHandle},
};

const BUFFER_BYTES: usize = 64 * 1024;
const NO_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

struct Saved {
    /// `None` once saving failed.
    file: Option<File>,
    len: u64,
}

impl Saved {
    fn create(path: &Path) -> io::Result<Self> {
        let file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        // Without this the file could not stay small, so find out before the
        // command starts.
        drop_before(&file, 1)?;
        Ok(Self {
            file: Some(file),
            len: 0,
        })
    }

    fn add(&mut self, bytes: &[u8]) {
        let Some(file) = &mut self.file else { return };
        let len = self.len + bytes.len() as u64;
        let from = kept_from(len);
        let saved = if from > kept_from(self.len) {
            drop_before(file, from)
        } else {
            Ok(())
        }
        .and_then(|()| file.write_all(bytes));
        if saved.is_ok() {
            self.len = len;
        } else {
            // See `output::print`. The command must not suffer from a full disk here.
            let _ = fchmod(&*file, Mode::RUSR);
            self.file = None;
        }
    }
}

/// Give the disk space of everything before `end` back. The length stays.
fn drop_before(file: &File, end: u64) -> io::Result<()> {
    let flags = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
    Ok(fallocate(file, flags, 0, end)?)
}

pub struct Copies {
    /// Closing this says that the command has ended.
    running: OwnedFd,
    threads: Vec<JoinHandle<()>>,
}

impl Copies {
    /// Point the command's output at pipes and start to copy from them.
    pub fn start(command: &mut Command, path: &Path) -> io::Result<Self> {
        let saved = Arc::new(Mutex::new(Saved::create(path)?));
        let (ended, running) = pipe_with(PipeFlags::CLOEXEC)?;
        let mut copies = Self {
            running,
            threads: Vec::new(),
        };
        let (out, err) = (io::stdout(), io::stderr());
        let (from, to) = pipe_with(PipeFlags::CLOEXEC)?;
        // One pipe keeps the order of what the caller wanted in one place anyway.
        if same_file(out.as_fd(), err.as_fd())? {
            command.stderr(to.try_clone()?);
        } else {
            let (from, to) = pipe_with(PipeFlags::CLOEXEC)?;
            command.stderr(to);
            copies.copy(from, err.as_fd().try_clone_to_owned()?, &ended, &saved)?;
        }
        command.stdout(to);
        copies.copy(from, out.as_fd().try_clone_to_owned()?, &ended, &saved)?;
        Ok(copies)
    }

    fn copy(
        &mut self,
        from: OwnedFd,
        to: OwnedFd,
        ended: &OwnedFd,
        saved: &Arc<Mutex<Saved>>,
    ) -> io::Result<()> {
        let (ended, saved) = (ended.try_clone()?, Arc::clone(saved));
        let thread = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || copy_all(from, to, &ended, &saved))?;
        self.threads.push(thread);
        Ok(())
    }

    /// The command has ended. Copy what it still left in the pipes.
    pub fn finish(self) {
        drop(self.running);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

fn same_file(a: impl AsFd, b: impl AsFd) -> io::Result<bool> {
    let (a, b) = (fstat(a)?, fstat(b)?);
    Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
}

fn copy_all(from: OwnedFd, to: OwnedFd, ended: &OwnedFd, saved: &Mutex<Saved>) {
    let capacity = fcntl_getpipe_size(&from).unwrap_or(BUFFER_BYTES);
    let mut from = File::from(from);
    let mut caller = Some(File::from(to));
    let mut buffer = vec![0; BUFFER_BYTES];
    // A process the command left behind can hold the pipe open and keep writing. The
    // command itself left at most one full pipe, so read no more than that.
    let mut left = None;
    while left != Some(0) {
        let mut fds = [
            PollFd::new(&from, PollFlags::IN),
            PollFd::new(ended, PollFlags::IN),
        ];
        let timeout = left.is_some().then_some(&NO_WAIT);
        match poll(&mut fds, timeout) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return,
        }
        let readable = !fds[0].revents().is_empty();
        if left.is_none() && !fds[1].revents().is_empty() {
            // Look again, for what came in just before the end.
            left = Some(capacity);
            continue;
        }
        if !readable {
            return;
        }
        let most = left.unwrap_or(BUFFER_BYTES).min(BUFFER_BYTES);
        let count = match from.read(&mut buffer[..most]) {
            Ok(0) => return,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        left = left.map(|left| left - count);
        let bytes = &buffer[..count];
        saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .add(bytes);
        if caller
            .as_mut()
            .is_some_and(|to| pass_on(to, bytes).is_err())
        {
            caller = None;
        }
    }
}

/// Like `write_all`, but also waits for a caller that made its end non-blocking.
fn pass_on(to: &mut File, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let _ = poll(&mut [PollFd::new(&*to, PollFlags::OUT)], None);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_failed_write_ends_the_saving_and_marks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.out");
        let mut saved = Saved::create(&path).unwrap();
        saved.add(b"start");
        // This handle cannot write, as if the disk were full.
        saved.file = Some(File::open(&path).unwrap());
        saved.add(b"lost");
        saved.add(b"also lost");
        assert_eq!(std::fs::read(&path).unwrap(), b"start");
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }

    #[test]
    fn a_non_blocking_caller_gets_every_byte() {
        let (from, to) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        fcntl_setfl(&to, fcntl_getfl(&to).unwrap() | OFlags::NONBLOCK).unwrap();
        let sent = vec![7; 1024 * 1024];
        let reader = thread::spawn(move || {
            let mut got = Vec::new();
            File::from(from).read_to_end(&mut got).unwrap();
            got
        });
        pass_on(&mut File::from(to), &sent).unwrap();
        assert!(reader.join().unwrap() == sent);
    }
}
