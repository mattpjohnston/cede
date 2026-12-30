//! Copies what a command prints to its caller and to a file.
//!
//! The command writes to a pipe that its parent process reads. If the caller goes
//! away, the command does not notice and the file still gets everything.
use super::process::process_identity;
use crate::output::kept_from;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{
        FallocateFlags, FileType, Mode, OFlags, fallocate, fchmod, fcntl_getfl, fstat, major,
        minor, open, tell,
    },
    io::Errno,
    net::{SendFlags, send},
    pipe::{PIPE_BUF, PipeFlags, fcntl_getpipe_size, pipe_with},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
    process::Command,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const BUFFER_BYTES: usize = 64 * 1024;
const NO_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};
/// How long a reader may take nothing once the client has gone. While the client
/// lives, a slow reader slows the command, as it does without Cede.
const STUCK_READER: Duration = Duration::from_secs(1);

struct Saved {
    /// `None` once saving failed.
    file: Option<File>,
    len: u64,
    /// Pipes that can still bring more.
    open_pipes: usize,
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
            open_pipes: 0,
        })
    }

    /// The length grows first, so a reader never takes a dropped part for output.
    fn add(&mut self, bytes: &[u8]) {
        let Some(file) = &mut self.file else { return };
        let from = kept_from(self.len);
        self.len += bytes.len() as u64;
        let mut saved = file.write_all(bytes);
        if saved.is_ok() && kept_from(self.len) > from {
            saved = drop_before(file, kept_from(self.len));
        }
        if saved.is_err() {
            // The command must not suffer from a full disk here.
            self.file = None;
        }
    }

    /// Mark the file as complete once no pipe is left. See `output::print`.
    fn close_pipe(&mut self) {
        self.open_pipes -= 1;
        if self.open_pipes == 0
            && let Some(file) = &self.file
        {
            let _ = fchmod(file, Mode::RUSR);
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
    /// Point the command's output at pipes and start to copy from them. `client` is
    /// the process ID and start time of the `cede run` that asked for the job.
    pub fn start(command: &mut Command, path: &Path, client: (u32, u64)) -> io::Result<Self> {
        let started = Self::start_with(command, path, client);
        // Leave a file alone that something else made.
        if let Err(error) = &started
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            let _ = fs::remove_file(path);
        }
        started
    }

    fn start_with(command: &mut Command, path: &Path, client: (u32, u64)) -> io::Result<Self> {
        let mut saved = Saved::create(path)?;
        let (ended, running) = pipe_with(PipeFlags::CLOEXEC)?;
        let (out, err) = (io::stdout(), io::stderr());
        let (from, to) = pipe_with(PipeFlags::CLOEXEC)?;
        let mut pairs = Vec::with_capacity(2);
        // One pipe keeps the order of what the caller wanted in one place anyway.
        if same_destination(out.as_fd(), err.as_fd())? {
            command.stderr(to.try_clone()?);
        } else {
            let (from, to) = pipe_with(PipeFlags::CLOEXEC)?;
            command.stderr(to);
            pairs.push((from, Reader::open(err.as_fd())?));
        }
        command.stdout(to);
        pairs.push((from, Reader::open(out.as_fd())?));
        saved.open_pipes = pairs.len();
        let saved = Arc::new(Mutex::new(saved));
        let mut threads = Vec::with_capacity(pairs.len());
        for (from, reader) in pairs {
            let copy = Copy {
                from: from.into(),
                reader: Some(reader),
                unread: Vec::new(),
                taken_at: Instant::now(),
                buffer: vec![0; BUFFER_BYTES],
                client: open_client(client),
                ended: ended.try_clone()?,
                saved: Arc::clone(&saved),
            };
            let thread = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || copy.run())?;
            threads.push(thread);
        }
        Ok(Self { running, threads })
    }

    /// The command has ended. Copy what it still left in the pipes.
    pub fn finish(self) {
        drop(self.running);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// A handle that says when the client exits. `None` if it already has.
fn open_client((pid, start_ticks): (u32, u64)) -> Option<OwnedFd> {
    let handle = pidfd_open(
        Pid::from_raw(i32::try_from(pid).ok()?)?,
        PidfdFlags::empty(),
    )
    .ok()?;
    (process_identity(pid) == Some((pid, start_ticks))).then_some(handle)
}

/// Whether both streams go to one place, so that one pipe can serve both.
fn same_destination(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> io::Result<bool> {
    let (a_stat, b_stat) = (fstat(a)?, fstat(b)?);
    if (a_stat.st_dev, a_stat.st_ino) != (b_stat.st_dev, b_stat.st_ino) {
        return Ok(false);
    }
    // Two handles of one file can write at different places in it.
    Ok(
        FileType::from_raw_mode(a_stat.st_mode) != FileType::RegularFile
            || (fcntl_getfl(a)? == fcntl_getfl(b)? && tell(a)? == tell(b)?),
    )
}

/// Where the caller wants a stream. Writes to a pipe, terminal or socket do not wait.
struct Reader {
    to: File,
    socket: bool,
    /// The most to write at once.
    piece: usize,
}

impl Reader {
    fn open(stream: BorrowedFd<'_>) -> io::Result<Self> {
        let stat = fstat(stream)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        // The controlling side of any terminal is this one device, so Cede cannot tell
        // two of them apart, and opening it again makes a new terminal.
        if kind == FileType::CharacterDevice && (major(stat.st_rdev), minor(stat.st_rdev)) == (5, 2)
        {
            return Err(io::Error::other(
                "It goes to the controlling side of a terminal.",
            ));
        }
        let mut reader = Self {
            to: stream.try_clone_to_owned()?.into(),
            socket: kind == FileType::Socket,
            piece: usize::MAX,
        };
        if kind == FileType::Fifo || stream.is_terminal() {
            // The caller shares the flags of its own handle, so leave that one alone.
            let own = open(
                format!("/proc/self/fd/{}", stream.as_raw_fd()),
                OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
                Mode::empty(),
            );
            match own {
                Ok(own) => reader.to = own.into(),
                // A pipe with any room at all takes this much without waiting.
                Err(_) => reader.piece = PIPE_BUF,
            }
        }
        Ok(reader)
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.socket {
            let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
            return Ok(send(&self.to, bytes, flags)?);
        }
        self.to.write(&bytes[..bytes.len().min(self.piece)])
    }
}

/// One pipe of the command.
struct Copy {
    from: File,
    /// `None` once the caller's side has gone.
    reader: Option<Reader>,
    /// Saved, but not yet passed on.
    unread: Vec<u8>,
    /// When the reader last took something, or had nothing to take.
    taken_at: Instant,
    buffer: Vec<u8>,
    /// `None` once the client has exited.
    client: Option<OwnedFd>,
    ended: OwnedFd,
    saved: Arc<Mutex<Saved>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ready {
    Input,
    Ended,
    Reader,
    ClientGone,
}

impl Copy {
    fn run(mut self) {
        let mut open = true;
        loop {
            if self.reader.is_none() {
                self.unread.clear();
            }
            if !open && self.unread.is_empty() {
                return;
            }
            let ready = match self.wait(open) {
                Ok(ready) => ready,
                Err(Errno::INTR) => continue,
                Err(_) => return,
            };
            if self.client.is_none()
                && !self.unread.is_empty()
                && !ready.contains(&Ready::Reader)
                && self.taken_at.elapsed() >= STUCK_READER
            {
                self.reader = None;
            }
            for event in ready {
                match event {
                    Ready::Input => open = self.save(BUFFER_BYTES) > 0,
                    Ready::Ended => {
                        self.save_rest();
                        open = false;
                    }
                    Ready::Reader => self.pass_on(),
                    Ready::ClientGone => {
                        self.client = None;
                        self.taken_at = Instant::now();
                    }
                }
                if !open && matches!(event, Ready::Input | Ready::Ended) {
                    self.saved().close_pipe();
                    // What is left of this round comes back in the next.
                    break;
                }
            }
        }
    }

    /// What happened first. Once the client has gone, this can also be nothing.
    fn wait(&self, open: bool) -> rustix::io::Result<Vec<Ready>> {
        let mut fds = Vec::with_capacity(4);
        let mut events = Vec::with_capacity(4);
        let mut watch = |fd, flags, event| {
            fds.push(PollFd::from_borrowed_fd(fd, flags));
            events.push(event);
        };
        if open {
            if self.unread.len() < BUFFER_BYTES {
                watch(self.from.as_fd(), PollFlags::IN, Ready::Input);
            }
            watch(self.ended.as_fd(), PollFlags::IN, Ready::Ended);
        }
        let mut limit = None;
        if let Some(reader) = &self.reader
            && !self.unread.is_empty()
        {
            watch(reader.to.as_fd(), PollFlags::OUT, Ready::Reader);
            if let Some(client) = &self.client {
                watch(client.as_fd(), PollFlags::IN, Ready::ClientGone);
            } else {
                let left = STUCK_READER.saturating_sub(self.taken_at.elapsed());
                limit = Timespec::try_from(left).ok();
            }
        }
        poll(&mut fds, limit.as_ref())?;
        let seen = fds.iter().map(|fd| !fd.revents().is_empty());
        Ok(events
            .into_iter()
            .zip(seen)
            .filter_map(|(event, seen)| seen.then_some(event))
            .collect())
    }

    fn saved(&self) -> MutexGuard<'_, Saved> {
        self.saved.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read once and save it. Zero means that nothing more can come.
    fn save(&mut self, most: usize) -> usize {
        let count = loop {
            match self.from.read(&mut self.buffer[..most]) {
                Ok(count) => break count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break 0,
            }
        };
        let bytes = &self.buffer[..count];
        self.saved().add(bytes);
        if self.reader.is_some() {
            if self.unread.is_empty() {
                self.taken_at = Instant::now();
            }
            self.unread.extend_from_slice(bytes);
        }
        count
    }

    /// A process the command left behind can hold the pipe open and keep writing. The
    /// command itself left at most one full pipe, so read no more than that.
    fn save_rest(&mut self) {
        let mut left = fcntl_getpipe_size(&self.from).unwrap_or(BUFFER_BYTES);
        while left > 0 {
            let mut fds = [PollFd::new(&self.from, PollFlags::IN)];
            match poll(&mut fds, Some(&NO_WAIT)) {
                Err(Errno::INTR) => continue,
                Ok(1..) => {}
                _ => return,
            }
            match self.save(left.min(BUFFER_BYTES)) {
                0 => return,
                count => left -= count,
            }
        }
    }

    fn pass_on(&mut self) {
        let Some(reader) = &mut self.reader else {
            return;
        };
        match reader.write(&self.unread) {
            Ok(count) if count > 0 => {
                self.unread.drain(..count);
                self.taken_at = Instant::now();
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            _ => self.reader = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_file_is_complete_only_after_every_pipe_and_without_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        for fails in [false, true] {
            let path = dir.path().join(format!("{fails}.out"));
            let mode = || path.metadata().unwrap().permissions().mode() & 0o777;
            let mut saved = Saved::create(&path).unwrap();
            saved.open_pipes = 2;
            saved.add(b"start");
            if fails {
                // This handle cannot write, as if the disk were full.
                saved.file = Some(File::open(&path).unwrap());
                saved.add(b"lost");
            }
            saved.close_pipe();
            assert_eq!(mode(), 0o600);
            saved.close_pipe();
            assert_eq!(mode(), if fails { 0o600 } else { 0o400 });
            assert_eq!(fs::read(&path).unwrap(), b"start");
        }
    }

    #[test]
    fn only_streams_that_write_at_one_place_share_a_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let open = || File::options().create(true).append(true).open(&path);
        let mut log = open().unwrap();
        log.write_all(b"some").unwrap();
        let same = |a: &File, b: &File| same_destination(a.as_fd(), b.as_fd()).unwrap();
        assert!(same(&log, &log.try_clone().unwrap()));
        assert!(!same(&log, &open().unwrap()));
        if let Ok(master) = File::options().write(true).open("/dev/ptmx") {
            assert!(Reader::open(master.as_fd()).is_err());
        }
    }
}
