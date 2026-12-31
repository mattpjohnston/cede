//! The hidden `cede __start` process of a service job. It takes on the settings of the
//! caller, then becomes the command.
//!
//! The parent of the job cannot do this itself. It has the output and the exit to save,
//! and a low limit of the caller could stop it.
use super::caller::{CallerEnv, Settings};
use anyhow::{Context, Result};
use rustix::{
    io::{Errno, fcntl_dupfd_cloexec},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recv, recvmsg, send, sendmsg,
        socketpair,
    },
    stdio::{dup2_stdin, stdin},
};
use std::{
    convert::Infallible,
    ffi::{OsStr, OsString},
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::OwnedFd,
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    process::{Child, Command},
};

/// More than the settings need, and the longest reason for not starting the command.
const MAX_MESSAGE: usize = 4096;
/// What a starter sends just before it becomes the command.
const READY: &[u8] = &[0];
/// The dynamic linker acts on variables such as `LD_PRELOAD` in every program. The starter
/// gets them with this in front of the name, so that only the command acts on them.
const LATER: &str = "CEDE_LATER_";

pub struct Starter {
    pub process: Command,
    settings: Settings,
}

impl Starter {
    pub fn new(program: &OsStr, args: &[OsString], env: CallerEnv) -> Result<Self> {
        let (settings, vars) = env.unpack()?;
        let vars = vars.into_iter().map(|(name, value)| {
            if name.as_bytes().starts_with(b"LD_") {
                let mut later = OsString::from(LATER);
                later.push(name);
                return (later, value);
            }
            (name, value)
        });
        // This very build of Cede, even if the file was replaced since.
        let mut process = Command::new("/proc/self/exe");
        process.args(["__start", "--"]).arg(program).args(args);
        // It starts with the environment of the command, because a copy of a big one could
        // break the caller's limits.
        process.env_clear().envs(vars);
        Ok(Self { process, settings })
    }

    /// Wait until the starter has become the command.
    pub fn start(mut self) -> Result<Child> {
        let (ours, theirs) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        // The socket takes the place of stdin, so the starter gets the real one through it.
        let fds = [stdin()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        control.push(SendAncillaryMessage::ScmRights(&fds));
        sendmsg(
            &ours,
            &[IoSlice::new(&serde_json::to_vec(&self.settings)?)],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        let mut child = self.process.stdin(theirs).spawn()?;
        // Only the starter may hold the other end now, and the ends of the output pipes.
        drop(self.process);
        let mut message = [0; MAX_MESSAGE];
        let mut ready = false;
        loop {
            let length = match recv(&ours, &mut message[..], RecvFlags::empty()) {
                // It died before it read its input.
                Err(Errno::CONNRESET) => 0,
                received => received?.0,
            };
            match &message[..length] {
                // The socket closed because it became the command.
                [] if ready => return Ok(child),
                [] => anyhow::bail!(
                    "The process that starts the command ended too early. {}",
                    child.wait()?
                ),
                READY => ready = true,
                reason => {
                    child.wait()?;
                    anyhow::bail!("{}", String::from_utf8_lossy(reason));
                }
            }
        }
    }
}

/// Become the command. Returns only if that failed.
pub fn become_command(command: &[OsString]) -> Result<u8> {
    let sock = fcntl_dupfd_cloexec(stdin(), 3)?;
    let Err(error) = try_become(&sock, command);
    let reason = format!("{error:#}");
    let reason = &reason.as_bytes()[..reason.len().min(MAX_MESSAGE)];
    send(&sock, reason, SendFlags::NOSIGNAL)?;
    Ok(1)
}

fn try_become(sock: &OwnedFd, command: &[OsString]) -> Result<Infallible> {
    let mut settings = [0; MAX_MESSAGE];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        sock,
        &mut [IoSliceMut::new(&mut settings)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let settings: Settings = serde_json::from_slice(&settings[..received.bytes])?;
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        anyhow::bail!("The starter of the command did not receive its input.");
    };
    dup2_stdin(
        fds.next()
            .context("The starter of the command lacks stdin.")?,
    )?;
    let (program, args) = command.split_first().context("missing command")?;
    let mut command = Command::new(program);
    command.args(args);
    for (name, value) in std::env::vars_os() {
        if let Some(own) = name.as_bytes().strip_prefix(LATER.as_bytes()) {
            command.env_remove(&name).env(OsStr::from_bytes(own), value);
        }
    }
    // Stand in for a starter that is slow to get here.
    #[cfg(debug_assertions)]
    if let Some(hold) = std::env::var_os("CEDE_TEST_START_HOLD") {
        while std::path::Path::new(&hold).exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    settings
        .apply()
        .context("Cede cannot give the command the limits of its caller.")?;
    // From here on nothing should need much memory, because the limits can be very low.
    send(sock, READY, SendFlags::NOSIGNAL)?;
    Err(command.exec().into())
}
