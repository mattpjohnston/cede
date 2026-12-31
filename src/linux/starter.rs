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
    os::{fd::OwnedFd, unix::process::CommandExt},
    process::{Child, Command},
};

/// More than the settings need, and the longest reason for not starting the command.
const MAX_MESSAGE: usize = 4096;
/// What a starter sends just before it becomes the command.
const READY: &[u8] = &[0];

/// A starter for this command. Its program is this very build of Cede, even if the file
/// was replaced since.
pub fn starter(program: &OsStr, args: &[OsString]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.args(["__start", "--"]).arg(program).args(args);
    command
}

/// Start the starter and wait until it has become the command.
pub fn spawn(mut starter: Command, env: &CallerEnv) -> Result<Child> {
    let (settings, vars) = env.unpack()?;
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
        &[IoSlice::new(&serde_json::to_vec(&settings)?)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    // It starts with the environment of the command, because a copy of a big one could
    // break the caller's limits.
    let mut child = starter.env_clear().envs(vars).stdin(theirs).spawn()?;
    // Only the starter may hold the other end now, and the ends of the output pipes.
    drop(starter);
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
    // From here on nothing may need more memory, because the limits can be very low.
    send(sock, READY, SendFlags::NOSIGNAL)?;
    Err(command.exec().into())
}
