//! The hidden `cede __start` process of a service job. It takes on the settings of the
//! caller, then becomes the command.
//!
//! The parent of the job cannot do this itself. It has the output and the exit to save,
//! and a low limit of the caller could stop it.
use super::caller::CallerEnv;
use anyhow::{Context, Result};
use rustix::{
    io::fcntl_dupfd_cloexec,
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
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Child, Command},
};

/// The longest reason that a starter gives for not starting the command.
const MAX_REASON: usize = 4096;

/// A starter for this command. Its program is this very build of Cede, even if the file
/// was replaced since.
pub fn starter(program: &OsStr, args: &[OsString]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.args(["__start", "--"]).arg(program).args(args);
    command
}

/// Start the starter and wait until it has become the command.
pub fn spawn(mut starter: Command, env: CallerEnv) -> io::Result<Child> {
    let (ours, theirs) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    // The socket takes the place of stdin, so the starter gets the real one through it.
    let fds = [stdin(), env.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    control.push(SendAncillaryMessage::ScmRights(&fds));
    sendmsg(
        &ours,
        &[IoSlice::new(&[0])],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    let mut child = starter.stdin(theirs).spawn()?;
    // Only the starter may hold the other end now, and the ends of the output pipes. The
    // socket closes when the starter becomes the command, or if it dies, which its exit
    // will tell.
    drop((starter, env));
    let mut reason = [0; MAX_REASON];
    let (length, _) = recv(&ours, &mut reason[..], RecvFlags::empty())?;
    if length == 0 {
        return Ok(child);
    }
    child.wait()?;
    Err(io::Error::other(
        String::from_utf8_lossy(&reason[..length]).into_owned(),
    ))
}

/// Become the command. Returns only if that failed.
pub fn become_command(command: &[OsString]) -> Result<u8> {
    let sock = fcntl_dupfd_cloexec(stdin(), 3)?;
    let Err(error) = try_become(&sock, command);
    let reason = format!("{error:#}");
    let reason = &reason.as_bytes()[..reason.len().min(MAX_REASON)];
    send(&sock, reason, SendFlags::NOSIGNAL)?;
    Ok(1)
}

fn try_become(sock: &OwnedFd, command: &[OsString]) -> Result<Infallible> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    recvmsg(
        sock,
        &mut [IoSliceMut::new(&mut [0])],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        anyhow::bail!("The starter of the command did not receive its input.");
    };
    let mut next = || {
        fds.next()
            .context("The starter of the command lacks a file.")
    };
    dup2_stdin(next()?)?;
    let (settings, vars) = CallerEnv::from_fd(next()?)?.unpack()?;
    let (program, args) = command.split_first().context("missing command")?;
    let mut command = Command::new(program);
    command.args(args).env_clear().envs(vars);
    settings
        .apply()
        .context("Cede cannot give the command the limits of its caller.")?;
    Err(command.exec().into())
}
