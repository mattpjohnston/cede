//! The hidden `cede __start` process of a service job. It takes on the settings of the
//! caller, then becomes the command.
//!
//! The parent of the job cannot do this itself. It has the output and the exit to save,
//! and a low limit of the caller could stop it.
use super::caller::CallerEnv;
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
    hint::black_box,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Child, Command},
};

/// The longest reason for not starting the command.
const MAX_MESSAGE: usize = 4096;
/// What a starter sends just before it becomes the command.
const READY: &[u8] = &[0];

pub struct Starter {
    pub process: Command,
    env: CallerEnv,
}

impl Starter {
    pub fn new(program: &OsStr, args: &[OsString], env: CallerEnv) -> Self {
        // This very build of Cede, even if the file was replaced since. Without its own name it
        // would take itself for a link to Cede.
        let mut process = Command::new("/proc/self/exe");
        process
            .arg0("cede")
            .args(["__start", "--"])
            .arg(program)
            .args(args);
        // Every program acts on variables such as `LD_PRELOAD` as it starts. Here only the
        // command may do so.
        process.env_clear();
        Self { process, env }
    }

    /// Wait until the starter has become the command.
    pub fn start(self) -> Result<Child> {
        let Self { mut process, env } = self;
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
        let mut child = process.stdin(theirs).spawn()?;
        // Only the starter may hold the other end now, the ends of the output pipes, and
        // the environment.
        drop((process, env));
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
    let (Some(input), Some(env)) = (fds.next(), fds.next()) else {
        anyhow::bail!("The starter of the command lacks stdin or the environment.");
    };
    dup2_stdin(input)?;
    let (settings, vars) = CallerEnv::from_fd(env)?.unpack()?;
    // Stand in for a starter that is slow to get here.
    #[cfg(debug_assertions)]
    if let Some((_, hold)) = vars.iter().find(|var| var.0 == "CEDE_TEST_START_HOLD") {
        while std::path::Path::new(hold).exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    let copy = vars
        .iter()
        .map(|(name, value)| 4 * (name.len() + value.len()) + 512)
        .sum();
    let (program, args) = command.split_first().context("missing command")?;
    let mut command = Command::new(program);
    command.args(args).env_clear().envs(vars);
    settings
        .apply()
        .context("Cede cannot give the command the limits of its caller.")?;
    // `exec` copies the environment once more. Under a very low limit that could end this
    // process after it said that it was ready, so find out first.
    let mut room = Vec::<u8>::new();
    room.try_reserve_exact(copy)
        .ok()
        .context("The memory limit of the caller leaves no room to start the command.")?;
    drop(black_box(room));
    send(sock, READY, SendFlags::NOSIGNAL)?;
    Err(command.exec().into())
}
