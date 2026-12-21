//! One request per local connection. A packet holds the request and all three
//! streams together, so a partial request can never start a command.
use super::{Outcome, Receipt, memory, prepare, supervise};
use anyhow::{Context, Result, ensure};
use rustix::{
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType,
        sockopt::{Timeout, set_socket_timeout, socket_peercred},
    },
    process::getuid,
};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::FileTypeExt},
    },
    path::Path,
    process::Command,
    sync::Arc,
    thread,
    time::Duration,
};

const SOCKET: &str = "owner.sock";
const MAX_PACKET: usize = 64 * 1024;
const STREAMS: usize = 3;
const VERSION: u8 = 1;

fn socket() -> Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

fn peer(connection: &OwnedFd) -> Result<()> {
    let credentials = socket_peercred(connection)?;
    ensure!(
        credentials.uid == getuid(),
        "The other endpoint belongs to a different user."
    );
    // Do not move a request out of any caller boundary, including a sibling
    // scope with a stricter limit than the service's own scope.
    let pid = credentials.pid.as_raw_pid();
    ensure!(
        fs::read(format!("/proc/{pid}/cgroup"))? == fs::read("/proc/self/cgroup")?,
        "The client and service must share a cgroup. Nothing started."
    );
    Ok(())
}

pub fn submit(state: &Path, bytes: NonZeroU64, args: &[OsString]) -> Result<u8> {
    let client = socket()?;
    net::connect(&client, &SocketAddrUnix::new(state.join(SOCKET))?)
        .context("Cannot reach the Cede service. Nothing started.")?;
    peer(&client)?;
    // Unix paths and arguments can contain non-UTF-8 bytes, but never NUL.
    let mut packet = vec![VERSION];
    packet.extend_from_slice(&bytes.get().to_be_bytes());
    packet.extend_from_slice(std::env::current_dir()?.as_os_str().as_bytes());
    for arg in args {
        packet.push(0);
        packet.extend_from_slice(arg.as_bytes());
    }
    ensure!(
        packet.len() <= MAX_PACKET,
        "The service request exceeds 64 KiB. Nothing started."
    );
    let (input, output, error) = (io::stdin(), io::stdout(), io::stderr());
    let streams = [input.as_fd(), output.as_fd(), error.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(STREAMS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&streams)),
        "Cannot pass the command streams."
    );
    net::sendmsg(
        &client,
        &[IoSlice::new(&packet)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    // Diagnostics arrive before the one-byte exit status. Never resubmit if
    // the connection is lost after the request crossed the socket.
    let mut reply = vec![0; MAX_PACKET];
    loop {
        let count = rustix::io::read(&client, &mut reply[..])
            .context("Cede lost contact with the service. Check the receipt before retrying.")?;
        match &reply[..count] {
            [] => anyhow::bail!("The service disconnected. Check the receipt before retrying."),
            [code] => return Ok(*code),
            message => eprintln!("{}", String::from_utf8_lossy(message)),
        }
    }
}

fn handle(connection: &OwnedFd, state: &Path) -> Result<u8> {
    set_socket_timeout(connection, Timeout::Recv, Some(Duration::from_secs(3)))?;
    let mut packet = vec![0; MAX_PACKET];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(STREAMS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = net::recvmsg(
        connection,
        &mut [IoSliceMut::new(&mut packet)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    ensure!(
        !msg.flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "Incomplete service request."
    );
    let [VERSION, size @ ..] = &packet[..msg.bytes] else {
        anyhow::bail!("Unknown service request.");
    };
    let (size, fields) = size
        .split_at_checked(8)
        .context("Missing memory request.")?;
    let bytes =
        NonZeroU64::new(u64::from_be_bytes(size.try_into()?)).context("Missing memory request.")?;
    let mut fields = fields.split(|&b| b == 0).map(OsStr::from_bytes);
    let dir = Path::new(fields.next().context("Missing working directory.")?);
    ensure!(dir.is_absolute(), "The working directory must be absolute.");
    let program = fields.next().context("Missing command.")?;
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        anyhow::bail!("Missing command streams.");
    };
    let (Some(input), Some(output), Some(error), None) =
        (fds.next(), fds.next(), fds.next(), fds.next())
    else {
        anyhow::bail!("Expected three command streams.");
    };
    peer(connection)?;
    let mut command = Command::new(program);
    command
        .args(fields)
        .current_dir(dir)
        .stdin(input)
        .stdout(output)
        .stderr(error);
    supervise(state, bytes, &mut command, |receipt| {
        let mut message = format!("cede: receipt {}", receipt.id);
        if matches!(receipt.outcome, Outcome::Deferred { .. }) {
            use std::fmt::Write;
            let _ = write!(message, "\n{receipt}");
        }
        reply(connection, message.as_bytes());
    })
}

fn reply(connection: &OwnedFd, data: &[u8]) {
    // A disconnected client cannot cancel a command or prevent exit collection.
    let _ = net::send(connection, data, SendFlags::NOSIGNAL | SendFlags::DONTWAIT);
}

fn check_recovery(state: &Path) -> Result<()> {
    let directory = File::open(state)?;
    directory.lock()?;
    for (_, path, id) in super::receipt_files(state)? {
        let saved: Receipt = serde_json::from_slice(&fs::read(path)?)?;
        saved.validate(id)?;
        ensure!(
            !matches!(saved.outcome, Outcome::Uncollected),
            "Receipt {id} has no final result. Check the earlier command before restarting the service."
        );
    }
    Ok(())
}

pub fn serve(state: &Path) -> Result<u8> {
    prepare(state)?;
    let owner = File::options()
        .create(true)
        .append(true)
        .open(state.join("owner.lock"))?;
    owner
        .try_lock()
        .context("Cannot claim this state directory. Check for another service.")?;
    memory()?;
    check_recovery(state)?;
    let path = state.join(SOCKET);
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(
            meta.file_type().is_socket(),
            "The service path is not a socket."
        );
        fs::remove_file(&path)?;
    }
    let listener = socket()?;
    net::bind(&listener, &SocketAddrUnix::new(path)?)?;
    net::listen(&listener, 4)?;
    eprintln!("cede: service ready");
    let state = Arc::new(state.to_owned());
    loop {
        let connection = match net::accept_with(&listener, SocketFlags::CLOEXEC) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                // Admission failures must not take down the exit collector.
                eprintln!("cede: Cannot accept a request: {error}");
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        // One active command plus a bounded number of short admission checks.
        if Arc::strong_count(&state) > 4 {
            reply(
                &connection,
                b"cede: The service cannot accept another request. Nothing started.",
            );
            reply(&connection, &[1]);
            continue;
        }
        let state = Arc::clone(&state);
        if let Err(error) = thread::Builder::new().spawn(move || {
            let code = handle(&connection, &state).unwrap_or_else(|error| {
                reply(&connection, format!("cede: {error:#}").as_bytes());
                1
            });
            reply(&connection, &[code]);
        }) {
            eprintln!("cede: Cannot start a request handler: {error}");
        }
    }
}
