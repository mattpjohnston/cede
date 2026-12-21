//! Each local connection carries one request. A packet holds the request and
//! all three streams together, so a partial request can never start a command.
use super::{
    LaunchSpec, Outcome, Receipt, ServiceContext, memory, prepare,
    reservations::{Reservations, process_identity_for_raw_pid},
    supervise,
};
use anyhow::{Context, Result, ensure};
use rustix::{
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, Shutdown, SocketAddrUnix,
        SocketFlags, SocketType,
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
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

const SOCKET: &str = "owner.sock";
const MAX_PACKET: usize = 64 * 1024;
const STREAMS: usize = 3;
const VERSION: u8 = 2;

fn socket() -> Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

fn peer(connection: &OwnedFd) -> Result<Option<(u32, u64)>> {
    let credentials = socket_peercred(connection)?;
    ensure!(
        credentials.uid == getuid(),
        "The other endpoint belongs to a different user."
    );
    // Do not move a request out of any caller boundary, including a sibling
    // scope with a stricter limit than the service's own scope.
    let pid = credentials.pid.as_raw_pid();
    let identity = process_identity_for_raw_pid(pid);
    let peer_cgroup = fs::read(format!("/proc/{pid}/cgroup"))
        .context("Cannot verify the peer cgroup. Nothing started.")?;
    let self_cgroup = fs::read("/proc/self/cgroup")
        .context("Cannot verify the local cgroup. Nothing started.")?;
    ensure!(
        peer_cgroup == self_cgroup,
        "The client and service must share a cgroup. Nothing started."
    );
    Ok(identity)
}

fn read_replies(client: &OwnedFd, pre_send: bool) -> Result<u8> {
    let mut reply = vec![0; MAX_PACKET];
    loop {
        let count = match rustix::io::read(client, &mut reply[..]) {
            Ok(count) => count,
            Err(_) if pre_send => {
                anyhow::bail!(
                    "The service closed the connection before receiving the request. Nothing started."
                );
            }
            Err(error) => {
                return Err(error).context(
                    "Cede lost contact with the service. Check the receipt before retrying.",
                );
            }
        };
        match &reply[..count] {
            [] if pre_send => {
                anyhow::bail!(
                    "The service closed the connection before receiving the request. Nothing started."
                );
            }
            [] => anyhow::bail!("The service disconnected. Check the receipt before retrying."),
            [code] => return Ok(*code),
            message => eprintln!("{}", String::from_utf8_lossy(message)),
        }
    }
}

pub fn submit(
    state: &Path,
    bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    args: &[OsString],
) -> Result<u8> {
    let client = socket()?;
    net::connect(&client, &SocketAddrUnix::new(state.join(SOCKET))?)
        .context("Cannot reach the Cede service. Nothing started.")?;
    peer(&client)?;
    // Unix paths and arguments can contain non-UTF-8 bytes, but never NUL.
    let mut packet = vec![VERSION];
    packet.extend_from_slice(&bytes.get().to_be_bytes());
    packet.extend_from_slice(&limit_bytes.map_or(0, NonZeroU64::get).to_be_bytes());
    packet.extend_from_slice(std::env::current_dir()?.as_os_str().as_bytes());
    for arg in args {
        packet.push(0);
        packet.extend_from_slice(arg.as_bytes());
    }
    ensure!(
        packet.len() <= MAX_PACKET,
        "The service request exceeds 64 KiB. Nothing started."
    );
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("Cannot open /dev/null. Nothing started.")?;
    let (input, output, error) = (io::stdin(), io::stdout(), io::stderr());
    let streams = [input.as_fd(), output.as_fd(), error.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(STREAMS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&streams)),
        "Cannot pass the command streams."
    );
    if let Err(error) = net::sendmsg(
        &client,
        &[IoSlice::new(&packet)],
        &mut control,
        SendFlags::NOSIGNAL,
    ) {
        if matches!(
            error,
            rustix::io::Errno::PIPE | rustix::io::Errno::CONNRESET
        ) {
            // The service rejected or closed the socket before reading the request.
            return read_replies(&client, true);
        }
        return Err(error).context("Cannot send the request to the Cede service. Nothing started.");
    }
    // Release the client's stdin and stdout descriptors once the service owns
    // them so closing child pipes delivers EOF before the client exits.
    if let Err(error) = rustix::stdio::dup2_stdin(&null) {
        eprintln!("cede: Cannot redirect client stdin to /dev/null: {error}");
    }
    if let Err(error) = rustix::stdio::dup2_stdout(&null) {
        eprintln!("cede: Cannot redirect client stdout to /dev/null: {error}");
    }
    drop(null);
    // Diagnostics arrive before the one-byte exit status. Never resubmit if
    // the connection is lost after the request crossed the socket.
    read_replies(&client, false)
}

struct ServiceState {
    dir: PathBuf,
    reservations: Reservations,
}

fn handle(connection: &OwnedFd, service: &ServiceState) -> Result<u8> {
    let peer = peer(connection)?;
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
        "The service request was truncated."
    );
    let [VERSION, size @ ..] = &packet[..msg.bytes] else {
        anyhow::bail!("The service request version is unsupported.");
    };
    let (size, rest) = size
        .split_at_checked(8)
        .context("The service request is missing a memory estimate.")?;
    let bytes = NonZeroU64::new(u64::from_be_bytes(size.try_into()?))
        .context("The service request is missing a memory estimate.")?;
    let (limit, fields) = rest
        .split_at_checked(8)
        .context("The service request is missing a memory limit field.")?;
    let limit_bytes = NonZeroU64::new(u64::from_be_bytes(limit.try_into()?));
    let mut fields = fields.split(|&b| b == 0).map(OsStr::from_bytes);
    let dir = Path::new(
        fields
            .next()
            .context("The service request is missing a working directory.")?,
    );
    ensure!(dir.is_absolute(), "The working directory must be absolute.");
    let program = fields
        .next()
        .context("The service request is missing a command.")?;
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        anyhow::bail!("The service request is missing command streams.");
    };
    let (Some(input), Some(output), Some(error), None) =
        (fds.next(), fds.next(), fds.next(), fds.next())
    else {
        anyhow::bail!("The service request must include three command streams.");
    };
    let spec = LaunchSpec {
        dir: Some(dir.to_path_buf()),
        program: program.to_os_string(),
        args: fields.map(OsStr::to_os_string).collect(),
        stdio: Some((input, output, error)),
        limit_bytes,
    };
    let ctx = ServiceContext {
        reservations: &service.reservations,
        peer,
    };
    supervise(&service.dir, bytes, spec, Some(&ctx), |receipt| {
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

fn reject(connection: &OwnedFd, message: &[u8]) {
    // Drain any unread request packets before closing so the kernel does not
    // signal ECONNRESET and hide the refusal message from the client.
    let _ = net::shutdown(connection, Shutdown::Read);
    let mut discard = [0u8; 1];
    while matches!(
        net::recv(
            connection,
            &mut discard,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC
        ),
        Ok((_, n)) if n > 0
    ) {}
    reply(connection, message);
    reply(connection, &[1]);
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
    let slot = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    slot.try_lock()
        .context("Another Cede command is active in this state directory.")?;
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
    drop(slot);
    eprintln!("cede: service ready");
    let service = Arc::new(ServiceState {
        dir: state.to_owned(),
        reservations: Reservations::new(),
    });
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
        // Bound concurrent active commands and admission checks.
        if Arc::strong_count(&service) > 4 {
            reject(
                &connection,
                b"cede: The service cannot accept another request. Nothing started.",
            );
            continue;
        }
        let connection = Arc::new(connection);
        let handler_connection = Arc::clone(&connection);
        let service = Arc::clone(&service);
        if let Err(error) = thread::Builder::new().spawn(move || {
            match handle(&handler_connection, &service) {
                Ok(code) => reply(&handler_connection, &[code]),
                Err(error) => {
                    reject(&handler_connection, format!("cede: {error:#}").as_bytes());
                }
            }
            drop(service);
            drop(handler_connection);
        }) {
            eprintln!("cede: Cannot start a request handler: {error}");
            reject(
                &connection,
                b"cede: The service cannot start a request handler. Nothing started.",
            );
        }
    }
}
