//! One host-owned shell command in a Linux guest. The stdin pipe is the host's lease, not the
//! shell's input. Bubblewrap and Landlock must both succeed before the script is interpreted.

use std::{
    ffi::CString,
    fs::File,
    io::{self, Write as _},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::FileTypeExt as _, process::ExitStatusExt},
    },
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    net::unix::pipe::Receiver,
};

use crate::{
    permission::Permission,
    subshell::{
        self, MountRoot, REQUEST_BYTES, Request, SCRATCH_ID_BYTES, SCRATCH_LEASE, SCRATCH_ROOT,
        Scratch,
    },
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SETUP_READY: u8 = 1;
const SETUP_STARTED: u8 = 2;
const BUBBLEWRAP: &str = "/usr/bin/bwrap";
const SHELL: &str = "/bin/sh";
const WORKING_DIRECTORY: &str = "/workspace";
const REFERENCES: &str = "/references";
const TEMPORARY_DIRECTORY: &str = "/tmp";
const RUNTIME_DIRECTORIES: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];
const LOADER_CACHE: &str = "/etc/ld.so.cache";
/// The one file a command with the network open still needs from the distro's own `/etc`: the
/// resolver configuration its libc reads. The sandbox root is a private tmpfs holding only what
/// the runner binds in, so the distro's file is filtered to its `nameserver` and `search` lines
/// and bound back in read-only; see [`filtered_resolver`] and [`resolver_source`].
const RESOLVER_FILE: &str = "/etc/resolv.conf";
/// The most resolver configuration a command is handed, in bytes and in kept lines: a distro's
/// real file is a handful of lines, and anything larger is not resolver configuration.
const RESOLVER_BYTES: usize = 4 * crate::text::KIB;
const RESOLVER_LINES: usize = 24;
/// The second thing from the distro's own `/etc` a command with the network open needs: the
/// certificate authorities its TLS stacks verify against. Every stack looks in a place the
/// distro compiled in — a bundle file, a hashed directory, or both — and the sandbox root
/// holds no `/etc` for any of them to find, so the distro's trust directory is bound back in
/// read-only at the same path it was read from, for the same reason the resolver is. The
/// directory holds public certificates and nothing else, so it is bound whole rather than
/// filtered file by file; see [`trust_store`].
///
/// Where a distro keeps that directory is its own choice, and the choices in use are a small
/// closed set, each the directory its stacks are compiled to read:
///
/// - `/etc/ssl/certs`: Debian and derivatives, Void, Arch (the `update-ca-trust` man page's classic
///   directory), and Alpine with the full `ca-certificates` package installed.
/// - `/etc/pki/tls/certs`: Fedora/RHEL and derivatives, whose `update-ca-trust` man page names it
///   the classic directory holding the bundle symlink and the hash links. Since Fedora 42 the
///   hashed directory is the default OpenSSL store — the bundle file `cert.pem` was dropped
///   precisely so the directory is what loads.
/// - `/etc/ca-certificates/extracted`: Arch's extracted store, where `update-ca-trust` writes the
///   per-certificate files and hash links the classic `/etc/ssl/certs` symlinks point at. Only
///   reached where the classic directory is absent, so no distro is bound twice.
///
/// The first candidate that exists and proves to be a trust directory is the one bound; a
/// candidate that exists but does not prove is refused rather than skipped, so a store the
/// distro maintains is never silently replaced by a different distro's spelling.
const TRUST_STORE_DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/ca-certificates/extracted",
];
/// The most trust store a command is handed, in entries and in bytes: a distro's store is a
/// few hundred certificates and a few megabytes of bundle, and anything larger is not the
/// store the distro maintains.
const TRUST_STORE_ENTRIES: usize = 4096;
const TRUST_STORE_BYTES: usize = 16 * crate::text::MIB;
const MASKED_RUNTIME_DIRECTORIES: &[&str] = &["/usr/lib/wsl", "/usr/lib/modules", "/usr/src"];
/// The runner's exit codes travel on the wire contract: the host reads them off the launcher to
/// reconcile its status with the outcome the runner reported.
const RUNNER_ERROR: i32 = subshell::RUNNER_ERROR;
const TIMED_OUT: i32 = subshell::RUNNER_TIMED_OUT;
const CANCELED: i32 = subshell::RUNNER_CANCELED;

/// The guest runner starts in a scrubbed environment, so the platform's own config and data
/// directories are the private paths it has to keep out of the shell's view.
fn guest_directories() -> crate::paths::Directories {
    crate::paths::Directories::new(
        dirs::config_dir().map(|base| base.join("meka")),
        dirs::data_dir().map(|base| base.join("meka")),
    )
}

fn mark_extra_close_on_exec() -> io::Result<()> {
    // SAFETY: this only changes descriptor flags. Stdio is the only implicit inheritance.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn lease() -> Result<Receiver> {
    // SAFETY: `fcntl` returns a new owned descriptor, or an error without allocating one.
    let descriptor = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if descriptor == -1 {
        return Err(io::Error::last_os_error()).context("cannot duplicate the host lease");
    }
    // SAFETY: `descriptor` is the successful duplicate above and is not owned elsewhere.
    let file = unsafe { File::from_raw_fd(descriptor) };
    Receiver::from_file(file).context("the subshell runner requires a host pipe on stdin")
}

async fn read_request(lease: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> Result<Request> {
    let mut frame = Vec::new();
    let bytes = tokio::time::timeout(
        REQUEST_TIMEOUT,
        lease
            .take(REQUEST_BYTES as u64 + 1)
            .read_until(b'\n', &mut frame),
    )
    .await
    .context("the host did not send a subshell request in time")??;
    ensure!(
        bytes <= REQUEST_BYTES && frame.last() == Some(&b'\n'),
        "missing or oversized subshell request"
    );
    let request: Request = serde_json::from_slice(&frame).context("invalid subshell request")?;
    request.validate()?;
    Ok(request)
}

async fn serve() -> Result<i32> {
    let mut lease = BufReader::new(lease()?);
    std::io::stdout().write_all(subshell::hello().as_bytes())?;
    let request = read_request(&mut lease).await?;
    let deadline = tokio::time::Instant::now() + request.timeout();
    if let Some(transfer) = &request.transfer {
        // An upload's or a publish's manifest and bytes follow the request on this pipe, so data
        // there is the transfer arriving. Every other request keeps the pipe as its lease alone.
        if !streams_bytes(transfer) {
            // A valid request does not transfer a lease after the host has already disconnected.
            match futures::poll!(std::pin::pin!(lease.fill_buf())) {
                std::task::Poll::Ready(Ok(_)) => return Ok(CANCELED),
                std::task::Poll::Ready(Err(error)) => return Err(error.into()),
                std::task::Poll::Pending => {}
            }
        }
        return serve_transfer(&mut lease, &request, transfer, deadline).await;
    }
    // A valid request does not transfer a lease after the host has already disconnected.
    match futures::poll!(std::pin::pin!(lease.fill_buf())) {
        std::task::Poll::Ready(Ok(_)) => return Ok(CANCELED),
        std::task::Poll::Ready(Err(error)) => return Err(error.into()),
        std::task::Poll::Pending => {}
    }
    if request.admit {
        return serve_admission(&request);
    }
    // The workspace stays held for the whole command: the descriptors are this run's active lease
    // on it, so the reaper and any removal see it as in use instead of as an expired directory.
    let workspace = match &request.scratch {
        Some(scratch) => Some(prepare_scratch_workspace(scratch, ScratchUse::Execution)?),
        None => None,
    };
    // The resolver source the spawn bound, held for the whole run: Bubblewrap mounts it as it
    // starts, and the guard removes it when this function returns, however it returns.
    let (mut command, stdout, stderr, prepared, start, _resolver) = if request.native.is_some() {
        spawn_native(&request)?
    } else {
        spawn(&request)?
    };
    // The guest proves its sandbox and then asks the host for the one line that permits the start.
    // Setup can outlast both the lease and the deadline, and it runs inside Bubblewrap, so the
    // checks that matter happen here, before the permit, rather than only after the shell has
    // already run.
    // SAFETY: `prepared` is the read end of the pipe this function owns, no other value holds it,
    // and it stays open until the `AsyncFd` is dropped.
    let prepared = unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(prepared, tokio::io::Interest::READABLE)
    }
    .map_err(|error| anyhow::anyhow!("cannot watch the guest readiness pipe: {error:?}"))?;
    let setup = await_marker(&prepared, &mut lease, deadline, SETUP_READY).await;
    let setup = match setup {
        Ok(setup) => setup,
        Err(error) => {
            command.kill_at_once().await;
            return Err(sandbox_diagnostic(stderr, error).await);
        }
    };
    match setup {
        Setup::Canceled => {
            command.kill_at_once().await;
            return Ok(CANCELED);
        }
        Setup::TimedOut => {
            command.kill_at_once().await;
            return Ok(TIMED_OUT);
        }
        Setup::Ready => {}
    }
    // The sandbox is proved; the host learns that and decides whether the command may exist. The
    // permit line carries the remaining budget of the one deadline the host measures from the
    // launch, so the guest spends what the launch left rather than a second full budget.
    if let Err(error) = write_frame(&subshell::Frame::Ready {
        op: request.op.clone(),
    }) {
        eprintln!("meka subshell-runner: cannot report readiness: {error:#}");
        command.kill_at_once().await;
        return Ok(CANCELED);
    }
    let deadline = match await_permit(&mut lease, deadline).await {
        Ok(Some(budget)) => deadline.min(tokio::time::Instant::now() + budget),
        Ok(None) => {
            command.kill_at_once().await;
            return Ok(CANCELED);
        }
        Err(Permit::TimedOut) => {
            command.kill_at_once().await;
            return Ok(TIMED_OUT);
        }
        Err(Permit::Invalid(error)) => {
            command.kill_at_once().await;
            return Err(error);
        }
    };
    // The host permitted the start. The guest re-checks its lease and deadline once more before
    // the namespace process can exist: a withdrawal between the permit and here denies the start.
    match futures::poll!(std::pin::pin!(lease.fill_buf())) {
        std::task::Poll::Ready(Ok(_)) => {
            command.kill_at_once().await;
            return Ok(CANCELED);
        }
        std::task::Poll::Ready(Err(error)) => {
            command.kill_at_once().await;
            return Err(error.into());
        }
        std::task::Poll::Pending => {}
    }
    if tokio::time::Instant::now() >= deadline {
        command.kill_at_once().await;
        return Ok(TIMED_OUT);
    }
    let mut start = File::from(start);
    if let Err(error) = start.write_all(&[SETUP_READY]) {
        command.kill_at_once().await;
        return Err(error).context("cannot start the guest sandbox");
    }
    drop(start);
    // The acknowledgement that a permit became an observed start: the inner runner reports the
    // fork of the namespace process, so `started` says the shell exists, not that it was allowed.
    // No terminal frames are owed before it: a stream that ends at `ready` says the command never
    // started, which is the whole of the truth the host needs there.
    match await_marker(&prepared, &mut lease, deadline, SETUP_STARTED).await {
        Ok(Setup::Ready) => {}
        Ok(Setup::Canceled) => {
            drop(prepared);
            command.kill_at_once().await;
            return Ok(CANCELED);
        }
        Ok(Setup::TimedOut) => {
            drop(prepared);
            command.kill_at_once().await;
            return Ok(TIMED_OUT);
        }
        Err(error) => {
            command.kill_at_once().await;
            return Err(sandbox_diagnostic(stderr, error).await);
        }
    }
    drop(prepared);
    if let Err(error) = write_frame(&subshell::Frame::Started {
        op: request.op.clone(),
    }) {
        eprintln!("meka subshell-runner: cannot report the start: {error:#}");
        command.kill_at_once().await;
        return Ok(CANCELED);
    }
    let (sender, receiver) = tokio::sync::mpsc::channel(COMMAND_FRAME_QUEUE);
    let mut out = tokio::spawn(forward_output(
        stdout,
        subshell::OutputStream::Stdout,
        sender.clone(),
    ));
    let mut err = tokio::spawn(forward_output(
        stderr,
        subshell::OutputStream::Stderr,
        sender.clone(),
    ));
    drop(sender);
    let mut writer = tokio::spawn(write_output_frames(receiver));
    enum End {
        Lease,
        Deadline,
        Status(std::process::ExitStatus),
    }
    let end = tokio::select! {
        biased;
        result = lease.fill_buf() => {
            result?;
            End::Lease
        }
        () = tokio::time::sleep_until(deadline) => End::Deadline,
        status = command.wait() => End::Status(status?),
    };
    // The namespace is ended and reaped here whichever way the run ended. The terminal frames
    // report what that reap observed: a cancellation or a timeout tears the namespace down and the
    // reaped outcome travels in `stopped`, so the host's teardown proof is the guest's own record
    // and never the launcher's end. A reap the kernel did not confirm gets no `stopped` frame, and
    // the host reads the missing proof as unconfirmed.
    let reaped = if matches!(end, End::Status(_)) {
        None
    } else {
        Some(command.kill_at_once_confirmed().await)
    };
    let drained = tokio::time::timeout(COMMAND_DRAIN, async {
        (&mut out).await.context("the output reader panicked")??;
        (&mut err).await.context("the error reader panicked")??;
        Ok::<(), anyhow::Error>(())
    })
    .await;
    if !matches!(drained, Ok(Ok(()))) {
        out.abort();
        err.abort();
    }
    if let Ok(joined) = tokio::time::timeout(COMMAND_DRAIN, &mut writer).await {
        joined.context("the output writer panicked")??;
    } else {
        writer.abort();
    }
    let status = match (&end, reaped) {
        (End::Status(status), _) => Some(*status),
        (_, Some(Some(status))) => Some(status),
        (..) => None,
    };
    let Some(status) = status else {
        // Without a kernel-confirmed reap there is no outcome to report; the missing terminal
        // proof is the honest answer and the host reads it as unconfirmed teardown.
        return Ok(match end {
            End::Deadline => TIMED_OUT,
            _ => CANCELED,
        });
    };
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    if let Err(error) = write_frame(&subshell::Frame::Stopped {
        op: request.op.clone(),
        code,
    }) {
        eprintln!("meka subshell-runner: cannot report the reaped outcome: {error:#}");
    }
    if let Err(error) = write_frame(&subshell::Frame::Done {
        op: request.op.clone(),
    }) {
        eprintln!("meka subshell-runner: cannot report the reaped outcome: {error:#}");
    }
    drop(workspace);
    Ok(match end {
        End::Deadline => TIMED_OUT,
        End::Lease => CANCELED,
        End::Status(_) => code,
    })
}

/// How many command output chunks may wait for the writer before the readers slow down. The bound
/// is what keeps a command that prints faster than the host drains from growing the guest's memory.
const COMMAND_FRAME_QUEUE: usize = 8;
/// How long the guest waits for a command's pipes to reach EOF after it has been reaped, and for
/// the frames already read to be written. A grandchild that inherited a pipe cannot hold the
/// runner past this.
const COMMAND_DRAIN: Duration = Duration::from_secs(5);

/// Read one command stream to its end and hand every chunk to the frame writer in arrival order.
async fn forward_output(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    stream: subshell::OutputStream,
    sender: tokio::sync::mpsc::Sender<(subshell::OutputStream, Vec<u8>)>,
) -> Result<()> {
    use tokio::io::AsyncReadExt as _;

    let mut buffer = vec![0u8; subshell::FRAME_BYTES];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let chunk = buffer.get(..read).unwrap_or_default().to_vec();
        if sender.send((stream, chunk)).await.is_err() {
            return Err(anyhow::anyhow!("the host stopped reading command output"));
        }
    }
}

/// Write the command's output chunks as framed records, one writer so the frames cannot interleave.
async fn write_output_frames(
    mut receiver: tokio::sync::mpsc::Receiver<(subshell::OutputStream, Vec<u8>)>,
) -> Result<()> {
    while let Some((stream, chunk)) = receiver.recv().await {
        let mut stdout = io::stdout().lock();
        let mut frame = serde_json::to_vec(&subshell::Frame::Output {
            stream,
            len: chunk.len() as u64,
        })?;
        frame.push(b'\n');
        stdout.write_all(&frame)?;
        stdout.write_all(&chunk)?;
        stdout.flush()?;
    }
    Ok(())
}

/// What the guest reported before the host allowed it to start.
enum Setup {
    Ready,
    Canceled,
    TimedOut,
}

/// Wait for one marker byte from the sandbox while watching the host lease and the deadline.
///
/// The pipe is read through `AsyncFd` rather than a blocking read so a lease that ends during a
/// slow sandbox setup is answered by killing the command instead of waiting for Bubblewrap to
/// finish. A notice that is not `expected` is a protocol failure, not permission to start.
async fn await_marker(
    prepared: &tokio::io::unix::AsyncFd<OwnedFd>,
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    deadline: tokio::time::Instant,
    expected: u8,
) -> Result<Setup> {
    loop {
        tokio::select! {
            biased;
            result = lease.fill_buf() => {
                result?;
                return Ok(Setup::Canceled);
            }
            () = tokio::time::sleep_until(deadline) => return Ok(Setup::TimedOut),
            ready = prepared.readable() => {
                let mut ready = ready?;
                let marker = ready.try_io(|inner| {
                    let mut marker = [0u8];
                    // SAFETY: the descriptor is open and the buffer is one initialized byte. A
                    // nonblocking pipe returns EAGAIN, which `try_io` reports as would-block.
                    let read = unsafe {
                        libc::read(inner.as_raw_fd(), marker.as_mut_ptr().cast(), 1)
                    };
                    if read == 0 {
                        Err(io::Error::from(io::ErrorKind::UnexpectedEof))
                    } else if read < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(marker[0])
                    }
                });
                match marker {
                    Ok(Ok(marker)) if marker == expected => return Ok(Setup::Ready),
                    Ok(Ok(other)) => bail!("unexpected guest setup marker {other}"),
                    Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Ok(Err(error)) => {
                        return Err(error).context("the guest sandbox did not report readiness")
                    }
                    Err(_would_block) => continue,
                }
            }
        }
    }
}

/// What the sandbox printed before it failed to report readiness, so a setup failure names its
/// own cause instead of leaving the host an unexpected end of file. The sandbox's stderr is piped
/// and otherwise only read once the command is running, so a Bubblewrap or setup refusal would
/// otherwise vanish with the process it came from.
async fn sandbox_diagnostic(
    mut stderr: tokio::process::ChildStderr,
    error: anyhow::Error,
) -> anyhow::Error {
    use tokio::io::AsyncReadExt as _;

    let mut bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), stderr.read_to_end(&mut bytes)).await;
    let printed = String::from_utf8_lossy(&bytes).trim().to_owned();
    if printed.is_empty() {
        error
    } else {
        error.context(format!("the guest sandbox printed: {printed}"))
    }
}

/// What a permit wait ended in when it did not permit anything.
enum Permit {
    /// The deadline passed before a permit arrived.
    TimedOut,
    /// The host wrote something that is not one permit line: a protocol failure, not a start.
    Invalid(anyhow::Error),
}

/// Read the host's one permit line while watching the deadline. The line is the remaining budget
/// of the call; its arrival is the authorization, and a hangup before it is the host withdrawing.
/// Anything readable after this read is a withdrawal again, since the permit is the only thing the
/// host ever writes after the request.
async fn await_permit(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    deadline: tokio::time::Instant,
) -> std::result::Result<Option<Duration>, Permit> {
    let mut line = Vec::new();
    let read = tokio::time::timeout_at(deadline, async {
        lease
            .take(subshell::PERMIT_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await
    })
    .await;
    let read = match read {
        Ok(read) => read.map_err(|error| {
            Permit::Invalid(anyhow::Error::new(error).context("cannot read the start permit"))
        })?,
        Err(_elapsed) => return Err(Permit::TimedOut),
    };
    if read == 0 {
        return Ok(None);
    }
    match subshell::parse_permit(&line) {
        Some(budget) => Ok(Some(budget)),
        None => Err(Permit::Invalid(anyhow::anyhow!(
            "the host wrote something that is not one start permit"
        ))),
    }
}

/// The login environment this uid carries in the distribution: the account's home directory,
/// name and shell from its passwd entry, and the conventional PATH. These are the variables
/// a shell command expects a login to have provided, derived here from the uid alone because
/// nothing trustworthy arrives in this process's environment to derive them from.
fn guest_login_environment() -> Vec<(String, String)> {
    let mut environment = vec![(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    )];
    // SAFETY: getpwuid with this process's own uid; the entry it returns is static storage
    // the caller must copy before any other passwd call, which the reads below do at once.
    let entry = unsafe { libc::getpwuid(libc::getuid()) };
    if !entry.is_null() {
        // SAFETY: a non-null passwd entry holds NUL-terminated strings; each is copied into
        // an owned String before this function returns, while the static entry stays valid.
        let (name, directory, shell) = unsafe {
            (
                c_str((*entry).pw_name),
                c_str((*entry).pw_dir),
                c_str((*entry).pw_shell),
            )
        };
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            environment.push(("USER".to_string(), name.clone()));
            environment.push(("LOGNAME".to_string(), name));
        }
        if let Some(directory) = directory.filter(|directory| !directory.is_empty()) {
            environment.push(("HOME".to_string(), directory));
        }
        if let Some(shell) = shell.filter(|shell| !shell.is_empty()) {
            environment.push(("SHELL".to_string(), shell));
        }
    }
    environment
}

/// One NUL-terminated C string as an owned String, or None for a null pointer.
fn c_str(pointer: *const libc::c_char) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller establishes that pointer is NUL-terminated and stays valid for the
    // copy; this helper only reads through it.
    Some(
        unsafe { std::ffi::CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Fill this process's environment with the login variables it lacks, so the spawns below
/// cull their children's environment from a sane base. The bootstrap launches this runner
/// under an empty environment, whose only export is the shell's PWD; without seeding,
/// commands run with no HOME, USER or PATH of their own, and an empty HOME misdirects the
/// tools that read one. Values already present are never overwritten, and nothing is taken
/// from the inherited environment: every seeded value derives from this uid's passwd entry.
/// Runs before any thread exists, which is what makes setting variables here sound.
fn seed_runner_environment() {
    for (name, value) in guest_login_environment() {
        let present = std::env::var_os(&name).is_some_and(|current| !current.is_empty());
        if !present {
            // SAFETY: no other thread is running yet, so no concurrent environment access
            // can race this write.
            unsafe {
                std::env::set_var(&name, &value);
            }
        }
    }
}

/// Serve a single request without opening any installation state or loading user shell profiles.
pub fn run() -> i32 {
    let result = (|| {
        // A distro's default user may be root. This backend never enters as a privileged user.
        ensure!(
            unsafe { libc::getuid() } != 0 && unsafe { libc::geteuid() } != 0,
            "the subshell runner must run as a non-root guest user"
        );
        seed_runner_environment();
        // An inherited terminal can make Bubblewrap bind the host console into /dev. The host
        // must drain streams it owns, not hand the guest a terminal or an open socket.
        for descriptor in ["/proc/self/fd/1", "/proc/self/fd/2"] {
            ensure!(
                std::fs::metadata(descriptor)?.file_type().is_fifo(),
                "the subshell runner requires host pipes on stdout and stderr"
            );
        }
        mark_extra_close_on_exec()?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(serve())
    })();
    match result {
        Ok(status) => status,
        Err(error) => {
            eprintln!("meka subshell-runner: {error:#}");
            RUNNER_ERROR
        }
    }
}

struct Mount {
    source: File,
    destination: PathBuf,
    writable: bool,
    /// Private directories inside this root, as relative component paths: each is masked behind
    /// its own tmpfs after the root is bound, and each of its ancestors is pinned first.
    masks: Vec<Vec<String>>,
}

/// A drive mount the kernel knows about: the Windows root it serves and where the guest sees it.
/// The translation from a Windows path to a guest path is read from the kernel's own mount table,
/// never assumed from a fixed mount point such as `/mnt/c`.
struct DriveMount {
    windows_root: String,
    point: String,
}

/// Parse `/proc/self/mounts` into the drive mounts it describes. A drive mount is a `9p` mount
/// whose options carry `aname=drvfs` and `path=<windows-root>`. The mount point is unescaped from
/// the octal escapes the kernel uses for bytes a plain field cannot carry; the `path=` value is
/// raw as the options field carries it.
fn parse_mounts(text: &str) -> Vec<DriveMount> {
    let mut drives = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let _source = fields.next();
        let Some(point) = fields.next() else {
            continue;
        };
        let Some(filesystem) = fields.next() else {
            continue;
        };
        let Some(options) = fields.next() else {
            continue;
        };
        if filesystem != "9p" {
            continue;
        }
        let is_drvfs = options
            .split([',', ';'])
            .any(|option| option == "aname=drvfs");
        if !is_drvfs {
            continue;
        }
        let Some(path) = options
            .split([',', ';'])
            .find_map(|option| option.strip_prefix("path="))
        else {
            continue;
        };
        drives.push(DriveMount {
            windows_root: path.to_owned(),
            point: unescape_octal(point),
        });
    }
    drives
}

/// Decode the octal escapes `/proc/self/mounts` uses for bytes a plain field cannot carry, such
/// as a space in a directory name.
fn unescape_octal(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            result.push(ch);
            continue;
        }
        let digits: String = chars.by_ref().take(3).collect();
        if digits.len() == 3
            && let Ok(byte) = u8::from_str_radix(&digits, 8)
        {
            result.push(byte as char);
            continue;
        }
        result.push('\\');
        result.push_str(&digits);
    }
    result
}

fn overlaps(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn open_guest_directory(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let path_text = path
        .to_str()
        .context("a subshell directory must be Unicode")?;
    ensure!(
        path.is_absolute()
            && path != Path::new("/")
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            && !path_text.split('/').any(|part| matches!(part, "." | ".."))
            && !path_text.chars().any(char::is_control),
        "invalid subshell directory: {}",
        path.display()
    );
    let canonical: PathBuf = path.components().collect();
    ensure!(
        !crate::workspace::is_system_root(&canonical, &guest_directories()),
        "not a subshell workspace directory: {}",
        path.display()
    );
    for restricted in RUNTIME_DIRECTORIES
        .iter()
        .copied()
        .chain(["/etc", "/dev", "/proc", "/sys", "/run", "/mnt", "/init"])
    {
        ensure!(
            !overlaps(path, Path::new(restricted)),
            "not a subshell workspace directory: {}",
            path.display()
        );
    }
    let runner = std::fs::read_link("/proc/self/exe").context("cannot locate the guest runner")?;
    ensure!(
        !runner.starts_with(path)
            && !crate::workspace::private_directories(&guest_directories())
                .iter()
                .any(|private| overlaps(path, private)),
        "the subshell directory overlaps Meka's installation: {}",
        path.display()
    );

    // Refuse mount crossings as well as symlinks: an ext4 bind can otherwise alias another root
    // while keeping its new name and its filesystem type. Mount the opened inode, not its name.
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_PATH | libc::O_NOFOLLOW)
        .open("/")?;
    let relative = CString::new(canonical.strip_prefix("/")?.as_os_str().as_bytes())?;
    // SAFETY: an all-zero open_how sets no flags and is a valid extensible syscall argument.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the path and open_how point to initialized objects and the root fd is open.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            relative.as_ptr(),
            &raw const how,
            std::mem::size_of_val(&how),
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open subshell directory {}", path.display()));
    }
    // SAFETY: a successful openat2 returns an unowned descriptor (a nonnegative int).
    let directory = unsafe { File::from_raw_fd(descriptor as libc::c_int) };
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` initializes the output on success and takes an open descriptor.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), status.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error()).context("cannot identify the subshell filesystem");
    }
    // SAFETY: `fstatfs` succeeded above.
    let status = unsafe { status.assume_init() };
    ensure!(
        // `statfs::f_type` is signed on glibc and unsigned on some musl targets.
        status.f_type == 0xef53,
        "subshell roots must be on a Linux-native ext filesystem: {}",
        path.display()
    );
    ensure!(
        std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))? == canonical,
        "the subshell directory changed while opening: {}",
        path.display()
    );
    Ok(directory)
}

/// Resolve a Windows root to the guest path where the kernel has mounted it. The translation reads
/// the kernel's own mount table: the most specific `aname=drvfs` mount whose `path=` is at or
/// above the target wins, and the remaining components are joined beneath its mount point. A
/// spelling the mount table does not cover is refused rather than guessed. Returns the winning
/// mount's Windows root as the mount table spells it, its mount point, and the guest path.
fn resolve_windows_guest_path(
    mounts_text: &str,
    windows: &str,
) -> Result<(String, String, PathBuf)> {
    let (drive, components) = subshell::windows_components(windows)
        .ok_or_else(|| anyhow::anyhow!("invalid Windows path: {windows:?}"))?;
    let drives = parse_mounts(mounts_text);
    let mut best: Option<(usize, &DriveMount, Vec<&str>)> = None;
    for drive_mount in &drives {
        let (mnt_drive, mnt_components) =
            match subshell::windows_components(&drive_mount.windows_root) {
                Some(parts) => parts,
                None => continue,
            };
        if !mnt_drive.eq_ignore_ascii_case(&drive) {
            continue;
        }
        if mnt_components.len() > components.len() {
            continue;
        }
        let prefix_matches = mnt_components
            .iter()
            .zip(&components)
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
        if !prefix_matches {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(len, ..)| mnt_components.len() > *len)
        {
            let Some(remaining) = components.get(mnt_components.len()..) else {
                continue;
            };
            best = Some((mnt_components.len(), drive_mount, remaining.to_vec()));
        }
    }
    let (_, drive_mount, remaining) = best.ok_or_else(|| {
        anyhow::anyhow!("the Windows directory {windows:?} is not mounted into this guest")
    })?;
    let mut guest_path = PathBuf::from(&drive_mount.point);
    for part in remaining {
        guest_path.push(part);
    }
    Ok((
        drive_mount.windows_root.clone(),
        drive_mount.point.clone(),
        guest_path,
    ))
}

/// Open a Windows-backed mount: resolve the guest view from the kernel's mount table, open the
/// directory without crossing symlinks or filesystems, and verify the opened descriptor against
/// the file identity the request carries before it is trusted. The verification reads the opened
/// descriptor, not the path: the identity names the object, so a path that resolves to a
/// different directory fails closed.
fn open_windows_directory(root: &subshell::WindowsRoot) -> Result<(File, PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mounts_text = std::fs::read_to_string("/proc/self/mounts")
        .context("cannot read the guest mount table")?;
    let (mount_windows_root, point, guest_path) =
        resolve_windows_guest_path(&mounts_text, &root.windows)?;
    let canonical: PathBuf = guest_path.components().collect();
    ensure!(
        !crate::workspace::is_system_root(&canonical, &guest_directories()),
        "not a subshell workspace directory: {}",
        guest_path.display()
    );
    let runner = std::fs::read_link("/proc/self/exe").context("cannot locate the guest runner")?;
    ensure!(
        !runner.starts_with(&canonical)
            && !crate::workspace::private_directories(&guest_directories())
                .iter()
                .any(|private| overlaps(&canonical, private)),
        "the subshell directory overlaps Meka's installation: {}",
        guest_path.display()
    );

    // Cross into the drive mount at its own mount point, then open only beneath it: the crossing
    // is deliberate, and RESOLVE_NO_XDEV keeps the walk inside the drive filesystem afterwards.
    let rootfs = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_PATH | libc::O_NOFOLLOW)
        .open("/")?;
    let mount_point = PathBuf::from(&point);
    let mount_relative = mount_point.strip_prefix("/")?;
    let mount_fd = openat2_beneath(&rootfs, mount_relative, true)?;
    let remainder = canonical.strip_prefix(&mount_point)?;
    let directory = if remainder.as_os_str().is_empty() {
        openat2_beneath(&mount_fd, Path::new("."), false)?
    } else {
        openat2_beneath(&mount_fd, remainder, false)?
    };

    // The verification on the opened descriptor, in three legs. The host pinned the directory's
    // file identity when it admitted the request and read the same identity for every ancestor of
    // the spelling through handles it still holds, so the drive mount's root is named in `roots`
    // and nothing along the chain can be renamed or replaced while the call stands. The third
    // leg runs always; the first two are alternatives, and either one standing verifies the
    // identity half.
    //
    // The first leg folds the identity forward through the derivations this platform's drive
    // mounts are known to turn file identity into guest inodes with: the 64-bit index under a
    // constant offset on NTFS, and both halves of the wider identity packed under a type tag on
    // ReFS. The opened directory's inode must be one of those forms; a platform deriving its
    // inodes some other way fails this leg, and stands only if the second leg's calibration
    // holds.
    let low = root.file_index;
    let high = root.file_index_high;
    let mut opened: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the directory fd is open and the stat buffer is writable for the call.
    if unsafe { libc::fstat(directory.as_raw_fd(), &raw mut opened) } != 0 {
        return Err(io::Error::last_os_error())
            .context("cannot read the Windows-backed mount's file identity");
    }
    let opened_ino = opened.st_ino as u64;
    let mut derived = vec![low, low.wrapping_add(2)];
    for tag in 2..=4u64 {
        derived.push((tag << 60) | ((low << 12) | high));
        derived.push((tag << 60) | ((low << 12) | high.wrapping_add(2)));
    }
    let mut verified = derived.contains(&opened_ino);
    // The second leg compares identity distances against the mounted drive root, which needs no
    // assumption about the derivation beyond one constant per volume: the opened directory minus
    // the mount root in the guest's view must equal the pinned directory minus the pinned mount
    // root. A request whose chain names no entry for the resolved mount root has no calibration
    // for this leg, and the first leg stands alone. Only the low half of the wider identity is
    // compared here, so the leg stands only when both pinned identities carry no high half:
    // with one present, equal low halves could hide different files.
    if let Some(pinned_root) = root
        .roots
        .iter()
        .find(|entry| subshell::windows_spelling_eq(&entry.windows, &mount_windows_root))
    {
        let point_c = CString::new(point.as_bytes())?;
        let mut mounted: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the mount point is a NUL-terminated path and the stat buffer is writable for
        // the call.
        if unsafe { libc::stat(point_c.as_ptr(), &raw mut mounted) } != 0 {
            return Err(io::Error::last_os_error())
                .context("cannot read the drive mount root's file identity");
        }
        verified |= root.file_index_high == 0
            && pinned_root.file_index_high == 0
            && opened_ino.wrapping_sub(mounted.st_ino as u64)
                == root.file_index.wrapping_sub(pinned_root.file_index);
    }
    ensure!(
        verified,
        "the Windows-backed mount does not carry the identity the host admitted: {}",
        guest_path.display()
    );
    // The third leg is the inversion: the opened object's own name must invert to the admitted
    // spelling. The descriptor's true path, read back through the kernel rather than trusted from
    // the walk, mapped through the same drive mount, must carry the admitted tail in the very case
    // the host pinned: an exact compare, not the case-insensitive match Windows resolution
    // allows, so a case alias cannot stand in for the directory the host admitted.
    let true_path = std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .context("cannot read the Windows-backed mount's own path")?;
    let under = true_path
        .strip_prefix(&mount_point)
        .context("the opened directory is not under the drive mount it resolved through")?;
    let true_tail: Option<Vec<&std::ffi::OsStr>> = under
        .components()
        .map(|part| match part {
            std::path::Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    let true_tail = true_tail.context("the opened directory's path is not a plain directory")?;
    let (_, mount_comps) = subshell::windows_components(&mount_windows_root)
        .ok_or_else(|| anyhow::anyhow!("invalid Windows mount root {mount_windows_root:?}"))?;
    let (_, wire_comps) = subshell::windows_components(&root.windows)
        .ok_or_else(|| anyhow::anyhow!("invalid Windows directory: {:?}", root.windows))?;
    let wire_tail = wire_comps
        .get(mount_comps.len().min(wire_comps.len())..)
        .unwrap_or_default();
    ensure!(
        wire_tail.len() == true_tail.len()
            && std::iter::zip(wire_tail, &true_tail)
                .all(|(wire, opened)| wire.as_bytes() == opened.as_bytes()),
        "the Windows-backed mount is not the directory the host admitted: {}",
        guest_path.display()
    );

    Ok((directory, canonical))
}

/// Open `relative` beneath an already-open directory. When `cross_mounts` is true the walk may
/// cross onto another filesystem (the deliberate rootfs-to-drive-mount crossing); when false it
/// must stay inside the filesystem it started in.
fn openat2_beneath(root: &File, relative: &Path, cross_mounts: bool) -> Result<File> {
    let relative = CString::new(relative.as_os_str().as_bytes())?;
    // SAFETY: an all-zero open_how sets no flags and is a valid extensible syscall argument.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_SYMLINKS
        | if cross_mounts {
            0
        } else {
            libc::RESOLVE_NO_XDEV
        };
    // SAFETY: the path and open_how point to initialized objects and the root fd is open.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            relative.as_ptr(),
            &raw const how,
            std::mem::size_of_val(&how),
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error())
            .context("cannot open the subshell directory safely");
    }
    // SAFETY: a successful openat2 returns an unowned descriptor (a nonnegative int).
    Ok(unsafe { File::from_raw_fd(descriptor as libc::c_int) })
}

/// The workspace directory name one scratch handle owns: lowercase hex of the fixed byte length,
/// so the reaper only ever touches directories the host created for a handle.
fn scratch_name(text: &str) -> Option<&str> {
    (text.len() == SCRATCH_ID_BYTES * 2
        && text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
    .then_some(text)
}

/// The bytes a scratch workspace occupies on disk, measured from the opened directory so a name
/// swapped after the open cannot point the measurement at another tree. Sparse files count what
/// they use, so a command cannot hold a quota hostage with a hole; symlinks and special files
/// count nothing because nothing will follow them.
fn scratch_bytes(directory: &File) -> Result<u64> {
    scratch_bytes_at(directory, 0)
}

/// The recursive half of [`scratch_bytes`], refusing a tree nested past the transfer depth
/// before it recurses into it, as the removal walk does.
fn scratch_bytes_at(directory: &File, depth: usize) -> Result<u64> {
    ensure!(
        depth <= subshell::MAX_TRANSFER_DEPTH,
        "a scratch workspace nests deeper than the measurement walk follows"
    );
    let mut total = 0u64;
    for name in directory_names(directory, subshell::MAX_TRANSFER_ENTRIES)? {
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the directory descriptor, NUL-terminated name and output are valid.
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                &mut status,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == -1
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("cannot measure {}", name.to_string_lossy()));
        }
        match status.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                let child = open_child(directory, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                total = total.saturating_add(scratch_bytes_at(&child, depth + 1)?);
            }
            libc::S_IFREG => {
                total = total.saturating_add((status.st_blocks.max(0) as u64).saturating_mul(512));
            }
            _ => {}
        }
    }
    Ok(total)
}

/// An opened scratch workspace: the root that holds it, the workspace directory itself, and the
/// name under that root. Holding the descriptors is what makes the name private while it is used.
struct ScratchWorkspace {
    root: File,
    directory: File,
    name: CString,
}

impl ScratchWorkspace {
    /// Remove the workspace this value opened, whatever it holds. Only the validated name under
    /// the root this value opened is touched.
    fn remove(self) -> Result<()> {
        remove_directory_tree(&self.directory)?;
        // SAFETY: the root descriptor is open and `name` is one validated NUL-terminated component.
        if unsafe {
            libc::unlinkat(
                self.root.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } == -1
        {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error).context("cannot remove the scratch workspace");
            }
        }
        Ok(())
    }
}

/// How a scratch workspace is opened. Execution admits work against the quota; the bounded
/// recovery paths (export and removal) open an over-quota tree on purpose, so a workspace that
/// outgrew its quota can still be recovered instead of being wedged past every door.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScratchUse {
    Execution,
    Recovery,
}

/// Prepare the handle's scratch workspace before its mounts open: reap what the lease expired,
/// create the one call allowed to create it, keep it private to this user, and refuse work past
/// the quota, keeping the descriptors and name the transfer needs to write into the workspace and,
/// after a failure, to remove it again.
///
/// Every scratch call passes through here, so the lease heartbeat, the privacy of the directory
/// and the quota are enforced whenever the workspace is used rather than once when it was staged.
/// The quota is an admission rule for execution and staging, not a runtime write cap: a command
/// that writes past it is recovered by export and removal, which this gate does not hold. Recovery
/// and removal admit separately as [`ScratchUse::Recovery`], so an over-quota workspace is still
/// reachable by the paths that empty it. The descriptors are the workspace's cross-process active
/// lease for as long as this value lives: a removal or a reap that wants the workspace exclusively
/// sees live work and stands down.
fn prepare_scratch_workspace(scratch: &Scratch, use_kind: ScratchUse) -> Result<ScratchWorkspace> {
    let scratch_root = scratch_root();
    let path = scratch.path.as_path();
    let own = path
        .strip_prefix(&scratch_root)
        .ok()
        .and_then(|tail| tail.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .and_then(scratch_name)
        .context("invalid scratch workspace path")?;
    let name = CString::new(own).context("invalid scratch workspace name")?;
    let parent = open_scratch_parent()?;
    let root = open_scratch_directory(&parent, &scratch_root_name()?, ScratchDirectory::Ensure)
        .context("cannot open the scratch root")?;
    let directory = open_scratch_directory(
        &root,
        &name,
        if scratch.create {
            ScratchDirectory::CreateNew
        } else {
            ScratchDirectory::Existing
        },
    )?;
    lease_workspace(&directory)?;
    // The lease heartbeat: a workspace untouched for longer than the lease is reaped by the next
    // scratch run, so a host that died without closing anything does not leave storage behind.
    directory
        .set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .context("cannot stamp the scratch workspace")?;
    // Expire before touching our own: siblings belong to other handles or to hosts already gone.
    reap_expired_workspaces(&root, own);
    if use_kind == ScratchUse::Execution {
        ensure!(
            scratch_bytes(&directory)? <= scratch.quota_bytes,
            "the scratch workspace is over its {} byte quota; export what it holds and close the \
             handle",
            scratch.quota_bytes
        );
    }
    Ok(ScratchWorkspace {
        root,
        directory,
        name,
    })
}

/// Take the cross-process active lease on a workspace: shared while it is in use. A removal or a
/// reap takes it exclusively first, so live work and a teardown cannot hold the same workspace.
fn lease_workspace(directory: &File) -> Result<()> {
    // SAFETY: the descriptor is open and flock takes no pointers.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == -1 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            bail!("the scratch workspace is being removed");
        }
        return Err(error).context("cannot hold the scratch workspace");
    }
    Ok(())
}

/// Try to take the workspace lease exclusively, the one a removal or a reap needs before it may
/// touch anything. `Ok(false)` means live work holds it; an inspection error is a refusal, never a
/// reading of absence.
fn claim_workspace(directory: &File) -> Result<bool> {
    // SAFETY: the descriptor is open and flock takes no pointers.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        return Err(error).context("cannot claim the scratch workspace");
    }
    Ok(true)
}

/// Reap the sibling workspaces whose lease expired, opening each candidate by its validated name
/// under the root descriptor and removing the tree through that opened descriptor. A name swapped
/// after the listing cannot redirect the removal to another directory.
fn reap_expired_workspaces(root: &File, own: &str) {
    use std::os::unix::fs::MetadataExt as _;

    let names = match directory_names(root, subshell::MAX_TRANSFER_ENTRIES) {
        Ok(names) => names,
        Err(error) => {
            eprintln!("meka subshell-runner: cannot list the scratch root: {error:#}");
            return;
        }
    };
    let now = std::time::SystemTime::now();
    for name in names {
        let Ok(text) = name.to_str() else {
            continue;
        };
        if text == own || scratch_name(text).is_none() {
            continue;
        }
        let directory = match open_child(root, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(directory) => directory,
            Err(error) => {
                let missing = error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::NotFound);
                if !missing {
                    eprintln!(
                        "meka subshell-runner: cannot open a scratch workspace to reap: {error:#}"
                    );
                }
                continue;
            }
        };
        let expired = directory.metadata().is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata.uid() == unsafe { libc::getuid() }
                && metadata.modified().is_ok_and(|modified| {
                    now.duration_since(modified)
                        .is_ok_and(|age| age > SCRATCH_LEASE)
                })
        });
        if !expired {
            continue;
        }
        // A workspace live work still holds is neither expired nor this reaper's to take: the
        // exclusive claim is the cross-process proof that no command or transfer is inside it.
        match claim_workspace(&directory) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                eprintln!(
                    "meka subshell-runner: cannot claim a scratch workspace to reap: {error:#}"
                );
                continue;
            }
        }
        let removed = remove_directory_tree(&directory).and_then(|()| {
            // SAFETY: the root descriptor and NUL-terminated name are valid for the call.
            if unsafe { libc::unlinkat(root.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } == -1
            {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error).context("cannot remove the expired scratch workspace");
                }
            }
            Ok(())
        });
        if let Err(error) = removed {
            eprintln!("meka subshell-runner: cannot reap a scratch workspace: {error:#}");
        }
    }
}

/// How [`open_scratch_directory`] treats a missing or existing entry.
enum ScratchDirectory {
    /// Open the directory, creating it when it is missing.
    Ensure,
    /// Create the directory; an existing name is an error.
    CreateNew,
    /// Open an existing directory; a missing name is an error.
    Existing,
}

/// The scratch root this process uses: [`SCRATCH_ROOT`], unless a test redirects it so the suite
/// never touches the real root.
fn scratch_root() -> PathBuf {
    #[cfg(test)]
    if let Some(root) = std::env::var_os("MEKA_TEST_SCRATCH_ROOT") {
        return PathBuf::from(root);
    }
    PathBuf::from(SCRATCH_ROOT)
}

/// The scratch root's own name, for opening it relative to its parent without following a link.
fn scratch_root_name() -> Result<CString> {
    let root = scratch_root();
    let name = root
        .file_name()
        .context("the scratch root has no name")?
        .to_owned();
    CString::new(name.as_bytes()).context("invalid scratch root name")
}

/// Open the scratch parent by a path whose ancestors are root-owned, so no other local user can
/// replace it between the check and the open.
fn open_scratch_parent() -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // A test redirects the root so the suite never creates or reaps a workspace in the real one.
    #[cfg(test)]
    if let Some(root) = std::env::var_os("MEKA_TEST_SCRATCH_ROOT") {
        let root = PathBuf::from(root);
        let parent = root
            .parent()
            .context("the redirected scratch root has no parent")?;
        let canonical = std::fs::canonicalize(parent)
            .with_context(|| format!("cannot resolve {}", parent.display()))?;
        ensure!(canonical.is_dir(), "the scratch parent is not a directory");
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&canonical)
            .with_context(|| format!("cannot open the scratch parent {}", canonical.display()));
    }

    let canonical = std::fs::canonicalize("/var/tmp").context("cannot resolve /var/tmp")?;
    ensure!(
        canonical.is_dir()
            && canonical
                .ancestors()
                .skip(1)
                .all(super::only_root_can_write),
        "the scratch parent is not a root-owned directory: {}",
        canonical.display()
    );
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&canonical)
        .with_context(|| format!("cannot open the scratch parent {}", canonical.display()))
}

/// Open one scratch directory relative to an already opened parent, never through a symlink, and
/// require it to be this user's own directory. The returned descriptor is what makes the name
/// private; the path is used only after this check.
fn open_scratch_directory(parent: &File, name: &CString, mode: ScratchDirectory) -> Result<File> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let open = || {
        // SAFETY: `name` is a single initialized C string and the parent descriptor is open.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor == -1 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: a successful `openat` returns an unowned descriptor.
            Ok(unsafe { File::from_raw_fd(descriptor) })
        }
    };
    let file = match mode {
        ScratchDirectory::Ensure => match open() {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // SAFETY: the parent descriptor is open and `name` is a valid single component.
                if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(error).context("cannot create the scratch root");
                    }
                }
                open()?
            }
            Err(error) => return Err(error).context("cannot open the scratch root"),
        },
        ScratchDirectory::CreateNew => {
            // SAFETY: the parent descriptor is open and `name` is a valid single component.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    bail!("the scratch workspace id is already in use");
                }
                return Err(error).context("cannot create the scratch workspace");
            }
            open().context("cannot open the scratch workspace just created")?
        }
        ScratchDirectory::Existing => match open() {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => bail!(
                "the scratch workspace expired; anything it held is gone and the handle must be \
                 reopened"
            ),
            Err(error) => return Err(error).context("cannot open the scratch workspace"),
        },
    };
    let metadata = file
        .metadata()
        .context("cannot inspect the scratch directory")?;
    ensure!(
        metadata.is_dir() && metadata.uid() == unsafe { libc::getuid() },
        "the scratch workspace is not this runner's own directory"
    );
    file.set_permissions(std::fs::Permissions::from_mode(0o700))
        .context("cannot keep the scratch workspace private")?;
    Ok(file)
}

/// One directory entry's type, as the descriptor-relative walk sees it.
enum ChildKind {
    Directory,
    File,
}

/// The error a transfer guard returns when the host lease closed or wrote again.
#[derive(Debug)]
struct LeaseEnded;

impl std::fmt::Display for LeaseEnded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the host lease ended during the transfer")
    }
}

impl std::error::Error for LeaseEnded {}

/// The error a transfer guard returns when the request's deadline passed.
#[derive(Debug)]
struct TransferDeadline;

impl std::fmt::Display for TransferDeadline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the transfer deadline passed")
    }
}

impl std::error::Error for TransferDeadline {}

/// The lease and deadline checks one transfer makes between entries. The lease is the duplicated
/// stdin pipe: anything readable on it, or a hangup, means the host is gone or has stopped waiting.
struct TransferGuard {
    deadline: tokio::time::Instant,
    /// Whether the host's lease is watched. A direct walk in a test has no host pipe; every
    /// served transfer takes this from `new`.
    watch_lease: bool,
}

impl TransferGuard {
    fn new(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            watch_lease: true,
        }
    }

    #[cfg(test)]
    fn without_lease(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            watch_lease: false,
        }
    }

    fn check(&self) -> Result<()> {
        if tokio::time::Instant::now() >= self.deadline {
            return Err(TransferDeadline.into());
        }
        if !self.watch_lease {
            return Ok(());
        }
        let mut descriptor = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `descriptor` is one initialized pollfd and the call only writes its revents.
        let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if ready == -1 {
            return Err(io::Error::last_os_error()).context("cannot watch the host lease");
        }
        if ready > 0 {
            return Err(LeaseEnded.into());
        }
        Ok(())
    }
}

/// The typed directory-admission request: the candidate goes through the same admission every
/// mount of a real request runs ([`open_guest_directory`]), and the answer is `Admitted` or a
/// refusal. No shell runs and nothing is mounted: listing the directory from Windows proves
/// nothing about what this runner will admit, so the preflight asks here instead.
fn serve_admission(request: &Request) -> Result<i32> {
    let MountRoot::Guest(path) = &request.working_directory else {
        // `Request::validate` has already refused any other shape.
        return Ok(RUNNER_ERROR);
    };
    match open_guest_directory(path) {
        Ok(_directory) => {
            write_frame(&subshell::Frame::Admitted {
                op: request.op.clone(),
            })?;
            write_frame(&subshell::Frame::Done {
                op: request.op.clone(),
            })?;
            Ok(0)
        }
        Err(error) => {
            eprintln!("meka subshell-runner: directory admission refused: {error:#}");
            Ok(RUNNER_ERROR)
        }
    }
}

/// Whether a transfer's bytes follow the request on the lease pipe, as an upload's do: the
/// manifest line and the announced payload are the host's streamed bytes, so there is no lease
/// left to poll before serving one.
fn streams_bytes(transfer: &subshell::Transfer) -> bool {
    matches!(
        transfer,
        subshell::Transfer::Upload | subshell::Transfer::Publish { .. }
    )
}

/// Serve one transfer request: no shell, no mounts, only the files the request names. A response
/// is newline-delimited frames with exactly the bytes each `File` frame announced following it.
/// An upload is read instead of walked: its manifest line and the announced bytes follow the
/// request on the lease pipe, and the runner writes what it verified into its own workspace.
async fn serve_transfer(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    request: &Request,
    transfer: &subshell::Transfer,
    deadline: tokio::time::Instant,
) -> Result<i32> {
    let guard = TransferGuard::new(deadline);
    let result = match transfer {
        subshell::Transfer::Stage { source } => {
            let scratch = request
                .scratch
                .as_ref()
                .context("a stage transfer names its scratch workspace")?;
            stage_transfer(source, scratch, &request.op, &guard)
        }
        subshell::Transfer::Upload => {
            let scratch = request
                .scratch
                .as_ref()
                .context("an upload names its scratch workspace")?;
            upload_transfer(lease, scratch, &request.op, deadline).await
        }
        subshell::Transfer::Export { sources } => {
            // Export is one of the bounded recovery paths: an over-quota workspace must still open
            // for it, so its descriptors are held for the transfer and the execution quota gate is
            // not applied here.
            let workspace = request
                .scratch
                .as_ref()
                .map(|scratch| prepare_scratch_workspace(scratch, ScratchUse::Recovery))
                .transpose()?;
            let result = export_transfer(request, sources, workspace.as_ref(), &guard);
            drop(workspace);
            result
        }
        subshell::Transfer::Copy {
            source,
            destination,
        } => {
            // A copy beside export is one of the bounded recovery paths: an over-quota workspace
            // must still open for it, so its descriptors are held for the transfer and the
            // execution quota gate is not applied here.
            let workspace = request
                .scratch
                .as_ref()
                .map(|scratch| prepare_scratch_workspace(scratch, ScratchUse::Recovery))
                .transpose()?;
            let result = copy_transfer(request, source, destination, workspace.as_ref(), &guard);
            drop(workspace);
            result
        }
        subshell::Transfer::Publish { destination } => {
            // A publish beside copy is one of the bounded recovery paths: an over-quota
            // workspace must still open for it, so its descriptors are held for the transfer and
            // the execution quota gate is not applied here.
            let workspace = request
                .scratch
                .as_ref()
                .map(|scratch| prepare_scratch_workspace(scratch, ScratchUse::Recovery))
                .transpose()?;
            let result =
                publish_transfer(lease, request, destination, workspace.as_ref(), deadline).await;
            drop(workspace);
            result
        }
        subshell::Transfer::RemoveScratch => {
            let scratch = request
                .scratch
                .as_ref()
                .context("a scratch removal names its workspace")?;
            remove_scratch_transfer(scratch, &request.op, &guard)
        }
    };
    match result {
        Ok(()) => Ok(0),
        Err(error) if error.downcast_ref::<LeaseEnded>().is_some() => Ok(CANCELED),
        Err(error) if error.downcast_ref::<TransferDeadline>().is_some() => Ok(TIMED_OUT),
        Err(error) => Err(error),
    }
}

/// Write one metadata frame and flush it, so the host can plan before any file byte follows.
fn write_frame(frame: &subshell::Frame) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(&frame.encode()?)?;
    stdout.flush()?;
    Ok(())
}

/// The kernel's mount identity for an opened object. Two descriptors with one mount id live on the
/// same mounted filesystem, which is what distinguishes a bind mount of the same filesystem from
/// its surrounding tree: `st_dev` cannot tell those apart, and a same-filesystem mount under a
/// source is another tree answering for its name.
fn mount_id(file: &File) -> Result<u64> {
    let details = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .context("cannot inspect the transfer object's mount")?;
    details
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .context("missing transfer object mount identity")?
        .trim()
        .parse()
        .context("invalid transfer object mount identity")
}

/// The names of one opened directory, in a stable order, as NUL-terminated components, refusing a
/// directory with more than `bound` entries rather than collecting it whole.
fn directory_names(directory: &File, bound: usize) -> Result<Vec<CString>> {
    // SAFETY: `directory` is an open directory descriptor and `"."` is a valid single component.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error()).context("cannot open a transfer directory");
    }
    // SAFETY: `fdopendir` takes ownership of `descriptor` and returns null on failure.
    let stream = unsafe { libc::fdopendir(descriptor) };
    if stream.is_null() {
        // SAFETY: `fdopendir` did not take ownership on failure.
        if unsafe { libc::close(descriptor) } == -1 {
            eprintln!(
                "meka subshell-runner: cannot close a transfer directory: {}",
                io::Error::last_os_error()
            );
        }
        return Err(io::Error::last_os_error()).context("cannot read a transfer directory");
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: `stream` is an open directory stream; `readdir` sets errno on failure.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `stream` is an open directory stream.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|code| code != 0) {
                // SAFETY: `stream` is open and owned by this function.
                if unsafe { libc::closedir(stream) } == -1 {
                    eprintln!(
                        "meka subshell-runner: cannot close a transfer directory: {}",
                        io::Error::last_os_error()
                    );
                }
                return Err(error).context("cannot read a transfer directory");
            }
            break;
        }
        // SAFETY: the entry lives in `stream`'s buffer and its name is NUL-terminated there.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if !matches!(name.to_bytes(), b"." | b"..") {
            // The bound is enforced while the directory is enumerated, before the listing can
            // grow past what the transfer budgets allow it to hold.
            ensure!(
                names.len() < bound,
                "a transfer directory holds more than {bound} entries"
            );
            names.push(name.to_owned());
        }
    }
    // SAFETY: `stream` is open and owned by this function.
    if unsafe { libc::closedir(stream) } == -1 {
        return Err(io::Error::last_os_error()).context("cannot close a transfer directory");
    }
    names.sort_by(|left, right| left.to_bytes().cmp(right.to_bytes()));
    Ok(names)
}

/// Open one name under an opened directory, never through a symlink.
fn open_child(
    directory: &File,
    name: &CString,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<File> {
    // SAFETY: the directory descriptor and the NUL-terminated name are valid for the call.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot open {}", name.to_string_lossy()));
    }
    // SAFETY: a successful `openat` returns an unowned descriptor.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

/// Classify one name under an opened directory without following a link.
fn child_kind(directory: &File, name: &CString) -> Result<ChildKind> {
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the directory descriptor, NUL-terminated name and `stat` output are valid.
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut status,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == -1
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot inspect {}", name.to_string_lossy()));
    }
    match status.st_mode & libc::S_IFMT {
        libc::S_IFDIR => Ok(ChildKind::Directory),
        libc::S_IFREG => {
            ensure!(
                status.st_nlink == 1,
                "{} has {} hard links; a transfer refuses a file another name can change",
                name.to_string_lossy(),
                status.st_nlink
            );
            Ok(ChildKind::File)
        }
        _ => bail!(
            "{} is not a regular file or a real directory; nothing else is transferred",
            name.to_string_lossy()
        ),
    }
}

/// Reopen an opened directory for reading, keeping the inode rather than the name.
fn readable_directory(directory: &File) -> Result<File> {
    // SAFETY: `directory` is an open directory descriptor and `"."` is a valid component.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error()).context("cannot open a transfer directory");
    }
    // SAFETY: a successful `openat` returns an unowned descriptor.
    let readable = unsafe { File::from_raw_fd(descriptor) };
    ensure!(
        readable.metadata()?.is_dir(),
        "a transfer directory changed while it was opened"
    );
    Ok(readable)
}

/// Descend from an opened source root to one entry by validated components, without following a
/// link or crossing a mount anywhere in the walk, the final leaf included. The leaf may be a file
/// or a directory; the kind it opened as comes back with it.
fn open_relative_entry(root: &File, components: &[String]) -> Result<(File, bool)> {
    use std::os::unix::fs::MetadataExt as _;

    let (last, directories) = components
        .split_last()
        .context("an export entry has no file name")?;
    let mut directory = readable_directory(root)?;
    let device = directory.metadata()?.dev();
    let mount = mount_id(&directory)?;
    for component in directories {
        let name = CString::new(component.as_bytes())?;
        ensure!(
            matches!(child_kind(&directory, &name)?, ChildKind::Directory),
            "an export directory changed while it was read"
        );
        let child = open_child(&directory, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let metadata = child.metadata()?;
        ensure!(
            metadata.dev() == device && mount_id(&child)? == mount,
            "an export source crosses a mount; nothing is exported across one"
        );
        directory = child;
    }
    let name = CString::new(last.as_bytes())?;
    let is_dir = match child_kind(&directory, &name)? {
        ChildKind::Directory => true,
        ChildKind::File => false,
    };
    // O_NONBLOCK keeps a special file that slipped past the type check from blocking the open;
    // the type is judged on the opened descriptor that will supply the bytes.
    let flags = libc::O_RDONLY
        | if is_dir {
            libc::O_DIRECTORY
        } else {
            libc::O_NONBLOCK
        };
    let file = open_child(&directory, &name, flags, 0)?;
    let metadata = file.metadata()?;
    ensure!(
        mount_id(&file)? == mount
            && if is_dir {
                metadata.is_dir()
            } else {
                metadata.is_file() && metadata.nlink() == 1
            },
        "an export source changed while it was opened, or crosses a mount"
    );
    Ok((file, is_dir))
}

/// Open one file beneath an opened source root. A leaf that is no longer the file the manifest
/// recorded, a directory among them, is a change and not a transfer.
fn open_relative_file(root: &File, components: &[String]) -> Result<File> {
    let (file, is_dir) = open_relative_entry(root, components)?;
    ensure!(!is_dir, "an export file changed while it was read");
    Ok(file)
}

/// Copy one source tree into an opened scratch workspace, then send its manifest. The workspace is
/// removed again when anything fails, so a refused stage leaves nothing for the reaper. Staging is
/// an admission path, so the quota gate applies to it as it does to execution.
fn stage_transfer(
    source: &MountRoot,
    scratch: &Scratch,
    op: &str,
    guard: &TransferGuard,
) -> Result<()> {
    guard.check()?;
    let workspace = prepare_scratch_workspace(scratch, ScratchUse::Execution)?;
    let result = stage_into(source, scratch, &workspace.directory, guard);
    match result {
        Ok(entries) => {
            write_frame(&subshell::Frame::Manifest {
                op: op.to_owned(),
                roots: Vec::new(),
                entries,
            })?;
            write_frame(&subshell::Frame::Done { op: op.to_owned() })?;
            Ok(())
        }
        Err(error) => {
            // A failed stage never claims its workspace is gone: what removal confirms is
            // reported by its own result, and what it cannot confirm is left to the reaper.
            if let Err(cleanup) = workspace.remove() {
                eprintln!(
                    "meka subshell-runner: cannot remove a refused scratch workspace: {cleanup:#}"
                );
            }
            Err(error)
        }
    }
}

/// Serve one upload: the manifest line and every announced byte follow the request on the host's
/// pipe, and the snapshot lands in the scratch workspace the request carries. The workspace is
/// removed again when anything fails, so a refused upload leaves nothing for the reaper. The
/// announced totals are judged before a byte is read, and a file whose received bytes do not hash
/// to the digest its entry announced refuses the whole snapshot.
async fn upload_transfer(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    scratch: &Scratch,
    op: &str,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let entries = read_upload_manifest(lease, op, deadline).await?;
    let workspace = prepare_scratch_workspace(scratch, ScratchUse::Execution)?;
    let result = receive_upload(
        lease,
        &entries,
        &workspace.directory,
        scratch.quota_bytes,
        deadline,
    )
    .await;
    match result {
        Ok(()) => {
            write_frame(&subshell::Frame::Manifest {
                op: op.to_owned(),
                roots: Vec::new(),
                entries,
            })?;
            write_frame(&subshell::Frame::Done { op: op.to_owned() })?;
            Ok(())
        }
        Err(error) => {
            // A refused upload never claims its workspace is gone: what removal confirms is
            // reported by its own result, and what it cannot confirm is left to the reaper.
            if let Err(cleanup) = workspace.remove() {
                eprintln!(
                    "meka subshell-runner: cannot remove a refused scratch workspace: {cleanup:#}"
                );
            }
            Err(error)
        }
    }
}

/// The one manifest line an upload follows its request with, and a publish's with: the frame
/// shape a transfer answers with, so its entries pass the same wire validation before any budget
/// is judged or any byte is read.
async fn read_upload_manifest(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    op: &str,
    deadline: tokio::time::Instant,
) -> Result<Vec<subshell::TransferEntry>> {
    let mut line = Vec::new();
    let read = tokio::time::timeout_at(
        deadline,
        lease
            .take(subshell::MANIFEST_BYTES as u64 + 1)
            .read_until(b'\n', &mut line),
    )
    .await
    .map_err(|_| TransferDeadline)??;
    ensure!(
        read <= subshell::MANIFEST_BYTES && line.last() == Some(&b'\n'),
        "missing or oversized upload manifest"
    );
    match subshell::Frame::decode(&line)? {
        subshell::Frame::Manifest {
            op: named,
            roots,
            entries,
        } => {
            ensure!(named == op, "the upload manifest names another operation");
            ensure!(roots.is_empty(), "a stage names no roots");
            Ok(entries)
        }
        _ => bail!("an upload begins with its manifest"),
    }
}

/// Write every announced entry into the scratch workspace, in manifest order, from the bytes that
/// follow the manifest on the pipe. The announced totals are judged before a byte is read. A
/// directory entry creates its path; a file entry is created exclusive and written to exactly its
/// announced length, hashed as it lands and refused when that hash is not the digest its entry
/// announced. The reads are the lease here: the pipe ending mid-entry is the host going away, not
/// an early file.
async fn receive_upload(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    entries: &[subshell::TransferEntry],
    workspace: &File,
    quota_bytes: u64,
    deadline: tokio::time::Instant,
) -> Result<()> {
    use sha2::Digest as _;

    let announced: u64 = entries.iter().map(|entry| entry.len).sum();
    ensure!(
        announced <= quota_bytes,
        "the upload is larger than the {quota_bytes} byte scratch quota"
    );
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        ensure!(
            seen.insert(entry.path.clone()),
            "the upload manifest names {:?} twice",
            entry.path
        );
        if tokio::time::Instant::now() >= deadline {
            return Err(TransferDeadline.into());
        }
        let components: Vec<&str> = entry.path.split('/').collect();
        let (last, directories) = components
            .split_last()
            .context("an upload entry has no name")?;
        let mut directory = workspace
            .try_clone()
            .context("cannot reopen the scratch workspace")?;
        for component in directories {
            directory = ensure_scratch_directory(&directory, &CString::new(*component)?)?;
        }
        let name = CString::new(*last)?;
        if entry.directory {
            ensure_scratch_directory(&directory, &name)?;
            continue;
        }
        let mut writer = open_child(
            &directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            // Born at the announced mode narrowed to owner-only, the same rule the stage
            // applies: the workspace is this runner's private tree, so group and other never
            // gain what the source allowed them, while the owner's bits survive the upload.
            entry.mode & 0o700,
        )?;
        apply_writer_mode(&writer, entry.mode & 0o700)?;
        let mut hasher = sha2::Sha256::new();
        let mut buffer = [0u8; 64 * crate::text::KIB];
        let mut remaining = entry.len;
        while remaining > 0 {
            if tokio::time::Instant::now() >= deadline {
                return Err(TransferDeadline.into());
            }
            let take = usize::try_from(remaining)
                .unwrap_or(buffer.len())
                .min(buffer.len());
            let read = tokio::time::timeout_at(
                deadline,
                lease.read(buffer.get_mut(..take).unwrap_or_default()),
            )
            .await
            .map_err(|_| TransferDeadline)??;
            if read == 0 {
                return Err(LeaseEnded.into());
            }
            let chunk = buffer.get(..read).unwrap_or_default();
            hasher.update(chunk);
            writer.write_all(chunk)?;
            remaining = remaining.saturating_sub(read as u64);
        }
        drop(writer);
        let digest: [u8; 32] = hasher.finalize().into();
        ensure!(
            Some(digest) == entry.parsed_digest(),
            "{:?} arrived with other bytes than the digest its entry announced",
            entry.path
        );
    }
    Ok(())
}

/// One directory of an upload's path: created for the first entry that names it and kept for the
/// next. The workspace is fresh and this manifest is its only writer, so a name already there is
/// this manifest's own earlier entry, and a name that is not the directory it made is a refusal.
fn ensure_scratch_directory(destination: &File, name: &CString) -> Result<File> {
    // SAFETY: the destination descriptor is open and `name` is one validated component.
    if unsafe { libc::mkdirat(destination.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
        let error = io::Error::last_os_error();
        ensure!(
            error.raw_os_error() == Some(libc::EEXIST),
            "cannot create {}: {error}",
            name.to_string_lossy()
        );
        let existing = open_child(destination, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        ensure!(
            existing.metadata()?.is_dir(),
            "{} in an upload is not a real directory",
            name.to_string_lossy()
        );
        return Ok(existing);
    }
    open_child(destination, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
}

/// The source directory a stage reads, opened by the descriptor its kind can be trusted by.
fn open_stage_source(source: &MountRoot) -> Result<File> {
    let opened = match source {
        // A guest source is a workspace directory the host admitted; it is opened by the same
        // checks a mounted workspace root passes, so a path the session could not mount cannot be
        // staged either.
        MountRoot::Guest(path) => open_guest_directory(path)?,
        MountRoot::Windows(root) => open_windows_directory(root)?.0,
    };
    ensure!(
        opened.metadata()?.is_dir(),
        "a stage source must be a directory"
    );
    readable_directory(&opened)
}

/// The walk that copies one source tree into the scratch workspace and records what it copied.
struct StageWalk<'a> {
    guard: &'a TransferGuard,
    scratch: &'a Scratch,
    /// The filesystem the source root lives on. A mount below the root is a different tree even
    /// when its name is still under the admitted path, so the walk never leaves this device.
    device: u64,
    /// The source root's kernel mount identity, which also refuses a bind mount of the same
    /// filesystem beneath it.
    mount: u64,
    /// The private directories masked inside the source root: each is carried as the empty
    /// directory its mask gives the sandboxed shell, and never walked into.
    masks: &'a [Vec<String>],
    entries: Vec<subshell::TransferEntry>,
    bytes: u64,
}

fn stage_into(
    source: &MountRoot,
    scratch: &Scratch,
    destination: &File,
    guard: &TransferGuard,
) -> Result<Vec<subshell::TransferEntry>> {
    let directory = open_stage_source(source)?;
    let device = {
        use std::os::unix::fs::MetadataExt as _;
        directory.metadata()?.dev()
    };
    let mount = mount_id(&directory)?;
    let mut walk = StageWalk {
        guard,
        scratch,
        device,
        mount,
        masks: source.masks(),
        entries: Vec::new(),
        bytes: 0,
    };
    walk.directory(&directory, &mut Vec::new(), destination)?;
    Ok(walk.entries)
}

impl StageWalk<'_> {
    fn push(&mut self, entry: subshell::TransferEntry) -> Result<()> {
        ensure!(
            self.entries.len() < subshell::MAX_TRANSFER_ENTRIES,
            "the source has more than {} entries",
            subshell::MAX_TRANSFER_ENTRIES
        );
        self.entries.push(entry);
        Ok(())
    }

    fn directory(
        &mut self,
        source: &File,
        relative: &mut Vec<String>,
        destination: &File,
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        for name in directory_names(source, subshell::MAX_TRANSFER_ENTRIES)? {
            self.guard.check()?;
            let text = name
                .to_str()
                .with_context(|| format!("a source name is not Unicode: {name:?}"))?;
            ensure!(
                subshell::is_transfer_component(text),
                "invalid source name: {text:?}"
            );
            relative.push(text.to_owned());
            let path = relative.join("/");
            ensure!(
                subshell::is_transfer_entry_path(&path),
                "a source path is too long or too deep: {path:?}"
            );
            // A masked path is carried as the empty directory its mask gives the sandboxed
            // shell, and never walked into: the store the mask hides is staged by no walk.
            if subshell::mask_covers(self.masks, relative) {
                let child = open_child(source, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
                let metadata = child.metadata()?;
                self.push(subshell::TransferEntry {
                    root: 0,
                    path,
                    len: 0,
                    modified_secs: metadata.mtime(),
                    modified_nanos: metadata.mtime_nsec() as u32,
                    digest: subshell::digest_hex(&empty_digest()),
                    directory: true,
                    mode: entry_mode(&metadata),
                })?;
                let created = create_scratch_directory(destination, &name)?;
                drop(created);
                relative.pop();
                continue;
            }
            let kind = child_kind(source, &name)?;
            match kind {
                ChildKind::Directory => {
                    let child = open_child(source, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                    let metadata = child.metadata()?;
                    ensure!(
                        metadata.dev() == self.device && mount_id(&child)? == self.mount,
                        "{path} is on another mount; nothing is staged across one"
                    );
                    self.push(subshell::TransferEntry {
                        root: 0,
                        path,
                        len: 0,
                        modified_secs: metadata.mtime(),
                        modified_nanos: metadata.mtime_nsec() as u32,
                        digest: subshell::digest_hex(&empty_digest()),
                        directory: true,
                        mode: entry_mode(&metadata),
                    })?;
                    let created = create_scratch_directory(destination, &name)?;
                    self.directory(&child, relative, &created)?;
                    drop(created);
                }
                ChildKind::File => {
                    // O_NONBLOCK keeps a special file that slipped past the type check from
                    // blocking the walk; the type is judged on the opened descriptor that will
                    // supply the bytes, never on the name that was checked before it.
                    let file = open_child(source, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
                    let before = file.metadata()?;
                    ensure!(
                        before.is_file() && before.nlink() == 1 && before.dev() == self.device,
                        "a stage source changed while it was opened, or crosses a mount"
                    );
                    ensure!(
                        mount_id(&file)? == self.mount,
                        "{path} is on another mount; nothing is staged across one"
                    );
                    let len = before.len();
                    // A declared length past any one budget is refused before the copy allocates
                    // or writes for it.
                    ensure!(
                        len <= subshell::MAX_TRANSFER_FILE_BYTES,
                        "{path} is larger than one transferred file may be"
                    );
                    ensure!(
                        self.bytes.saturating_add(len) <= self.scratch.quota_bytes
                            && self.bytes.saturating_add(len) <= subshell::MAX_TRANSFER_BYTES,
                        "the source is larger than the {} byte scratch quota",
                        self.scratch.quota_bytes
                    );
                    let digest =
                        copy_staged_file(&file, destination, &name, len, &before, self.guard)?;
                    self.bytes = self.bytes.saturating_add(len);
                    self.push(subshell::TransferEntry {
                        root: 0,
                        path,
                        len,
                        modified_secs: before.mtime(),
                        modified_nanos: before.mtime_nsec() as u32,
                        digest: subshell::digest_hex(&digest),
                        directory: false,
                        mode: entry_mode(&before),
                    })?;
                }
            }
            relative.pop();
        }
        Ok(())
    }
}

fn empty_digest() -> [u8; 32] {
    use sha2::Digest as _;

    sha2::Sha256::new().finalize().into()
}

/// The permission mode a manifest entry carries for one opened object: the low twelve bits its
/// descriptor reports, judged on the object itself rather than on the name that found it.
fn entry_mode(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;

    metadata.permissions().mode() & 0o7777
}

/// Apply `mode` to an opened writer before its first byte, where the mode is one its creation
/// masked down. The creation mode is only ever a ceiling the umask narrows, so this is the
/// step that lands the exact mode the source held; a chmod the descriptor refuses fails the
/// write rather than publishing the file at whatever the umask left.
fn apply_writer_mode(writer: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    writer
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .context("cannot set the staged file's mode")?;
    Ok(())
}

/// Create one directory in the scratch workspace, refusing a name that already exists there.
fn create_scratch_directory(destination: &File, name: &CString) -> Result<File> {
    // SAFETY: the destination descriptor is open and `name` is one validated component.
    if unsafe { libc::mkdirat(destination.as_raw_fd(), name.as_ptr(), 0o700) } == -1 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("cannot create {}", name.to_string_lossy()));
    }
    open_child(destination, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
}

/// Copy one regular file into the scratch workspace while hashing it, and refuse a source that
/// changed while it was read. The destination is created exclusive, so the copy can never write
/// through an entry already in the workspace, and exactly the announced length is read and
/// written: a source that grew is a refusal, never extra bytes in the staged copy.
fn copy_staged_file(
    source: &File,
    destination: &File,
    name: &CString,
    expected_len: u64,
    before: &std::fs::Metadata,
    guard: &TransferGuard,
) -> Result<[u8; 32]> {
    use std::{io::Read as _, os::unix::fs::MetadataExt as _};

    use sha2::Digest as _;

    let mut writer = open_child(
        destination,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        // Born at the source's mode narrowed to owner-only, the same narrowing the upload
        // applies: the workspace is this runner's private tree, so group and other never gain
        // what the source allowed them, while the owner's own bits — execute above all —
        // survive the stage exactly as they were held.
        entry_mode(before) & 0o700,
    )?;
    apply_writer_mode(&writer, entry_mode(before) & 0o700)?;
    let mut reader = source
        .try_clone()
        .context("cannot read a stage source file")?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * crate::text::KIB];
    let mut copied = 0u64;
    while copied < expected_len {
        guard.check()?;
        let room = usize::try_from(expected_len - copied).unwrap_or(buffer.len());
        let take = room.min(buffer.len());
        let read = reader
            .read(buffer.get_mut(..take).unwrap_or_default())
            .with_context(|| format!("cannot read {}", name.to_string_lossy()))?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        writer
            .write_all(chunk)
            .with_context(|| format!("cannot write {}", name.to_string_lossy()))?;
        copied = copied.saturating_add(read as u64);
    }
    ensure!(
        copied == expected_len,
        "{} changed while it was staged",
        name.to_string_lossy()
    );
    // The announced length is the whole copy. One byte more arriving now means the file grew
    // while it was staged, and growth is a change, not more data to keep.
    let mut extra = [0u8];
    let grew = reader
        .read(&mut extra)
        .with_context(|| format!("cannot read {}", name.to_string_lossy()))?;
    ensure!(
        grew == 0,
        "{} grew while it was staged",
        name.to_string_lossy()
    );
    let after = source
        .metadata()
        .with_context(|| format!("cannot re-inspect {}", name.to_string_lossy()))?;
    ensure!(
        after.is_file()
            && after.nlink() == 1
            && after.len() == before.len()
            && after.mtime() == before.mtime()
            && after.mtime_nsec() == before.mtime_nsec()
            && after.dev() == before.dev()
            && after.ino() == before.ino(),
        "{} changed while it was staged",
        name.to_string_lossy()
    );
    Ok(hasher.finalize().into())
}

/// One file an export read in its first pass, with the identity the second pass must find again.
struct ExportedFile {
    root: usize,
    path: String,
    len: u64,
    modified_secs: i64,
    modified_nanos: u32,
    digest: [u8; 32],
    mode: u32,
    dev: u64,
    ino: u64,
    components: Vec<String>,
}

/// Read every named source twice: once to hash what it holds and announce the complete manifest,
/// then again to stream it, refusing any file that changed between the two reads. A source is a
/// typed root of this request and validated components beneath it, resolved under the same open
/// rules the execution path mounts with: no link, no mount, and the object's own type and identity
/// checked on the descriptor that supplies the bytes.
fn export_transfer(
    request: &Request,
    sources: &[subshell::ExportSource],
    workspace: Option<&ScratchWorkspace>,
    guard: &TransferGuard,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let mut roots = Vec::new();
    let mut opened = Vec::new();
    let mut entries = Vec::new();
    let mut files = Vec::new();
    let mut bytes = 0u64;
    for (index, source) in sources.iter().enumerate() {
        guard.check()?;
        let (root, name, is_dir) = open_export_source(request, source, workspace)?;
        let metadata = root.metadata()?;
        roots.push(subshell::TransferRoot {
            source: source.clone(),
            name: name.clone(),
            directory: is_dir,
        });
        if is_dir {
            collect_export_directory(
                index,
                &root,
                metadata.dev(),
                mount_id(&root)?,
                &mut bytes,
                &mut Vec::new(),
                &mut entries,
                &mut files,
                guard,
            )?;
        } else {
            guard.check()?;
            let len = metadata.len();
            ensure!(
                len <= subshell::MAX_TRANSFER_FILE_BYTES,
                "{name} is larger than one transferred file may be"
            );
            bytes = bytes.saturating_add(len);
            ensure!(
                bytes <= subshell::MAX_TRANSFER_BYTES,
                "the export is larger than the transfer's byte budget"
            );
            let digest = digest_file(&root, guard)?;
            entries.push(subshell::TransferEntry {
                root: index,
                path: name.clone(),
                len: metadata.len(),
                modified_secs: metadata.mtime(),
                modified_nanos: metadata.mtime_nsec() as u32,
                digest: subshell::digest_hex(&digest),
                directory: false,
                mode: entry_mode(&metadata),
            });
            files.push(ExportedFile {
                root: index,
                path: name.clone(),
                len: metadata.len(),
                modified_secs: metadata.mtime(),
                modified_nanos: metadata.mtime_nsec() as u32,
                digest,
                mode: entry_mode(&metadata),
                dev: metadata.dev(),
                ino: metadata.ino(),
                components: vec![name],
            });
        }
        ensure!(
            entries.len() <= subshell::MAX_TRANSFER_ENTRIES,
            "the export has more than {} entries",
            subshell::MAX_TRANSFER_ENTRIES
        );
        opened.push((root, is_dir));
    }
    write_frame(&subshell::Frame::Manifest {
        op: request.op.clone(),
        roots,
        entries,
    })?;
    for (index, (root, is_dir)) in opened.iter().enumerate() {
        guard.check()?;
        let root_files = files.iter().filter(|file| file.root == index);
        if !*is_dir {
            for file in root_files {
                guard.check()?;
                verify_export_file(root, file)?;
                stream_export_file(root, file, guard)?;
            }
            continue;
        }
        for file in root_files {
            guard.check()?;
            let opened_file = open_relative_file(root, &file.components)?;
            verify_export_file(&opened_file, file)?;
            stream_export_file(&opened_file, file, guard)?;
        }
    }
    write_frame(&subshell::Frame::Done {
        op: request.op.clone(),
    })?;
    Ok(())
}

/// The mounted root an export source names, in the order the request carries them: the working
/// directory first, then the workspace mounts, then the read-only ones.
fn export_root(request: &Request, index: usize) -> Result<&MountRoot> {
    match index {
        0 => Ok(&request.working_directory),
        n => {
            let n = n - 1;
            request
                .workspace
                .get(n)
                .or_else(|| {
                    n.checked_sub(request.workspace.len())
                        .and_then(|m| request.readable.get(m))
                })
                .ok_or_else(|| anyhow::anyhow!("an export source names an unknown root"))
        }
    }
}

/// Open one typed export source beneath the root it names. The root is opened with the execution
/// path's own rules (a guest directory or a proven Windows mount), and the source's components are
/// resolved beneath it with no symlink and no mount crossing, including the final leaf. The name is
/// the source's final component, or the root's own when the source is the root itself.
fn open_export_source(
    request: &Request,
    source: &subshell::ExportSource,
    workspace: Option<&ScratchWorkspace>,
) -> Result<(File, String, bool)> {
    use std::os::unix::fs::MetadataExt as _;

    let (root, root_name) = match &source.root {
        subshell::ExportRoot::Scratch => {
            let workspace = workspace
                .ok_or_else(|| anyhow::anyhow!("a scratch export names its scratch workspace"))?;
            let name = workspace
                .name
                .to_str()
                .context("the scratch workspace name is not Unicode")?
                .to_owned();
            (
                workspace
                    .directory
                    .try_clone()
                    .context("cannot hold the scratch workspace")?,
                name,
            )
        }
        subshell::ExportRoot::Mounted(index) => {
            let mount = export_root(request, *index)?;
            match mount {
                // A Windows-backed mount is read natively by the host: over DrvFS the guest
                // cannot bind every object a walk would reach to the mount it was admitted under.
                MountRoot::Windows(_) => bail!(
                    "an export from a Windows-backed mount is read natively by the host, not \
                     through the guest"
                ),
                MountRoot::Guest(path) => {
                    let opened = open_guest_directory(path)?;
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .filter(|name| subshell::is_transfer_component(name))
                        .with_context(|| format!("not a transferable file name: {path:?}"))?
                        .to_owned();
                    (readable_directory(&opened)?, name)
                }
            }
        }
    };
    let root_mount = mount_id(&root)?;
    if source.relative.is_empty() {
        let metadata = root.metadata()?;
        ensure!(metadata.is_dir(), "an export root is not a directory");
        return Ok((root, root_name, true));
    }
    let (file, is_dir) = open_relative_entry(&root, &source.relative)?;
    let metadata = file.metadata()?;
    ensure!(
        mount_id(&file)? == root_mount
            && if is_dir {
                metadata.is_dir()
            } else {
                metadata.is_file() && metadata.nlink() == 1
            },
        "an export source changed while it was opened, or crosses a mount"
    );
    let name = source
        .relative
        .last()
        .cloned()
        .context("an export source has no file name")?;
    Ok((file, name, is_dir))
}

/// Copy one file the request named to one destination the request named and answer with what it
/// wrote. Both ends resolve beneath roots the runner opened itself: no free-standing absolute
/// path travels, no link is followed and no mount is crossed on either side. The answer reports
/// the digest and size of the bytes actually written in the manifest shape an export answers
/// with, so a host that planned the copy can print its usual summary from what was published.
fn copy_transfer(
    request: &Request,
    source: &subshell::ExportSource,
    destination: &subshell::ExportSource,
    workspace: Option<&ScratchWorkspace>,
    guard: &TransferGuard,
) -> Result<()> {
    let entry = copy_entry(request, source, destination, workspace, guard)?;
    write_frame(&subshell::Frame::Manifest {
        op: request.op.clone(),
        roots: vec![subshell::TransferRoot {
            source: source.clone(),
            name: entry.path.clone(),
            directory: false,
        }],
        entries: vec![entry],
    })?;
    write_frame(&subshell::Frame::Done {
        op: request.op.clone(),
    })?;
    Ok(())
}

/// The manifest entry one copy reports: the digest and size of the bytes it actually wrote. The
/// source opens the way an export source opens, and must be a regular file; the destination's
/// parent resolves beneath the root the request named under the same rules, and the destination's
/// final name is created exclusive and fsynced before this reports anything.
fn copy_entry(
    request: &Request,
    source: &subshell::ExportSource,
    destination: &subshell::ExportSource,
    workspace: Option<&ScratchWorkspace>,
    guard: &TransferGuard,
) -> Result<subshell::TransferEntry> {
    use std::os::unix::fs::MetadataExt as _;

    guard.check()?;
    let (opened, name, is_dir) = open_export_source(request, source, workspace)?;
    ensure!(
        !is_dir,
        "{name} is not a regular file; a copy moves one file"
    );
    let before = opened.metadata()?;
    ensure!(
        before.is_file() && before.nlink() == 1,
        "{name} changed while it was copied"
    );
    let len = before.len();
    ensure!(
        len <= subshell::MAX_TRANSFER_FILE_BYTES,
        "{name} is larger than one transferred file may be"
    );
    let (last, parents) = destination
        .relative
        .split_last()
        .context("a copy destination has no file name")?;
    // The destination's parent resolves the way the source opened: an empty relative names the
    // root itself, and anything beneath it passes the same no-link, no-mount walk.
    let (parent, _parent_name, parent_is_dir) = open_export_source(
        request,
        &subshell::ExportSource {
            root: destination.root.clone(),
            relative: parents.to_vec(),
        },
        workspace,
    )?;
    ensure!(parent_is_dir, "a copy's destination is not a directory");
    let created = CString::new(last.as_bytes()).context("invalid copy destination name")?;
    let digest = copy_published_file(&opened, &parent, &created, len, &before, guard)?;
    Ok(subshell::TransferEntry {
        root: 0,
        path: name,
        len,
        modified_secs: before.mtime(),
        modified_nanos: before.mtime_nsec() as u32,
        digest: subshell::digest_hex(&digest),
        directory: false,
        mode: entry_mode(&before),
    })
}

/// Copy one opened source file into one opened destination directory under `name`, hashing and
/// fsyncing what it writes. The name is created exclusive, so the copy can never write through an
/// entry already at the destination, and a destination that is already taken refuses the copy the
/// way the host-side planner refuses it. Any failure removes the partial again: the name holds
/// exactly the source's bytes or nothing at all.
fn copy_published_file(
    source: &File,
    destination: &File,
    name: &CString,
    expected_len: u64,
    before: &std::fs::Metadata,
    guard: &TransferGuard,
) -> Result<[u8; 32]> {
    let mut writer = match open_child(
        destination,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        // The copied file keeps the source's mode, masked by this runner's umask at creation
        // and applied explicitly below: a script an export carries into the guest is still a
        // script there, where the exclusive `0600` this used to create would have taken its
        // execute bit with it.
        0o666,
    ) {
        Ok(writer) => writer,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::AlreadyExists) =>
        {
            bail!(
                "{} already exists at the destination; export to a new name",
                name.to_string_lossy()
            );
        }
        Err(error) => return Err(error),
    };
    // The source's mode, applied before the first byte: the creation mode above is masked by
    // this runner's umask, and the published file carries the source's mode exactly.
    let result = match apply_writer_mode(&writer, entry_mode(before)) {
        Ok(()) => write_published_bytes(&mut writer, source, expected_len, before, guard),
        Err(error) => Err(error),
    };
    drop(writer);
    if result.is_err() {
        // The partial comes off again before the failure is reported, so a retry under the same
        // name is not refused for a file no copy completed. A removal that fails is said on its
        // own line: the name stays taken, and the difference between the two failures is the
        // difference between retrying and choosing another name.
        // SAFETY: the directory descriptor and the NUL-terminated name are valid for the call.
        if unsafe { libc::unlinkat(destination.as_raw_fd(), name.as_ptr(), 0) } == -1 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "meka subshell-runner: the copy of {} failed and its partial destination                      could not be removed: {error}; the name stays taken",
                    name.to_string_lossy()
                );
            }
        }
    }
    result
}

/// The writing half of [`copy_published_file`]: exactly the source's length is read and written,
/// hashed as it lands, and the file is fsynced before the digest is reported. A source that ends
/// early, grew, or changed while it was copied is refused, never a shorter or altered
/// publication.
fn write_published_bytes(
    writer: &mut File,
    source: &File,
    expected_len: u64,
    before: &std::fs::Metadata,
    guard: &TransferGuard,
) -> Result<[u8; 32]> {
    use std::{io::Read as _, os::unix::fs::MetadataExt as _};

    use sha2::Digest as _;

    let mut reader = source.try_clone().context("cannot read the copy source")?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * crate::text::KIB];
    let mut copied = 0u64;
    while copied < expected_len {
        guard.check()?;
        let room = usize::try_from(expected_len - copied).unwrap_or(buffer.len());
        let take = room.min(buffer.len());
        let read = reader
            .read(buffer.get_mut(..take).unwrap_or_default())
            .context("cannot read the copy source")?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        writer
            .write_all(chunk)
            .context("cannot write the copy's destination")?;
        copied = copied.saturating_add(read as u64);
    }
    ensure!(
        copied == expected_len,
        "the copy source ended early while it was copied"
    );
    // The source's length is the whole copy. One byte more arriving now means the file grew while
    // it was copied, and growth is a change, not more data to publish.
    let mut extra = [0u8];
    let grew = reader
        .read(&mut extra)
        .context("cannot read the copy source")?;
    ensure!(grew == 0, "the copy source grew while it was copied");
    writer
        .flush()
        .context("cannot write the copy's destination")?;
    writer
        .sync_all()
        .context("cannot sync the copy's destination")?;
    let after = source
        .metadata()
        .context("cannot re-inspect the copy source")?;
    ensure!(
        after.is_file()
            && after.nlink() == 1
            && after.len() == before.len()
            && after.mtime() == before.mtime()
            && after.mtime_nsec() == before.mtime_nsec()
            && after.dev() == before.dev()
            && after.ino() == before.ino(),
        "the copy source changed while it was copied"
    );
    Ok(hasher.finalize().into())
}

/// Overwrite one destination with the bytes the host streams after the request, and answer with
/// what was written. The streamed manifest must name exactly the destination's components
/// beneath its root, one file entry, nothing else; the parent resolves beneath the root the
/// request named under the same no-link, no-mount walk an export source opens with, and the
/// bytes land in a sibling temp file at the destination's own mode before the rename over it.
async fn publish_transfer(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    request: &Request,
    destination: &subshell::ExportSource,
    workspace: Option<&ScratchWorkspace>,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let entries = read_upload_manifest(lease, &request.op, deadline).await?;
    ensure!(entries.len() == 1, "a publish carries exactly one file");
    let entry = entries
        .into_iter()
        .next()
        .context("a publish carries no file")?;
    ensure!(
        !entry.directory,
        "a publish carries a file, not a directory"
    );
    ensure!(entry.root == 0, "a publish names no source root");
    let named = destination.relative.join("/");
    ensure!(
        entry.path == named,
        "the publish manifest names {:?}, not the destination the request named",
        entry.path
    );
    let (last, parents) = destination
        .relative
        .split_last()
        .context("a publish destination has no file name")?;
    // The destination's parent resolves the way an export source opens: an empty relative names
    // the root itself, and anything beneath it passes the same no-link, no-mount walk. A native
    // publish carries no managed root to open beneath, so its parent is admitted under the
    // confinement instead.
    let (parent, _parent_name, parent_is_dir) = match &request.native {
        Some(native) => open_native_publish_parent(request, native, parents)?,
        None => open_export_source(
            request,
            &subshell::ExportSource {
                root: destination.root.clone(),
                relative: parents.to_vec(),
            },
            workspace,
        )?,
    };
    ensure!(parent_is_dir, "a publish's destination is not a directory");
    let name = CString::new(last.as_bytes()).context("invalid publish destination name")?;
    let mode = publish_destination_mode(&parent, &name)?;
    let digest = receive_published_file(lease, &parent, &name, mode, &entry, deadline).await?;
    let published_path = entry.path.clone();
    // The mode the rename landed: an existing destination's mode carried through, or the
    // umasked creation mode of a new file, read off the destination itself rather than
    // assumed — the response reports what the publish actually wrote.
    let landed_mode = landed_publish_mode(&parent, &name)?;
    write_frame(&subshell::Frame::Manifest {
        op: request.op.clone(),
        roots: vec![subshell::TransferRoot {
            source: destination.clone(),
            name: last.clone(),
            directory: false,
        }],
        entries: vec![subshell::TransferEntry {
            root: 0,
            path: published_path,
            len: entry.len,
            modified_secs: entry.modified_secs,
            modified_nanos: entry.modified_nanos,
            digest: subshell::digest_hex(&digest),
            directory: false,
            mode: landed_mode,
        }],
    })?;
    write_frame(&subshell::Frame::Done {
        op: request.op.clone(),
    })?;
    Ok(())
}

/// Open the parent directory of one native publish: the session's working directory itself, or
/// a validated walk beneath it, under the native confinement's own admission — the directory
/// must lie beneath a writable root at `workspace`, or anywhere the confinement reaches at
/// `unrestricted`, and never at or inside a private or system directory the native spawn masks.
///
/// The walk is the export source's own: no symlink, no mount crossing, the leaf judged a real
/// directory on the descriptor that supplies it. What differs is only the admission of the root
/// it starts from, which a native session reaches at real paths rather than through a grant.
fn open_native_publish_parent(
    request: &Request,
    native: &subshell::NativeCommand,
    parents: &[String],
) -> Result<(File, String, bool)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let MountRoot::Guest(working) = &request.working_directory else {
        bail!("a native publish names a guest working directory");
    };
    let working_text = working
        .to_str()
        .context("a native publish working directory must be Unicode")?;
    ensure!(
        working.is_absolute()
            && working != Path::new("/")
            && working
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            && !working_text
                .split('/')
                .any(|part| matches!(part, "." | ".."))
            && !working_text.chars().any(char::is_control),
        "invalid native publish working directory: {}",
        working.display()
    );
    // The private and system rules a native command runs under, asked of the path itself: a
    // publish reaches no directory a confined command there could not write to.
    let canonical: PathBuf = working.components().collect();
    ensure!(
        !crate::workspace::is_system_root(&canonical, &guest_directories()),
        "not a native publish directory: {}",
        working.display()
    );
    for restricted in RUNTIME_DIRECTORIES
        .iter()
        .copied()
        .chain(["/etc", "/dev", "/proc", "/sys", "/run", "/mnt", "/init"])
    {
        ensure!(
            !overlaps(&canonical, Path::new(restricted)),
            "not a native publish directory: {}",
            working.display()
        );
    }
    // Admitted beneath a writable root, unless the level is unconfined — the same two shapes
    // the native spawn's confinement carries. A writable root the session named is judged in
    // guest spelling, as the wire carries it.
    let unconfined = matches!(request.access, Permission::Unrestricted);
    ensure!(
        unconfined
            || native
                .writable
                .iter()
                .any(|root| canonical.starts_with(root) || root.starts_with(&canonical)),
        "the native publish working directory is outside the confinement's writable roots: {}",
        working.display()
    );

    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_PATH | libc::O_NOFOLLOW)
        .open("/")?;
    let relative = CString::new(canonical.strip_prefix("/")?.as_os_str().as_bytes())?;
    // SAFETY: an all-zero open_how sets no flags and is a valid extensible syscall argument.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_DIRECTORY | libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the path and open_how point to initialized objects and the root fd is open.
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            relative.as_ptr(),
            &raw const how,
            std::mem::size_of_val(&how),
        )
    };
    if descriptor == -1 {
        return Err(io::Error::last_os_error()).with_context(|| {
            format!("cannot open native publish directory {}", working.display())
        });
    }
    // SAFETY: a successful openat2 returns an unowned descriptor (a nonnegative int).
    let directory = unsafe { File::from_raw_fd(descriptor as libc::c_int) };
    ensure!(
        std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))? == canonical,
        "the native publish directory changed while opening: {}",
        working.display()
    );
    let root = readable_directory(&directory)?;
    let name = working
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| subshell::is_transfer_component(name))
        .with_context(|| format!("not a transferable file name: {working:?}"))?
        .to_owned();
    if parents.is_empty() {
        return Ok((root, name, true));
    }
    let root_mount = mount_id(&root)?;
    let (file, is_dir) = open_relative_entry(&root, parents)?;
    ensure!(
        is_dir && mount_id(&file)? == root_mount,
        "a native publish source changed while it was opened, or crosses a mount"
    );
    let name = parents
        .last()
        .cloned()
        .context("a native publish parent has no name")?;
    Ok((file, name, true))
}

/// The mode a publish writes its temp file at: the destination's own when it already exists as a
/// regular file — so an executable stays executable and a `0600` secret stays owner-only across
/// the rename the way a Unix host's `file_write` carries it — and `None` when nothing is there
/// yet, where the umasked creation default is the file's. A destination that is there but is a
/// directory, a link or a special file is refused: nothing is overwritten through one.
fn publish_destination_mode(directory: &File, name: &CString) -> Result<Option<u32>> {
    match child_kind(directory, name) {
        Ok(ChildKind::File) => {
            // Opened to read the mode off the descriptor itself, never through the name: a swap
            // between the inspection and the open would name another file, and the mode follows
            // the object the publish actually replaces.
            let file = open_child(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
            ensure!(
                file.metadata()?.is_file(),
                "{} changed while it was inspected; nothing is published over it",
                name.to_string_lossy()
            );
            Ok(Some(entry_mode(&file.metadata()?)))
        }
        Ok(ChildKind::Directory) => bail!("{} is a directory, not a file", name.to_string_lossy()),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Receive exactly the announced bytes into a sibling temp file beneath `directory` at `mode`
/// (the creation default when `None`), fsync it, and rename it over `name`. The temp file is
/// born at the carried mode, so the plaintext never sits in the directory at a looser one, and
/// is removed again on any failure: the destination holds exactly the new bytes or exactly the
/// old ones. The received bytes are hashed as they land and refused when they are not the digest
/// the entry announced, before the rename happens.
async fn receive_published_file(
    lease: &mut (impl tokio::io::AsyncBufRead + Unpin),
    directory: &File,
    name: &CString,
    mode: Option<u32>,
    entry: &subshell::TransferEntry,
    deadline: tokio::time::Instant,
) -> Result<[u8; 32]> {
    use sha2::Digest as _;

    // The temp name carries the destination's bytes: two destinations differing only outside
    // UTF-8 must not share one temp path, and the pid plus a per-process sequence separate
    // concurrent publishers. Created exclusive, so cleanup below removes only this publish's
    // own file, never a name another writer planted.
    static PUBLISH_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut temp_name = Vec::with_capacity(name.as_bytes().len() + 32);
    temp_name.extend_from_slice(b".");
    temp_name.extend_from_slice(name.as_bytes());
    temp_name.extend_from_slice(
        format!(
            ".meka-tmp-{}.{}",
            std::process::id(),
            PUBLISH_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
        .as_bytes(),
    );
    let temp = CString::new(temp_name)?;
    let creation_mode = mode.unwrap_or(0o666);
    let mut writer = open_child(
        directory,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        creation_mode,
    )?;
    let written = async {
        // Born at the mode, but the creation mode is masked by the runner's umask: apply it
        // explicitly before the first byte, so the mode the rename publishes is the mode the
        // destination had, not whatever the umask left. A write whose mode cannot be applied is
        // refused rather than published at a looser one.
        if let Some(mode) = mode {
            apply_writer_mode(&writer, mode)?;
        }
        let mut hasher = sha2::Sha256::new();
        let mut buffer = [0u8; 64 * crate::text::KIB];
        let mut remaining = entry.len;
        while remaining > 0 {
            if tokio::time::Instant::now() >= deadline {
                return Err(TransferDeadline.into());
            }
            let take = usize::try_from(remaining)
                .unwrap_or(buffer.len())
                .min(buffer.len());
            let read = tokio::time::timeout_at(
                deadline,
                lease.read(buffer.get_mut(..take).unwrap_or_default()),
            )
            .await
            .map_err(|_| TransferDeadline)??;
            if read == 0 {
                return Err(LeaseEnded.into());
            }
            let chunk = buffer.get(..read).unwrap_or_default();
            hasher.update(chunk);
            writer.write_all(chunk)?;
            remaining = remaining.saturating_sub(read as u64);
        }
        writer.flush()?;
        writer.sync_all()?;
        let digest: [u8; 32] = hasher.finalize().into();
        ensure!(
            Some(digest) == entry.parsed_digest(),
            "{:?} arrived with other bytes than the digest its entry announced",
            entry.path
        );
        Ok::<[u8; 32], anyhow::Error>(digest)
    }
    .await;
    drop(writer);
    let digest = match written {
        Ok(digest) => digest,
        Err(error) => {
            remove_publish_temp(directory, &temp);
            return Err(error);
        }
    };
    // SAFETY: the directory descriptor and the NUL-terminated names are valid for the call.
    if unsafe {
        libc::renameat(
            directory.as_raw_fd(),
            temp.as_ptr(),
            directory.as_raw_fd(),
            name.as_ptr(),
        )
    } == -1
    {
        let error = io::Error::last_os_error();
        remove_publish_temp(directory, &temp);
        return Err(error).context("cannot publish the written file over its destination");
    }
    sync_directory(directory)?;
    Ok(digest)
}

/// The mode a landed publish now holds at its destination name, read off the object itself:
/// what the response manifest reports, matching what an existing destination carried through
/// the rename or what the umask left on a new file.
fn landed_publish_mode(directory: &File, name: &CString) -> Result<u32> {
    let file = open_child(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    ensure!(
        file.metadata()?.is_file(),
        "{} changed while it was published",
        name.to_string_lossy()
    );
    Ok(entry_mode(&file.metadata()?))
}

/// Remove one publish temp file by its own name beneath its own directory. A removal that fails
/// is said on its own line; the destination still holds its old bytes, which is the fact the
/// caller needs.
fn remove_publish_temp(directory: &File, temp: &CString) {
    // SAFETY: the directory descriptor and the NUL-terminated name are valid for the call.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), temp.as_ptr(), 0) } == -1 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            eprintln!(
                "meka subshell-runner: the publish temp {} could not be removed: {error}",
                temp.to_string_lossy()
            );
        }
    }
}

/// Sync one opened directory, so a rename it holds is durable before the publish is reported.
fn sync_directory(directory: &File) -> Result<()> {
    directory
        .sync_all()
        .context("cannot sync the publish's directory")
}

/// Walk one source directory, hashing every file and recording every directory the host must
/// create. Symlinks, special files and multiply-linked files are refused, and the walk stops when
/// the host's lease or the request's deadline ends.
#[allow(
    clippy::too_many_arguments,
    reason = "one recursive pass threads its shared walk state in place"
)]
fn collect_export_directory(
    root: usize,
    directory: &File,
    device: u64,
    mount: u64,
    bytes: &mut u64,
    relative: &mut Vec<String>,
    entries: &mut Vec<subshell::TransferEntry>,
    files: &mut Vec<ExportedFile>,
    guard: &TransferGuard,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    for name in directory_names(directory, subshell::MAX_TRANSFER_ENTRIES)? {
        guard.check()?;
        let text = name
            .to_str()
            .with_context(|| format!("a source name is not Unicode: {name:?}"))?;
        ensure!(
            subshell::is_transfer_component(text),
            "invalid source name: {text:?}"
        );
        relative.push(text.to_owned());
        let path = relative.join("/");
        ensure!(
            subshell::is_transfer_entry_path(&path),
            "a source path is too long or too deep: {path:?}"
        );
        // The entry budget is admission-time work: an entry is refused before it is recorded,
        // not after the whole directory has been collected.
        ensure!(
            entries.len() < subshell::MAX_TRANSFER_ENTRIES,
            "the export has more than {} entries",
            subshell::MAX_TRANSFER_ENTRIES
        );
        match child_kind(directory, &name)? {
            ChildKind::Directory => {
                let child = open_child(directory, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                let metadata = child.metadata()?;
                ensure!(
                    metadata.dev() == device && mount_id(&child)? == mount,
                    "{path} is on another mount; nothing is exported across one"
                );
                entries.push(subshell::TransferEntry {
                    root,
                    path,
                    len: 0,
                    modified_secs: metadata.mtime(),
                    modified_nanos: metadata.mtime_nsec() as u32,
                    digest: subshell::digest_hex(&empty_digest()),
                    directory: true,
                    mode: entry_mode(&metadata),
                });
                collect_export_directory(
                    root, &child, device, mount, bytes, relative, entries, files, guard,
                )?;
            }
            ChildKind::File => {
                // O_NONBLOCK keeps a special file that slipped past the type check from blocking
                // the walk; the type is judged on the opened descriptor that supplies the bytes.
                let file = open_child(directory, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
                let before = file.metadata()?;
                ensure!(
                    before.is_file() && before.nlink() == 1 && before.dev() == device,
                    "a source file changed while it was opened, or crosses a mount"
                );
                ensure!(
                    mount_id(&file)? == mount,
                    "{path} is on another mount; nothing is exported across one"
                );
                // A declared length past any budget is refused before the file is hashed or sent.
                let len = before.len();
                ensure!(
                    len <= subshell::MAX_TRANSFER_FILE_BYTES,
                    "{path} is larger than one transferred file may be"
                );
                *bytes = bytes.saturating_add(len);
                ensure!(
                    *bytes <= subshell::MAX_TRANSFER_BYTES,
                    "the export is larger than the transfer's byte budget"
                );
                let digest = digest_file(&file, guard)?;
                let after = file.metadata()?;
                ensure!(
                    after.len() == before.len()
                        && after.mtime() == before.mtime()
                        && after.mtime_nsec() == before.mtime_nsec()
                        && after.dev() == before.dev()
                        && after.ino() == before.ino(),
                    "{path} changed while the export read it"
                );
                entries.push(subshell::TransferEntry {
                    root,
                    path: path.clone(),
                    len: before.len(),
                    modified_secs: before.mtime(),
                    modified_nanos: before.mtime_nsec() as u32,
                    digest: subshell::digest_hex(&digest),
                    directory: false,
                    mode: entry_mode(&before),
                });
                files.push(ExportedFile {
                    root,
                    path,
                    len: before.len(),
                    modified_secs: before.mtime(),
                    modified_nanos: before.mtime_nsec() as u32,
                    digest,
                    mode: entry_mode(&before),
                    dev: before.dev(),
                    ino: before.ino(),
                    components: relative.clone(),
                });
            }
        }
        relative.pop();
    }
    Ok(())
}

/// Hash one file from its opened descriptor, with the transfer guard checked between chunks so a
/// stop or deadline reaches the hashing pass and not only the stream after it.
fn digest_file(file: &File, guard: &TransferGuard) -> Result<[u8; 32]> {
    use std::io::Read as _;

    use sha2::Digest as _;

    let mut reader = file.try_clone().context("cannot read a transfer file")?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * crate::text::KIB];
    loop {
        guard.check()?;
        let read = reader
            .read(&mut buffer)
            .context("cannot read a transfer file")?;
        if read == 0 {
            break;
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
    Ok(hasher.finalize().into())
}

/// Require the second pass to hold the same file the first pass hashed.
fn verify_export_file(file: &File, expected: &ExportedFile) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.dev() == expected.dev
            && metadata.ino() == expected.ino
            && metadata.len() == expected.len
            && metadata.mtime() == expected.modified_secs
            && metadata.mtime_nsec() as u32 == expected.modified_nanos
            && entry_mode(&metadata) == expected.mode,
        "{} changed between the export's manifest and its bytes",
        expected.path
    );
    Ok(())
}

/// Send one file's header and bytes, hashing as they go, and refuse a source that changed or a
/// stream that does not hash to the manifest's digest. Exactly the announced length is read and
/// sent: a source that grew is a refusal, never a longer frame sequence than the manifest promised.
fn stream_export_file(file: &File, expected: &ExportedFile, guard: &TransferGuard) -> Result<()> {
    use std::{io::Read as _, os::unix::fs::MetadataExt as _};

    use sha2::Digest as _;

    write_frame(&subshell::Frame::File {
        root: expected.root,
        path: expected.path.clone(),
        len: expected.len,
        modified_secs: expected.modified_secs,
        modified_nanos: expected.modified_nanos,
        digest: subshell::digest_hex(&expected.digest),
        mode: expected.mode,
    })?;
    let mut reader = file.try_clone().context("cannot read an export file")?;
    std::io::Seek::seek(&mut reader, std::io::SeekFrom::Start(0))
        .context("cannot rewind an export file")?;
    let mut stdout = io::stdout().lock();
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * crate::text::KIB];
    let mut sent = 0u64;
    while sent < expected.len {
        guard.check()?;
        let room = usize::try_from(expected.len - sent).unwrap_or(buffer.len());
        let take = room.min(buffer.len());
        let read = reader
            .read(buffer.get_mut(..take).unwrap_or_default())
            .context("cannot read an export file")?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        hasher.update(chunk);
        stdout
            .write_all(chunk)
            .context("cannot send an export file")?;
        sent = sent.saturating_add(read as u64);
    }
    let mut extra = [0u8];
    let grew = reader
        .read(&mut extra)
        .context("cannot read an export file")?;
    stdout.flush().context("cannot send an export file")?;
    drop(stdout);
    let digest: [u8; 32] = hasher.finalize().into();
    ensure!(
        sent == expected.len && grew == 0 && digest == expected.digest,
        "{} changed while the export sent it",
        expected.path
    );
    let after = file.metadata()?;
    ensure!(
        after.len() == expected.len
            && after.mtime() == expected.modified_secs
            && after.mtime_nsec() as u32 == expected.modified_nanos
            && after.ino() == expected.ino
            && entry_mode(&after) == expected.mode,
        "{} changed while the export sent it",
        expected.path
    );
    Ok(())
}

/// Remove the scratch workspace a request names. A workspace that is already gone is proven
/// absent and answered with the same empty completion sequence a removal produces, so the host
/// never has to tell "removed" from "never there" at its parser. Live work holding the workspace,
/// or a directory that will not prove it is this runner's own, is refused: absence is the one
/// thing a removal may conclude from a missing name.
fn remove_scratch_transfer(scratch: &Scratch, op: &str, guard: &TransferGuard) -> Result<()> {
    guard.check()?;
    ensure!(
        !scratch.create,
        "a scratch removal does not create a workspace"
    );
    let scratch_root = scratch_root();
    let path = scratch.path.as_path();
    let own = path
        .strip_prefix(&scratch_root)
        .ok()
        .and_then(|tail| tail.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .and_then(scratch_name)
        .context("invalid scratch workspace path")?;
    let name = CString::new(own).context("invalid scratch workspace name")?;
    let parent = open_scratch_parent()?;
    let root = open_scratch_directory(&parent, &scratch_root_name()?, ScratchDirectory::Ensure)
        .context("cannot open the scratch root")?;
    let directory = match open_child(&root, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
        Ok(directory) => directory,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            return write_empty_completion(op);
        }
        Err(error) => return Err(error),
    };
    owned_workspace(&directory)?;
    ensure!(
        claim_workspace(&directory)?,
        "the scratch workspace is in use; it cannot be removed while live work holds it"
    );
    let workspace = ScratchWorkspace {
        root,
        directory,
        name,
    };
    workspace.remove()?;
    write_empty_completion(op)
}

/// The valid empty completion sequence: the manifest of a transfer with no entries, then done.
fn write_empty_completion(op: &str) -> Result<()> {
    write_frame(&subshell::Frame::Manifest {
        op: op.to_owned(),
        roots: Vec::new(),
        entries: Vec::new(),
    })?;
    write_frame(&subshell::Frame::Done { op: op.to_owned() })?;
    Ok(())
}

/// The identity one opened scratch workspace must prove before anything removes it: this runner's
/// own private directory. An inspection error is a refusal, never a reading of absence.
fn owned_workspace(directory: &File) -> Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let metadata = directory
        .metadata()
        .context("cannot inspect the scratch workspace")?;
    ensure!(
        metadata.is_dir() && metadata.uid() == unsafe { libc::getuid() },
        "the scratch workspace is not this runner's own directory"
    );
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "the scratch workspace is not private to this runner"
    );
    Ok(())
}

/// Remove everything inside one opened directory, then the directory's own name under `parent`.
/// The walk is bounded and never crosses a mount: what it may remove is the workspace's own
/// subtree, not whatever another filesystem answers for under a name inside it.
fn remove_directory_tree(directory: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let device = directory
        .metadata()
        .context("cannot inspect the scratch workspace")?
        .dev();
    let mount = mount_id(directory)?;
    remove_within(directory, device, mount, 0)
}

/// The recursive half of [`remove_directory_tree`], holding the workspace's device and mount
/// identity against every descendant it removes.
fn remove_within(directory: &File, device: u64, mount: u64, depth: usize) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    ensure!(
        depth <= subshell::MAX_TRANSFER_DEPTH,
        "a scratch workspace nests deeper than the removal walk follows"
    );
    for name in directory_names(directory, subshell::MAX_TRANSFER_ENTRIES)? {
        let is_directory = {
            let mut status: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: the directory descriptor, name and output are valid for the call.
            if unsafe {
                libc::fstatat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    &mut status,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == -1
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("cannot inspect {}", name.to_string_lossy()));
            }
            status.st_mode & libc::S_IFMT == libc::S_IFDIR
        };
        let mut flags = 0;
        if is_directory {
            let child = open_child(directory, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            let metadata = child
                .metadata()
                .with_context(|| format!("cannot inspect {}", name.to_string_lossy()))?;
            ensure!(
                metadata.dev() == device && mount_id(&child)? == mount,
                "{} is on another mount; nothing is removed across one",
                name.to_string_lossy()
            );
            remove_within(&child, device, mount, depth + 1)?;
            flags = libc::AT_REMOVEDIR;
        }
        // SAFETY: the directory descriptor and NUL-terminated name are valid.
        if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), flags) } == -1 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error)
                    .with_context(|| format!("cannot remove {}", name.to_string_lossy()));
            }
        }
    }
    Ok(())
}

fn prepare_mounts(request: &Request) -> Result<Vec<Mount>> {
    let roots: Vec<(&MountRoot, PathBuf, bool, &[Vec<String>])> = std::iter::once((
        &request.working_directory,
        PathBuf::from(WORKING_DIRECTORY),
        request.access == Permission::Workspace,
        request.working_directory.masks(),
    ))
    .chain(request.workspace.iter().enumerate().map(|(number, path)| {
        (
            path,
            Path::new("/workspaces").join(number.to_string()),
            request.access == Permission::Workspace,
            path.masks(),
        )
    }))
    .chain(request.readable.iter().enumerate().map(|(number, path)| {
        (
            path,
            Path::new(REFERENCES).join(number.to_string()),
            false,
            path.masks(),
        )
    }))
    .collect();
    // Each root is opened before the mounts are assembled. A Windows root is opened through its
    // verification: the descriptor is only trusted when the directory it opened carries the file
    // identity the request pinned, so a translation that lands on the wrong directory fails closed
    // instead of being mounted. The canonical guest path verified this way is what overlap checks
    // and the mount source use.
    // One opened root as the mount assembly carries it: the directory handle, its source and
    // destination paths, whether it is writable, and the masks to install inside it.
    type ResolvedRoot<'a> = (File, PathBuf, PathBuf, bool, &'a [Vec<String>]);
    let resolved: Vec<ResolvedRoot<'_>> = roots
        .iter()
        .map(|(root, destination, writable, masks)| {
            let (directory, path) = match root {
                MountRoot::Guest(path) => (open_guest_directory(path)?, PathBuf::from(path)),
                MountRoot::Windows(win) => open_windows_directory(win)?,
            };
            Ok((directory, path, destination.clone(), *writable, *masks))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut mounts: Vec<Mount> = Vec::new();
    let mut sources: Vec<PathBuf> = Vec::new();
    for (source, path, destination, writable, masks) in resolved {
        ensure!(
            !sources.iter().any(|source| overlaps(source, &path)),
            "overlapping subshell roots: {}",
            path.display()
        );
        sources.push(path);
        mounts.push(Mount {
            source,
            destination,
            writable,
            masks: masks.to_vec(),
        });
    }
    Ok(mounts)
}

fn add_runtime(command: &mut tokio::process::Command) -> Result<Vec<PathBuf>> {
    let mut directories = Vec::new();
    for path in RUNTIME_DIRECTORIES.iter().copied().chain([LOADER_CACHE]) {
        let path = Path::new(path);
        let canonical = match std::fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound && path != Path::new("/usr") => {
                continue;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot resolve guest runtime {}", path.display()));
            }
        };
        ensure!(
            super::only_root_can_write(&canonical)
                && canonical
                    .ancestors()
                    .skip(1)
                    .all(super::only_root_can_write),
            "guest runtime is not root-owned: {}",
            canonical.display()
        );
        if canonical == path {
            command.arg("--ro-bind").arg(path).arg(path);
            directories.push(path.to_path_buf());
        } else {
            ensure!(
                canonical.starts_with("/usr") && canonical.is_dir(),
                "unsupported guest runtime link: {}",
                path.display()
            );
            command.arg("--symlink").arg(canonical).arg(path);
        }
    }
    Ok(directories)
}

/// The distro's resolver configuration, filtered to the lines a command's libc may use.
///
/// The distro's own file is never bound in: WSL generates it under `/mnt/wsl`, outside the
/// root-owned runtime trees the sandbox binds, and a bind would follow that path. Its bytes are
/// read instead and only `nameserver` and `search` directives survive — the two a resolver
/// honors for a lookup — so nothing else the file might carry (options, comments naming host
/// paths, a second filesystem's spelling) reaches the command. A missing or unreadable file
/// refuses the spawn rather than handing a command a network it cannot resolve names on.
fn filtered_resolver() -> Result<String> {
    use std::io::Read as _;

    let source = File::open(RESOLVER_FILE).with_context(|| {
        format!("cannot open the distro resolver configuration {RESOLVER_FILE}")
    })?;
    // One byte past the bound, so an oversized file is refused rather than truncated into a
    // configuration nobody chose.
    let mut bytes = Vec::with_capacity(RESOLVER_BYTES + 1);
    source
        .take((RESOLVER_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| {
            format!("cannot read the distro resolver configuration {RESOLVER_FILE}")
        })?;
    ensure!(
        bytes.len() <= RESOLVER_BYTES,
        "the distro resolver configuration is too large to hand to a command"
    );
    let text = std::str::from_utf8(&bytes).with_context(|| {
        format!("the distro resolver configuration {RESOLVER_FILE} is not UTF-8")
    })?;
    let mut kept = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if resolver_directive(trimmed).is_some() {
            kept.push_str(trimmed);
            kept.push('\n');
        }
    }
    ensure!(
        kept.lines().count() <= RESOLVER_LINES
            && kept.lines().any(|line| line.starts_with("nameserver")),
        "the distro resolver configuration names no nameserver"
    );
    Ok(kept)
}

/// The directive one resolver line carries, when it is one a command's libc may use: the first
/// whitespace-separated word of a `nameserver` or `search` line. Every other line — an `options`
/// line, a comment naming a host path — is dropped by [`filtered_resolver`], and
/// [`ResolverSource`] proves the bound file holds nothing else.
fn resolver_directive(line: &str) -> Option<&str> {
    let directive = line.split([' ', '\t']).next().unwrap_or_default();
    (directive == "nameserver" || directive == "search").then_some(directive)
}

/// The distro's certificate trust directory, proven to be the distro's own before it is bound
/// in: a directory under a chain only root can write to, holding a bounded number of bounded
/// certificates. Bound whole at its own path rather than filtered file by file, because the
/// stacks that read it look in different places — a bundle file under one spelling, a hashed
/// directory of per-certificate files under another — and the directory is public certificates
/// and nothing else, the same trust basis the runtime trees are bound on. A missing or
/// unproven store refuses the spawn, as a missing resolver does, rather than handing a command
/// a network it cannot verify TLS on.
///
/// [`TRUST_STORE_DIRECTORIES`] is tried in order, and the first candidate that exists is the
/// one proven and bound: existence, not provability, chooses, so a store under a writable
/// chain or holding something that is not a certificate refuses the spawn with that store
/// named, rather than quietly falling through to a different distro's spelling that this
/// distro's stacks were never compiled to read.
fn trust_store() -> Result<PathBuf> {
    for candidate in TRUST_STORE_DIRECTORIES {
        let directory = Path::new(candidate);
        if std::fs::metadata(directory).is_err() {
            continue;
        }
        let metadata = std::fs::metadata(directory)
            .with_context(|| format!("cannot stat the distro trust store {candidate}"))?;
        ensure!(
            metadata.is_dir() && super::only_root_can_write(directory),
            "the distro trust store {candidate} is not a root-owned directory"
        );
        ensure!(
            directory
                .ancestors()
                .skip(1)
                .all(super::only_root_can_write),
            "the distro trust store {candidate} sits under a writable directory"
        );
        let mut entries = 0usize;
        let mut bytes: u64 = 0;
        for entry in std::fs::read_dir(directory)
            .with_context(|| format!("cannot list the distro trust store {candidate}"))?
        {
            let entry = entry.with_context(|| {
                format!("cannot read an entry of the distro trust store {candidate}")
            })?;
            entries += 1;
            ensure!(
                entries <= TRUST_STORE_ENTRIES,
                "the distro trust store {candidate} holds more than {TRUST_STORE_ENTRIES} entries"
            );
            // A per-certificate file or a link to one under `/usr`, where the runtime trees
            // already carry the target the link names; anything else is not a trust store.
            let target = std::fs::metadata(entry.path()).with_context(|| {
                format!(
                    "cannot stat {} in the distro trust store",
                    entry.path().display()
                )
            })?;
            ensure!(
                target.is_file() && target.len() <= TRUST_STORE_BYTES as u64,
                "{} in the distro trust store is not a bounded certificate file",
                entry.path().display()
            );
            bytes += target.len();
            ensure!(
                bytes <= TRUST_STORE_BYTES as u64,
                "the distro trust store {candidate} is larger than a trust store"
            );
        }
        ensure!(
            entries > 0,
            "the distro trust store {candidate} holds no certificates"
        );
        return Ok(directory.to_path_buf());
    }
    bail!(
        "no distro trust store at any of {}",
        TRUST_STORE_DIRECTORIES.join(", ")
    )
}

/// The private file a command's filtered resolver configuration is bound from, and the directory
/// that holds it. Both are removed when the run ends, however it ends: the sandbox holds the
/// inode from the moment Bubblewrap binds it, so nothing depends on the path outliving the mount.
///
/// A real path rather than an anonymous descriptor: Bubblewrap binds a source through
/// `/proc/self/fd/N`, and a descriptor with no path behind it — a memfd, which reads back as
/// `(deleted)` — is one it cannot resolve. A directory fd works for the same reason the mounts
/// do; a file is bound by its path, as the runtime's `/etc/ld.so.cache` is.
struct ResolverSource {
    directory: PathBuf,
    path: PathBuf,
}

impl Drop for ResolverSource {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.directory);
    }
}

/// Write the filtered resolver configuration into a directory only this user can read, under a
/// name nothing else can have taken: the directory is created `0700` and fails if it exists, and
/// the file is created `0600` with `O_EXCL`, so no symlink planted in the temporary directory can
/// stand in for either.
fn resolver_source() -> Result<ResolverSource> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let kept = filtered_resolver()?;
    let directory =
        std::env::temp_dir().join(format!("meka-resolver-{}", uuid::Uuid::new_v4().simple()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .with_context(|| {
            format!(
                "cannot create the private resolver directory {}",
                directory.display()
            )
        })?;
    let path = directory.join("resolv.conf");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| {
            format!(
                "cannot create the resolver configuration {}",
                path.display()
            )
        })?;
    file.write_all(kept.as_bytes())
        .context("cannot write the resolver configuration")?;
    Ok(ResolverSource { directory, path })
}

/// The trusted Bubblewrap this guest may confine with: canonicalized under `/usr`, every
/// ancestor root-owned-only. The one definition both spawns share, so neither can be handed a
/// `bwrap` the guest user could have replaced.
fn trusted_bubblewrap() -> Result<PathBuf> {
    let bubblewrap = std::fs::canonicalize(BUBBLEWRAP)
        .context("a native WSL shell requires Bubblewrap at /usr/bin/bwrap")?;
    ensure!(
        bubblewrap.starts_with("/usr") && bubblewrap.ancestors().all(super::only_root_can_write),
        "a native WSL shell requires a root-owned Bubblewrap installation"
    );
    Ok(bubblewrap)
}

/// Which backend a native command runs under, resolved as a native Linux host resolves one:
/// the pin when there is one, else Bubblewrap where it probes usable and Landlock otherwise.
/// Bubblewrap's probe here is the same smoke test the host runs, since a `bwrap` that cannot
/// open its sandbox in this guest must not be picked by its mere presence. A pin the guest
/// cannot honour fails closed with the reason and the remedy, never a quieter backend.
fn native_backend(request: &Request) -> Result<crate::shell::NativeBackend> {
    use crate::shell::NativeBackend as SandboxBackend;
    let native = request
        .native
        .as_ref()
        .context("a native spawn requires a native command")?;
    match native.backend {
        Some(backend @ (SandboxBackend::Bubblewrap | SandboxBackend::BubblewrapLandlock)) => {
            let bubblewrap = trusted_bubblewrap()?;
            match super::bubblewrap::smoke_test_bwrap(
                &bubblewrap,
                super::bubblewrap::BWRAP_PROBE_TIMEOUT,
            ) {
                super::bubblewrap::SmokeResult::Success => Ok(backend),
                super::bubblewrap::SmokeResult::UserNamespaceDenied { stderr } => bail!(
                    "the native WSL shell cannot use Bubblewrap in this distribution: user \
                     namespaces are denied ({stderr}); allow unprivileged user namespaces, or \
                     pin `[shell.wsl].sandbox_backend = \"landlock\"`"
                ),
                super::bubblewrap::SmokeResult::OtherFailure { reason } => bail!(
                    "the native WSL shell cannot use Bubblewrap in this distribution: {reason}; \
                     install a working `bubblewrap` package, or pin \
                     `[shell.wsl].sandbox_backend = \"landlock\"`"
                ),
            }
        }
        Some(backend @ SandboxBackend::Landlock) => {
            match super::landlock::landlock_abi_or_errno() {
                Ok(abi) if abi >= super::landlock::MIN_LANDLOCK_ABI => Ok(backend),
                _ => bail!(
                    "the native WSL shell cannot use Landlock in this distribution: WSL's \
                     seccomp profile blocks the Landlock syscalls, so no ABI can be read; \
                     pin `[shell.wsl].sandbox_backend = \"bubblewrap\"` instead"
                ),
            }
        }
        None => {
            if let Ok(bubblewrap) = trusted_bubblewrap()
                && matches!(
                    super::bubblewrap::smoke_test_bwrap(
                        &bubblewrap,
                        super::bubblewrap::BWRAP_PROBE_TIMEOUT,
                    ),
                    super::bubblewrap::SmokeResult::Success
                )
            {
                return Ok(SandboxBackend::Bubblewrap);
            }
            match super::landlock::landlock_abi_or_errno() {
                Ok(abi) if abi >= super::landlock::MIN_LANDLOCK_ABI => Ok(SandboxBackend::Landlock),
                _ => bail!(
                    "no sandbox backend is usable in this distribution for a native WSL shell: \
                     Bubblewrap did not probe usable and Landlock is unavailable (WSL's \
                     seccomp profile blocks its syscalls); install `bubblewrap`, or run \
                     commands through the managed WSL route instead"
                ),
            }
        }
    }
}

/// The tmpfs masks a native command runs under: the socket directories a confined command
/// must not reach, where they exist. The same set the host's Bubblewrap spawn masks.
fn native_masks() -> Vec<PathBuf> {
    let mut masks: Vec<PathBuf> = ["/tmp", "/run", "/var/tmp"]
        .iter()
        .map(PathBuf::from)
        .collect();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && Path::new(&xdg).is_absolute()
    {
        masks.push(xdg.into());
    }
    masks.into_iter().filter(|path| path.is_dir()).collect()
}

/// Spawn one native-shell command under its resolved backend, shaped exactly as the managed
/// spawn is shaped for the collector: a tree with piped streams, the readiness pipe the inner
/// verb reports on, and the start pipe the host permits through. The difference is the root
/// the command starts in: the distribution's own filesystem at real paths, confined by
/// Bubblewrap binds or by Landlock grants, never a private tmpfs holding only mounts. Every
/// backend execs the same inner verb: it proves the layer it was handed, reports readiness,
/// waits for the host's start byte, and only then forks the shell.
fn spawn_native(
    request: &Request,
) -> Result<(
    crate::process::Tree,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    OwnedFd,
    OwnedFd,
    Option<ResolverSource>,
)> {
    use crate::shell::NativeBackend as SandboxBackend;
    let native = request
        .native
        .as_ref()
        .context("a native spawn requires a native command")?;
    let working_directory = match &request.working_directory {
        MountRoot::Guest(path) => path.clone(),
        MountRoot::Windows(_) => {
            bail!("a native-shell request runs in a guest directory, not a Windows-backed one")
        }
    };
    let unconfined = matches!(request.access, Permission::Unrestricted);
    let backend = if unconfined {
        None
    } else {
        Some(native_backend(request)?)
    };
    let (marker, prepared) = tokio::net::unix::pipe::pipe()?;
    let marker = marker.into_blocking_fd()?;
    let prepared = prepared.into_nonblocking_fd()?;
    let (start, start_reader) = tokio::net::unix::pipe::pipe()?;
    let start = start.into_blocking_fd()?;
    let start_reader = start_reader.into_blocking_fd()?;
    let parent = std::process::id() as libc::pid_t;
    let executable =
        File::open("/proc/self/exe").context("cannot pin the guest runner executable")?;

    // The inner verb's argv, shared by every backend: the pipes it reports and waits on, the
    // network it may reach, whether the Landlock layer is its to enact, and the writable and
    // readable roots in guest spelling. `run_native_command` reads exactly this shape.
    let layer = matches!(backend, Some(SandboxBackend::BubblewrapLandlock));
    let mut inner: Vec<std::ffi::OsString> = vec![
        format!("/proc/self/fd/{}", executable.as_raw_fd()).into(),
        "subshell-exec".into(),
        "--native".into(),
        "--ready-descriptor".into(),
        marker.as_raw_fd().to_string().into(),
        "--start-descriptor".into(),
        start_reader.as_raw_fd().to_string().into(),
        "--network".into(),
        request.network.name().into(),
    ];
    if layer {
        inner.push("--layer".into());
    }
    if interop(request.access) {
        inner.push("--interop".into());
    }
    for root in &native.writable {
        inner.push("--writable".into());
        inner.push(root.as_os_str().to_owned());
    }
    for path in native.readable.as_deref().unwrap_or_default() {
        if path == Path::new("/dev") || path == Path::new("/proc") {
            continue;
        }
        inner.push("--read-only".into());
        inner.push(path.as_os_str().to_owned());
    }
    inner.push("--".into());
    inner.push(request.script.clone().into());

    let tree = match backend {
        Some(SandboxBackend::Landlock) => {
            // Standalone Landlock: no namespace, as on a native host. The inner verb is the
            // shell's parent here, not its namespace init, and Landlock is enacted inside it
            // before the shell forks: the grants are planned in this process (the walk may
            // allocate) and applied there (it may not), over the writable and readable roots
            // and the guest's private directories, which no grant may cover.
            let abi = super::landlock::landlock_abi_or_errno()
                .ok()
                .filter(|abi| *abi >= super::landlock::MIN_LANDLOCK_ABI)
                .context("Landlock became unavailable")?;
            let private = crate::workspace::private_directories(&guest_directories());
            let grants = super::landlock_grants(
                abi,
                &native.writable,
                native.readable.as_deref(),
                &[],
                &private,
            );
            let network = request.network;
            let mut command =
                tokio::process::Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
            command
                .env_clear()
                .envs(super::sandbox_child_env())
                .current_dir(&working_directory)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .args(inner.iter().skip(1));
            // SAFETY: only async-signal-safe calls over values planned above. The two pipes
            // and the pinned executable cross into the child by descriptor; the pre-exec
            // clears close-on-exec for exactly them, then enacts Landlock.
            unsafe {
                crate::process::spawn_tree_with_pre_exec(&mut command, move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                        || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        libc::_exit(RUNNER_ERROR);
                    }
                    for descriptor in [
                        executable.as_raw_fd(),
                        marker.as_raw_fd(),
                        start_reader.as_raw_fd(),
                    ] {
                        if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    // SAFETY: single-threaded between fork and exec; grants planned above.
                    super::apply_landlock(abi, &grants, network)
                        .map_err(std::io::Error::from_raw_os_error)?;
                    Ok(())
                })
            }
            .context("cannot start the native Landlock command")?
        }
        _ => {
            // Bubblewrap over the distro's own root, or a plain shell when the session is
            // unconfined. The argv mirrors the host's Bubblewrap spawn: read-only bind of
            // `/` (or an empty root with only the readable paths bound in), the namespace
            // unshares, the socket-directory masks, the writable binds at their real paths,
            // the private directories masked last, and an explicit `--chdir` so a directory
            // the sandbox does not hold fails loudly instead of landing in `$HOME`.
            let mut command = if unconfined {
                let mut direct = tokio::process::Command::new(format!(
                    "/proc/self/fd/{}",
                    executable.as_raw_fd()
                ));
                // The unconfined command appends the host's Windows directories to its
                // search path, rendered through this guest's own drive mounts: what a
                // standard WSL shell resolves by name, this one resolves the same way.
                let child_env = match &request.windows_path {
                    Some(windows_path) => {
                        let appended = appended_windows_path(windows_path);
                        let base = std::env::var_os("PATH").unwrap_or_default();
                        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

                        let joined = if appended.is_empty() {
                            base
                        } else if base.is_empty() {
                            appended.into()
                        } else {
                            let mut joined = base.as_os_str().as_bytes().to_vec();
                            joined.push(b':');
                            joined.extend_from_slice(appended.as_bytes());
                            std::ffi::OsString::from_vec(joined)
                        };
                        super::sandbox_child_env_with_path(&joined)
                    }
                    None => super::sandbox_child_env(),
                };
                direct
                    .env_clear()
                    .envs(child_env)
                    .current_dir(&working_directory)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .args(inner.iter().skip(1));
                direct
            } else {
                let bubblewrap = trusted_bubblewrap()?;
                if layer && super::layer_landlock_abi().is_none() {
                    bail!(
                        "the native WSL shell cannot use Bubblewrap with Landlock in this \
                         distribution: WSL's seccomp profile blocks the Landlock syscalls, so \
                         the layer cannot be enacted; pin \
                         `[shell.wsl].sandbox_backend = \"bubblewrap\"` instead"
                    );
                }
                let private = crate::workspace::private_directories(&guest_directories());
                let readable = native.readable.as_deref();
                let mut wrapped = tokio::process::Command::new(bubblewrap);
                wrapped
                    .env_clear()
                    .envs(super::sandbox_child_env())
                    .current_dir("/")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let root: &[&str] = match readable {
                    Some(_) => &["--tmpfs", "/"],
                    None => &["--ro-bind", "/", "/"],
                };
                wrapped.args(["--new-session", "--die-with-parent"]);
                wrapped.args(root);
                wrapped.args([
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--unshare-user",
                    "--unshare-pid",
                    "--unshare-uts",
                    "--unshare-ipc",
                    "--unshare-cgroup-try",
                ]);
                if request.network != crate::network::Network::Host {
                    wrapped.arg("--unshare-net");
                }
                for mask in native_masks() {
                    wrapped.arg("--tmpfs").arg(&mask);
                }
                for path in readable.unwrap_or_default() {
                    if path == Path::new("/dev") || path == Path::new("/proc") {
                        continue;
                    }
                    wrapped.arg("--ro-bind-try").arg(path).arg(path);
                }
                if readable.is_none()
                    && !crate::workspace::is_masked_root(&working_directory, &private)
                {
                    wrapped
                        .arg("--ro-bind-try")
                        .arg(&working_directory)
                        .arg(&working_directory);
                }
                for root_path in &native.writable {
                    wrapped.arg("--bind-try").arg(root_path).arg(root_path);
                }
                for directory in crate::workspace::pinned_ancestors(&native.writable, &private) {
                    wrapped
                        .arg("--bind-try")
                        .arg(directory.clone())
                        .arg(directory);
                }
                for directory in &private {
                    wrapped.arg("--tmpfs").arg(directory);
                }
                wrapped.arg("--chdir").arg(&working_directory);
                wrapped.arg("--");
                wrapped.args(&inner);
                wrapped
            };
            // SAFETY: only async-signal-safe calls over descriptors this spawn owns. The
            // pipes and the pinned executable cross into the child by descriptor; everything
            // else stays close-on-exec. An unconfined native command takes no `no_new_privs`:
            // with no Bubblewrap or Landlock layer to arm, parity with a native host at
            // `unrestricted` is a plain shell that may still exec setuid and file-capability
            // helpers, and the inner verb installs no seccomp filter for it either.
            unsafe {
                crate::process::spawn_tree_with_pre_exec(&mut command, move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                        || (!unconfined && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1)
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        libc::_exit(RUNNER_ERROR);
                    }
                    for descriptor in [
                        executable.as_raw_fd(),
                        marker.as_raw_fd(),
                        start_reader.as_raw_fd(),
                    ] {
                        if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                })
            }
            .context("cannot start the native Bubblewrap command")?
        }
    };
    let mut tree = tree;
    let stdout = tree.take_stdout()?;
    let stderr = tree.take_stderr()?;
    Ok((tree, stdout, stderr, prepared, start, None))
}

fn spawn(
    request: &Request,
) -> Result<(
    crate::process::Tree,
    tokio::process::ChildStdout,
    tokio::process::ChildStderr,
    OwnedFd,
    OwnedFd,
    Option<ResolverSource>,
)> {
    ensure!(
        super::layer_landlock_abi().is_some(),
        "managed WSL requires Landlock ABI 6 or newer"
    );
    let bubblewrap = std::fs::canonicalize(BUBBLEWRAP)
        .context("managed WSL requires Bubblewrap at /usr/bin/bwrap")?;
    ensure!(
        bubblewrap.starts_with("/usr") && bubblewrap.ancestors().all(super::only_root_can_write),
        "managed WSL requires a root-owned Bubblewrap installation"
    );
    let mounts = prepare_mounts(request)?;
    let executable =
        File::open("/proc/self/exe").context("cannot pin the guest runner executable")?;
    let (marker, prepared) = tokio::net::unix::pipe::pipe()?;
    let marker = marker.into_blocking_fd()?;
    let prepared = prepared.into_nonblocking_fd()?;
    // The host's start permission. The guest reads one byte after it has proved its sandbox and
    // before it forks the shell; holding the write end here means an abandoned setup can never
    // run the command on its own.
    let (start, start_reader) = tokio::net::unix::pipe::pipe()?;
    let start = start.into_blocking_fd()?;
    let start_reader = start_reader.into_blocking_fd()?;
    let mut command = tokio::process::Command::new(bubblewrap);
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--disable-userns",
            "--die-with-parent",
            "--as-pid-1",
            "--new-session",
            "--tmpfs",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin:/usr/sbin:/sbin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--chdir",
            WORKING_DIRECTORY,
        ]);
    // The network namespace is unshared unless the request holds the host's network: with it
    // unshared not even loopback answers, and with it shared the command reaches the distro's
    // own services and, through them, this machine's.
    if request.network != crate::network::Network::Host {
        command.arg("--unshare-net");
    }
    command.args(["--tmpfs", TEMPORARY_DIRECTORY]);
    // A command that may reach the network still resolves names through the distro's resolver
    // configuration, filtered and bound read-only from a private file, and verifies TLS against
    // the distro's certificate trust directory, bound read-only at its own path; the sandbox
    // root otherwise holds no `/etc` at all. Bound before the runtime trees, so nothing later
    // covers them, and the resolver file kept alive past the spawn since Bubblewrap mounts it
    // as it starts.
    let resolver = if request.network == crate::network::Network::Host {
        let source = resolver_source()?;
        command
            .arg("--ro-bind")
            .arg(&source.path)
            .arg(RESOLVER_FILE);
        let trust = trust_store()?;
        command.arg("--ro-bind").arg(&trust).arg(&trust);
        Some(source)
    } else {
        None
    };
    let runtime = add_runtime(&mut command)?;
    // WSL places host-backed libraries and kernel files beneath /usr. Mask those trees before
    // the command can see them. Other runtime submounts remain unsupported.
    for &path in MASKED_RUNTIME_DIRECTORIES {
        if Path::new(path).is_dir() {
            command.args(["--tmpfs", path, "--remount-ro", path]);
        }
    }
    for mount in &mounts {
        command
            .arg(if mount.writable {
                "--bind-fd"
            } else {
                "--ro-bind-fd"
            })
            .arg(mount.source.as_raw_fd().to_string())
            .arg(&mount.destination);
    }
    // A masked directory is hidden behind its own tmpfs, and every directory between it and its
    // root is bound onto itself first: a mount point cannot be renamed, so no command can carry
    // the store out from under the path the mask names. The pins are opened beneath the root
    // descriptor the mount itself used, so each is the real ancestor however the tree is spelled,
    // and they are emitted shallowest first so every deeper pin lands inside the shallower one.
    let mut pinned: Vec<File> = Vec::new();
    let mut pins: Vec<PathBuf> = Vec::new();
    let mut masks: Vec<PathBuf> = Vec::new();
    for mount in &mounts {
        for mask in &mount.masks {
            for depth in 1..mask.len() {
                let pin = mask
                    .iter()
                    .take(depth)
                    .fold(mount.destination.clone(), |path, part| path.join(part));
                if pins.contains(&pin) {
                    continue;
                }
                let relative: PathBuf = mask.iter().take(depth).collect();
                let directory = openat2_beneath(&mount.source, &relative, false)?;
                command
                    .arg("--bind-fd")
                    .arg(directory.as_raw_fd().to_string())
                    .arg(&pin);
                pinned.push(directory);
                pins.push(pin);
            }
            let hidden = mask
                .iter()
                .fold(mount.destination.clone(), |path, part| path.join(part));
            command.arg("--tmpfs").arg(&hidden);
            masks.push(hidden);
        }
    }
    command.args([
        "--",
        &format!("/proc/self/fd/{}", executable.as_raw_fd()),
        "subshell-exec",
        "--ready-descriptor",
        &marker.as_raw_fd().to_string(),
        "--start-descriptor",
        &start_reader.as_raw_fd().to_string(),
        "--network",
        request.network.name(),
    ]);
    for directory in &runtime {
        command.arg("--read-only").arg(directory);
    }
    for mount in &mounts {
        command
            .arg(if mount.writable {
                "--writable"
            } else {
                "--read-only"
            })
            .arg(&mount.destination);
    }
    // What the mounts above installed, so the sandbox's own verifier can refuse a table that
    // lacks them and one that holds anything nested besides them.
    for pin in &pins {
        command.arg("--pin").arg(pin);
    }
    for mask in &masks {
        command.arg("--mask").arg(mask);
    }
    command.arg("--").arg(&request.script);
    let parent = std::process::id() as libc::pid_t;
    // SAFETY: the closure uses only async-signal-safe operations on descriptors we own. The
    // parent thread is the single-threaded runner, so the parent-death signal has its lifetime.
    let tree = unsafe {
        crate::process::spawn_tree_with_pre_exec(&mut command, move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                libc::_exit(RUNNER_ERROR);
            }
            for descriptor in [
                executable.as_raw_fd(),
                marker.as_raw_fd(),
                start_reader.as_raw_fd(),
            ]
            .into_iter()
            .chain(mounts.iter().map(|mount| mount.source.as_raw_fd()))
            .chain(pinned.iter().map(|directory| directory.as_raw_fd()))
            {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        })
    }
    .context("cannot start managed Bubblewrap command")?;
    let mut tree = tree;
    let stdout = tree.take_stdout()?;
    let stderr = tree.take_stderr()?;
    Ok((tree, stdout, stderr, prepared, start, resolver))
}

struct MountEntry<'a> {
    id: u64,
    /// The mount point with the kernel's octal escapes decoded, so a path with a space in it
    /// compares against the plain spelling the pins and masks arrive with.
    point: String,
    options: &'a str,
    filesystem: &'a str,
    propagates: bool,
}

impl MountEntry<'_> {
    fn require_options(&self, options: &[&str]) -> Result<()> {
        for required in options {
            ensure!(
                self.options.split(',').any(|option| option == *required),
                "sandbox mount {} lacks {required}",
                self.point
            );
        }
        Ok(())
    }
}

fn visible_runtime_mask_ids() -> Result<Vec<(&'static str, u64)>> {
    let mut masks = Vec::new();
    for &path in MASKED_RUNTIME_DIRECTORIES {
        let directory = match File::open(path) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot open runtime mask {path}"));
            }
        };
        let descriptor = directory.as_raw_fd();
        let details = std::fs::read_to_string(format!("/proc/self/fdinfo/{descriptor}"))?;
        let id = details
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .context("missing runtime mount identity")?
            .trim()
            .parse()?;
        masks.push((path, id));
    }
    Ok(masks)
}

/// The kernel mount identity of each path as this namespace sees it, taken from the opened
/// directory so the row that claims the name is tied to the object a walk of it would reach.
fn opened_mount_ids(paths: &[PathBuf]) -> Result<Vec<(PathBuf, u64)>> {
    let mut opened = Vec::new();
    for path in paths {
        let directory = File::open(path)
            .with_context(|| format!("cannot open the sandbox mount {}", path.display()))?;
        opened.push((path.clone(), mount_id(&directory)?));
    }
    Ok(opened)
}

/// The mount groups and the two network-dependent binds are one flat verification with a
/// handful of callers; numbering them would group nothing that is used together elsewhere.
#[allow(clippy::too_many_arguments)]
fn verify_mount_table(
    text: &str,
    writable: &[PathBuf],
    read_only: &[PathBuf],
    pins: &[(PathBuf, u64)],
    masks: &[(PathBuf, u64)],
    runtime_masks: &[(&str, u64)],
    network: crate::network::Network,
    trust_store: Option<&Path>,
) -> Result<()> {
    let mut mounts = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let id = fields.next().context("missing mount id")?.parse()?;
        let point = fields.nth(3).context("missing mount point")?;
        let options = fields.next().context("missing mount options")?;
        let mut propagates = false;
        loop {
            let field = fields.next().context("missing mount field separator")?;
            if field == "-" {
                break;
            }
            propagates |= field
                .split_once(':')
                .is_some_and(|(key, _)| matches!(key, "shared" | "master" | "propagate_from"));
        }
        let filesystem = fields.next().context("missing mount filesystem")?;
        mounts.push(MountEntry {
            id,
            point: unescape_octal(point),
            options,
            filesystem,
            propagates,
        });
    }
    for &(path, id) in runtime_masks {
        ensure!(
            mounts.iter().any(|mount| mount.id == id
                && mount.point == path
                && mount.filesystem == "tmpfs"
                && !mount.propagates
                && ["ro", "nodev", "nosuid"]
                    .iter()
                    .all(|required| mount.options.split(',').any(|option| option == *required))),
            "runtime mask at {path} is not a read-only tmpfs"
        );
    }
    // The masks and pins the runner installed before the table is judged. Each mount identity was
    // read from the opened path, so the row that claims the name is tied to the object a walk of
    // it would reach; each pin must be a mount point at exactly its path, which is what makes a
    // rename of it fail. Neither may propagate: a shared bind could gain an outside submount
    // after this check.
    for (path, id) in masks {
        let point = path.to_str().context("non-Unicode sandbox mask")?;
        ensure!(
            mounts.iter().any(|mount| mount.id == *id
                && mount.point == point
                && mount.filesystem == "tmpfs"
                && !mount.propagates
                && ["nodev", "nosuid"]
                    .iter()
                    .all(|required| mount.options.split(',').any(|option| option == *required))),
            "sandbox mask at {point} is not a tmpfs"
        );
    }
    for (path, id) in pins {
        let point = path.to_str().context("non-Unicode sandbox pin")?;
        ensure!(
            mounts
                .iter()
                .any(|mount| mount.id == *id && mount.point == point && !mount.propagates),
            "sandbox pin at {point} is not a mount point"
        );
    }
    // The kernel lists mounts underneath an overmount as well. Only ignore the subtree if opening
    // its root actually reached the mask, not simply because a mount table row claims it exists.
    let covered = |mount: &MountEntry<'_>, point: &str| {
        mount.point == point
            || mount
                .point
                .strip_prefix(point)
                .is_some_and(|tail| tail.starts_with('/'))
    };
    mounts.retain(|mount| {
        !runtime_masks.iter().any(|(path, _)| covered(mount, path))
            && !masks
                .iter()
                .any(|(path, _)| covered(mount, &path.to_string_lossy()))
            && !pins
                .iter()
                .any(|(path, _)| covered(mount, &path.to_string_lossy()))
    });
    // A command that may reach the network sees the filtered resolver configuration bound at
    // its exact path and the distro's trust directory bound at its own, and no other mount
    // stands at either: the binds the runner installed are the only ones this table may hold
    // at those points, exactly as the mounts below are judged. The filesystem behind the
    // resolver is whatever the runner's private directory lives on, so what proves it is the
    // filtered file is its content, which the caller reads; the trust directory is the
    // distro's own tree, and its content is what the caller proves.
    if network == crate::network::Network::Host {
        let resolver = mounts
            .iter()
            .filter(|mount| mount.point == RESOLVER_FILE)
            .collect::<Vec<_>>();
        ensure!(
            matches!(resolver.as_slice(), [bind]
                if !bind.propagates
                    && ["ro", "nodev", "nosuid"]
                        .iter()
                        .all(|required| bind.options.split(',').any(|option| option == *required))),
            "sandbox resolver configuration at {RESOLVER_FILE} is not the read-only bind the runner installed"
        );
        mounts.retain(|mount| mount.point != RESOLVER_FILE);
        // The trust directory is whichever candidate the runner bound, at that candidate's
        // own path: exactly one read-only bind must stand there, and no bind at any other
        // candidate, so the table holds the store this distro maintains and nothing else.
        let trust_path = trust_store
            .and_then(Path::to_str)
            .context("non-Unicode sandbox trust store")?;
        let trust = mounts
            .iter()
            .filter(|mount| mount.point == trust_path)
            .collect::<Vec<_>>();
        ensure!(
            matches!(trust.as_slice(), [bind]
                if !bind.propagates
                    && ["ro", "nodev", "nosuid"]
                        .iter()
                        .all(|required| bind.options.split(',').any(|option| option == *required))),
            "sandbox trust store at {trust_path} is not the read-only bind the runner installed"
        );
        ensure!(
            !mounts.iter().any(|mount| {
                mount.point != trust_path && TRUST_STORE_DIRECTORIES.contains(&mount.point.as_str())
            }),
            "sandbox mounts a trust store the runner did not install"
        );
        mounts.retain(|mount| mount.point != trust_path);
    } else {
        ensure!(
            !mounts.iter().any(|mount| mount.point == RESOLVER_FILE),
            "sandbox mounts a resolver configuration the request did not hold"
        );
        ensure!(
            !mounts
                .iter()
                .any(|mount| TRUST_STORE_DIRECTORIES.contains(&mount.point.as_str())),
            "sandbox mounts a trust store the request did not hold"
        );
    }
    let unique = |point: &str| -> Result<&MountEntry<'_>> {
        let mut matching = mounts.iter().filter(|mount| mount.point == point);
        let mount = matching
            .next()
            .with_context(|| format!("missing sandbox mount at {point}"))?;
        ensure!(
            matching.next().is_none(),
            "multiple sandbox mounts at {point}"
        );
        Ok(mount)
    };
    let scratch = unique(TEMPORARY_DIRECTORY)?;
    ensure!(
        scratch.filesystem == "tmpfs",
        "expected a private guest /tmp"
    );
    let root = unique("/")?;
    ensure!(root.filesystem == "tmpfs", "expected a private guest root");
    root.require_options(&["nodev", "nosuid"])?;
    let proc = unique("/proc")?;
    ensure!(proc.filesystem == "proc", "expected a private guest /proc");
    proc.require_options(&["nodev", "nosuid", "noexec"])?;
    for mount in &mounts {
        // A shared or slave bind can gain a new submount after this check. Only the individual
        // kernel device nodes installed by bwrap may have a propagation parent.
        ensure!(
            !mount.propagates
                || (mount.filesystem == "devtmpfs"
                    && matches!(
                        mount.point.as_str(),
                        "/dev/null"
                            | "/dev/zero"
                            | "/dev/full"
                            | "/dev/random"
                            | "/dev/urandom"
                            | "/dev/tty"
                    )),
            "sandbox mount {} can receive outside mounts",
            mount.point
        );
    }
    for (directory, access) in writable
        .iter()
        .map(|path| (path.as_path(), "rw"))
        .chain(read_only.iter().map(|path| (path.as_path(), "ro")))
        .chain([(Path::new(TEMPORARY_DIRECTORY), "rw")])
    {
        let directory = directory.to_str().context("non-Unicode sandbox mount")?;
        unique(directory)?.require_options(&[access, "nodev", "nosuid"])?;
        ensure!(
            !mounts.iter().any(|mount| mount
                .point
                .strip_prefix(directory)
                .is_some_and(|tail| tail.starts_with('/'))),
            "nested mounts are not supported under {directory}"
        );
    }
    Ok(())
}

/// The guest spelling of the host's expanded Windows `Path` a native request carries: each
/// entry rendered through this guest's own drive mounts ([`resolve_windows_guest_path`],
/// longest-prefix wins), joined with `:`. Entries the mount table does not cover, entries
/// that are not drive-absolute, and repeats are dropped, so the append holds only directories
/// this guest can actually reach — the rest is searched nowhere, as on a standard shell
/// whose drive is unmounted. The mount table is the guest's own, read here in the runner:
/// a mount point is a fact about this namespace, never a value the wire may assert.
fn appended_windows_path(windows_path: &str) -> String {
    let mounts_text = match std::fs::read_to_string("/proc/self/mounts") {
        Ok(text) => text,
        Err(_) => return String::new(),
    };
    appended_windows_path_in(&mounts_text, windows_path)
}

fn appended_windows_path_in(mounts_text: &str, windows_path: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut entries: Vec<String> = Vec::new();
    for entry in windows_path.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Ok((_, _, guest_path)) = resolve_windows_guest_path(mounts_text, entry) else {
            continue;
        };
        let rendered = guest_path.to_string_lossy().into_owned();
        // Windows names a directory without regard to case, and the drvfs mount serves both
        // spellings from the one directory: a repeat in another case is the same search.
        if seen.iter().any(|kept| kept.eq_ignore_ascii_case(&rendered)) {
            continue;
        }
        seen.push(rendered.clone());
        entries.push(rendered);
    }
    entries.join(":")
}

/// Whether an open network lets a confined command create sockets of `family`: the families
/// it legitimately needs — pathname and abstract Unix sockets, IPv4 and IPv6, and netlink
/// for the route and interface queries tools make — and no others. AF_VSOCK in particular is
/// refused in every confined command: it does not follow network namespace isolation, so it
/// would reach the host's vsock services even from a command the namespace cut off, and a
/// command holding the host's network has no more claim on it than on any other host-only
/// channel. The unconfined native command ([`interop`]) runs behind no filter at all, so the
/// interop channel it needs stays reachable there.
fn socket_family_allowed(family: u32) -> bool {
    family == libc::AF_UNIX as u32
        || family == libc::AF_INET as u32
        || family == libc::AF_INET6 as u32
        || family == libc::AF_NETLINK as u32
}

/// Whether a command runs unconfined, and so may reach the host's Windows side at all: the
/// native shell at `unrestricted` access, the one level whose confinement is none. Windows
/// interop, its appended `PATH`, and the absence of the guest's `no_new_privs` and seccomp
/// filter follow this predicate alone, so the two can never disagree about which commands
/// they reach.
fn interop(access: Permission) -> bool {
    access == Permission::Unrestricted
}

fn restrict_command_syscalls(network: crate::network::Network) -> Result<()> {
    use std::mem::offset_of;

    // With the network cut off, deny both ways the kernel hands out connected endpoints:
    // socketpair returns a connected pair without calling socket(2), and io_uring can open
    // sockets without either call. A private network namespace does not hide pathname Unix
    // sockets in the bound roots, and AF_VSOCK does not reliably follow IP namespace
    // isolation, so the namespace alone was never the whole boundary here. With the network
    // open the same pair stays denied — a connected endpoint this filter cannot see the family
    // of — and `socket` is allowed only for the families above.
    let (architecture, syscall_mask) = match std::env::consts::ARCH {
        "x86_64" if cfg!(target_pointer_width = "64") => (0xc000_003e, 0x4000_0000),
        "aarch64" if cfg!(target_endian = "little") => (0xc000_00b7, 0),
        architecture => anyhow::bail!("managed WSL does not support seccomp on {architecture}"),
    };
    let instruction = |code: u32, value, on_true, on_false| libc::sock_filter {
        code: code as u16,
        jt: on_true,
        jf: on_false,
        k: value,
    };
    let load = |offset| instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset, 0, 0);
    let equals = |value, yes, no| instruction(libc::BPF_JMP | libc::BPF_JEQ, value, yes, no);
    let end = |value| instruction(libc::BPF_RET | libc::BPF_K, value, 0, 0);
    let kill = end(libc::SECCOMP_RET_KILL_PROCESS);
    let deny = end(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let mut instructions = vec![
        load(offset_of!(libc::seccomp_data, arch) as u32),
        equals(architecture, 1, 0),
        kill,
        load(offset_of!(libc::seccomp_data, nr) as u32),
        // The x32 ABI shares the x86-64 architecture field but uses different syscall numbers.
        instruction(libc::BPF_JMP | libc::BPF_JSET, syscall_mask, 0, 1),
        kill,
    ];
    // Joining a user namespace can also clear death signals, and asynchronous kernel helpers
    // must not become an alternate channel out of the sandbox.
    for syscall in [
        libc::SYS_socketpair,
        libc::SYS_io_uring_setup,
        libc::SYS_setns,
        libc::SYS_request_key,
        libc::SYS_add_key,
        libc::SYS_keyctl,
    ] {
        instructions.extend([equals(syscall as u32, 0, 1), deny]);
    }
    if network == crate::network::Network::Host {
        // `socket` survives only for the families a confined command needs; every other family
        // is refused by the deny closing the block. The layout from the socket check onward:
        // check, load, one compare per allowed family, deny, then the prctl rule below, then
        // the allow. A non-socket syscall skips the whole block (`jf` counts the load, the
        // compares and the deny); a family match jumps over the deny and the prctl rule
        // (`jt` counts what remains after that compare).
        let allowed: Vec<u32> = [
            libc::AF_UNIX as u32,
            libc::AF_INET as u32,
            libc::AF_INET6 as u32,
            libc::AF_NETLINK as u32,
            libc::AF_VSOCK as u32,
            libc::AF_PACKET as u32,
        ]
        .into_iter()
        .filter(|family| socket_family_allowed(*family))
        .collect();
        instructions.extend([
            equals(libc::SYS_socket as u32, 0, (allowed.len() + 2) as u8),
            load(offset_of!(libc::seccomp_data, args) as u32),
        ]);
        for (index, family) in allowed.iter().enumerate() {
            instructions.push(equals(*family, (allowed.len() - index + 4) as u8, 0));
        }
        instructions.push(deny);
    } else {
        instructions.extend([equals(libc::SYS_socket as u32, 0, 1), deny]);
    }
    // PID 1 must not clear its parent-death signal, or a command in a new session can outlive
    // both the Bubblewrap monitor and the host lease.
    instructions.extend([
        equals(libc::SYS_prctl as u32, 0, 3),
        load(offset_of!(libc::seccomp_data, args) as u32),
        equals(libc::PR_SET_PDEATHSIG as u32, 0, 1),
        deny,
        end(libc::SECCOMP_RET_ALLOW),
    ]);
    let program = libc::sock_fprog {
        len: u16::try_from(instructions.len())?,
        filter: instructions.as_mut_ptr(),
    };
    // SAFETY: the program and each instruction are initialized and available until seccomp has
    // copied them. NO_NEW_PRIVS was set before starting Bubblewrap.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0u32,
            &raw const program,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error()).context("cannot install the guest syscall filter");
    }
    Ok(())
}

/// Verify Bubblewrap's mounts and apply the second confinement layer before interpreting a script.
#[allow(
    clippy::too_many_arguments,
    reason = "the guest pipes, the mount groups the CLI hands over, the network setting and the script are one flat invocation with a single caller"
)]
pub fn run_command(
    ready_descriptor: RawFd,
    start_descriptor: RawFd,
    writable: &[PathBuf],
    read_only: &[PathBuf],
    pins: &[PathBuf],
    masks: &[PathBuf],
    network: crate::network::Network,
    script: &str,
) -> anyhow::Error {
    let setup: Result<()> = (|| {
        // This runner stays namespace PID 1 for the whole command. A command that execs its way
        // into PID 1 would be able to drop the parent-death signal from a non-leader thread; and a
        // command that exits while its background children live on would leave them unreaped.
        // Holding init here means the namespace outlives the command only until this function
        // tears the rest of it down, and a killed init always takes every descendant with it.
        ensure!(std::process::id() == 1, "expected a private PID namespace");
        ensure!(ready_descriptor > 2, "missing the guest readiness pipe");
        ensure!(start_descriptor > 2, "missing the guest start pipe");
        ensure!(
            start_descriptor != ready_descriptor,
            "the guest readiness and start pipes must be distinct"
        );
        let mounts = std::fs::read_to_string("/proc/self/mountinfo")
            .context("cannot verify sandbox mounts")?;
        // Which trust directory the runner bound is read from the table itself rather than
        // told: the one candidate standing there as a read-only bind is the store, and
        // `verify_mount_table` proves it is exactly one and the only candidate present.
        let trust_store = (network == crate::network::Network::Host)
            .then(|| {
                let text = &mounts;
                TRUST_STORE_DIRECTORIES
                    .iter()
                    .copied()
                    .find(|candidate| {
                        text.lines()
                            .any(|line| line.split_ascii_whitespace().nth(4) == Some(*candidate))
                    })
                    .map(Path::new)
            })
            .flatten();
        verify_mount_table(
            &mounts,
            writable,
            read_only,
            &opened_mount_ids(pins)?,
            &opened_mount_ids(masks)?,
            &visible_runtime_mask_ids()?,
            network,
            trust_store,
        )?;
        // A managed command is confined by construction, so interop never reaches it.
        restrict_command_syscalls(network)?;
        // The bound resolver configuration is the runner's filtered file and nothing else: the
        // table above proves a read-only bind stands at the path, and this proves what it holds.
        // The bound trust store is the distro's own directory: the table proves the bind, and
        // this proves it holds certificates and nothing oversized.
        if network == crate::network::Network::Host {
            let bound = std::fs::read_to_string(RESOLVER_FILE)
                .context("cannot read the bound resolver configuration")?;
            ensure!(
                bound.len() <= RESOLVER_BYTES
                    && bound.lines().any(|line| line.starts_with("nameserver"))
                    && bound
                        .lines()
                        .all(|line| line.is_empty() || resolver_directive(line).is_some()),
                "the bound resolver configuration is not the filtered one the runner installed"
            );
            let trust_store = trust_store.context("the bound trust store is missing")?;
            let (mut entries, mut bytes) = (0usize, 0u64);
            for entry in
                std::fs::read_dir(trust_store).context("cannot list the bound trust store")?
            {
                let entry = entry.context("cannot read an entry of the bound trust store")?;
                entries += 1;
                ensure!(
                    entries <= TRUST_STORE_ENTRIES,
                    "the bound trust store holds more than {TRUST_STORE_ENTRIES} entries"
                );
                let target = std::fs::metadata(entry.path())
                    .context("cannot stat an entry of the bound trust store")?;
                ensure!(
                    target.is_file() && target.len() <= TRUST_STORE_BYTES as u64,
                    "{} in the bound trust store is not a bounded certificate file",
                    entry.path().display()
                );
                bytes += target.len();
                ensure!(
                    bytes <= TRUST_STORE_BYTES as u64,
                    "the bound trust store is larger than a trust store"
                );
            }
            ensure!(entries > 0, "the bound trust store holds no certificates");
        }
        let mut readable: Vec<PathBuf> = writable
            .iter()
            .chain(read_only)
            .cloned()
            .chain([PathBuf::from("/proc"), PathBuf::from("/dev")])
            .collect();
        // The resolver configuration and the trust store the runner bound in are readable by the
        // command's libc and TLS stacks, so the Landlock layer names them too when the network
        // is open.
        if network == crate::network::Network::Host {
            readable.push(PathBuf::from(RESOLVER_FILE));
            if let Some(trust) = trust_store {
                readable.push(trust.to_path_buf());
            }
        }
        super::confine_command(
            writable,
            Some(&readable),
            &[PathBuf::from(TEMPORARY_DIRECTORY)],
            network,
        )?;
        mark_extra_close_on_exec()?;
        Ok(())
    })();
    if let Err(error) = setup {
        return error;
    }
    await_start_and_run(ready_descriptor, start_descriptor, script)
}

/// Report readiness, wait for the host's start byte, run the shell as a child and report its
/// end: the sequence both inner verbs share once their confinement is proved. Never returns on
/// success (the process leaves by `_exit`), and every failure path ends the shell it started.
fn await_start_and_run(
    ready_descriptor: RawFd,
    start_descriptor: RawFd,
    script: &str,
) -> anyhow::Error {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: the buffer contains a single initialized byte. write checks the descriptor.
    if unsafe { libc::write(ready_descriptor, [SETUP_READY].as_ptr().cast(), 1) } != 1 {
        return anyhow::Error::new(io::Error::last_os_error())
            .context("cannot signal guest readiness");
    }
    // Setup is proved and reported; the host decides whether the command may exist. Nothing
    // runs the shell until that byte arrives, and an absent host is a refusal rather than a
    // default start.
    let mut start = [0u8];
    loop {
        // SAFETY: the descriptor is open and the buffer is one byte the kernel may fill.
        let read = unsafe { libc::read(start_descriptor, start.as_mut_ptr().cast(), 1) };
        if read == 1 {
            if start[0] != SETUP_READY {
                return anyhow::anyhow!("the host sent an unexpected start marker");
            }
            break;
        }
        if read == 0 {
            return anyhow::anyhow!("the host ended before the sandbox was started");
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return anyhow::Error::new(error).context("cannot read the guest start pipe");
        }
    }
    // The shell is a child, never the namespace init where there is one, so this process keeps
    // the parent-death signal Bubblewrap installed and any seccomp rule forbidding clearing it.
    // SAFETY: the setup above leaves this process single-threaded, so the child may only run
    // async-signal-safe code before exec. Both branches own the descriptors they inherited.
    let child = unsafe { libc::fork() };
    if child == -1 {
        return anyhow::Error::new(io::Error::last_os_error())
            .context("cannot start the guest shell");
    }
    if child == 0 {
        // The shell leads its own process group, so the teardown can end the command's whole
        // group by number without reaching any other process: a background job the shell
        // leaves behind stays in this group unless it starts a session of its own.
        // SAFETY: setpgid is async-signal-safe and has no precondition beyond this child
        // not leading a group already, which a freshly forked child never does.
        unsafe {
            libc::setpgid(0, 0);
        }
        let error = std::process::Command::new(SHELL)
            .args(["-c", script])
            .exec();
        eprintln!("meka subshell-command: cannot execute the guest shell: {error}");
        // SAFETY: no destructors may run in a forked child before exec.
        unsafe { libc::_exit(RUNNER_ERROR) }
    }
    // The fork succeeded: the namespace process exists. This second marker is the
    // acknowledgement that the host's permit became an observed start, written only after the
    // shell is a real process. A host that cannot be told has withdrawn; the shell is ended
    // with the runner.
    // SAFETY: the descriptor is open and the buffer is a single initialized byte.
    if unsafe { libc::write(ready_descriptor, [SETUP_STARTED].as_ptr().cast(), 1) } != 1 {
        let error = io::Error::last_os_error();
        // SAFETY: `child` is this runner's own forked shell; SIGKILL ends it.
        unsafe { libc::kill(child, libc::SIGKILL) };
        return anyhow::Error::new(error).context("cannot report the guest start");
    }
    let mut status = 0;
    loop {
        // SAFETY: `status` is initialized and `child` is the process just forked.
        let waited = unsafe { libc::waitpid(child, &mut status, 0) };
        if waited == child {
            break;
        }
        if waited == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return anyhow::Error::new(error).context("cannot wait for the guest shell");
        }
    }
    // The shell may have left background processes, which the kernel reparents to PID 1. The
    // command's lifetime ends with the shell, so end its process group before leaving; in a
    // private PID namespace, where this runner is PID 1, sweep the namespace too, for the
    // processes that started a session of their own to escape the group. The sweep is gated
    // on PID 1 because kill(-1) otherwise signals every process this uid may signal in the
    // whole distribution, the user's own terminal shell included.
    end_command_processes(child);
    if libc::WIFEXITED(status) {
        // SAFETY: exit never returns and needs no cleanup beyond the teardown above.
        unsafe { libc::_exit(libc::WEXITSTATUS(status)) }
    }
    if libc::WIFSIGNALED(status) {
        let signal = libc::WTERMSIG(status);
        // Report the same signal the shell died from, rather than folding it into an exit code.
        // SAFETY: restoring the default disposition and raising it cannot corrupt Rust state,
        // and the fallback exit covers a blocked or ignored signal.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
            libc::_exit(128 + signal)
        }
    }
    // SAFETY: exit never returns.
    unsafe { libc::_exit(RUNNER_ERROR) }
}

/// End the command the shell left running, at the shell's process group. Where this runner
/// is PID 1 of a private PID namespace, sweep the namespace as well, for the background
/// processes that started a session of their own to escape the group. Everywhere else the
/// sweep is refused: there, kill(-1) signals every process this uid may signal across the
/// whole distribution, the operator's own terminal shell among them.
fn end_command_processes(child: libc::pid_t) {
    // SAFETY: kill has no preconditions; a group already gone simply answers ESRCH.
    unsafe {
        libc::kill(-child, libc::SIGKILL);
    }
    if unsafe { libc::getpid() } == 1 {
        // SAFETY: in this runner's private namespace, -1 reaches only the processes the
        // namespace holds, and every one of them is this command's own.
        unsafe {
            libc::kill(-1, libc::SIGKILL);
        }
    }
}

/// The native shell's inner verb: the shell's parent under every backend, already inside
/// Bubblewrap where there is one. It enacts the Landlock layer only where the backend asks
/// for it (`bubblewrap-landlock`), under the syscall filter every confined guest command
/// runs behind, and then reports readiness and waits for the host's start byte. The
/// writable and readable roots arrive as the mount groups, which is all the layer needs.
/// An unconfined command (`interop`) gets neither filter nor layer: at `unrestricted` its
/// confinement is none, so it runs as a native host runs it, with `no_new_privs` clear and
/// Windows interop over vsock reachable.
#[allow(
    clippy::too_many_arguments,
    reason = "the guest pipes, the mount groups the CLI hands over, the network setting and the script are one flat invocation with a single caller"
)]
pub fn run_native_command(
    ready_descriptor: RawFd,
    start_descriptor: RawFd,
    writable: &[PathBuf],
    read_only: &[PathBuf],
    layer: bool,
    network: crate::network::Network,
    interop: bool,
    script: &str,
) -> anyhow::Error {
    let setup: Result<()> = (|| {
        ensure!(ready_descriptor > 2, "missing the guest readiness pipe");
        ensure!(start_descriptor > 2, "missing the guest start pipe");
        ensure!(
            start_descriptor != ready_descriptor,
            "the guest readiness and start pipes must be distinct"
        );
        // The syscall filter is a confinement layer, and an unconfined command has none to
        // keep: installing it would also need `no_new_privs`, which the spawn deliberately
        // left clear for this one path.
        if !interop {
            restrict_command_syscalls(network)?;
        }
        if layer {
            let mut readable: Vec<PathBuf> = writable
                .iter()
                .chain(read_only)
                .cloned()
                .chain([PathBuf::from("/proc"), PathBuf::from("/dev")])
                .collect();
            if network == crate::network::Network::Host {
                readable.push(PathBuf::from(RESOLVER_FILE));
            }
            super::confine_command(
                writable,
                Some(&readable),
                &[PathBuf::from(TEMPORARY_DIRECTORY)],
                network,
            )?;
        }
        mark_extra_close_on_exec()?;
        Ok(())
    })();
    if let Err(error) = setup {
        return error;
    }
    await_start_and_run(ready_descriptor, start_descriptor, script)
}

#[cfg(test)]
mod tests;
