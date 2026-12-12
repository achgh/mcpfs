mod fs;
mod transport;

use std::ffi::OsString;
use std::fs::{remove_file, symlink_metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use anyhow::{Context, Result, ensure};
use mcpfs_vfs::{OpenLimits, Vfs, parse_mount};
use signal_hook_registry::SigId;
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use vhost::vhost_user::Listener;

const USAGE: &str = "Usage:
  mcpfs-virtiofs --guest-helper PATH [--uid UID] [--gid GID] URL SOCKET [options]
  mcpfs-virtiofs --guest-helper PATH [--uid UID] [--gid GID] SOCKET --server NAME URL [options] ...

Use the existing mcpfs mount options with a Unix socket path in place of the
mountpoint. Add --oauth to an HTTPS server for browser sign-in.
PATH is the absolute path to the mcpfs helper inside the guest.
UID and GID default to the daemon's effective user and group IDs.";

const OPEN_LIMITS: OpenLimits = OpenLimits {
    handles: 1024,
    snapshot_bytes: 64 * 1024 * 1024,
};

struct Socket {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Socket {
    fn bind(path: &Path) -> Result<(Self, Listener)> {
        // SAFETY: only the main thread exists during bind. The private mode is
        // applied atomically at creation and the original mask is immediately restored.
        let listener = unsafe {
            let previous = libc::umask(0o177);
            let listener = UnixListener::bind(path);
            libc::umask(previous);
            listener
        }
        .with_context(|| format!("binding vhost-user socket {}", path.display()))?;
        let metadata = symlink_metadata(path)?;
        ensure!(
            metadata.file_type().is_socket(),
            "vhost-user socket path changed"
        );
        Ok((
            Self {
                path: path.into(),
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            Listener::from(listener),
        ))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Ok(metadata) = symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = remove_file(&self.path);
        }
    }
}

struct ShutdownSignals(Vec<SigId>);

impl ShutdownSignals {
    fn register() -> io::Result<(Self, UnixStream)> {
        let (receiver, sender) = UnixStream::pair()?;
        receiver.set_nonblocking(true)?;
        let mut handlers = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let sender = sender.try_clone()?;
            let code = [128 + signal as u8];
            // SAFETY: the callback owns the socket and only calls async-signal-safe send.
            // Nonblocking sends cannot wait. A full socket already has a wakeup queued.
            handlers.0.push(unsafe {
                signal_hook_registry::register(signal, move || {
                    libc::send(
                        sender.as_raw_fd(),
                        code.as_ptr().cast(),
                        code.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    );
                })
            }?);
        }
        Ok((handlers, receiver))
    }
}

impl Drop for ShutdownSignals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook_registry::unregister(id);
        }
    }
}

fn run(args: &[OsString]) -> Result<ExitCode> {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let [flag, helper, rest @ ..] = args else {
        anyhow::bail!("{USAGE}");
    };
    ensure!(flag == "--guest-helper", "{USAGE}");
    let helper = Path::new(helper);
    ensure!(
        helper.is_absolute(),
        "--guest-helper requires an absolute guest path"
    );

    // SAFETY: these getters take no arguments and always succeed.
    let (mut uid, mut gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut mount_args = rest;
    while let [flag, value, rest @ ..] = mount_args {
        let id = match flag.to_str() {
            Some("--uid") => &mut uid,
            Some("--gid") => &mut gid,
            _ => break,
        };
        *id = value
            .to_str()
            .and_then(|value| value.parse().ok())
            .with_context(|| format!("{} requires a numeric ID", flag.to_string_lossy()))?;
        mount_args = rest;
    }
    let (socket, servers) = parse_mount(mount_args)?;
    let (_signals, shutdown) = ShutdownSignals::register()?;
    let (socket, mut listener) = Socket::bind(socket)?;

    let runtime = Runtime::new()?;
    runtime.block_on(async {
        let mut shutdown = tokio::net::UnixStream::from_std(shutdown)?;
        let shutdown = async {
            Ok(ExitCode::from(
                shutdown
                    .read_u8()
                    .await
                    .context("reading shutdown signal")?,
            ))
        };
        tokio::pin!(shutdown);
        let (vfs, sessions) = tokio::select! {
            biased;
            signal = &mut shutdown => return signal,
            result = Vfs::connect(servers, helper, Some(OPEN_LIMITS)) => result?,
        };
        let fs = fs::GuestFs::new(vfs, runtime.handle().clone(), uid, gid);
        let serve = async move {
            let (send, receive) = oneshot::channel();
            // The vhost API blocks in accept/wait. On a signal, the process exit
            // closes the listener and connection after the main task cleans up.
            thread::Builder::new()
                .name("mcpfs-vhost".into())
                .spawn(move || {
                    let result = transport::serve(fs, &mut listener);
                    drop(listener);
                    let _ = send.send(result);
                })?;
            receive.await.context("vhost-user thread exited")?
        };
        let result = tokio::select! {
            biased;
            signal = &mut shutdown => signal,
            result = serve => result.map(|()| ExitCode::SUCCESS),
        };
        // Release the name even while closing the MCP sessions or a guest is still connected.
        drop(socket);
        let stopped = sessions.shutdown().await;
        result.and_then(|status| stopped.map(|()| status))
    })
}

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("mcpfs-virtiofs: {error:#}");
            ExitCode::FAILURE
        }
    }
}
