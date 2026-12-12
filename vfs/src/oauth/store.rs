use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixListener},
        },
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use rmcp::transport::{AuthError, CredentialStore, StoredCredentials};
use sha2::{Digest, Sha256};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};
use url::Url;

#[derive(Clone)]
pub(super) struct Store(Arc<Inner>);

struct Inner {
    key: String,
    disk: Option<PathBuf>,
    // Only one mount at a time may rotate a given persistent refresh token.
    // Linux releases the abstract socket when the mount exits, even after a crash.
    writer: Option<UnixListener>,
    current: Mutex<Option<StoredCredentials>>,
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

fn state_dir() -> Option<PathBuf> {
    let absolute = |key| {
        std::env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    Some(
        absolute("XDG_STATE_HOME")
            .or_else(|| absolute("HOME").map(|h| h.join(".local/state")))?
            .join("mcpfs/oauth"),
    )
}

fn private_dir(path: &Path) -> Result<()> {
    // Check the application directory before following any entries inside it.
    // The XDG state root itself may be shared (for example in a temporary session).
    let app = path.parent().context("missing mcpfs directory")?;
    for dir in [app, path] {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        ensure!(
            meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o077 == 0,
            "unsafe credential directory"
        );
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<Option<StoredCredentials>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    private_dir(path.parent().context("missing parent directory")?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == uid()
            && meta.mode() & 0o077 == 0
            && meta.len() <= 1024 * 1024,
        "unsafe credential file"
    );
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing parent directory")?;
    private_dir(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

async fn keyring(op: &str, key: &str, data: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("secret-tool");
    cmd.arg(op);
    if op == "store" {
        cmd.arg("--label=mcpfs OAuth credentials");
    }
    cmd.args(["application", "mcpfs", "endpoint-sha256", key])
        .stdin(if data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    timeout(Duration::from_secs(10), async {
        let mut child = cmd.spawn()?;
        if let Some(data) = data {
            child
                .stdin
                .take()
                .context("missing keyring input")?
                .write_all(data)
                .await?;
        }
        let output = child.wait_with_output().await?;
        ensure!(output.status.success(), "keyring operation failed");
        Ok(output.stdout)
    })
    .await?
}

impl Store {
    pub(super) async fn open(url: &Url, document: Option<&str>) -> Self {
        let mut digest = Sha256::new();
        digest.update(url.as_str());
        if let Some(document) = document {
            digest.update([0]);
            digest.update(document);
        }
        let key = format!("{:x}", digest.finalize());
        let writer = SocketAddr::from_abstract_name(format!("mcpfs-oauth-{}-{key}", uid()))
            .and_then(|addr| UnixListener::bind_addr(&addr))
            .ok();
        let disk = state_dir().map(|dir| dir.join(format!("{key}.json")));
        let mut current = None;
        if writer.is_none() {
            eprintln!("mcpfs: credential cache lock unavailable; using memory for this mount");
        } else {
            let key_creds = keyring("lookup", &key, None)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<StoredCredentials>(&b).ok());
            let disk_creds = disk.as_deref().and_then(|p| match read_file(p) {
                Ok(creds) => creds,
                Err(_) => {
                    eprintln!("mcpfs: could not load private OAuth file {}", p.display());
                    None
                }
            });
            // A keyring outage during rotation can leave a newer grant on disk.
            current = match (key_creds, disk_creds) {
                (Some(k), Some(d)) if d.token_received_at >= k.token_received_at => {
                    eprintln!("mcpfs: loaded updated OAuth credentials from disk");
                    Some(d)
                }
                (Some(k), _) => {
                    eprintln!("mcpfs: loaded OAuth credentials from the keyring");
                    Some(k)
                }
                (_, Some(d)) => {
                    eprintln!("mcpfs: loaded OAuth credentials from disk");
                    Some(d)
                }
                _ => None,
            };
        }
        Self(Arc::new(Inner {
            key,
            disk,
            writer,
            current: Mutex::new(current),
        }))
    }

    fn remove_file(&self) {
        if let Some(path) = &self.0.disk
            && let Some(dir) = path.parent()
            && dir.exists()
            && (private_dir(dir).is_err()
                || fs::remove_file(path).is_err_and(|e| e.kind() != io::ErrorKind::NotFound))
        {
            eprintln!(
                "mcpfs: could not remove previous OAuth file {}",
                path.display()
            );
        }
    }
}

#[async_trait]
impl CredentialStore for Store {
    async fn load(&self) -> Result<Option<StoredCredentials>, AuthError> {
        Ok(self.0.current.lock().await.clone())
    }

    async fn save(&self, credentials: StoredCredentials) -> Result<(), AuthError> {
        let mut current = self.0.current.lock().await;
        let data = serde_json::to_vec(&credentials)
            .map_err(|e| AuthError::CredentialStoreError(e.to_string()))?;
        *current = Some(credentials);
        if self.0.writer.is_some() {
            if keyring("store", &self.0.key, Some(&data)).await.is_ok() {
                self.remove_file();
                eprintln!("mcpfs: saved OAuth credentials in the keyring");
                return Ok(());
            }
            if let Some(path) = &self.0.disk
                && write_file(path, &data).is_ok()
            {
                eprintln!(
                    "mcpfs: keyring unavailable; saved OAuth credentials in {}",
                    path.display()
                );
                return Ok(());
            }
        }
        eprintln!("mcpfs: OAuth credentials are in memory only for this mount");
        Ok(())
    }

    async fn clear(&self) -> Result<(), AuthError> {
        *self.0.current.lock().await = None;
        if self.0.writer.is_some() {
            let _ = keyring("clear", &self.0.key, None).await;
            self.remove_file();
        }
        Ok(())
    }
}
