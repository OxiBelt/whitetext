//! HTTP Strict Transport Security in the client (RFC 6797): hosts that it
//! reaches over `https` only.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

#[cfg(feature = "memento")]
use whitetext_core::Uri;
use whitetext_core::hsts::KnownHosts;
use whitetext_core::{RequestHead, ResponseHead};

use super::pool::Key;
use super::{Builder, Client};
use crate::clock;

/// The Known HSTS Hosts of [`Client`]s ([`Builder::hsts`]): a
/// [`KnownHosts`] behind a mutex, on the system clock.
///
/// Clones share the hosts, so several clients can share them, and the
/// application can look into them, declare hosts
/// ([`KnownHosts::preload`]) or forget one with [`lock`](Self::lock)
/// while clients use them.
///
/// A client protects a host from its first `https` response on, until the
/// policy ends. [`load`](Self::load) and [`save`](Self::save) keep the
/// hosts in a file, so that the first request of the next run is protected
/// too, as RFC 10095 §3.1 asks of clients: nothing is saved by itself.
///
/// ```no_run
/// # async fn run(tls: whitetext::tls::browntls::ClientConfig) -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{Client, Hsts};
///
/// let hsts = Hsts::load("hsts.txt").await?;
/// hsts.lock().preload("api.example.com", true);
/// let client = Client::builder().tls(tls).hsts(hsts.clone()).build();
/// // Sent to https://api.example.com/, and never in cleartext.
/// let response = client.get("http://api.example.com/").await?;
/// hsts.save("hsts.txt").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Hsts {
    hosts: Arc<Mutex<KnownHosts>>,
    /// Orders the saves, so that the file ends with the last one's hosts.
    saving: Arc<tokio::sync::Mutex<()>>,
}

impl Hsts {
    /// No hosts yet, with the default limit.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts with `hosts`, and their limit.
    pub fn from_hosts(hosts: KnownHosts) -> Self {
        Self {
            hosts: Arc::new(Mutex::new(hosts)),
            saving: Arc::default(),
        }
    }

    /// The hosts that [`save`](Self::save) wrote to the file at `path`, or
    /// none if there is no such file, with the default limit.
    ///
    /// Fails if the file cannot be read, or with
    /// [`InvalidData`](io::ErrorKind::InvalidData) if it is damaged: going
    /// on without its hosts would leave them unprotected, which is for the
    /// application to decide.
    pub async fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::load_into(KnownHosts::new(), path).await
    }

    /// Like [`load`](Self::load), but adds the hosts of the file to
    /// `hosts`, and keeps their limit.
    ///
    /// Use it with the limit of the hosts that were saved, if that was
    /// not the default: of a file with more hosts than the limit, some are
    /// dropped ([`KnownHosts::merge_text`]).
    pub async fn load_into(mut hosts: KnownHosts, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_owned();
        let hosts = blocking(move || {
            match std::fs::read_to_string(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                text => {
                    hosts
                        .merge_text(&text?, clock::now())
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                }
            }
            Ok(hosts)
        })
        .await?;
        Ok(Self::from_hosts(hosts))
    }

    /// Writes the hosts that responses named to the file at `path`,
    /// replacing it as a whole: a reader sees the old file or the new one.
    /// Declared hosts are not written ([`KnownHosts::to_text`]).
    ///
    /// The file tells which sites were visited, so on Unix only its owner
    /// can read it. It holds the hosts of the last save alone: stores that
    /// share a file, in one process or several, replace each other's. A
    /// process that is killed meanwhile can leave a temporary file, named
    /// after `path` with `.tmp` at the end.
    pub async fn save(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref().to_owned();
        let turn = Arc::clone(&self.saving).lock_owned().await;
        let text = self.lock().to_text(clock::now());
        // The turn lasts until the file is written, even if the caller
        // stops waiting.
        blocking(move || {
            let _turn = turn;
            replace_file(&path, text.as_bytes())
        })
        .await
    }

    /// The hosts themselves, locked until the guard is dropped.
    pub fn lock(&self) -> MutexGuard<'_, KnownHosts> {
        // A panic while the hosts were locked leaves them consistent: every
        // change of `KnownHosts` is complete before it returns.
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Hsts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Hsts");
        // Formatting must not wait for (or deadlock on) a held lock.
        match self.hosts.try_lock() {
            Ok(hosts) => f.field("hosts", &hosts.len()),
            Err(TryLockError::Poisoned(poisoned)) => f.field("hosts", &poisoned.get_ref().len()),
            Err(TryLockError::WouldBlock) => f.field("hosts", &format_args!("<locked>")),
        };
        f.finish()
    }
}

/// Runs `work`, which blocks on the file system, on a thread for that.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}

/// Numbers the temporary files of this process.
static SAVES: AtomicU64 = AtomicU64::new(0);

/// Replaces the file at `path` by one that holds `contents`, through a
/// temporary file next to it.
fn replace_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let Some(name) = path.file_name() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // A name that exists belongs to another save, or was left by one: the
    // process identifier is not unique among containers.
    let (temporary, mut file) = loop {
        let mut temporary = name.to_owned();
        let count = SAVES.fetch_add(1, Ordering::Relaxed);
        temporary.push(format!(".{}-{count}.tmp", std::process::id()));
        let temporary = path.with_file_name(temporary);
        match options.open(&temporary) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            file => {
                let file = file?;
                break (Temporary(temporary), file);
            }
        }
    };
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary.0, path)
}

/// A file that is removed when this is dropped, if it is still there.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Builder {
    /// Keeps to HTTP Strict Transport Security (RFC 6797) with the hosts
    /// of `hsts`. Off by default.
    ///
    /// A host whose response over TLS carries `Strict-Transport-Security`
    /// is noted in `hsts`, and until its policy ends every `http` (and
    /// `ws`) request to it is an `https` (`wss`) one, on port 443 instead
    /// of 80 or on the same other port. That goes for each hop of a
    /// redirect, for WebSocket connections, for tunnels and for the
    /// requests of an upload, and comes before cookies, the cache and
    /// authentication look at the request.
    /// The field of a cleartext response is ignored.
    ///
    /// Such requests need [`tls`](Self::tls); without it they fail with
    /// [`ErrorKind::UnsupportedScheme`](crate::ErrorKind::UnsupportedScheme)
    /// rather than go out in cleartext. A TLS error always fails the
    /// connection (§8.4), so the certificate verifier of the TLS
    /// configuration decides whom the client believes: do not use `hsts`
    /// with one that accepts certificates it cannot verify.
    pub fn hsts(mut self, hsts: Hsts) -> Self {
        self.config.hsts = Some(hsts);
        self
    }
}

impl Client {
    /// Makes `head` a request over TLS if its host is a Known HSTS Host
    /// (§8.3).
    pub(super) fn upgrade(&self, head: &mut RequestHead) {
        if let Some(hsts) = &self.inner.config.hsts {
            hsts.lock().upgrade(head, clock::now());
        }
    }

    /// The URI that a request for `uri` goes to.
    #[cfg(feature = "memento")]
    pub(super) fn upgraded_uri(&self, uri: Uri) -> Uri {
        let hsts = self.inner.config.hsts.as_ref();
        hsts.and_then(|hsts| hsts.lock().upgrade_uri(&uri, clock::now()))
            .unwrap_or(uri)
    }

    /// Notes the policy of a response from `key`, if it came over TLS
    /// (§8.1).
    pub(super) fn note_policy(&self, key: &Key, response: &ResponseHead) {
        if key.secure
            && let Some(hsts) = &self.inner.config.hsts
        {
            hsts.lock()
                .store_response(&key.host, &response.headers, clock::now());
        }
    }
}
