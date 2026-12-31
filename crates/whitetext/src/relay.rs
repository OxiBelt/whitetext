//! What the tunnels that are joined to a device of the application share:
//! how they end.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

use crate::error::{Error, ErrorKind};

/// How long a tunnel that is ending waits for what it is writing, before
/// it is aborted instead, and then for the peer's end.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// What ends a tunnel besides its two ends.
pub(crate) struct End<'a, F> {
    /// The times of the tunnel's packets.
    pub(crate) activity: &'a Activity,
    /// How long it may go without one.
    pub(crate) idle: Option<Duration>,
    /// Completes when the tunnel has to end, whether or not the peer reads
    /// what it is sent.
    pub(crate) closed: F,
}

/// Runs both directions of a tunnel: `reader`, which handles what arrives,
/// and `writer`, which sends until `stop` is notified or its device closes,
/// and then finishes the tunnel. Ends when `reader` does, `writer` does, or
/// `end` says. The tunnel is then finished, once what is being written is,
/// or aborted after an error.
pub(crate) async fn join(
    writer: impl Future<Output = Result<(), Error>>,
    reader: impl Future<Output = Result<(), Error>>,
    stop: &Notify,
    end: End<'_, impl Future<Output = ()>>,
) -> Result<(), Error> {
    let End {
        activity,
        idle,
        closed,
    } = end;
    tokio::pin!(writer, reader);
    let ended = tokio::select! {
        written = &mut writer => return close(written, reader).await,
        read = &mut reader => {
            read?;
            true
        }
        () = activity.expire(idle) => false,
        () = closed => false,
    };
    stop.notify_one();
    let written = tokio::time::timeout(CLOSE_TIMEOUT, writer)
        .await
        .unwrap_or(Err(ErrorKind::ConnectionClosed.into()));
    if ended {
        return written;
    }
    close(written, reader).await
}

/// Once this end finished its direction, waits for the peer to finish the
/// other, for a while: dropping the tunnel before would reset an HTTP/2
/// stream. What goes wrong then no longer matters.
async fn close(
    written: Result<(), Error>,
    reader: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    written?;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, reader).await;
    Ok(())
}

/// When a tunnel last carried a packet.
#[derive(Debug)]
pub(crate) struct Activity {
    start: Instant,
    /// Milliseconds after `start`.
    last: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    /// A packet passed now.
    pub(crate) fn touch(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(elapsed, Ordering::Relaxed);
    }

    /// Completes once no packet passed for `idle`; never without it.
    async fn expire(&self, idle: Option<Duration>) {
        let Some(idle) = idle else {
            return std::future::pending().await;
        };
        loop {
            let since = Duration::from_millis(self.last.load(Ordering::Relaxed));
            // A deadline past what `Instant` holds never comes.
            let at = self.start.checked_add(since);
            let Some(at) = at.and_then(|t| t.checked_add(idle)) else {
                return std::future::pending().await;
            };
            if Instant::now() >= at {
                return;
            }
            sleep_until(at).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_tunnels_expire() {
        let idle = Duration::from_secs(60);
        let activity = Activity::new();
        let start = Instant::now();
        tokio::join!(activity.expire(Some(idle)), async {
            tokio::time::sleep(Duration::from_secs(45)).await;
            activity.touch();
        });
        assert_eq!(start.elapsed(), Duration::from_secs(105));
        let never = tokio::time::timeout(idle * 1000, activity.expire(None));
        assert!(never.await.is_err());
        let never = tokio::time::timeout(idle * 1000, activity.expire(Some(Duration::MAX)));
        assert!(never.await.is_err());
    }
}
