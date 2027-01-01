//! What the tunnels that are joined to a device of the application share:
//! how they end.

use std::future::Future;
use std::time::Duration;

use tokio::sync::Notify;

use crate::activity::Activity;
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
