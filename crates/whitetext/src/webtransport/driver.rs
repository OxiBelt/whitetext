//! The task that moves a session over its transport.

use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::sleep;
use whitetext_core::webtransport::CloseReason;

use super::shared::{Output, Shared};
use crate::error::{Error, ErrorKind};
use crate::tunnel::{Reader, Transport, Writer};

/// How long a session that is over may take to send what is left and to
/// hear the end of the peer.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs a session until it is over and its transport ended. `goaway` tells
/// about the connection.
pub(super) async fn run(
    shared: Arc<Shared>,
    transport: Transport,
    goaway: Option<watch::Receiver<bool>>,
) {
    let (mut reader, mut writer, input) = transport.split();
    {
        let shared = &*shared;
        let work = async {
            tokio::join!(read(shared, &mut reader, input), write(shared, &mut writer));
        };
        let limit = async {
            shared.closed().await;
            sleep(CLOSE_TIMEOUT).await;
        };
        let watch = async {
            if let Some(mut goaway) = goaway
                && goaway.wait_for(|sent| *sent).await.is_ok()
            {
                shared.go_away();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = work => {}
            () = limit => {}
            () = watch => {}
        }
    }
    // An error to reset the stream with goes first.
    drop(writer);
    drop(reader);
}

/// Takes what arrives until the end of the transport. Afterwards the
/// session is over.
async fn read(shared: &Shared, reader: &mut Reader, input: Vec<u8>) {
    let mut data = input;
    loop {
        // The error ends the session as well, with a reset of the
        // transport.
        if shared.lock().session.recv(&data).is_err() {
            return;
        }
        poll_fn(|cx| shared.poll_read_room(cx)).await;
        match reader.read(&mut data).await {
            Ok(true) => {}
            Ok(false) => {
                let _ = shared.lock().session.recv_end();
                return;
            }
            Err(_) => return shared.lock().session.abort(),
        }
    }
}

/// Sends the output until the session is over, and ends the transport.
async fn write(shared: &Shared, writer: &mut Writer) {
    let mut written = false;
    loop {
        // What was written is flushed before waiting for more.
        let next = poll_fn(|cx| match shared.poll_output(cx) {
            Poll::Pending if written => Poll::Ready(None),
            next => next.map(Some),
        });
        let result = match next.await {
            Some(Output::Data(data)) => {
                written = true;
                writer.write_all(&data).await
            }
            Some(Output::End(reason)) => return end(writer, reason).await,
            None => {
                written = false;
                writer.flush().await
            }
        };
        if result.is_err() {
            // What arrived before may tell why, and how the session ended.
            shared.set_unwritable();
            tokio::select! {
                _ = shared.closed() => {}
                () = sleep(CLOSE_TIMEOUT) => shared.lock().session.abort(),
            }
            return;
        }
    }
}

/// Ends the transport after a session that ended for `reason`: with its end,
/// or with a reset if the peer broke the protocol or the transport failed
/// (§3.4).
async fn end(writer: &mut Writer, reason: CloseReason) {
    match reason {
        CloseReason::Local { .. } | CloseReason::Remote { .. } => {
            let _ = writer.finish().await;
        }
        _ => writer.fail(Error::new(ErrorKind::WebTransport(reason))),
    }
}
