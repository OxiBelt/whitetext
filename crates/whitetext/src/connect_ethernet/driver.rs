//! Joining a tunnel to a frame device.

use std::time::Duration;

use tokio::sync::Notify;
use whitetext_core::connect_ethernet::{DropReason, Received};

use super::{EthernetTunnel, FrameDevice, MAX_FRAME_LEN};
use crate::activity::Activity;
use crate::error::{Error, ErrorKind};
use crate::relay::{End, join};

impl EthernetTunnel {
    /// Carries frames between the tunnel and `device` until either ends.
    ///
    /// Frames that the [`Link`](super::Link) of the tunnel does not take are
    /// dropped, and so are those longer than [`MAX_FRAME_LEN`];
    /// [`FrameDevice::dropped`] learns of both. Those that the device
    /// refuses, and those of the device that end inside their header, are
    /// dropped too. While the peer reads slower than the device sends,
    /// frames wait in the device, which has to bound them (§9).
    ///
    /// Returns once the peer ended the tunnel or the device was closed
    /// ([`FrameDevice::recv`] gave 0), after ending the tunnel too, or with
    /// the error of the device or the tunnel. Dropping the future aborts the
    /// tunnel.
    pub async fn relay<D: FrameDevice>(self, device: D) -> Result<(), Error> {
        run(self, &device, None).await
    }
}

/// Carries frames both ways until either end ends the tunnel, or none passed
/// for `idle`.
pub(crate) async fn run<D: FrameDevice>(
    tunnel: EthernetTunnel,
    device: &D,
    idle: Option<Duration>,
) -> Result<(), Error> {
    let (mut sender, mut receiver) = tunnel.split();
    let activity = Activity::new();
    let stop = Notify::new();
    let writer = async {
        let mut buf = vec![0; MAX_FRAME_LEN];
        loop {
            // Waiting for a frame is cancel safe; sending is not, so it
            // happens outside of the `select`.
            let len = tokio::select! {
                biased;
                () = stop.notified() => break,
                read = device.recv(&mut buf) => read?,
            };
            if len == 0 {
                break;
            }
            activity.touch();
            match sender.send(&buf[..len.min(MAX_FRAME_LEN)]).await {
                Err(error) if matches!(error.kind(), ErrorKind::EthernetFrame(_)) => {}
                sent => sent?,
            }
            activity.touch();
        }
        sender.finish().await
    };
    let reader = async {
        while let Some(received) = receiver.next().await {
            match received? {
                // The capsules take a little more than devices have to.
                Received::Frame(frame, _) if frame.len() > MAX_FRAME_LEN => {
                    device.dropped(DropReason::Oversized);
                }
                Received::Frame(frame, _) => {
                    activity.touch();
                    // An error drops the frame (§7).
                    let _ = device.send(&frame).await;
                }
                Received::Dropped(reason) => device.dropped(reason),
                Received::Ignored => {}
            }
        }
        Ok(())
    };
    let end = End {
        activity: &activity,
        idle,
        closed: std::future::pending(),
    };
    join(writer, reader, &stop, end).await
}
