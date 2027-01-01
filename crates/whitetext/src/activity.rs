//! Tunnels that end when they are idle.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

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
    pub(crate) async fn expire(&self, idle: Option<Duration>) {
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
