//! Which `PATCH` requests work on which file.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedMutexGuard, watch};

use crate::webdav::server::path::DavPath;

/// What the `PATCH` requests of a server share.
#[derive(Debug, Default)]
pub(in crate::webdav::server) struct Patches {
    /// Held while a file takes the place of another, so that a `PATCH` sees
    /// whether the file that it changed is there.
    pub(super) replacing: Arc<tokio::sync::Mutex<()>>,
    /// Held while a file is copied for a patch, one at a time, so that
    /// copies cannot fill the disk.
    pub(super) copying: Arc<tokio::sync::Mutex<()>>,
    /// The files that a `PATCH` changes, and by how many requests.
    slots: Mutex<HashMap<DavPath, (usize, Arc<Slot>)>>,
    /// What a `DELETE`, `MOVE` or `COPY` removes or replaces now, which can
    /// take long.
    going: Arc<Mutex<Vec<DavPath>>>,
}

/// Resources that a request removes or replaces, until it is dropped.
#[derive(Debug)]
pub(in crate::webdav::server) struct Going {
    paths: Vec<DavPath>,
    going: Arc<Mutex<Vec<DavPath>>>,
}

impl Drop for Going {
    fn drop(&mut self) {
        let mut going = lock(&self.going);
        for path in &self.paths {
            if let Some(at) = going.iter().position(|other| other == path) {
                going.swap_remove(at);
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A file that `PATCH` requests change, one at a time.
#[derive(Debug)]
struct Slot {
    turn: Arc<tokio::sync::Mutex<()>>,
    /// The number of the last request that takes the file over, which stops
    /// those before it that change it in place.
    last: watch::Sender<u64>,
    /// Counts what is written in place, and what `replaced` counts. File
    /// times can be too coarse to tell.
    changes: AtomicU64,
    /// Counts how often the server removed or replaced the file.
    replaced: AtomicU64,
}

impl Patches {
    fn slots(&self) -> MutexGuard<'_, HashMap<DavPath, (usize, Arc<Slot>)>> {
        lock(&self.slots)
    }

    /// Says that `paths` go, with all below them, once no file takes the
    /// place of another.
    pub(super) async fn begin(&self, paths: &[&DavPath]) -> Going {
        let _replacing = self.replacing.lock().await;
        let paths: Vec<_> = paths.iter().map(|path| (*path).clone()).collect();
        lock(&self.going).extend(paths.iter().cloned());
        Going {
            paths,
            going: self.going.clone(),
        }
    }

    /// Whether `path` goes.
    pub(super) fn goes(&self, path: &DavPath) -> bool {
        lock(&self.going)
            .iter()
            .any(|going| path.starts_with(going))
    }

    /// Follows the file of `path`, to change a copy of it.
    pub(super) fn follow(&self, path: &DavPath) -> Turn<'_> {
        self.turn(path, 0)
    }

    /// Lines up to change the file of `path` in place, and stops the
    /// requests before that do.
    pub(super) fn line_up(&self, path: &DavPath) -> Turn<'_> {
        self.turn(path, 1)
    }

    fn turn(&self, path: &DavPath, more: u64) -> Turn<'_> {
        let mut slots = self.slots();
        let (users, slot) = slots.entry(path.clone()).or_insert_with(|| {
            let slot = Slot {
                turn: Arc::default(),
                last: watch::Sender::new(0),
                changes: AtomicU64::new(0),
                replaced: AtomicU64::new(0),
            };
            (0, Arc::new(slot))
        });
        *users += 1;
        let slot = slot.clone();
        slot.last.send_modify(|last| *last += more);
        let last = slot.last.subscribe();
        let number = *last.borrow();
        Turn {
            number,
            last,
            holds: None,
            changes: slot.changes.load(Ordering::SeqCst),
            replaced: slot.replaced.load(Ordering::SeqCst),
            slot,
            path: path.clone(),
            patches: self,
        }
    }

    /// Notes that the resource of `path` went or was replaced, with all
    /// below it.
    pub(super) fn replaced(&self, path: &DavPath) {
        for (_, (_, slot)) in self.slots().iter().filter(|(at, _)| at.starts_with(path)) {
            slot.replaced.fetch_add(1, Ordering::SeqCst);
            slot.changes.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The part that a request has in a [`Slot`].
#[derive(Debug)]
pub(super) struct Turn<'a> {
    number: u64,
    last: watch::Receiver<u64>,
    holds: Option<OwnedMutexGuard<()>>,
    changes: u64,
    replaced: u64,
    slot: Arc<Slot>,
    path: DavPath,
    patches: &'a Patches,
}

impl Turn<'_> {
    /// Waits until no other request changes the file.
    pub(super) async fn wait(&mut self) {
        self.holds = Some(self.slot.turn.clone().lock_owned().await);
    }

    /// Looks at the file from now on.
    pub(super) fn look(&mut self) {
        self.changes = self.slot.changes.load(Ordering::SeqCst);
        self.replaced = self.slot.replaced.load(Ordering::SeqCst);
    }

    /// Stops the requests that change the file in place, such as one whose
    /// connection hangs, and keeps others from it.
    pub(super) async fn take(&mut self) {
        self.slot.last.send_modify(|last| *last += 1);
        self.holds = Some(self.slot.turn.clone().lock_owned().await);
    }

    /// Waits until a later request wants to change the file.
    pub(super) async fn stopped(&mut self) {
        let number = self.number;
        let _ = self.last.wait_for(|last| *last != number).await;
    }

    /// Notes a change in place.
    pub(super) fn changes(&self) {
        self.slot.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// Whether the server changed the file since the request looked at it,
    /// in place or not.
    pub(super) fn is_changed(&self) -> bool {
        self.slot.changes.load(Ordering::SeqCst) != self.changes
    }

    /// Whether the server removed or replaced the file since the request
    /// looked at it.
    pub(super) fn is_replaced(&self) -> bool {
        self.slot.replaced.load(Ordering::SeqCst) != self.replaced
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.holds = None;
        let mut slots = self.patches.slots();
        if let Some((users, _)) = slots.get_mut(&self.path) {
            *users -= 1;
            if *users == 0 {
                slots.remove(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(path: &str) -> DavPath {
        DavPath::parse(path).unwrap()
    }

    #[tokio::test]
    async fn what_goes_covers_what_is_below() {
        let patches = Patches::default();
        let (tree, file) = (path("/a"), path("/a/file"));
        let copy = patches.begin(&[&tree]).await;
        let delete = patches.begin(&[&tree, &path("/b")]).await;
        // Files elsewhere still take the place of others.
        assert!(patches.replacing.try_lock().is_ok());
        assert!(patches.goes(&file) && patches.goes(&path("/b")));
        assert!(!patches.goes(&path("/ab")) && !patches.goes(&path("/")));
        drop(copy);
        assert!(patches.goes(&file));
        drop(delete);
        assert!(!patches.goes(&file) && !patches.goes(&path("/b")));
    }

    #[tokio::test]
    async fn requests_see_what_others_do() {
        let patches = Patches::default();
        let file = path("/a/file");
        let copying = patches.follow(&file);
        let mut writing = patches.line_up(&file);
        writing.wait().await;
        writing.look();
        writing.changes();
        assert!(copying.is_changed() && !copying.is_replaced());
        patches.replaced(&path("/other"));
        assert!(!writing.is_replaced());
        patches.replaced(&path("/a"));
        assert!(writing.is_replaced());
        writing.look();
        assert!(!writing.is_replaced());
        // Nothing is kept once they are done.
        drop(copying);
        assert_eq!(patches.slots().len(), 1);
        drop(writing);
        assert_eq!(patches.slots().len(), 0);
    }

    #[tokio::test]
    async fn the_later_request_takes_over() {
        let patches = Patches::default();
        let file = path("/file");
        let mut first = patches.line_up(&file);
        first.wait().await;
        let mut copying = patches.follow(&file);
        tokio::select! {
            biased;
            () = first.stopped() => panic!("stopped too early"),
            () = std::future::ready(()) => {}
        }
        let taking = async {
            copying.take().await;
        };
        let stopping = async {
            first.stopped().await;
            drop(first);
        };
        tokio::join!(taking, stopping);
    }
}
