//! Where the response to a request came from, and what taking it changes
//! in the cache.

use whitetext_core::ResponseHead;

/// Where the response to a request came from.
#[cfg_attr(
    not(all(feature = "cache", feature = "auth")),
    allow(dead_code, reason = "only the cache answers, and only sessions ask")
)]
pub(super) enum Source {
    /// The server, with what stores the response in the cache if it may
    /// be stored.
    Network(Option<Commit>),
    /// The cache, on its own: a stored response, or a `504` for
    /// `only-if-cached`.
    Stored,
    /// The cache, with a stored response that the server confirmed with
    /// a `304`.
    Revalidated(Confirmation),
}

impl Source {
    /// Takes the response: the cache may store it, or take the fields of
    /// the `304` that confirmed a stored one. Dropped instead, it changes
    /// nothing in the cache.
    pub(super) fn commit(self) {
        match self {
            Self::Network(Some(commit)) => commit(),
            Self::Revalidated(confirmation) => (confirmation.commit)(),
            Self::Network(None) | Self::Stored => {}
        }
    }
}

/// What a response changes in the cache once the caller takes it.
pub(super) type Commit = Box<dyn FnOnce() + Send>;

/// The `304` with which the server confirmed a stored response, and the
/// update of the stored response that it brings.
#[cfg_attr(
    not(all(feature = "cache", feature = "auth")),
    allow(dead_code, reason = "only sessions read the head")
)]
pub(super) struct Confirmation {
    pub(super) head: ResponseHead,
    pub(super) commit: Commit,
}
