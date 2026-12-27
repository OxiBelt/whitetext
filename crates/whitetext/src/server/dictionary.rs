//! The server's compression dictionaries (RFC 9842).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use whitetext_compression::dictionary::{Dictionary, DictionaryHash, PreparedDictionary};

/// The compression dictionaries of a server (Compression Dictionary
/// Transport, RFC 9842), for
/// [`Compress::dictionaries`](super::Compress::dictionaries). Clones share
/// them, so dictionaries can come and go while the server runs.
///
/// A dictionary is the content of a response that said so with
/// `Use-As-Dictionary`, which the service adds
/// ([`UseAsDictionary`](crate::compression::dictionary::UseAsDictionary)):
/// the current version of a file for the next one, or a file made for this
/// purpose. Clients that kept it offer it for the URLs that the field names,
/// and get their responses compressed with it.
///
/// # Secrets
///
/// The length of a response tells something about its content and about the
/// dictionary (§9.2). Use content as a dictionary that every client may read
/// whose responses are compressed with it, and mark responses that have both
/// a secret and data that others choose with `Cache-Control: no-transform`.
#[derive(Clone, Default)]
pub struct Dictionaries {
    known: Arc<RwLock<HashMap<DictionaryHash, PreparedDictionary>>>,
}

impl Dictionaries {
    /// No dictionaries yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `dictionary`. It stays until it is [removed](Self::remove), with
    /// an index of four to eight times its length and at most 16 MiB. Making
    /// that takes time: for a dictionary of many megabytes, call this where
    /// blocking is fine.
    pub fn insert(&self, dictionary: &Dictionary) {
        let prepared = dictionary.prepare();
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        known.insert(dictionary.hash(), prepared);
    }

    /// Removes the dictionary with this hash, and returns whether it was
    /// there. Responses that are being compressed with it go on.
    pub fn remove(&self, hash: DictionaryHash) -> bool {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        known.remove(&hash).is_some()
    }

    /// The dictionary with this hash, ready for encoders.
    pub fn get(&self, hash: DictionaryHash) -> Option<PreparedDictionary> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.get(&hash).cloned()
    }

    /// The number of dictionaries.
    pub fn len(&self) -> usize {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.len()
    }

    /// Whether there is no dictionary.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for Dictionaries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Formatting must not wait for a held lock.
        let len = self.known.try_read().map(|known| known.len()).ok();
        f.debug_struct("Dictionaries").field("len", &len).finish()
    }
}
