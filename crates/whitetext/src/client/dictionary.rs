//! The client's compression dictionaries (RFC 9842).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use whitetext_compression::dictionary::{
    self, Dictionary, DictionaryCoding, MAX_DICTIONARY_LEN, Store, UseAsDictionary,
};
use whitetext_compression::negotiate;
use whitetext_compression::{DecodeOptions, Decoder, Status, content_codings};
use whitetext_core::cache::{CacheOptions, CachePolicy};
use whitetext_core::date::HttpDate;
use whitetext_core::{HeaderName, Method, RequestHead, Response, StatusCode, Uri};

use super::loopback::is_loopback;
use super::{Builder, Client};
use crate::body::Body;
use crate::clock;
use crate::compression::{decode_with, failed, keep, supported_codings};

/// The most bytes of all dictionaries unless
/// [`Dictionaries::with_limits`] says otherwise: 64 MiB.
pub const DEFAULT_MAX_DICTIONARIES: usize = 64 << 20;

/// The most bytes of one dictionary unless
/// [`Dictionaries::with_limits`] says otherwise: 16 MiB.
pub const DEFAULT_MAX_DICTIONARY: usize = 16 << 20;

/// `Sec-Fetch-Dest`, the destination of a request (Fetch Metadata).
const SEC_FETCH_DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");

/// The compression dictionaries of a client (Compression Dictionary
/// Transport, RFC 9842), for
/// [`Builder::dictionaries`](super::Builder::dictionaries). Clones share
/// them.
///
/// A response with a `Use-As-Dictionary` field that a cache may store is
/// kept as a dictionary once its content was read to the end, for as long as
/// it is fresh. Later requests to the same origin that its `match` is for
/// offer it (`Available-Dictionary`, and in `Accept-Encoding` `dcz`, with
/// the feature `brotli` after `dcb`), and responses to them in these codings
/// are decoded. The client does not fetch dictionaries that a `Link` with the
/// relation `compression-dictionary` names; an application does that with an
/// ordinary request.
///
/// The `match-dest` of a dictionary is compared with the `Sec-Fetch-Dest` of
/// a request if it has one, and ignored otherwise.
///
/// Dictionaries are only used in secure contexts (§8): `https` URLs,
/// `localhost` and loopback addresses, and the origins that
/// [`treat_as_secure`](Self::treat_as_secure) names.
///
/// A dictionary identifies the client to its origin like a cookie does
/// (§10): separate the dictionaries of different users, and
/// [`clear`](Store::clear) them when cookies are cleared.
#[derive(Clone)]
pub struct Dictionaries {
    store: Arc<Mutex<Store>>,
    max_dictionary: usize,
    /// Origins, as [`origin`] writes them.
    secure: Vec<String>,
}

impl Dictionaries {
    /// No dictionaries yet, and the default limits.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_DICTIONARIES, DEFAULT_MAX_DICTIONARY)
    }

    /// No dictionaries yet, and room for `max_bytes` in all and for
    /// `max_dictionary` in each, which is never more than
    /// [`MAX_DICTIONARY_LEN`]. While a response is read, up to
    /// `max_dictionary` bytes are held for it, and a dictionary that leaves
    /// the store stays in memory for as long as a response that was
    /// compressed with it is read.
    pub fn with_limits(max_bytes: usize, max_dictionary: usize) -> Self {
        Self {
            store: Arc::new(Mutex::new(Store::new(max_bytes))),
            max_dictionary: max_dictionary.min(max_bytes).min(MAX_DICTIONARY_LEN),
            secure: Vec::new(),
        }
    }

    /// Uses dictionaries also for `origin`, such as `http://proxy:8080`,
    /// although it is not a secure context: for tests, or behind a tunnel
    /// that secures it. This is a URL, of which only the scheme, the host and
    /// the port count; anything else has no effect.
    pub fn treat_as_secure(mut self, origin: &str) -> Self {
        let uri = Uri::from_bytes(origin.as_bytes()).ok();
        self.secure.extend(uri.as_ref().and_then(self::origin));
        self
    }

    /// The dictionaries themselves, locked until the guard is dropped.
    pub fn lock(&self) -> MutexGuard<'_, Store> {
        // The store is consistent whenever a method of it returns, and the
        // methods do not panic.
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The URL of `head` if dictionaries may be used for it.
    fn secure_uri(&self, head: &RequestHead) -> Option<Uri> {
        let (scheme, authority) = (head.scheme.clone()?, head.authority.clone()?);
        let path = head.path.clone()?;
        let is_https = scheme.as_str() == "https";
        let uri = Uri::from_parts(Some(scheme), Some(authority), path);
        let is_secure = is_https
            || uri.authority().is_some_and(|a| is_loopback(a.host()))
            || origin(&uri).is_some_and(|origin| self.secure.contains(&origin));
        is_secure.then_some(uri)
    }

    /// Offers the best dictionary in the fields of a request, and returns
    /// it.
    fn offer(&self, head: &mut RequestHead) -> Option<Dictionary> {
        let headers = &head.headers;
        // An `Accept-Encoding` of the caller is what the caller wants.
        let own_encoding = headers
            .get(HeaderName::ACCEPT_ENCODING)
            .is_some_and(|value| Some(value) != supported_codings().as_ref());
        if own_encoding
            || matches!(head.method, Method::CONNECT | Method::HEAD)
            || headers.contains(HeaderName::RANGE)
            || headers.contains(dictionary::AVAILABLE_DICTIONARY)
        {
            return None;
        }
        let uri = self.secure_uri(head)?;
        let destination = headers.get(SEC_FETCH_DEST).cloned();
        let destination = destination.as_ref().and_then(|value| value.to_str().ok());
        let store = self.lock();
        let (dictionary, id) = store.select(&uri, destination, clock::now())?;
        dictionary::offer(&mut head.headers, dictionary.hash(), id);
        Some(dictionary.clone())
    }
}

impl Default for Dictionaries {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Dictionaries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Formatting must not wait for (or deadlock on) a held lock.
        let len = self.store.try_lock().map(|store| store.len()).ok();
        f.debug_struct("Dictionaries")
            .field("len", &len)
            .field("max_dictionary", &self.max_dictionary)
            .field("secure", &self.secure)
            .finish()
    }
}

/// The origin of a URL (RFC 9110 §4.3.1), with its port.
fn origin(uri: &Uri) -> Option<String> {
    let (scheme, authority) = (uri.scheme()?.as_str(), uri.authority()?);
    let default = if scheme == "https" { 443 } else { 80 };
    let host = authority.host().to_ascii_lowercase();
    let port = authority.port().unwrap_or(default);
    Some(format!("{scheme}://{host}:{port}"))
}

/// What the dictionary of a response needs of its request.
pub(super) struct Request {
    head: RequestHead,
    uri: Uri,
    time: HttpDate,
}

/// A response that is being read and becomes a dictionary at its end.
pub(crate) struct Keeper {
    dictionaries: Dictionaries,
    uri: Uri,
    field: UseAsDictionary,
    policy: CachePolicy,
    /// Decodes the content, which is hashed without its codings.
    decoder: Decoder,
    data: Vec<u8>,
}

impl Keeper {
    /// Takes some of `input`, the next data of the response: how much, and
    /// whether there may be more to do. `None` if the response cannot
    /// become a dictionary any more.
    pub(crate) fn push(&mut self, input: &[u8]) -> Option<(usize, bool)> {
        let mut buffer = [0; 4096];
        // The decoder keeps to the limit.
        let progress = self.decoder.decode(input, &mut buffer).ok()?;
        self.data.extend_from_slice(&buffer[..progress.produced]);
        Some((progress.consumed, progress.status == Status::Continue))
    }

    /// Keeps the dictionary, now that all of it was read.
    pub(crate) fn finish(self) {
        if self.decoder.finish().is_ok()
            && let Ok(dictionary) = Dictionary::new(self.data)
        {
            self.dictionaries.lock().insert(
                &self.uri,
                &self.field,
                dictionary,
                &self.policy,
                clock::now(),
            );
        }
    }
}

impl Builder {
    /// Keeps the compression dictionaries that servers name in
    /// `dictionaries`, offers them for later requests, and decodes the
    /// `dcb` and `dcz` responses to those (RFC 9842, [`Dictionaries`]). Off
    /// by default.
    ///
    /// Requests with an `Accept-Encoding` or a `Range` of their own offer
    /// none. Responses in these codings are decoded before the cache stores
    /// them, whether or not [`decompress`](Self::decompress) is on, whose
    /// limit applies to them too. One for another dictionary than the offered
    /// one ends the body with `ErrorKind::ContentCoding`, and so does one that
    /// also has a coding that the build does not have.
    pub fn dictionaries(mut self, dictionaries: Dictionaries) -> Self {
        self.config.dictionaries = Some(dictionaries);
        self
    }
}

impl Client {
    /// Offers a dictionary for the request, if there is one, and returns it.
    pub(super) fn offer_dictionary(&self, head: &mut RequestHead) -> Option<Dictionary> {
        self.inner.config.dictionaries.as_ref()?.offer(head)
    }

    /// Decodes the response to a request that offered `dictionary` if it
    /// was used. This comes before the cache, which would otherwise have to
    /// keep the dictionary too.
    pub(super) fn decode_dictionary(
        &self,
        method: &Method,
        mut response: Response<Body>,
        dictionary: &Dictionary,
    ) -> Response<Body> {
        let codings = content_codings(response.headers());
        let needs_dictionary = |name: &String| DictionaryCoding::from_name(name).is_some();
        if !codings.iter().any(needs_dictionary) || !negotiate::is_decodable(method, &response.head)
        {
            return response;
        }
        let options = self.inner.config.decompress.unwrap_or_default();
        // The rest of the response still counts, such as its cookies, but the
        // content must not reach the cache.
        response.body = match Decoder::with_dictionary(&codings, &options, dictionary) {
            Ok(decoder) => {
                negotiate::decoded(&mut response.head.headers);
                decode_with(response.body, decoder)
            }
            Err(coding) => failed(response.body, coding.into()),
        };
        response
    }

    /// What is needed to keep the response to `head` as a dictionary, if
    /// the client keeps any.
    pub(super) fn dictionary_request(&self, head: &RequestHead) -> Option<Request> {
        let dictionaries = self.inner.config.dictionaries.as_ref()?;
        if head.method != Method::GET || head.headers.contains(HeaderName::RANGE) {
            return None;
        }
        Some(Request {
            uri: dictionaries.secure_uri(head)?,
            head: head.clone(),
            time: clock::now(),
        })
    }

    /// Keeps the response as a dictionary, if it says that it is one, once
    /// its body was read.
    pub(super) fn keep_dictionary(
        &self,
        request: Option<Request>,
        mut response: Response<Body>,
    ) -> Response<Body> {
        let (Some(dictionaries), Some(request)) = (&self.inner.config.dictionaries, request) else {
            return response;
        };
        if response.status() != StatusCode::OK {
            return response;
        }
        let Some(Ok(field)) = UseAsDictionary::from_headers(response.headers()) else {
            return response;
        };
        // What the store would refuse is not worth its memory.
        let now = clock::now();
        let Request { head, uri, time } = request;
        let policy = CachePolicy::new(&CacheOptions::private(), &head, &response.head, time, now);
        if !dictionaries.lock().accepts(&uri, &field, &policy, now) {
            return response;
        }
        let max = Some(dictionaries.max_dictionary as u64);
        let options = DecodeOptions::new().max_output(max);
        let codings = content_codings(response.headers());
        let Ok(decoder) = Decoder::for_codings(&codings, &options) else {
            return response;
        };
        response.body = keep(
            response.body,
            Keeper {
                dictionaries: dictionaries.clone(),
                uri,
                field,
                policy,
                decoder,
                data: Vec::new(),
            },
        );
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn secure_contexts() {
        let dictionaries = Dictionaries::new()
            .treat_as_secure("http://Proxy.test:8080")
            .treat_as_secure("http://tunnel.test/")
            .treat_as_secure("proxy.test");
        for (uri, secure) in [
            ("https://example.com/", true),
            ("http://example.com/", false),
            ("http://localhost:8000/", true),
            ("http://[::1]/", true),
            ("http://proxy.test:8080/a", true),
            ("http://proxy.test/", false),
            ("http://TUNNEL.test:80/", true),
            ("http://tunnel.test/a?b", true),
            ("http://a.proxy.test:8080/", false),
        ] {
            let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
            let head = RequestHead::from_uri(Method::GET, uri.clone());
            let expected = secure.then_some(uri);
            assert_eq!(dictionaries.secure_uri(&head), expected);
        }
    }
}
