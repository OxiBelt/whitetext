//! The client's compression dictionaries (RFC 9842).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use whitetext_compression::dictionary::{self, Dictionary, Store, UseAsDictionary};
use whitetext_compression::negotiate;
use whitetext_compression::{DecodeOptions, Decoder, Status, content_codings};
use whitetext_core::cache::{CacheOptions, CachePolicy};
use whitetext_core::date::HttpDate;
use whitetext_core::{HeaderName, Method, RequestHead, Response, ResponseHead, StatusCode, Uri};

use super::loopback::is_loopback;
use super::{Builder, Client};
use crate::body::Body;
use crate::clock;
use crate::compression::{decode_with, keep, supported_codings};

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
/// offer it (`Available-Dictionary`, and `dcz` in `Accept-Encoding`), and
/// `dcz` responses to them are decoded. The client does not fetch
/// dictionaries that a `Link` with the relation `compression-dictionary`
/// names; an application does that with an ordinary request.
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
    secure: Vec<String>,
}

impl Dictionaries {
    /// No dictionaries yet, and the default limits.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_DICTIONARIES, DEFAULT_MAX_DICTIONARY)
    }

    /// No dictionaries yet, and room for `max_bytes` in all and for
    /// `max_dictionary` in each. While a response is read, up to
    /// `max_dictionary` bytes are held for it.
    pub fn with_limits(max_bytes: usize, max_dictionary: usize) -> Self {
        Self {
            store: Arc::new(Mutex::new(Store::new(max_bytes))),
            max_dictionary: max_dictionary.min(max_bytes),
            secure: Vec::new(),
        }
    }

    /// Uses dictionaries also for `origin`, such as `http://proxy:8080`,
    /// although it is not a secure context: for tests, or behind a tunnel
    /// that secures it.
    pub fn treat_as_secure(mut self, origin: impl Into<String>) -> Self {
        self.secure.push(origin.into().to_ascii_lowercase());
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
        let is_secure = scheme.as_str() == "https"
            || is_loopback(authority.host())
            || (!self.secure.is_empty() && {
                let origin = format!("{}://{}", scheme.as_str(), authority.as_str());
                self.secure.contains(&origin.to_ascii_lowercase())
            });
        let path = head.path.clone()?;
        is_secure.then(|| Uri::from_parts(Some(scheme), Some(authority), path))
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

/// What the dictionary of a response needs of its request.
pub(super) struct Request {
    head: RequestHead,
    uri: Uri,
    time: HttpDate,
}

/// A response that is being read and becomes a dictionary at its end.
pub(crate) struct Keeper {
    dictionaries: Dictionaries,
    request: Request,
    response: ResponseHead,
    time: HttpDate,
    field: UseAsDictionary,
    /// Decodes the content, which is hashed without its codings.
    decoder: Decoder,
    data: Vec<u8>,
}

impl Keeper {
    /// Takes the next data of the response. `false` if it cannot become a
    /// dictionary any more.
    pub(crate) fn push(&mut self, mut input: &[u8]) -> bool {
        let mut buffer = [0; 4096];
        loop {
            // The decoder keeps to the limit.
            let Ok(progress) = self.decoder.decode(input, &mut buffer) else {
                return false;
            };
            self.data.extend_from_slice(&buffer[..progress.produced]);
            input = &input[progress.consumed..];
            if progress.status == Status::NeedsInput {
                return true;
            }
        }
    }

    /// Keeps the dictionary, now that all of it was read.
    pub(crate) fn finish(self) {
        if self.decoder.finish().is_err() {
            return;
        }
        let Request { head, uri, time } = self.request;
        let policy = CachePolicy::new(
            &CacheOptions::private(),
            &head,
            &self.response,
            time,
            self.time,
        );
        let dictionary = Dictionary::new(self.data);
        self.dictionaries
            .lock()
            .insert(&uri, &self.field, dictionary, policy, clock::now());
    }
}

impl Builder {
    /// Keeps the compression dictionaries that servers name in
    /// `dictionaries`, offers them for later requests, and decodes the
    /// `dcz` responses to those (RFC 9842, [`Dictionaries`]). Off by
    /// default.
    ///
    /// Requests with an `Accept-Encoding` or a `Range` of their own offer
    /// none. `dcz` responses are decoded before the cache stores them,
    /// whether or not [`decompress`](Self::decompress) is on, whose limit
    /// applies to them too. One for another dictionary than the offered one
    /// ends the body with `ErrorKind::ContentCoding`.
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
        if !codings.iter().any(|name| name == dictionary::DCZ)
            || !negotiate::is_decodable(method, &response.head)
        {
            return response;
        }
        let options = self.inner.config.decompress.unwrap_or_default();
        if let Ok(decoder) = Decoder::with_dictionary(&codings, &options, dictionary) {
            response.body = decode_with(response.body, decoder);
            negotiate::decoded(&mut response.head.headers);
        }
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
                request,
                response: response.head.clone(),
                time: clock::now(),
                field,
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
        let dictionaries = Dictionaries::new().treat_as_secure("http://Proxy.test:8080");
        for (uri, secure) in [
            ("https://example.com/", true),
            ("http://example.com/", false),
            ("http://localhost:8000/", true),
            ("http://[::1]/", true),
            ("http://proxy.test:8080/a", true),
            ("http://proxy.test/", false),
            ("http://a.proxy.test:8080/", false),
        ] {
            let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
            let head = RequestHead::from_uri(Method::GET, uri.clone());
            let expected = secure.then_some(uri);
            assert_eq!(dictionaries.secure_uri(&head), expected);
        }
    }
}
