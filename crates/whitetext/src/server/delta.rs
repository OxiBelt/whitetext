//! A service wrapper that answers with deltas (RFC 3229).

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Semaphore;
use whitetext_core::delta::{self, AcceptIm, DeltaCoding, DeltaRequest, IDENTITY};
use whitetext_core::etag::EntityTag;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode, field,
};

use super::Service;
use crate::body::Body;

/// The longest content that [`DeltaEncode`] keeps and makes deltas of
/// unless [`DeltaEncode::max_instance`] says otherwise: 1 MiB.
pub const DEFAULT_MAX_INSTANCE: usize = 1 << 20;

/// How many bytes of earlier content [`DeltaEncode`] keeps unless
/// [`DeltaEncode::max_stored`] says otherwise: 64 MiB.
pub const DEFAULT_MAX_STORED: usize = 64 << 20;

/// How many versions of a resource [`DeltaEncode`] keeps unless
/// [`DeltaEncode::max_versions`] says otherwise: 4.
pub const DEFAULT_MAX_VERSIONS: usize = 4;

/// What a delta has to save: about the length of `IM`, `Delta-Base` and the
/// directives that only a 226 has.
const MIN_SAVED: usize = 100;

/// The longest contents, base and target together, that are compared without
/// leaving the thread that serves the connection.
const AT_ONCE: usize = 64 << 10;

/// What a kept version takes besides its content, its tag and its URI, with
/// that of the first version of a resource. Generous, as allocators are.
const KEPT_OVERHEAD: usize = 512;

const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
const CONTENT_MD5: HeaderName = HeaderName::from_static("content-md5");

/// Wraps a [`Service`] so that clients which have an earlier version of a
/// resource get the difference to it instead of all of the new one (delta
/// encoding, RFC 3229).
///
/// The wrapper keeps the last versions that the service sent. When a `GET`
/// request lists a delta coding in `A-IM`, and in `If-None-Match` the entity
/// tag of a version that is kept, a 200 becomes a 226 (IM Used) whose content
/// is a delta: `vcdiff`, `gdiff` or `diffe`, whichever the request prefers
/// ([`codings`](Self::codings)). With the feature `gzip` or `deflate` the
/// delta is compressed too, if `A-IM` lists that after the delta coding and
/// it helps. All other requests, and those for which a delta would not be
/// shorter, get the answer of the service as it is. The exception is a
/// request that refuses that (`identity;q=0` in `A-IM`), which gets a 406
/// (Not Acceptable) in place of a 200, unless it names the current version.
///
/// Only a 200 with a strong `ETag` and content in memory
/// ([`Body::full`](crate::Body::full)) takes part, and none that is signed
/// (`Signature`, RFC 9421). A strong entity tag must stand for the same bytes
/// each time (RFC 9110 §8.8.1): with one that does not, a client can end up
/// with content that never was. The wrapper stops using a tag if it sees that
/// for a version that it keeps, but it cannot find all such errors of a
/// service.
///
/// Deltas of long content are made on Tokio's threads for blocking work, as
/// many at a time as there are processors. A request that comes when all of
/// them are busy gets the whole content.
///
/// # With other wrappers
///
/// [`Compress`](super::Compress) makes entity tags weak, so a response that it
/// has encoded is no base for a delta. A client of both, which gets such a
/// response first, gets no deltas from that. `Compress` leaves a 226 alone,
/// and belongs outside of this wrapper if both are used.
///
/// # Caches and secrets
///
/// A 226 has `Cache-Control: no-store, im` before the directives of the
/// service, so that caches that do not know delta encoding do not keep it
/// (§10.8.2). The client's cache can make the current version of it, with
/// the directives of the service (`client::MemoryCache::deltas`).
///
/// A client that knows the entity tag of an earlier version can find out
/// from a delta what that version was. The wrapper therefore keeps only what
/// a shared cache may keep: nothing with `Cache-Control: private` or
/// `no-store`, or in answer to a request with `Authorization` unless the
/// response is `public`; and nothing with `Vary: *`, or a `Vary` that lists
/// `Cookie` or `Authorization`. A service that selects content by something
/// else that is secret, such as the certificate of the client, has to mark it
/// as `private`. For the same reason a response takes no part if it has cache
/// directives for some caches only (`CDN-Cache-Control` and the like, RFC
/// 9213), which would override the `no-store` of a 226.
///
/// The length of a delta says how much of the content is like the earlier
/// version. A service marks content that has a secret and also data that
/// others choose with `Cache-Control: no-transform`, for which there are no
/// deltas either.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{DeltaEncode, Server};
/// use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};
///
/// let service = DeltaEncode::new(|_request: Request<Body>| async {
///     let (version, page) = (7, "a long page\n".repeat(1000));
///     let mut head = ResponseHead::new(StatusCode::OK);
///     let tag = HeaderValue::from_bytes(format!("\"v{version}\"").as_bytes());
///     head.headers.insert(HeaderName::ETAG, tag.expect("a valid tag"));
///     Response::new(head, Body::from(page))
/// });
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct DeltaEncode<S> {
    inner: S,
    codings: Vec<DeltaCoding>,
    max_instance: usize,
    /// Clones share it.
    versions: Arc<Mutex<Versions>>,
    /// For the work on other threads.
    workers: Arc<Semaphore>,
}

impl<S> DeltaEncode<S> {
    /// Wraps `inner`, with every delta coding and the default limits.
    pub fn new(inner: S) -> Self {
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            inner,
            codings: DeltaCoding::ALL.to_vec(),
            max_instance: DEFAULT_MAX_INSTANCE,
            versions: Arc::default(),
            workers: Arc::new(Semaphore::new(workers)),
        }
    }

    /// Uses `codings` only. The first one wins among those that a request
    /// gives the same weight, unless it cannot express the content.
    pub fn codings(mut self, codings: &[DeltaCoding]) -> Self {
        self.codings = codings.to_vec();
        self
    }

    /// Leaves content alone that is longer than `bytes`, instead of
    /// [`DEFAULT_MAX_INSTANCE`]. A delta takes time in proportion to the
    /// length of both versions, for each request.
    pub fn max_instance(mut self, bytes: usize) -> Self {
        self.max_instance = bytes;
        self
    }

    /// Keeps at most about `bytes` of earlier content, instead of
    /// [`DEFAULT_MAX_STORED`]. The versions go first that were not sent or
    /// used for a delta for the longest time. Clones of the wrapper keep
    /// their versions together, and share this limit.
    pub fn max_stored(self, bytes: usize) -> Self {
        let mut versions = self.versions();
        versions.max_bytes = bytes;
        versions.evict();
        drop(versions);
        self
    }

    /// Keeps at most `count` versions of a resource, the current one
    /// included, instead of [`DEFAULT_MAX_VERSIONS`]. Clones share this
    /// limit too.
    pub fn max_versions(self, count: usize) -> Self {
        let mut versions = self.versions();
        versions.max_per_uri = count;
        versions.evict();
        drop(versions);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn versions(&self) -> MutexGuard<'_, Versions> {
        // No panic leaves them half changed.
        self.versions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn encode(&self, asked: Asked, response: Response<Body>) -> Response<Body> {
        let answer = match self.instance(&asked, &response) {
            Some((tag, instance)) => self.delta(&asked, &response.head, &tag, instance).await,
            None => None,
        };
        let mut answer = match answer {
            Some((head, delta)) => Response::new(head, Body::from(delta)),
            None if asked.refuses(&response.head) => {
                Response::new(delta::not_acceptable(), Body::empty())
            }
            None => return response,
        };
        answer.body.inherit(&response.body);
        answer
    }

    /// The entity tag and the content of a response that takes part.
    fn instance(&self, asked: &Asked, response: &Response<Body>) -> Option<(Vec<u8>, Instance)> {
        let content = response.body.full_shared()?;
        if content.len() > self.max_instance || !may_be_kept(&response.head, asked.authorized) {
            return None;
        }
        let headers = &response.head.headers;
        let mut tags = headers.get_all(HeaderName::ETAG);
        let tag = EntityTag::parse(tags.next()?.as_bytes()).ok()?;
        if tag.is_weak() || tags.next().is_some() {
            return None;
        }
        let instance = Instance {
            codings: codings(headers),
            content,
        };
        Some((tag.to_header_value().as_bytes().to_vec(), instance))
    }

    /// Keeps the current instance, and returns the 226 for it if there can
    /// be one.
    async fn delta(
        &self,
        asked: &Asked,
        head: &ResponseHead,
        tag: &[u8],
        current: Instance,
    ) -> Option<(ResponseHead, Vec<u8>)> {
        if !asked.no_store {
            self.keep(&asked.uri, tag, &current);
        }
        let DeltaRequest { accept, bases } = asked.request.as_ref()?;
        // A client that has the current version needs no delta to it.
        if bases.iter().any(|base| base == tag) {
            return None;
        }
        let mut codings: Vec<(DeltaCoding, usize, u16)> = self
            .codings
            .iter()
            .filter_map(|&coding| {
                let (place, weight) = listed(accept, coding.name())?;
                Some((coding, place, weight))
            })
            .collect();
        codings.sort_by_key(|&(_, _, weight)| Reverse(weight));
        let (base_tag, base) = self.versions().find(&asked.uri, bases, &current.codings)?;
        let length = base.len() + current.content.len();
        let work = {
            let accept = accept.clone();
            move || difference(&accept, &codings, &base, &current.content)
        };
        let (im, delta) = if length <= AT_ONCE {
            work()?
        } else {
            // The work goes on if the request is cancelled, so it has the
            // permit.
            let permit = Arc::clone(&self.workers).try_acquire_owned().ok()?;
            let work = move || {
                let done = work();
                drop(permit);
                done
            };
            tokio::task::spawn_blocking(work).await.ok()??
        };
        Some((im_used(head, im, &base_tag), delta))
    }

    /// Keeps `instance` as the version `tag` of `uri`.
    fn keep(&self, uri: &[u8], tag: &[u8], instance: &Instance) {
        let known = {
            let mut versions = self.versions();
            versions.touch(uri, tag).map(|known| known.instance.clone())
        };
        // What takes time is done without the lock.
        match known {
            None => {
                let instance = instance.trimmed();
                let mut versions = self.versions();
                // Another request may have been faster.
                if versions.touch(uri, tag).is_none() {
                    versions.insert(uri, tag, instance);
                }
            }
            Some(Some(known)) if known != *instance => self.versions().disable(uri, tag),
            Some(_) => {}
        }
    }
}

impl<S: Service> Service for DeltaEncode<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let asked = Asked::new(&request);
        let answer = self.inner.call(request);
        async move {
            let response = answer.await;
            match asked {
                Some(asked) => self.encode(asked, response).await,
                None => response,
            }
        }
    }
}

/// What a request has to do with deltas.
struct Asked {
    /// The target URI.
    uri: Vec<u8>,
    /// The delta it asks for, if any.
    request: Option<DeltaRequest>,
    /// Whether it refuses content as it is (`identity;q=0`).
    refuses_all: bool,
    /// Whether its response must not be kept (RFC 9111 §5.2.1.5).
    no_store: bool,
    /// Whether it has `Authorization`.
    authorized: bool,
}

impl Asked {
    /// `None` for a request whose response takes no part, whatever it is.
    fn new(request: &Request<Body>) -> Option<Self> {
        let (head, headers) = (&request.head, request.headers());
        if head.method != Method::GET || headers.contains(HeaderName::RANGE) {
            return None;
        }
        #[cfg(feature = "tls")]
        let tls = request.body.tls().is_some();
        #[cfg(not(feature = "tls"))]
        let tls = false;
        let mut uri = vec![u8::from(tls)];
        if let Some(authority) = &head.authority {
            uri.extend(authority.as_str().to_ascii_lowercase().bytes());
        }
        // Not a byte of an authority.
        uri.push(0);
        uri.extend(head.path.as_ref()?.as_str().bytes());
        // A field that is not valid asks for nothing.
        let accept = AcceptIm::from_headers(headers).ok().flatten();
        Some(Self {
            uri,
            request: DeltaRequest::from_headers(headers).ok().flatten(),
            refuses_all: accept.is_some_and(|accept| !accept.accepts(IDENTITY)),
            no_store: lists(headers, &HeaderName::CACHE_CONTROL, "no-store"),
            authorized: headers.contains(HeaderName::AUTHORIZATION),
        })
    }

    /// Whether it refuses the response `head` as it is. Not if it has that
    /// version already: the service did not look at `If-None-Match` then.
    fn refuses(&self, head: &ResponseHead) -> bool {
        let is_known = || {
            let tag = head.headers.get(HeaderName::ETAG)?.as_bytes();
            let bases = &self.request.as_ref()?.bases;
            Some(bases.iter().any(|base| base == tag.trim_ascii()))
        };
        self.refuses_all && head.status == StatusCode::OK && is_known() != Some(true)
    }
}

/// Whether the field `name` in `headers` lists `item`, without regard to
/// case and to an argument after `=`.
fn lists(headers: &HeaderMap, name: &HeaderName, item: &str) -> bool {
    headers
        .get_all(name)
        .flat_map(|line| field::list(line.as_bytes()))
        .any(|listed| {
            let end = listed.iter().position(|&b| b == b'=');
            listed[..end.unwrap_or(listed.len())]
                .trim_ascii()
                .eq_ignore_ascii_case(item.as_bytes())
        })
}

/// Whether the content of the response may be shown to others who know its
/// entity tag, as a shared cache would, and be sent as a delta.
fn may_be_kept(head: &ResponseHead, authorized: bool) -> bool {
    let headers = &head.headers;
    let directive = |name: &str| lists(headers, &HeaderName::CACHE_CONTROL, name);
    let vary = |name: &str| lists(headers, &HeaderName::VARY, name);
    // Directives for some caches only take the place of the `no-store` of a
    // 226 there.
    let is_targeted = |name: &HeaderName| {
        *name != HeaderName::CACHE_CONTROL
            && (name.as_str().ends_with("cache-control") || name.as_str() == "surrogate-control")
    };
    head.status == StatusCode::OK
        && !headers.contains(HeaderName::CONTENT_RANGE)
        && !headers.contains("signature")
        && !headers.iter().any(|(name, _)| is_targeted(name))
        && !["no-store", "private", "no-transform"]
            .into_iter()
            .any(directive)
        && !["*", "cookie", "authorization"].into_iter().any(vary)
        && (!authorized || directive("public"))
}

/// The content codings in `headers`, to compare them.
fn codings(headers: &HeaderMap) -> Vec<u8> {
    let mut codings = Vec::new();
    for line in headers.get_all(HeaderName::CONTENT_ENCODING) {
        for coding in field::list(line.as_bytes()) {
            codings.extend(coding.to_ascii_lowercase());
            codings.push(b',');
        }
    }
    codings
}

/// Where `accept` lists the manipulation `name`, and with which weight.
/// `None` if it does not, refuses it, or gives it parameters, which none of
/// those here has.
fn listed(accept: &AcceptIm, name: &str) -> Option<(usize, u16)> {
    let (place, (im, weight)) = accept
        .entries()
        .enumerate()
        .find(|(_, (im, _))| im.name() == name)?;
    (weight > 0 && im.params().next().is_none()).then_some((place, weight))
}

/// The delta from `base` to `target` in the first of `codings` that has one,
/// with the value of `IM`. `None` if it is not worth it.
fn difference(
    accept: &AcceptIm,
    codings: &[(DeltaCoding, usize, u16)],
    base: &[u8],
    target: &[u8],
) -> Option<(String, Vec<u8>)> {
    let (coding, place, delta) = codings
        .iter()
        .find_map(|&(coding, place, _)| Some((coding, place, coding.encode(base, target)?)))?;
    let mut im = coding.name().to_owned();
    let mut content = delta;
    if let Some((name, compressed)) = compress(accept, place, &content) {
        im = format!("{im}, {name}");
        content = compressed;
    }
    (content.len() + MIN_SAVED <= target.len()).then_some((im, content))
}

/// `delta`, compressed as `accept` allows after the manipulation at `place`
/// (RFC 3229 §10.5.3: in the order of the field), if that is shorter.
#[cfg(feature = "compression")]
fn compress(accept: &AcceptIm, place: usize, delta: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    use whitetext_compression::{ContentCoding, EncodeOptions, Encoder};
    let (name, _) = [delta::GZIP, delta::DEFLATE]
        .into_iter()
        .filter(|name| ContentCoding::from_name(name).is_some_and(ContentCoding::is_supported))
        .filter_map(|name| Some((name, listed(accept, name)?)))
        .filter(|&(_, (at, _))| at > place)
        .min_by_key(|&(_, (_, weight))| Reverse(weight))?;
    let coding = ContentCoding::from_name(name)?;
    let mut encoder = Encoder::new(coding, &EncodeOptions::new()).ok()?;
    let mut compressed = Vec::with_capacity(delta.len() / 2 + 64);
    encoder.encode(delta, &mut compressed);
    encoder.finish(&mut compressed);
    (compressed.len() < delta.len()).then_some((name, compressed))
}

#[cfg(not(feature = "compression"))]
fn compress(_: &AcceptIm, _: usize, _: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    None
}

/// The head of the 226 for a delta from the version `base`, in place of
/// `head`, that of the 200 (RFC 3229 §10.4.1).
fn im_used(head: &ResponseHead, im: String, base: &[u8]) -> ResponseHead {
    let mut head = head.clone();
    head.status = StatusCode::IM_USED;
    let headers = &mut head.headers;
    // Of the content as sent. `Repr-Digest` is that of the current version.
    for name in [
        HeaderName::CONTENT_LENGTH,
        HeaderName::ACCEPT_RANGES,
        CONTENT_DIGEST,
        CONTENT_MD5,
    ] {
        headers.remove(name);
    }
    let set = |headers: &mut HeaderMap, name: HeaderName, value: &[u8]| {
        if let Ok(value) = HeaderValue::from_bytes(value) {
            headers.insert(name, value);
        }
    };
    set(headers, HeaderName::IM, im.as_bytes());
    set(headers, HeaderName::DELTA_BASE, base);
    let control: Vec<_> = headers
        .get_all(HeaderName::CACHE_CONTROL)
        .cloned()
        .collect();
    set(headers, HeaderName::CACHE_CONTROL, b"no-store, im");
    for line in control {
        headers.append(HeaderName::CACHE_CONTROL, line);
    }
    head
}

/// The content that an entity tag stands for.
#[derive(Clone, PartialEq)]
struct Instance {
    /// Its content codings.
    codings: Vec<u8>,
    content: Arc<Vec<u8>>,
}

impl Instance {
    /// The instance to keep: without memory that the content does not use.
    fn trimmed(&self) -> Self {
        let content = &self.content;
        if content.capacity() - content.len() <= content.len() / 8 {
            return self.clone();
        }
        Self {
            codings: self.codings.clone(),
            content: Arc::new(content.as_slice().to_vec()),
        }
    }
}

/// A version of a resource that was sent.
struct Version {
    tag: Vec<u8>,
    /// `None` if the tag stood for different content, and says nothing.
    instance: Option<Instance>,
    /// When it was last used, its key in [`Versions::uses`].
    used: u64,
    size: usize,
}

/// The versions that are kept.
struct Versions {
    by_uri: HashMap<Arc<[u8]>, Vec<Version>>,
    /// The URI of each version, the least recently used one first.
    uses: BTreeMap<u64, Arc<[u8]>>,
    clock: u64,
    bytes: usize,
    max_bytes: usize,
    max_per_uri: usize,
}

impl Default for Versions {
    fn default() -> Self {
        Self {
            by_uri: HashMap::new(),
            uses: BTreeMap::new(),
            clock: 0,
            bytes: 0,
            max_bytes: DEFAULT_MAX_STORED,
            max_per_uri: DEFAULT_MAX_VERSIONS,
        }
    }
}

impl fmt::Debug for Versions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Versions")
            .field("len", &self.uses.len())
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl Versions {
    /// Adds `instance` as the version `tag` of `uri`, which is not there.
    fn insert(&mut self, uri: &[u8], tag: &[u8], instance: Instance) {
        let overhead = tag.len() + uri.len() + KEPT_OVERHEAD;
        let size = instance.content.capacity() + overhead;
        if size > self.max_bytes {
            return;
        }
        self.clock += 1;
        let used = self.clock;
        let uri: Arc<[u8]> = uri.into();
        self.uses.insert(used, Arc::clone(&uri));
        self.bytes += size;
        let version = Version {
            tag: tag.to_vec(),
            instance: Some(instance),
            used,
            size,
        };
        let versions = self.by_uri.entry(Arc::clone(&uri)).or_default();
        versions.push(version);
        while let Some(oldest) = self.oldest_beyond_limit(&uri) {
            self.remove(oldest);
        }
        self.evict_bytes();
    }

    /// Makes both limits hold.
    fn evict(&mut self) {
        let uris: Vec<_> = self.by_uri.keys().cloned().collect();
        for uri in uris {
            while let Some(oldest) = self.oldest_beyond_limit(&uri) {
                self.remove(oldest);
            }
        }
        self.evict_bytes();
    }

    fn evict_bytes(&mut self) {
        while self.bytes > self.max_bytes
            && let Some((&oldest, _)) = self.uses.first_key_value()
        {
            self.remove(oldest);
        }
    }

    /// When the least recently used version of `uri` was used, if there are
    /// too many.
    fn oldest_beyond_limit(&self, uri: &[u8]) -> Option<u64> {
        let versions = self.by_uri.get(uri)?;
        let is_beyond = versions.len() > self.max_per_uri;
        let uses = versions.iter().map(|version| version.used);
        uses.min().filter(|_| is_beyond)
    }

    /// Notes that the version `tag` of `uri` stands for different contents.
    fn disable(&mut self, uri: &[u8], tag: &[u8]) {
        let Some(version) = self.touch(uri, tag) else {
            return;
        };
        let freed = version
            .instance
            .take()
            .map_or(0, |instance| instance.content.capacity());
        version.size -= freed;
        self.bytes -= freed;
    }

    /// The version of `uri` that was used last among `tags`, with its tag:
    /// one with these content codings, since a delta is between encoded
    /// contents (RFC 3229 §10.7.1).
    fn find(
        &mut self,
        uri: &[u8],
        tags: &[Vec<u8>],
        codings: &[u8],
    ) -> Option<(Vec<u8>, Arc<Vec<u8>>)> {
        let versions = self.by_uri.get(uri)?;
        let (tag, content) = versions
            .iter()
            .filter(|version| tags.contains(&version.tag))
            .filter_map(|version| Some((version, version.instance.as_ref()?)))
            .filter(|(_, instance)| instance.codings == codings)
            .max_by_key(|(version, _)| version.used)
            .map(|(version, instance)| (version.tag.clone(), Arc::clone(&instance.content)))?;
        self.touch(uri, &tag);
        Some((tag, content))
    }

    /// The version `tag` of `uri`, from now on the last one used.
    fn touch(&mut self, uri: &[u8], tag: &[u8]) -> Option<&mut Version> {
        let versions = self.by_uri.get_mut(uri)?;
        let version = versions.iter_mut().find(|version| version.tag == tag)?;
        self.clock += 1;
        if let Some(uri) = self.uses.remove(&version.used) {
            self.uses.insert(self.clock, uri);
        }
        version.used = self.clock;
        Some(version)
    }

    /// Drops the version that was last used at `used`.
    fn remove(&mut self, used: u64) {
        let Some(uri) = self.uses.remove(&used) else {
            return;
        };
        let Some(versions) = self.by_uri.get_mut(&uri) else {
            return;
        };
        if let Some(at) = versions.iter().position(|version| version.used == used) {
            self.bytes -= versions.swap_remove(at).size;
        }
        if versions.is_empty() {
            self.by_uri.remove(&uri);
        }
    }
}

#[cfg(test)]
#[path = "delta_tests.rs"]
mod tests;
