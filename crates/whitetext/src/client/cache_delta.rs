//! Revalidating stored responses with deltas (RFC 3229).

use std::sync::Arc;

use whitetext_core::cache::{CacheControl, CachePolicy};
use whitetext_core::date::HttpDate;
use whitetext_core::delta::{AcceptIm, DeltaCoding, Im, InstanceManipulation, delta_base, retain};
use whitetext_core::etag::EntityTag;
use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Response, ResponseHead, StatusCode,
    Version, field,
};

use super::{Hit, MemoryCache};
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// The longest contents, a delta and its base together, that are worked on
/// without leaving the thread of the request.
const AT_ONCE: usize = 64 << 10;

/// The compressions that a delta may have, if the build does.
#[cfg(feature = "compression")]
const COMPRESSIONS: [&str; 2] = [whitetext_core::delta::GZIP, whitetext_core::delta::DEFLATE];
#[cfg(not(feature = "compression"))]
const COMPRESSIONS: [&str; 0] = [];

/// Fields that are about one version or one exchange. They say nothing about
/// a later version, and so are not taken over from a stored response if the
/// 226 does not have them.
const OF_ONE_VERSION: &[&str] = &[
    "accept-ranges",
    "age",
    "alt-svc",
    "authentication-info",
    "cache-status",
    "clear-site-data",
    "content-digest",
    "content-encoding",
    "content-length",
    "content-md5",
    "content-range",
    "date",
    "etag",
    "expires",
    "last-modified",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-status",
    "repr-digest",
    "retry-after",
    "server-timing",
    "set-cookie",
    "signature",
    "signature-input",
    "trailer",
    "unencoded-digest",
    "use-as-dictionary",
    "via",
    "warning",
    "www-authenticate",
];

impl MemoryCache {
    /// This cache asking for deltas in `codings` (delta encoding, RFC 3229),
    /// the preferred one first. Off by default, and with an empty list.
    ///
    /// When the cache revalidates a stored response to `GET` with a strong
    /// `ETag`, it then says in `A-IM` that it takes the difference to it.
    /// A server that supports this
    /// ([`server::DeltaEncode`](crate::server::DeltaEncode) does) can answer
    /// 226 (IM Used) with a delta. The cache makes the current version of
    /// that, stores it if it may, and gives it to the caller as a 200 (OK),
    /// with this content in memory. Fields that the 226 does not have are
    /// those of the stored response (§10.4.1), unless they are about one
    /// version or exchange. Its trailers are dropped, and so is a signature
    /// (`Signature`, RFC 9421), which does not hold for the 200.
    ///
    /// With the feature `gzip` or `deflate`, `A-IM` also allows the server to
    /// compress the delta. A stored response whose server says that it does
    /// not keep that version (`Cache-Control: retain=0`, or the time of
    /// `retain` has passed, §10.8.1) is revalidated without.
    ///
    /// If a delta cannot be used, since it is not valid or makes content
    /// longer than [`max_body`](Self::max_body), the client sends the request
    /// again without asking for one. It does not remember that: with a server
    /// whose deltas are all wrong, each revalidation takes two requests. It
    /// has no way to notice a delta that is valid but for other content;
    /// `Repr-Digest`, which stays on the response, can be checked.
    ///
    /// Callers that set `A-IM` on their own get what the server answers.
    ///
    /// ```
    /// use whitetext::client::{Client, MemoryCache};
    /// use whitetext::delta::DeltaCoding;
    ///
    /// let cache = MemoryCache::new(64 << 20).deltas(DeltaCoding::ALL);
    /// let client = Client::builder().cache(cache).build();
    /// ```
    pub fn deltas(mut self, codings: &[DeltaCoding]) -> Self {
        let names = codings.iter().map(|coding| coding.name());
        let entries = names
            .chain(compressions())
            .filter_map(|name| Some((InstanceManipulation::new(name).ok()?, 1000)));
        self.deltas = AcceptIm::new(entries)
            .ok()
            .filter(|_| !codings.is_empty())
            .map(Arc::new);
        self
    }

    /// `request`, which revalidates `hit`, asking for a delta to it. `None`
    /// if it is no base for one.
    pub(super) fn ask_delta(
        &self,
        hit: &Hit,
        request: &RequestHead,
        now: HttpDate,
    ) -> Option<RequestHead> {
        let accept = self.deltas.as_ref()?;
        let stored = hit.policy.head();
        let is_base = request.method == Method::GET
            && *hit.policy.method() == Method::GET
            && !request.headers.contains(HeaderName::A_IM)
            // The entity tag of another URI, even an equivalent one, may
            // stand for something else at this one.
            && hit.is_exact
            && stored.status == StatusCode::OK
            && strong_tag(&stored.headers).is_some()
            && is_retained(&hit.policy, now);
        if !is_base {
            return None;
        }
        let mut request = request.clone();
        request
            .headers
            .insert(HeaderName::A_IM, accept.to_header_value());
        Some(request)
    }

    /// The 200 that `response`, a 226 to a request which asked for a delta,
    /// stands for, made with the content of `hit`. `None` if that is not
    /// possible.
    pub(super) async fn undo_delta(
        &self,
        hit: &Hit,
        response: Response<Body>,
    ) -> Result<Option<Response<Body>>, Error> {
        let Response { head, body } = response;
        let stored = hit.policy.head();
        let Some(steps) = self.steps(stored, &head) else {
            return Ok(None);
        };
        // Without a delta, the 226 has all of the version (§10.4.1).
        let stored = steps.delta.is_some().then_some(stored);
        let mut noted = Body::empty();
        noted.inherit(&body);
        let delta = match body.collect_limited(self.max_body).await {
            Ok(delta) => delta,
            Err(error) if matches!(error.kind(), ErrorKind::BodyTooLarge) => return Ok(None),
            Err(error) => return Err(error),
        };
        let (base, max) = (Arc::clone(&hit.body), self.max_body);
        let length = base.len() + delta.len();
        let work = move || steps.apply(&base, delta, max);
        let content = if length <= AT_ONCE {
            work()
        } else {
            tokio::task::spawn_blocking(work).await.unwrap_or_default()
        };
        Ok(content.map(|content| {
            let mut body = Body::from(content);
            body.inherit(&noted);
            Response::new(recovered(stored, head), body)
        }))
    }

    /// How to undo what the 226 `head` says was done to the current version,
    /// if this cache asked for that, with the response `stored`.
    fn steps(&self, stored: &ResponseHead, head: &ResponseHead) -> Option<Steps> {
        let accept = self.deltas.as_ref()?;
        // Of a delta that is cut short, not every coding could tell.
        if !is_delimited(head) {
            return None;
        }
        // The entity tag of the current version (§10.4.1).
        EntityTag::parse(head.headers.get(HeaderName::ETAG)?.as_bytes()).ok()?;
        let im = Im::from_headers(&head.headers).ok()??;
        let mut delta = None;
        let mut compressions = Vec::new();
        for (i, manipulation) in im.manipulations().iter().enumerate() {
            let name = manipulation.name();
            if !accept.accepts(name) || manipulation.params().next().is_some() {
                return None;
            }
            match DeltaCoding::from_name(name) {
                Some(coding) if i == 0 => delta = Some(coding),
                Some(_) => return None,
                None => compressions.push(name.to_owned()),
            }
        }
        // Without a delta, the content is all of the current version.
        let base_codings = match delta {
            None => Vec::new(),
            Some(_) => {
                // The request named one version, so the field may be missing
                // (§10.5.1).
                let tag = strong_tag(&stored.headers)?;
                if let Some(base) = delta_base(&head.headers).ok()?
                    && EntityTag::parse(base).ok()? != tag
                {
                    return None;
                }
                // A delta is between contents with the same codings, those
                // of the 226. Others of the base are undone (§10.7.2).
                let (of_base, of_delta) = (codings(&stored.headers), codings(&head.headers));
                of_base.strip_prefix(of_delta.as_slice())?.to_vec()
            }
        };
        Some(Steps {
            compressions,
            base_codings,
            delta,
        })
    }
}

/// How to make the current version from the content of a 226.
struct Steps {
    /// How the content was compressed, in this order.
    compressions: Vec<String>,
    /// The content codings of the base to undo first.
    base_codings: Vec<String>,
    delta: Option<DeltaCoding>,
}

impl Steps {
    /// The current version, of at most `max` bytes.
    fn apply(&self, base: &[u8], content: Vec<u8>, max: usize) -> Option<Vec<u8>> {
        let content = decode(content, &self.compressions, max)?;
        let Some(coding) = self.delta else {
            return Some(content);
        };
        if self.base_codings.is_empty() {
            return coding.apply(base, &content, max).ok();
        }
        let base = decode(base.to_vec(), &self.base_codings, max)?;
        coding.apply(&base, &content, max).ok()
    }
}

/// The names of the compressions of the build.
fn compressions() -> impl Iterator<Item = &'static str> {
    COMPRESSIONS.into_iter().filter(|name| can_decode(name))
}

#[cfg(feature = "compression")]
fn can_decode(name: &str) -> bool {
    use whitetext_compression::ContentCoding;
    ContentCoding::from_name(name).is_some_and(ContentCoding::is_supported)
}

#[cfg(not(feature = "compression"))]
fn can_decode(_: &str) -> bool {
    false
}

/// `content` without `codings`, which were applied in this order; at most
/// `max` bytes.
#[cfg(feature = "compression")]
fn decode(content: Vec<u8>, codings: &[String], max: usize) -> Option<Vec<u8>> {
    use whitetext_compression::{DecodeOptions, Decoder, Status};
    if codings.is_empty() {
        return Some(content);
    }
    let options = DecodeOptions::new().max_output(Some(max as u64));
    let mut decoder = Decoder::for_codings(codings, &options).ok()?;
    let (mut decoded, mut taken) = (Vec::new(), 0);
    let mut buffer = vec![0; 32 << 10];
    loop {
        let progress = decoder.decode(&content[taken..], &mut buffer).ok()?;
        taken += progress.consumed;
        decoded.extend_from_slice(&buffer[..progress.produced]);
        if progress.status != Status::Continue && taken == content.len() {
            decoder.finish().ok()?;
            return Some(decoded);
        }
    }
}

#[cfg(not(feature = "compression"))]
fn decode(content: Vec<u8>, codings: &[String], _: usize) -> Option<Vec<u8>> {
    codings.is_empty().then_some(content)
}

/// The entity tag in `headers`, if it is a strong one.
fn strong_tag(headers: &HeaderMap) -> Option<EntityTag> {
    let tag = EntityTag::parse(headers.get(HeaderName::ETAG)?.as_bytes()).ok()?;
    (!tag.is_weak()).then_some(tag)
}

/// Whether the server may still have the version stored with `policy`, as
/// far as it said (RFC 3229 §10.8.1).
fn is_retained(policy: &CachePolicy, now: HttpDate) -> bool {
    let control = CacheControl::from_headers(&policy.head().headers).ok();
    match control.as_ref().and_then(retain) {
        Some(Ok(retain)) => retain.is_base_at(policy.age(now)),
        // A hint that is not valid is none.
        Some(Err(_)) | None => true,
    }
}

/// Whether the end of the content can be told from the end of the
/// connection, and the content has no transfer coding left on it.
fn is_delimited(head: &ResponseHead) -> bool {
    if !matches!(head.version, Version::Http10 | Version::Http11) {
        return true;
    }
    let headers = &head.headers;
    let mut codings = headers
        .get_all(HeaderName::TRANSFER_ENCODING)
        .flat_map(|line| field::list(line.as_bytes()))
        .peekable();
    if codings.peek().is_none() {
        return headers.contains(HeaderName::CONTENT_LENGTH);
    }
    codings.all(|coding| coding.eq_ignore_ascii_case(b"chunked"))
}

/// The content codings in `headers`, in lowercase.
fn codings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(HeaderName::CONTENT_ENCODING)
        .flat_map(|line| field::list(line.as_bytes()))
        .map(|coding| String::from_utf8_lossy(coding).to_ascii_lowercase())
        .filter(|coding| coding != "identity")
        .collect()
}

/// The head of the 200 that the 226 `head` stands for, with the fields that
/// it leaves to the response `stored`, if it needs one (RFC 3229 §10.4.1).
fn recovered(stored: Option<&ResponseHead>, mut head: ResponseHead) -> ResponseHead {
    head.status = StatusCode::OK;
    let headers = &mut head.headers;
    let left_out: Vec<_> = stored
        .into_iter()
        .flat_map(|stored| stored.headers.iter())
        .filter(|(name, _)| !headers.contains(*name) && !OF_ONE_VERSION.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    for (name, value) in left_out {
        headers.append(name, value);
    }
    // These are about the 226 itself.
    for name in [
        HeaderName::IM,
        HeaderName::DELTA_BASE,
        HeaderName::CONTENT_LENGTH,
        HeaderName::TRANSFER_ENCODING,
        HeaderName::TRAILER,
    ] {
        headers.remove(name);
    }
    for name in [
        "content-digest",
        "content-md5",
        "signature",
        "signature-input",
    ] {
        headers.remove(name);
    }
    allow_store(headers);
    head
}

/// Removes `no-store` if `im` is there too, which says that it is not for
/// caches that know delta encoding (RFC 3229 §10.8.2), and `im`.
fn allow_store(headers: &mut HeaderMap) {
    let Ok(control) = CacheControl::from_headers(headers) else {
        return;
    };
    if !control.contains("im") {
        return;
    }
    let mut rest = CacheControl::new();
    for directive in control.directives() {
        if !matches!(directive.name(), "im" | "no-store") {
            rest = rest.with(directive.clone());
        }
    }
    headers.remove(HeaderName::CACHE_CONTROL);
    if !rest.is_empty() {
        let value: HeaderValue = rest.to_header_value();
        headers.insert(HeaderName::CACHE_CONTROL, value);
    }
}

#[cfg(test)]
#[path = "cache_delta_tests.rs"]
mod tests;
