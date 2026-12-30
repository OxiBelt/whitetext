//! Which messages get a content coding, and what that does to their fields.
//!
//! [`ResponsePolicy`] is a server's side: it chooses the coding of a
//! response from the request's `Accept-Encoding` (RFC 9110 §12.5.3) and
//! changes the response's fields to match. [`accept_encoding`] and
//! [`decoded`] are the recipient's side.

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::etag::EntityTag;
use whitetext_core::field::Weight;
use whitetext_core::media_type::MediaType;
use whitetext_core::negotiation::{AcceptEncoding, add_vary};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode, field};

use crate::{ContentCoding, content_codings};

/// `Content-Digest` (RFC 9530 §2): of the content as sent.
const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
/// `Repr-Digest` (RFC 9530 §3): of the representation with its codings.
const REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");

/// The digests that no longer hold once a content coding is added or
/// removed.
pub const CODED_DIGESTS: [HeaderName; 2] = [CONTENT_DIGEST, REPR_DIGEST];

/// The content under which a coding is not worth its cost by default.
pub const DEFAULT_MIN_LENGTH: u64 = 1024;

/// Which responses a server encodes, and in which codings.
///
/// ```
/// # #[cfg(feature = "gzip")] {
/// use whitetext_compression::ContentCoding;
/// use whitetext_compression::negotiate::ResponsePolicy;
/// use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};
///
/// let mut request = HeaderMap::new();
/// request.insert(HeaderName::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
/// let mut response = ResponseHead::new(StatusCode::OK);
/// response.headers.insert(HeaderName::CONTENT_TYPE, HeaderValue::from_static("text/html"));
///
/// let coding = ResponsePolicy::new().apply(&Method::GET, &request, &mut response, Some(50_000));
/// assert_eq!(coding, Some(ContentCoding::Gzip));
/// assert_eq!(response.headers.get("content-encoding").unwrap(), "gzip");
/// assert_eq!(response.headers.get("vary").unwrap(), "accept-encoding");
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ResponsePolicy {
    codings: Vec<ContentCoding>,
    min_length: u64,
    compressible: fn(&MediaType) -> bool,
}

impl ResponsePolicy {
    /// Every coding of the build, for [compressible](is_compressible)
    /// content of at least [`DEFAULT_MIN_LENGTH`] bytes.
    pub fn new() -> Self {
        Self {
            codings: ContentCoding::supported().collect(),
            min_length: DEFAULT_MIN_LENGTH,
            compressible: is_compressible,
        }
    }

    /// Uses `codings` only, those of the build. The first one wins among
    /// those that a request gives the same weight.
    ///
    /// The codings with a dictionary are not among them:
    /// `apply_with_dictionary` uses those whatever is set here.
    pub fn codings(mut self, codings: &[ContentCoding]) -> Self {
        self.codings = codings
            .iter()
            .copied()
            .filter(|coding| coding.is_supported())
            .collect();
        self
    }

    /// Leaves content alone that is known to be shorter than `length`.
    pub fn min_length(mut self, length: u64) -> Self {
        self.min_length = length;
        self
    }

    /// Asks `compressible` which media types to encode, in place of
    /// [`is_compressible`].
    pub fn media_types(mut self, compressible: fn(&MediaType) -> bool) -> Self {
        self.compressible = compressible;
        self
    }

    /// Chooses the coding of `response` to a `method` request with the
    /// fields `request`, whose content has `length` bytes if
    /// that is known, and changes its fields to match. The caller has to
    /// encode the content if a coding is returned.
    ///
    /// These responses stay as they are:
    ///
    /// - those without content (1xx, 204, 205, 304), partial ones (206,
    ///   whose ranges are of the representation that the origin has), those
    ///   to be combined with another one (226, RFC 3229), and the answers to
    ///   `CONNECT`;
    /// - those with a `Content-Encoding`, with `Cache-Control:
    ///   no-transform` (RFC 9110 §7.7), or with a `Content-Digest` or
    ///   `Repr-Digest`, which would no longer hold;
    /// - those without a media type, or with one that does not compress;
    /// - those whose content is short.
    ///
    /// All others depend on the request's `Accept-Encoding`, so they get it
    /// in `Vary` (§12.5.5) whatever is chosen. With a coding,
    /// `Content-Encoding` is set, `Content-Length` and `Accept-Ranges` are
    /// removed, and a strong `ETag` becomes a weak one, as the bytes are
    /// not those that it stands for (§8.8.1).
    ///
    /// The response to `HEAD` gets the fields that `GET` would, as far as it
    /// has the same ones; its length is that of `Content-Length`, or
    /// `length` unless that is 0. A 304 (Not Modified) gets the `Vary` that
    /// the 200 may have had (RFC 9110 §15.4.5), and if the request only
    /// knows its `ETag` as a weak one, that, so that caches find what they
    /// stored (RFC 9111 §4.3.4).
    pub fn apply(
        &self,
        method: &Method,
        request: &HeaderMap,
        response: &mut ResponseHead,
        length: Option<u64>,
    ) -> Option<ContentCoding> {
        let vary = [HeaderName::ACCEPT_ENCODING];
        if !self.depends(method, request, response, length, &vary) {
            return None;
        }
        let (coding, _) = self.choose_weighted(request)?;
        encoded(&mut response.headers, coding.to_header_value());
        Some(coding)
    }

    /// [`apply`](Self::apply) for a server that has dictionaries (RFC 9842):
    /// the response may also get `dcb` or `dcz`, whichever the build has,
    /// for a client that offers a dictionary ([`Offer`]) which `find`
    /// returns.
    ///
    /// The client's weights decide between all the codings. Among equal ones
    /// those with a dictionary come first, `dcb` before `dcz`. `find` is
    /// only called if a dictionary would be used, and not for a response that
    /// the client may not read ([`is_readable`], §9.3.3), which never gets
    /// one. The responses that depend on `Accept-Encoding` get
    /// `Available-Dictionary` in `Vary` too (§6.2), whatever is chosen.
    ///
    /// ```
    /// # #[cfg(feature = "brotli")] {
    /// use whitetext_compression::dictionary::{Dictionary, DictionaryCoding, offer};
    /// use whitetext_compression::negotiate::{Chosen, ResponsePolicy};
    /// use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};
    ///
    /// let known = Dictionary::new("the first version").unwrap();
    /// let mut request = HeaderMap::new();
    /// request.insert(HeaderName::ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
    /// offer(&mut request, known.hash(), "");
    /// let mut response = ResponseHead::new(StatusCode::OK);
    /// response.headers.insert(HeaderName::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    ///
    /// let chosen = ResponsePolicy::new().apply_with_dictionary(
    ///     &Method::GET,
    ///     &request,
    ///     &mut response,
    ///     Some(50_000),
    ///     |offer| (offer.hash == known.hash()).then_some(&known),
    /// );
    /// assert_eq!(chosen, Some(Chosen::Dictionary(DictionaryCoding::Dcb, &known)));
    /// assert_eq!(response.headers.get("content-encoding").unwrap(), "dcb");
    /// # }
    /// ```
    ///
    /// [`Offer`]: crate::dictionary::Offer
    /// [`is_readable`]: crate::dictionary::is_readable
    #[cfg(feature = "dictionary")]
    pub fn apply_with_dictionary<D>(
        &self,
        method: &Method,
        request: &HeaderMap,
        response: &mut ResponseHead,
        length: Option<u64>,
        find: impl FnOnce(&crate::dictionary::Offer) -> Option<D>,
    ) -> Option<Chosen<D>> {
        use crate::dictionary::{AVAILABLE_DICTIONARY, Offer, is_readable};
        let vary = [HeaderName::ACCEPT_ENCODING, AVAILABLE_DICTIONARY];
        if !self.depends(method, request, response, length, &vary) {
            return None;
        }
        let headers = &mut response.headers;
        let other = self.choose_weighted(request);
        let with_dictionary = || {
            let accept = AcceptEncoding::from_headers(request)?.ok()?;
            let offer = Offer::from_headers(request)?;
            let coding = *offer.codings.iter().find(|coding| coding.is_supported())?;
            let weight = accept.quality(coding.name());
            let is_best = weight >= other.map_or(Weight::ZERO, |(_, weight)| weight)
                && weight >= named_identity(&accept);
            if !is_best || !is_readable(request, headers) {
                return None;
            }
            Some((coding, find(&offer)?))
        };
        if let Some((coding, dictionary)) = with_dictionary() {
            encoded(headers, coding.to_header_value());
            return Some(Chosen::Dictionary(coding, dictionary));
        }
        let (coding, _) = other?;
        encoded(headers, coding.to_header_value());
        Some(Chosen::Coding(coding))
    }

    /// Whether the coding of the response is up to the request, whose
    /// fields `vary` decide it, and changes the response's fields that do not
    /// depend on which one it is.
    fn depends(
        &self,
        method: &Method,
        request: &HeaderMap,
        response: &mut ResponseHead,
        length: Option<u64>,
        vary: &[HeaderName],
    ) -> bool {
        if *method == Method::CONNECT {
            return false;
        }
        let is_not_modified = response.status == StatusCode::NOT_MODIFIED;
        if !is_not_modified && !self.applies(method, response, length) {
            return false;
        }
        for name in vary {
            add_vary(&mut response.headers, name);
        }
        if is_not_modified {
            confirm_weak(request, &mut response.headers);
        }
        !is_not_modified
    }

    /// Whether the coding of the response is up to the request.
    fn applies(&self, method: &Method, response: &ResponseHead, length: Option<u64>) -> bool {
        let headers = &response.headers;
        if response.status.is_informational()
            || matches!(response.status.as_u16(), 204..=206 | 226)
            || headers.contains(HeaderName::CONTENT_ENCODING)
            || headers.contains(HeaderName::CONTENT_RANGE)
            || CODED_DIGESTS.iter().any(|name| headers.contains(name))
            || has_no_transform(headers)
        {
            return false;
        }
        let length = if *method == Method::HEAD {
            content_length(headers).or(length.filter(|&length| length > 0))
        } else {
            length.or_else(|| content_length(headers))
        };
        if length.is_some_and(|length| length < self.min_length) {
            return false;
        }
        headers
            .get(HeaderName::CONTENT_TYPE)
            .and_then(|value| MediaType::parse(value.as_bytes()).ok())
            .is_some_and(|media_type| (self.compressible)(&media_type))
    }

    /// The coding that the `Accept-Encoding` in `headers` prefers; `None`
    /// for none. A request without a valid one gets none, though the
    /// absence of the field allows any (RFC 9110 §12.5.3): such clients
    /// rarely decode. So does one that refuses all that there is, `identity`
    /// too, which a server may disregard.
    pub fn choose(&self, headers: &HeaderMap) -> Option<ContentCoding> {
        self.choose_weighted(headers).map(|(coding, _)| coding)
    }

    fn choose_weighted(&self, headers: &HeaderMap) -> Option<(ContentCoding, Weight)> {
        let accept = AcceptEncoding::from_headers(headers)?.ok()?;
        let names: Vec<_> = self.codings.iter().map(|coding| coding.name()).collect();
        let best = accept.best(&names)?;
        let weight = accept.quality(names[best]);
        (weight >= named_identity(&accept)).then(|| (self.codings[best], weight))
    }
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`ResponsePolicy::apply_with_dictionary`] chose for a response.
#[cfg(feature = "dictionary")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chosen<D> {
    /// A coding without a dictionary.
    Coding(ContentCoding),
    /// A coding with the dictionary that the server found.
    Dictionary(crate::dictionary::DictionaryCoding, D),
}

/// The weight of `identity`, or 0 if the field does not name it: its weight
/// is 1 then, but that is not a wish for it.
fn named_identity(accept: &AcceptEncoding) -> Weight {
    let is_named = accept.preferences().iter().any(|p| p.value() == "identity");
    if is_named {
        accept.quality("identity")
    } else {
        Weight::ZERO
    }
}

/// Sets the fields of a response that gets the coding `name`.
fn encoded(headers: &mut HeaderMap, name: HeaderValue) {
    headers.insert(HeaderName::CONTENT_ENCODING, name);
    headers.remove(HeaderName::CONTENT_LENGTH);
    headers.remove(HeaderName::ACCEPT_RANGES);
    weaken(headers);
}

/// Whether content of this media type usually gets smaller: text, formats
/// made of text, and a few binary ones without compression of their own.
pub fn is_compressible(media_type: &MediaType) -> bool {
    let subtype = media_type.subtype();
    media_type.type_() == "text"
        || ["+json", "+xml", "+yaml", "+cbor", "+json-seq"]
            .iter()
            .any(|suffix| subtype.ends_with(suffix))
        || matches!(
            media_type.essence(),
            "application/json"
                | "application/json-seq"
                | "application/x-ndjson"
                | "application/jsonl"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/xml"
                | "application/xml-dtd"
                | "application/yaml"
                | "application/toml"
                | "application/sql"
                | "application/graphql"
                | "application/rtf"
                | "application/cbor"
                | "application/wasm"
                | "application/vnd.ms-fontobject"
                | "font/ttf"
                | "font/otf"
                | "image/bmp"
                | "image/vnd.microsoft.icon"
                | "image/x-icon"
        )
}

/// The value of an `Accept-Encoding` that lists `codings` with the same
/// weight: `identity` alone for none, which asks for no coding.
pub fn accept_encoding(codings: &[ContentCoding]) -> HeaderValue {
    let mut value = String::new();
    for coding in codings {
        if !value.is_empty() {
            value.push_str(", ");
        }
        value.push_str(coding.name());
    }
    if value.is_empty() {
        return HeaderValue::from_static("identity");
    }
    HeaderValue::from_bytes(value.as_bytes())
        .unwrap_or_else(|_| HeaderValue::from_static("identity"))
}

/// The head of a 415 (Unsupported Media Type) response to a request whose
/// content has a coding that the server does not decode. Its
/// `Accept-Encoding` lists `codings`, which the server does (RFC 9110
/// §12.5.3).
pub fn unsupported_coding(codings: &[ContentCoding]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    head.headers
        .insert(HeaderName::ACCEPT_ENCODING, accept_encoding(codings));
    head
}

/// Whether a response to a `method` request has content that can be
/// decoded: a coding, and all of the content rather than a part of the
/// encoded data (206) or its difference to other data (226, RFC 3229 §10.7).
pub fn is_decodable(method: &Method, response: &ResponseHead) -> bool {
    *method != Method::HEAD
        && !(*method == Method::CONNECT && response.status.is_success())
        && !response.status.is_informational()
        && !matches!(response.status.as_u16(), 204..=206 | 226 | 304)
        && !response.headers.contains(HeaderName::CONTENT_RANGE)
        && !content_codings(&response.headers).is_empty()
}

/// Changes the fields of a message whose content was decoded: without
/// `Content-Encoding`, and without `Content-Length`, `Content-Digest` and
/// `Repr-Digest`, which are those of the encoded content.
pub fn decoded(headers: &mut HeaderMap) {
    headers.remove(HeaderName::CONTENT_ENCODING);
    headers.remove(HeaderName::CONTENT_LENGTH);
    for name in &CODED_DIGESTS {
        headers.remove(name);
    }
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(HeaderName::CONTENT_LENGTH)?;
    value.to_str().ok()?.trim().parse().ok()
}

fn has_no_transform(headers: &HeaderMap) -> bool {
    headers
        .get_all(HeaderName::CACHE_CONTROL)
        .flat_map(|line| field::list(line.as_bytes()))
        .any(|directive| directive.eq_ignore_ascii_case(b"no-transform"))
}

fn entity_tag(headers: &HeaderMap) -> Option<EntityTag> {
    EntityTag::parse(headers.get(HeaderName::ETAG)?.as_bytes()).ok()
}

/// Makes the `ETag` in `headers` a weak one.
pub(crate) fn weaken(headers: &mut HeaderMap) {
    if let Some(tag) = entity_tag(headers)
        && !tag.is_weak()
        && let Ok(weak) = EntityTag::weak(tag.tag())
    {
        headers.insert(HeaderName::ETAG, weak.to_header_value());
    }
}

/// Weakens the `ETag` of a 304 if the request's `If-None-Match` has it, but
/// only as a weak one.
fn confirm_weak(request: &HeaderMap, response: &mut HeaderMap) {
    let Some(tag) = entity_tag(response) else {
        return;
    };
    let known: Vec<_> = request
        .get_all(HeaderName::IF_NONE_MATCH)
        .filter_map(|line| EntityTag::parse_list(line.as_bytes()).ok())
        .flatten()
        .collect();
    if known.iter().any(|k| k.weak_eq(&tag)) && !known.iter().any(|k| k.strong_eq(&tag)) {
        weaken(response);
    }
}

#[cfg(test)]
#[path = "negotiate_tests.rs"]
mod tests;
