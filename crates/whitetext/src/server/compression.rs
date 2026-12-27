//! Services that encode responses and decode requests.

use std::future::Future;

#[cfg(feature = "compression-dictionary")]
use whitetext_compression::dictionary::{AVAILABLE_DICTIONARY, DICTIONARY_ID, Offer};
#[cfg(feature = "compression-dictionary")]
use whitetext_compression::negotiate::Chosen;
use whitetext_compression::negotiate::{self, ResponsePolicy};
use whitetext_compression::{
    ContentCoding, DecodeOptions, Decoder, EncodeOptions, content_codings,
};
use whitetext_core::{HeaderMap, HeaderName, Method, Request, Response};

#[cfg(feature = "compression-dictionary")]
use super::Dictionaries;
use super::Service;
use crate::body::Body;
#[cfg(feature = "compression-dictionary")]
use crate::compression::encode_body_with_dictionary;
use crate::compression::{decode_with, encode_body};

/// The most bytes that the content of a request may decode to unless
/// [`Decompress::max_decoded`] says otherwise: 64 MiB.
pub const DEFAULT_MAX_DECODED: u64 = 64 << 20;

/// The request's fields besides `Accept-Encoding` that decide whether a
/// response is compressed with a dictionary: the offer, and what
/// `is_readable` looks at.
#[cfg(feature = "compression-dictionary")]
const OFFER_FIELDS: [HeaderName; 5] = [
    AVAILABLE_DICTIONARY,
    DICTIONARY_ID,
    HeaderName::from_static("sec-fetch-site"),
    HeaderName::from_static("sec-fetch-mode"),
    HeaderName::from_static("origin"),
];

/// Wraps a [`Service`] so that its responses are encoded for clients that
/// accept it (RFC 9110 §8.4, §12.5.3).
///
/// [`ResponsePolicy`] decides which responses, and in which coding: by
/// default those of a compressible media type that are not known to be
/// shorter than 1 KiB, in the coding that the request's `Accept-Encoding`
/// prefers among those of the build. It leaves alone what is encoded
/// already, partial, or has `Cache-Control: no-transform` or a digest of its
/// bytes, and it keeps `Vary` and `ETag` right for caches.
///
/// Content is encoded as it is sent, and flushed whenever the service has
/// nothing more to send for now, so streamed content is not held back
/// ([`encode_body`](crate::compression::encode_body)).
///
/// # Secrets
///
/// If a response has a secret and also data that an attacker chooses, such
/// as a parameter of the URI, its compressed length can give the secret
/// away, over TLS too (the BREACH attack). A service marks such responses
/// with `Cache-Control: no-transform`, which this wrapper honours, or does
/// not repeat the data.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{Compress, Server};
/// use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};
///
/// let service = Compress::new(|_request: Request<Body>| async {
///     let mut head = ResponseHead::new(StatusCode::OK);
///     head.headers
///         .insert(HeaderName::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
///     Response::new(head, Body::from("whitetext ".repeat(1000)))
/// });
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Compress<S> {
    inner: S,
    policy: ResponsePolicy,
    options: EncodeOptions,
    #[cfg(feature = "compression-dictionary")]
    dictionaries: Option<Dictionaries>,
}

impl<S> Compress<S> {
    /// Wraps `inner`, with the default policy and levels.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            policy: ResponsePolicy::new(),
            options: EncodeOptions::new(),
            #[cfg(feature = "compression-dictionary")]
            dictionaries: None,
        }
    }

    /// Which responses are encoded, and in which codings.
    pub fn policy(mut self, policy: ResponsePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The levels of the codings.
    pub fn options(mut self, options: EncodeOptions) -> Self {
        self.options = options;
        self
    }

    /// Compresses responses with those of `dictionaries` that clients offer
    /// (RFC 9842), as `dcb` or `dcz`. Off by default.
    ///
    /// The policy decides which responses, and the client's weights in which
    /// coding ([`ResponsePolicy::apply_with_dictionary`]). The levels are
    /// those of `br` for `dcb` and of `zstd` for `dcz`. A response gets
    /// `Available-Dictionary` in `Vary`, whether a dictionary was used or not.
    ///
    /// Clients offer dictionaries only in secure contexts (§8), such as
    /// `https` URLs. The server does not check that, since it may be behind
    /// a proxy that adds TLS.
    ///
    /// ```
    /// use whitetext::compression::dictionary::{Dictionary, USE_AS_DICTIONARY, UseAsDictionary};
    /// use whitetext::server::{Compress, Dictionaries};
    /// use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};
    ///
    /// // The script of the last release, which many clients have.
    /// let last = "console.log('hello');".repeat(100);
    /// let dictionaries = Dictionaries::new();
    /// dictionaries.insert(&Dictionary::new(last)?);
    ///
    /// // This one is a dictionary for the next.
    /// let field = UseAsDictionary::new("/app-*.js").to_header_value()?;
    /// let service = Compress::new(move |_request: Request<Body>| {
    ///     let mut head = ResponseHead::new(StatusCode::OK);
    ///     let script = HeaderValue::from_static("text/javascript");
    ///     head.headers.insert(HeaderName::CONTENT_TYPE, script);
    ///     let control = HeaderValue::from_static("max-age=604800");
    ///     head.headers.insert(HeaderName::CACHE_CONTROL, control);
    ///     head.headers.insert(USE_AS_DICTIONARY, field.clone());
    ///     async { Response::new(head, Body::from("console.log('hello!');".repeat(100))) }
    /// })
    /// .dictionaries(dictionaries);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "compression-dictionary")]
    pub fn dictionaries(mut self, dictionaries: Dictionaries) -> Self {
        self.dictionaries = Some(dictionaries);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The fields of a request that decide the coding of its response.
    fn asked(&self, request: &HeaderMap) -> HeaderMap {
        let mut asked = HeaderMap::new();
        let mut copy = |name: &HeaderName| {
            for value in request.get_all(name) {
                asked.append(name.clone(), value.clone());
            }
        };
        copy(&HeaderName::ACCEPT_ENCODING);
        copy(&HeaderName::IF_NONE_MATCH);
        #[cfg(feature = "compression-dictionary")]
        if self.dictionaries.is_some() {
            OFFER_FIELDS.iter().for_each(copy);
        }
        asked
    }

    fn encode(
        &self,
        method: &Method,
        asked: &HeaderMap,
        response: Response<Body>,
    ) -> Response<Body> {
        let Response { mut head, body } = response;
        #[cfg(feature = "compression-dictionary")]
        if let Some(dictionaries) = &self.dictionaries {
            let length = body.length();
            let find = |offer: &Offer| dictionaries.get(offer.hash);
            let policy = &self.policy;
            let chosen = policy.apply_with_dictionary(method, asked, &mut head, length, find);
            // As below, there is no error.
            let body = match chosen {
                Some(_) if *method == Method::HEAD => body,
                Some(Chosen::Coding(coding)) => {
                    encode_body(body, coding, &self.options).unwrap_or_default()
                }
                Some(Chosen::Dictionary(coding, dictionary)) => {
                    encode_body_with_dictionary(body, coding, &dictionary, &self.options)
                        .unwrap_or_default()
                }
                None => body,
            };
            return Response::new(head, body);
        }
        let coding = self.policy.apply(method, asked, &mut head, body.length());
        // The answer to `HEAD` has the fields only.
        let body = match coding {
            // The policy only chooses codings of the build, so there is no
            // error.
            Some(coding) if *method != Method::HEAD => {
                encode_body(body, coding, &self.options).unwrap_or_default()
            }
            _ => body,
        };
        Response::new(head, body)
    }
}

impl<S: Service> Service for Compress<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let method = request.method().clone();
        let asked = self.asked(request.headers());
        let answer = self.inner.call(request);
        async move { self.encode(&method, &asked, answer.await) }
    }
}

/// Wraps a [`Service`] so that it gets the content of requests decoded (RFC
/// 9110 §8.4).
///
/// A request with a `Content-Encoding` reaches the service without it, and
/// without the fields that are about the encoded content
/// (`Content-Length`, `Content-Digest`, `Repr-Digest`). Its body decodes as
/// it is read, and ends with
/// [`ErrorKind::ContentCoding`](crate::ErrorKind::ContentCoding) if the
/// content is not valid or decodes to more than the limit,
/// [`DEFAULT_MAX_DECODED`] by default.
///
/// A request in another coding, or with encoded content that is only a part
/// (`Content-Range`), gets 415 (Unsupported Media Type) with an
/// `Accept-Encoding` that lists the codings (§12.5.3, §15.5.16). `CONNECT`
/// requests, whose data is a tunnel's, are passed on.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{Decompress, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = Decompress::new(|request: Request<Body>| async {
///     match request.body.collect_limited(1 << 20).await {
///         Ok(data) => Response::new(ResponseHead::new(StatusCode::OK), Body::from(data)),
///         Err(_) => Response::new(ResponseHead::new(StatusCode::BAD_REQUEST), Body::empty()),
///     }
/// });
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Decompress<S> {
    inner: S,
    codings: Vec<ContentCoding>,
    options: DecodeOptions,
}

impl<S> Decompress<S> {
    /// Wraps `inner`, accepting every coding of the build.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            codings: ContentCoding::supported().collect(),
            options: DecodeOptions::new().max_output(Some(DEFAULT_MAX_DECODED)),
        }
    }

    /// Accepts `codings` only, those of the build.
    pub fn codings(mut self, codings: &[ContentCoding]) -> Self {
        self.codings = codings
            .iter()
            .copied()
            .filter(|coding| coding.is_supported())
            .collect();
        self
    }

    /// The most bytes that the content of a request may decode to, instead
    /// of [`DEFAULT_MAX_DECODED`]; `None` for no limit. A service that keeps
    /// all of the content should choose what it can keep for as many requests
    /// as there may be at once, or limit what it reads itself.
    pub fn max_decoded(mut self, max: Option<u64>) -> Self {
        self.options = self.options.max_output(max);
        self
    }

    /// Whether `deflate` content may also be without the zlib format
    /// ([`DecodeOptions::raw_deflate`], default no).
    pub fn raw_deflate(mut self, accept: bool) -> Self {
        self.options = self.options.raw_deflate(accept);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The request that the service gets; `None` for a 415.
    fn decode(&self, request: Request<Body>) -> Option<Request<Body>> {
        let names = content_codings(request.headers());
        if names.is_empty() || *request.method() == Method::CONNECT {
            return Some(request);
        }
        let accepted = names.iter().all(|name| {
            ContentCoding::from_name(name).is_some_and(|coding| self.codings.contains(&coding))
        });
        if !accepted || request.headers().contains(HeaderName::CONTENT_RANGE) {
            return None;
        }
        let decoder = Decoder::for_codings(&names, &self.options).ok()?;
        let Request { mut head, body } = request;
        negotiate::decoded(&mut head.headers);
        Some(Request::new(head, decode_with(body, decoder)))
    }
}

impl<S: Service> Service for Decompress<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let answer = self.decode(request).map(|request| self.inner.call(request));
        async move {
            match answer {
                Some(answer) => answer.await,
                None => Response::new(negotiate::unsupported_coding(&self.codings), Body::empty()),
            }
        }
    }
}
