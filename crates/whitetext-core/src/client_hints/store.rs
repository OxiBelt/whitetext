//! What a user agent remembers of `Accept-CH` (RFC 8942 §3.1), and the
//! hints that it sends because of it (§2.1).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::{AcceptCh, InvalidHint, is_token_start};
use crate::origin::{Origin, default_port};
use crate::uri::Host;
use crate::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Scheme};

/// How many origins a [`HintStore`] remembers by default.
pub const DEFAULT_MAX_ORIGINS: usize = 1000;

/// How many hints a [`HintStore`] remembers of one origin: the first ones
/// that the origin names.
pub const MAX_HINTS: usize = 64;

/// How long the name of a hint in a [`HintStore`] may be, in octets.
pub const MAX_HINT_NAME: usize = 64;

/// The Client Hints of a user agent: the value of each hint that it is
/// willing to send, and which origins opted in to which hints.
///
/// A hint goes to an origin only after a response of that origin named it
/// in `Accept-CH`, over `https` (§3.1). Both sides decide: an origin that
/// asks for a hint without a value here gets nothing.
///
/// ```
/// use whitetext_core::client_hints::HintStore;
/// use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, Uri};
///
/// let platform = HeaderName::from_static("sec-ch-ua-platform");
/// let mut store = HintStore::new();
/// store.set(platform.clone(), HeaderValue::from_static("\"Linux\""))?;
///
/// let uri = Uri::from_bytes(b"https://site.example/").unwrap();
/// let mut first = RequestHead::from_uri(Method::GET, uri.clone());
/// assert_eq!(store.add_hints(&mut first), 0);
///
/// let mut response = HeaderMap::new();
/// response.insert(HeaderName::ACCEPT_CH, HeaderValue::from_static("Sec-CH-UA-Platform"));
/// let origin = HintStore::origin_of(&first).unwrap();
/// store.store_response(&origin, &response);
///
/// let mut second = RequestHead::from_uri(Method::GET, uri);
/// assert_eq!(store.add_hints(&mut second), 1);
/// assert_eq!(second.headers.get(&platform).unwrap(), "\"Linux\"");
/// # Ok::<(), whitetext_core::client_hints::InvalidHint>(())
/// ```
///
/// The opt-ins last as long as the store, which is the user's session
/// (§3.1). A user agent MUST [`clear`](Self::clear) them when it clears
/// site data, its cache, its cookies or the like (§4.1).
///
/// It remembers up to [`DEFAULT_MAX_ORIGINS`] origins, or
/// [`with_max_origins`](Self::with_max_origins); beyond that a new one
/// replaces the one whose requests and opt-ins are the longest ago. Of an
/// origin it remembers the first [`MAX_HINTS`] hints whose names have at
/// most [`MAX_HINT_NAME`] octets. An origin that is forgotten gets no hints
/// until it opts in again.
#[derive(Clone)]
pub struct HintStore {
    values: BTreeMap<HeaderName, HeaderValue>,
    /// By the serialized origin.
    origins: BTreeMap<String, OptIn>,
    max_origins: usize,
    /// Counts the uses of the origins, to order them.
    uses: u64,
}

/// What an origin opted in to.
#[derive(Clone)]
struct OptIn {
    hints: Vec<HeaderName>,
    last_use: u64,
}

impl Default for HintStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HintStore {
    /// No hints and no opt-ins, with room for [`DEFAULT_MAX_ORIGINS`].
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            origins: BTreeMap::new(),
            max_origins: DEFAULT_MAX_ORIGINS,
            uses: 0,
        }
    }

    /// Remembers at most `max` origins; 0 remembers none, so that no hint
    /// is ever sent.
    pub fn with_max_origins(mut self, max: usize) -> Self {
        self.max_origins = max;
        while self.origins.len() > max {
            self.evict_one();
        }
        self
    }

    /// Sets the value of the hint `name`, which every origin that opted in
    /// to it gets from now on, those that did so before included.
    ///
    /// A hint MUST NOT tell what the application could not learn otherwise,
    /// and SHOULD NOT tell what is sensitive (§4.1). The name must be a
    /// Structured Field Token (§4.2) of at most [`MAX_HINT_NAME`] octets.
    pub fn set(&mut self, name: HeaderName, value: HeaderValue) -> Result<(), InvalidHint> {
        if !is_token_start(name.as_str()) || name.as_str().len() > MAX_HINT_NAME {
            return Err(InvalidHint);
        }
        self.values.insert(name, value);
        Ok(())
    }

    /// Stops sending the hint `name`, and returns its value. Opt-ins to it
    /// stay, for when it is set again.
    pub fn unset(&mut self, name: &HeaderName) -> Option<HeaderValue> {
        self.values.remove(name)
    }

    /// The origin whose opt-in covers the request `head`, and which the
    /// response to it can change: that of its target. `None` if the scheme
    /// is not `https`, whose opt-ins MUST be ignored (§3.1), and for a
    /// `CONNECT` request, which has no resource whose content hints could
    /// adapt.
    pub fn origin_of(head: &RequestHead) -> Option<Origin> {
        if head.scheme != Some(Scheme::HTTPS) || head.method == Method::CONNECT {
            return None;
        }
        let authority = head.authority.as_ref()?;
        let host = Host::parse(authority.host().as_bytes()).ok()?;
        let port = authority.port().or(default_port("https"))?;
        Origin::new(Scheme::HTTPS, host, port).ok()
    }

    /// Processes the `Accept-CH` field of a response from `origin` (§3.1),
    /// and returns the opt-in, if there is a valid one. It replaces an
    /// earlier one of that origin as a whole; one without hints takes it
    /// back.
    ///
    /// Call it for responses that came over a secure transport from the
    /// origin itself, not from a cache. Nothing changes without the field,
    /// if it is invalid (RFC 9651 §2.2), and if the scheme of `origin` is
    /// not `https`.
    pub fn store_response(&mut self, origin: &Origin, headers: &HeaderMap) -> Option<AcceptCh> {
        if origin.scheme() != Some(&Scheme::HTTPS) || !headers.contains(HeaderName::ACCEPT_CH) {
            return None;
        }
        let lines = headers.get_all(HeaderName::ACCEPT_CH);
        let accept = AcceptCh::parse_lines(lines.map(HeaderValue::as_bytes)).ok()?;
        let hints: Vec<_> = accept
            .hints()
            .iter()
            .filter(|name| name.as_str().len() <= MAX_HINT_NAME)
            .take(MAX_HINTS)
            .cloned()
            .collect();
        let origin = origin.to_string();
        if hints.is_empty() || self.max_origins == 0 {
            self.origins.remove(&origin);
            return Some(accept);
        }
        if !self.origins.contains_key(&origin) {
            while self.origins.len() >= self.max_origins {
                self.evict_one();
            }
        }
        let last_use = self.next_use();
        self.origins.insert(origin, OptIn { hints, last_use });
        Some(accept)
    }

    /// Adds the hints that the origin of `head` opted in to (§2.1), those
    /// that have a value here, and returns how many. A field that `head`
    /// already has stays as it is.
    ///
    /// Do this for every request, for each one that follows a redirect
    /// anew, and before a cache selects a response, which may vary on the
    /// hints (§3.2).
    pub fn add_hints(&mut self, head: &mut RequestHead) -> usize {
        if self.origins.is_empty() {
            return 0;
        }
        let Some(origin) = Self::origin_of(head) else {
            return 0;
        };
        let last_use = self.next_use();
        let Some(opt_in) = self.origins.get_mut(&origin.to_string()) else {
            return 0;
        };
        opt_in.last_use = last_use;
        let mut added = 0;
        for name in &opt_in.hints {
            if let Some(value) = self.values.get(name)
                && !head.headers.contains(name)
            {
                head.headers.append(name.clone(), value.clone());
                added += 1;
            }
        }
        added
    }

    /// The hints that `origin` opted in to, whether they have a value here
    /// or not, in the order in which it named them.
    pub fn accepted(&self, origin: &Origin) -> &[HeaderName] {
        let opt_in = self.origins.get(&origin.to_string());
        opt_in.map_or(&[], |opt_in| &opt_in.hints)
    }

    /// Forgets the opt-in of `origin`, and returns whether there was one.
    pub fn remove(&mut self, origin: &Origin) -> bool {
        self.origins.remove(&origin.to_string()).is_some()
    }

    /// Forgets every opt-in; the values of the hints stay. A user agent
    /// MUST do this when it clears site data, its cache, its cookies or the
    /// like (§4.1).
    pub fn clear(&mut self) {
        self.origins.clear();
    }

    /// The origins that opted in, serialized (RFC 6454 §6.2) and in the
    /// order of that text, each with its hints.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[HeaderName])> {
        let origins = self.origins.iter();
        origins.map(|(origin, opt_in)| (origin.as_str(), opt_in.hints.as_slice()))
    }

    /// How many origins opted in.
    pub fn len(&self) -> usize {
        self.origins.len()
    }

    /// Whether no origin opted in.
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    fn next_use(&mut self) -> u64 {
        self.uses += 1;
        self.uses
    }

    /// Forgets the origin whose last use is the longest ago.
    fn evict_one(&mut self) {
        let oldest = self.origins.iter().min_by_key(|(_, o)| o.last_use);
        if let Some(origin) = oldest.map(|(origin, _)| origin.clone()) {
            self.origins.remove(&origin);
        }
    }
}

impl fmt::Debug for HintStore {
    /// The names of the hints and how many origins opted in: neither what
    /// the hints tell about the user nor where the user has been.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HintStore")
            .field("hints", &self.values.keys())
            .field("origins", &self.origins.len())
            .field("max_origins", &self.max_origins)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::Uri;

    const DPR: HeaderName = HeaderName::from_static("dpr");
    const MODEL: HeaderName = HeaderName::from_static("sec-ch-ua-model");
    const PLATFORM: HeaderName = HeaderName::from_static("sec-ch-ua-platform");

    fn request(uri: &str) -> RequestHead {
        RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
    }

    fn accept(lines: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for line in lines {
            let value = HeaderValue::from_bytes(line.as_bytes()).unwrap();
            headers.append(HeaderName::ACCEPT_CH, value);
        }
        headers
    }

    fn store() -> HintStore {
        let mut store = HintStore::new();
        store.set(MODEL, HeaderValue::from_static("\"m\"")).unwrap();
        store
            .set(PLATFORM, HeaderValue::from_static("\"p\""))
            .unwrap();
        store
    }

    /// Opts the origin of `uri` in with `lines`.
    fn opt_in(store: &mut HintStore, uri: &str, lines: &[&str]) -> Option<AcceptCh> {
        let origin = Origin::of(&crate::uri::Reference::parse(uri.as_bytes()).unwrap());
        store.store_response(&origin, &accept(lines))
    }

    /// The hints that a request for `uri` gets.
    fn sent(store: &mut HintStore, uri: &str) -> Vec<HeaderName> {
        let mut head = request(uri);
        let added = store.add_hints(&mut head);
        let names: Vec<_> = head.headers.iter().map(|(name, _)| name.clone()).collect();
        assert_eq!(names.len(), added);
        names
    }

    #[test]
    fn an_opt_in_covers_its_origin_only() {
        let mut store = store();
        assert!(sent(&mut store, "https://site.example/").is_empty());
        let named = ["Sec-CH-UA-Platform, Sec-CH-Unknown", "Sec-CH-UA-Model"];
        opt_in(&mut store, "https://site.example/", &named).unwrap();
        for same in [
            "https://site.example/foobar.html",
            "https://SITE.example:443/image.jpg?q",
            "https://s%69te.example/",
        ] {
            assert_eq!(sent(&mut store, same), [PLATFORM, MODEL], "{same}");
        }
        for other in [
            "https://foobar.site.example/",
            "https://thirdparty.example/resource.js",
            "https://site.example:8443/",
            "http://site.example/",
            "http://site.example:443/",
        ] {
            assert!(sent(&mut store, other).is_empty(), "{other}");
        }
        let origin = HintStore::origin_of(&request("https://site.example/")).unwrap();
        assert_eq!(store.accepted(&origin).len(), 3);
    }

    #[test]
    fn only_https_opts_in() {
        let mut store = store();
        for uri in ["http://a.example/", "wss://a.example/", "urn:a"] {
            assert_eq!(opt_in(&mut store, uri, &["Sec-CH-UA-Model"]), None, "{uri}");
        }
        assert!(store.is_empty());
        assert!(HintStore::origin_of(&request("http://localhost/")).is_none());
        let mut tunnel = request("https://a.example/");
        tunnel.method = Method::CONNECT;
        assert!(HintStore::origin_of(&tunnel).is_none());
    }

    #[test]
    fn a_later_opt_in_replaces_the_earlier_one() {
        let mut store = store();
        let uri = "https://a.example/";
        opt_in(&mut store, uri, &["Sec-CH-UA-Model"]).unwrap();
        opt_in(&mut store, uri, &["Sec-CH-UA-Platform"]).unwrap();
        assert_eq!(sent(&mut store, uri), [PLATFORM]);
        // Neither a response without the field nor an invalid one counts.
        assert_eq!(opt_in(&mut store, uri, &[]), None);
        assert_eq!(opt_in(&mut store, uri, &["\"Sec-CH-UA-Model\""]), None);
        assert_eq!(sent(&mut store, uri), [PLATFORM]);
        // An empty list does.
        assert!(opt_in(&mut store, uri, &[""]).unwrap().is_empty());
        assert!(store.is_empty());
        assert!(sent(&mut store, uri).is_empty());
    }

    #[test]
    fn values_change_and_fields_of_the_request_stay() {
        let mut store = store();
        let uri = "https://a.example/";
        opt_in(&mut store, uri, &["DPR, Sec-CH-UA-Model"]).unwrap();
        assert_eq!(sent(&mut store, uri), [MODEL]);
        store.set(DPR, HeaderValue::from_static("2")).unwrap();
        assert_eq!(store.unset(&MODEL).unwrap(), "\"m\"");
        assert_eq!(sent(&mut store, uri), [DPR]);
        let mut head = request(uri);
        head.headers.insert(DPR, HeaderValue::from_static("1"));
        assert_eq!(store.add_hints(&mut head), 0);
        assert_eq!(head.headers.get(&DPR).unwrap(), "1");
    }

    #[test]
    fn forgets_opt_ins() {
        let mut store = store();
        opt_in(&mut store, "https://a.example/", &["Sec-CH-UA-Model"]).unwrap();
        opt_in(&mut store, "https://b.example/", &["Sec-CH-UA-Model"]).unwrap();
        let origins: Vec<_> = store.iter().map(|(origin, _)| origin).collect();
        assert_eq!(origins, ["https://a.example", "https://b.example"]);
        let a = HintStore::origin_of(&request("https://a.example/")).unwrap();
        assert!(store.remove(&a));
        assert!(!store.remove(&a));
        assert_eq!(store.len(), 1);
        store.clear();
        assert!(sent(&mut store, "https://b.example/").is_empty());
        // The values are still there.
        opt_in(&mut store, "https://b.example/", &["Sec-CH-UA-Model"]).unwrap();
        assert_eq!(sent(&mut store, "https://b.example/"), [MODEL]);
    }

    #[test]
    fn the_origin_unused_the_longest_gives_way() {
        let mut store = store().with_max_origins(2);
        let [a, b, c] = ["a", "b", "c"].map(|host| format!("https://{host}.example/"));
        opt_in(&mut store, &a, &["Sec-CH-UA-Model"]).unwrap();
        opt_in(&mut store, &b, &["Sec-CH-UA-Model"]).unwrap();
        assert_eq!(sent(&mut store, &a), [MODEL]);
        opt_in(&mut store, &c, &["Sec-CH-UA-Model"]).unwrap();
        assert_eq!(store.len(), 2);
        assert!(sent(&mut store, &b).is_empty());
        assert_eq!(sent(&mut store, &a), [MODEL]);
        // An origin that opts in again takes nobody's place.
        for uri in [&c, &a] {
            opt_in(&mut store, uri, &["Sec-CH-UA-Model"]).unwrap();
            assert_eq!(store.len(), 2);
        }
        let mut store = store.with_max_origins(1);
        assert!(sent(&mut store, &c).is_empty());
        assert_eq!(sent(&mut store, &a), [MODEL]);
        let mut none = store.with_max_origins(0);
        opt_in(&mut none, &a, &["Sec-CH-UA-Model"]).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn an_origin_cannot_fill_the_store() {
        let mut store = store();
        let uri = "https://a.example/";
        let long = "x".repeat(MAX_HINT_NAME + 1);
        let many: Vec<_> = (0..200).map(|i| format!("h{i}")).collect();
        let field = format!("{long}, {}, Sec-CH-UA-Model", many.join(", "));
        opt_in(&mut store, uri, &[&field]).unwrap();
        let origin = HintStore::origin_of(&request(uri)).unwrap();
        assert_eq!(store.accepted(&origin).len(), MAX_HINTS);
        assert_eq!(store.accepted(&origin)[0].as_str(), "h0");
        // An opt-in to nothing that can be kept replaces the earlier one.
        opt_in(&mut store, uri, &[&long]).unwrap();
        assert!(store.is_empty());
    }

    #[test]
    fn refuses_names_that_no_origin_can_ask_for() {
        let mut store = HintStore::new();
        let value = HeaderValue::from_static("1");
        for name in ["1x", &"x".repeat(MAX_HINT_NAME + 1)] {
            let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
            assert_eq!(store.set(name, value.clone()), Err(InvalidHint));
        }
    }

    #[test]
    fn debug_output_names_no_site_and_no_value() {
        let mut store = store();
        opt_in(&mut store, "https://a.example/", &["Sec-CH-UA-Model"]).unwrap();
        let text = format!("{store:?}");
        assert!(text.contains("sec-ch-ua-model"), "{text}");
        assert!(
            !text.contains("a.example") && !text.contains("\\\"m"),
            "{text}"
        );
    }
}
