//! Where a server redirects a cleartext request (RFC 6797 §7.2, §9).

use alloc::string::String;
use core::fmt::Write;

use crate::RequestHead;

/// The `https` URI of the resource that `head`, a request received in
/// cleartext, asks for: its effective request URI (§9) with the scheme
/// `https`, for the `Location` of a permanent redirect (§7.2).
///
/// `port` is the port on which the host serves `https`; the port of the
/// request is the cleartext one, and is dropped. An `OPTIONS *` request
/// has a target without a path. `None` for a request without an authority
/// (no `Host` field), whose effective request URI is undefined, and for
/// `CONNECT`.
///
/// The host is the one the client asked for. A server that caches such
/// redirects, or that wants to redirect to its own names only, checks it
/// first.
///
/// ```
/// use whitetext_core::hsts::https_location;
/// use whitetext_core::{Method, RequestHead, Uri};
///
/// let uri = Uri::from_bytes(b"http://www.example.org:8080/pub?q")?;
/// let head = RequestHead::from_uri(Method::GET, uri);
/// assert_eq!(https_location(&head, 443).unwrap(), "https://www.example.org/pub?q");
/// assert_eq!(https_location(&head, 8443).unwrap(), "https://www.example.org:8443/pub?q");
/// # Ok::<(), whitetext_core::uri::InvalidUri>(())
/// ```
pub fn https_location(head: &RequestHead, port: u16) -> Option<String> {
    let host = head.authority.as_ref()?.host();
    let path = head.path.as_ref()?;
    let mut location = String::from("https://");
    location.push_str(host);
    if port != 443 {
        write!(location, ":{port}").ok()?;
    }
    if !path.is_asterisk() {
        location.push_str(path.as_str());
    }
    Some(location)
}
