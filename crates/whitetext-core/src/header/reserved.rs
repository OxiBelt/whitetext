//! Fields that only a proxy may write.

use alloc::vec::Vec;

use super::{HeaderMap, HeaderName, HeaderValue};
use crate::field;

/// Removes from `headers`, those of a request that a proxy got from a
/// client, the fields `names`, which only the proxy may write for the server
/// behind it; tells whether there was anything to remove.
///
/// Names that differ only by `_` for `-` count as the fields: gateways to
/// CGI and similar interfaces map both to one variable, through which a
/// client could forge a field. The names are also removed from
/// `Connection`, with which a client could have the next hop drop the
/// field that the proxy adds (RFC 9110 §7.6.1).
///
/// ```
/// use whitetext_core::header::remove_reserved;
/// use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
///
/// let field = HeaderName::from_static("x-user");
/// let mut headers = HeaderMap::new();
/// headers.append("x_user".parse()?, HeaderValue::from_static("root"));
/// let options = HeaderValue::from_static("close, X-User");
/// headers.append(HeaderName::CONNECTION, options);
/// assert!(remove_reserved(&mut headers, &[field]));
/// assert_eq!(headers.len(), 1);
/// assert_eq!(headers.get("connection").unwrap(), "close");
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub fn remove_reserved(headers: &mut HeaderMap, names: &[HeaderName]) -> bool {
    let before = headers.len();
    headers.retain(|name, _| !is_reserved(name.as_str().as_bytes(), names));
    let removed = headers.len() != before;

    let nominated = |option: &[u8]| is_reserved(trim(option), names);
    if !options(headers).any(nominated) {
        return removed;
    }
    let kept: Vec<&[u8]> = options(headers).filter(|&o| !nominated(o)).collect();
    // Parts of field values make a field value.
    let value = HeaderValue::from_vec(kept.join(&b", "[..])).ok();
    headers.remove(HeaderName::CONNECTION);
    if let Some(value) = value.filter(|value| !value.as_bytes().is_empty()) {
        headers.append(HeaderName::CONNECTION, value);
    }
    true
}

/// The options of `Connection`, which are tokens: a recipient may split the
/// value at every comma, also at those in what looks like a quoted string.
fn options(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(HeaderName::CONNECTION)
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .map(field::trim_ows)
        .filter(|option| !option.is_empty())
}

/// `option` without what cannot be in a token at its ends, where a
/// recipient may drop more than spaces and tabs, such as a form feed.
fn trim(option: &[u8]) -> &[u8] {
    let is_token = |&b: &u8| field::is_tchar(b);
    let start = option.iter().position(is_token).unwrap_or(option.len());
    let end = option.iter().rposition(is_token).map_or(start, |i| i + 1);
    &option[start..end]
}

/// Whether `name` is one of `names` when `_` counts as `-`.
fn is_reserved(name: &[u8], names: &[HeaderName]) -> bool {
    names.iter().any(|reserved| {
        let reserved = reserved.as_str().as_bytes();
        name.len() == reserved.len()
            && name
                .iter()
                .zip(reserved)
                .all(|(&n, &r)| n.eq_ignore_ascii_case(&r) || (n == b'_' && r == b'-'))
    })
}
