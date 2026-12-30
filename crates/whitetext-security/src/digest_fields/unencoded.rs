//! The `Unencoded-Digest` and `Want-Unencoded-Digest` fields
//! (draft-ietf-httpbis-unencoded-digest-05).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::field;
use whitetext_core::header::{HeaderMap, HeaderName};

/// `unencoded-digest` (draft-ietf-httpbis-unencoded-digest-05 §3).
pub const UNENCODED_DIGEST: HeaderName = HeaderName::from_static("unencoded-digest");
/// `want-unencoded-digest` (draft-ietf-httpbis-unencoded-digest-05 §4).
pub const WANT_UNENCODED_DIGEST: HeaderName = HeaderName::from_static("want-unencoded-digest");

/// The content coding of RFC 8188, whose `Unencoded-Digest` would reveal
/// the digest of the plaintext (draft §7).
const AES128GCM: &str = "aes128gcm";

/// The content codings that `Content-Encoding` in `headers` lists, in the
/// order they were applied, lowercase (coding names are case-insensitive,
/// RFC 9110 §8.4.1), without `identity`, which is no coding.
pub fn content_codings(headers: &HeaderMap) -> Vec<String> {
    let mut codings = Vec::new();
    for line in headers.get_all(HeaderName::CONTENT_ENCODING) {
        for element in field::list(line.as_bytes()) {
            let Ok(name) = core::str::from_utf8(element) else {
                // Not a token: keep a coding that cannot be undone.
                codings.push(String::from("?"));
                continue;
            };
            let name = name.to_ascii_lowercase();
            if name != "identity" {
                codings.push(name);
            }
        }
    }
    codings
}

/// Whether the representation of a message with `headers` has no content
/// coding, so that its `Unencoded-Digest` and `Repr-Digest` have the same
/// value for the same algorithm (draft §3), and a recipient can verify
/// `Unencoded-Digest` without decoding anything (draft §5).
pub fn is_unencoded(headers: &HeaderMap) -> bool {
    content_codings(headers).is_empty()
}

/// Whether a sender should leave `Unencoded-Digest` out of a message with
/// `headers`: when its content coding encrypts the representation, such as
/// `aes128gcm` (RFC 8188), the digest of the plaintext would leak
/// information about it to anyone who sees the fields, so the field SHOULD
/// be omitted unless it is itself encrypted (draft §7).
pub fn unencoded_digest_is_sensitive(headers: &HeaderMap) -> bool {
    content_codings(headers).iter().any(|c| c == AES128GCM)
}
