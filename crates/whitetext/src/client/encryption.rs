//! Encrypted content (RFC 8188) in the client: asks for it and decrypts it.

use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, Response, field};
use whitetext_security::ece::CONTENT_CODING;

use super::{Builder, Client};
use crate::body::Body;
use crate::encryption::Decryption;
use crate::error::Error;

impl Builder {
    /// Decrypts the content of responses with `decryption` (RFC 8188), and
    /// fails requests whose successful response is not encrypted, with
    /// [`ErrorKind::Encryption`](crate::ErrorKind).
    ///
    /// Requests get `aes128gcm` in `Accept-Encoding`. Responses are
    /// decrypted as the body is read, after redirects and the cache, which
    /// stores the encrypted content, and before the codings under the
    /// encryption are decoded (`decompress`). See
    /// [`Decryption::decrypt_response`] for what passes without encryption,
    /// error messages above all.
    ///
    /// This is for a client whose servers all encrypt what it asks for:
    /// others decrypt responses themselves. A request with a `Range` is left
    /// alone and so is its response, since parts of encrypted content are not
    /// supported, and so are `CONNECT` and WebSocket handshakes.
    ///
    /// Requests are encrypted before they are given to the client, with
    /// [`Encryption::encrypt_request`](crate::encryption::Encryption::encrypt_request).
    pub fn decrypt(mut self, decryption: Decryption) -> Self {
        self.config.decryption = Some(decryption);
        self
    }
}

impl Client {
    /// Asks for encrypted content in `head`, if the client decrypts it. The
    /// method is for [`decrypted`](Self::decrypted).
    pub(super) fn ask_encrypted(&self, head: &mut RequestHead) -> Option<Method> {
        (self.inner.config.decryption.is_some() && ask(head)).then(|| head.method.clone())
    }

    /// Decrypts the response to a request with `method`, if there is one
    /// that asked for it.
    pub(super) fn decrypted(
        &self,
        method: Option<Method>,
        response: Response<Body>,
    ) -> Result<Response<Body>, Error> {
        match (&self.inner.config.decryption, method) {
            (Some(decryption), Some(method)) => Ok(decryption.decrypt_response(&method, response)?),
            _ => Ok(response),
        }
    }
}

/// Adds the coding to `Accept-Encoding`, unless it is there. `false` for a
/// request whose response is not to be decrypted.
fn ask(head: &mut RequestHead) -> bool {
    if head.method == Method::CONNECT || head.headers.contains(HeaderName::RANGE) {
        return false;
    }
    let named = head
        .headers
        .get_all(HeaderName::ACCEPT_ENCODING)
        .flat_map(|line| field::list(line.as_bytes()))
        .any(|coding| {
            let name = coding.split(|&b| matches!(b, b';' | b' ' | b'\t')).next();
            name.is_some_and(|name| name.eq_ignore_ascii_case(CONTENT_CODING.as_bytes()))
        });
    if !named {
        head.headers.append(
            HeaderName::ACCEPT_ENCODING,
            HeaderValue::from_static(CONTENT_CODING),
        );
    }
    true
}
