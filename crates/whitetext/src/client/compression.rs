//! Content codings in the client: asks for them and decodes responses.

use whitetext_compression::DecodeOptions;
use whitetext_core::{Request, Response};

use super::{Builder, Client, OnInformational};
use crate::body::Body;
use crate::compression::{ask, decode_response};
use crate::error::Error;

impl Builder {
    /// Asks servers for encoded content and decodes it (feature
    /// `compression`, with the codings of the features `gzip`, `deflate`,
    /// `brotli` and `zstd`). Off by default.
    ///
    /// Requests get an `Accept-Encoding` with every coding of the build,
    /// except those that have one already, those with a `Range`, since the
    /// parts of encoded content cannot be decoded, and `CONNECT`. Their
    /// responses are decoded as the body is read, after the cache, which
    /// stores what the server sent. A decoded response has no
    /// `Content-Encoding`, `Content-Length`, `Content-Digest` and
    /// `Repr-Digest` ([`decode_response`]); one with a coding that the
    /// build does not have is returned as it is.
    ///
    /// A small response can decode to a very large one: bound it with
    /// [`DecodeOptions::max_output`] or where the body is read
    /// ([`Body::collect_limited`]). Content that is not valid ends the body
    /// with [`ErrorKind::ContentCoding`].
    ///
    /// [`ErrorKind::ContentCoding`]: crate::ErrorKind::ContentCoding
    /// [`decode_response`]: crate::compression::decode_response
    pub fn decompress(mut self, options: DecodeOptions) -> Self {
        self.config.decompress = Some(options);
        self
    }
}

impl Client {
    /// Sends `request`, asking for encoded content and decoding it if the
    /// client does.
    pub(super) async fn decompressed(
        &self,
        mut request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<Response<Body>, Error> {
        let options = self.inner.config.decompress.as_ref();
        let decode = options
            .filter(|_| ask(&mut request.head))
            .map(|options| (options, request.head.method.clone()));
        #[cfg(feature = "ece")]
        let encrypted = self.ask_encrypted(&mut request.head);
        let response = self.redirected(request, on_informational).await?;
        #[cfg(feature = "ece")]
        let response = self.decrypted(encrypted, response)?;
        Ok(match decode {
            Some((options, method)) => decode_response(&method, response, options),
            None => response,
        })
    }
}
