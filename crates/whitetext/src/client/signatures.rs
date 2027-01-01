//! Message signatures (RFC 9421) on what the client sends and receives.

use whitetext_core::{Method, RequestHead, Response};
use whitetext_security::signatures::ACCEPT_SIGNATURE;

use super::{Attempt, Builder, Client, ProtectionSpace};
use crate::body::Body;
use crate::error::Error;
use crate::message_signatures::{MessageSigner, MessageVerifier};

/// The signers and verifiers of a client, each for one origin.
#[derive(Clone, Debug, Default)]
pub(super) struct Signatures {
    signers: Vec<(ProtectionSpace, MessageSigner)>,
    verifiers: Vec<(ProtectionSpace, MessageVerifier)>,
}

impl Builder {
    /// Signs the requests to the origin of `space` with `signer` (RFC 9421).
    /// Of several signers for an origin, the first one is used. The realm of
    /// `space` means nothing here.
    ///
    /// A request is signed when it goes out, after everything that the
    /// client adds to it: each hop of a redirect that stays with the
    /// origin, each attempt after a challenge and each revalidation of a
    /// stored response gets a signature of its own, and a request that a
    /// redirect takes to another origin gets none. Where the client sends a
    /// request again by itself, it is the same message with the same nonce:
    /// on a new connection after a pooled one turned out to be closed, after
    /// an HTTP/2 server refused the stream unprocessed, and after early data
    /// was declined or answered with 425 (Too Early). A server that accepts
    /// a nonce once refuses it if it did process the first one. Credentials
    /// of the `Concealed` scheme, which belong to a connection, are added
    /// later and cannot be covered.
    ///
    /// A request that cannot be signed is not sent and fails with
    /// [`ErrorKind::Signature`](crate::ErrorKind): above all one with a
    /// streamed body and without `Content-Digest`, unless
    /// [`MessageSigner::cover_content`] is off. `CONNECT` requests, extended
    /// ones too, and WebSocket handshakes are not signed.
    ///
    /// A signature authenticates its request, as credentials do: a shared
    /// `MemoryCache` neither stores nor answers signed requests.
    ///
    /// ```no_run
    /// # #[cfg(feature = "rustcrypto")]
    /// # fn run(
    /// #     key: Box<dyn whitetext::security::crypto::SigningKey>,
    /// #     server: Box<dyn whitetext::security::crypto::VerifyingKey>,
    /// # ) -> Result<(), whitetext::Error> {
    /// use whitetext::client::{Client, ProtectionSpace};
    /// use whitetext::message_signatures::{MessageSigner, MessageVerifier, VerifyKeys};
    /// use whitetext::security::crypto::rustcrypto::provider;
    ///
    /// let api = ProtectionSpace::new("https://api.example.com")?;
    /// let signer = MessageSigner::new(provider(), key).keyid("client-7").nonce(true);
    /// let keys = VerifyKeys::new().with_key("api", server);
    /// let client = Client::builder()
    ///     .sign_requests(api.clone(), signer)
    ///     .verify_responses(api, MessageVerifier::new(provider(), keys))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn sign_requests(mut self, space: ProtectionSpace, signer: MessageSigner) -> Self {
        self.config.signatures.signers.push((space, signer));
        self
    }

    /// Requires the responses of the origin of `space` to have a signature
    /// that `verifier` accepts (RFC 9421), and asks for one with
    /// `Accept-Signature`, unless the request has the field. Of several
    /// verifiers for an origin, the first one is used.
    ///
    /// A response without such a signature is dropped, whatever its status
    /// is, and the request fails with
    /// [`ErrorKind::Signature`](crate::ErrorKind): redirects and challenges
    /// are not followed, and nothing is stored from it. The content is
    /// checked as it is read, and ends with
    /// [`ErrorKind::Integrity`](crate::ErrorKind) if it is not what was
    /// signed. A response from the client's cache was checked when it was
    /// stored: do not share a `MemoryCache` with a client that has no such
    /// verifier. Interim responses are not checked, nor those to `CONNECT`
    /// and WebSocket handshakes.
    ///
    /// Within [`MessageVerifier::max_age`], a recorded response passes for
    /// the answer to a later request with the same method and URI, unless
    /// [`MessageVerifier::ask_nonce`] is on.
    pub fn verify_responses(mut self, space: ProtectionSpace, verifier: MessageVerifier) -> Self {
        self.config.signatures.verifiers.push((space, verifier));
        self
    }
}

/// What the check of a response needs.
pub(super) struct Expected<'a> {
    verifier: &'a MessageVerifier,
    /// The request as it was sent.
    request: RequestHead,
}

impl Expected<'_> {
    /// Checks the `response` to the request.
    pub(super) fn check(&self, response: Response<Body>) -> Result<Response<Body>, Error> {
        let (response, _) = self.verifier.verify_response(&self.request, response)?;
        Ok(response)
    }
}

impl Client {
    /// Signs the request with `head` and `body`, which is ready to go out,
    /// and asks for a signature of the response, each if it is to be. The
    /// signature of an agent comes last: its label may be one that the server
    /// chose, and must not be that of another signature. The
    /// result is boxed, being rare, to keep the futures of requests small.
    pub(super) fn sign(
        &self,
        head: &mut RequestHead,
        body: &Body,
        attempt: Option<&mut Attempt<'_>>,
    ) -> Result<Option<Box<Expected<'_>>>, Error> {
        if head.method == Method::CONNECT {
            return Ok(None);
        }
        let signatures = &self.inner.config.signatures;
        let verifier = find(&signatures.verifiers, head);
        if let Some(verifier) = verifier
            && !head.headers.contains(ACCEPT_SIGNATURE)
        {
            let value = verifier.accept_signature_for_response(&head.method)?;
            head.headers.insert(ACCEPT_SIGNATURE, value);
        }
        if let Some(signer) = find(&signatures.signers, head) {
            signer.sign_request_head(head, body)?;
        }
        #[cfg(all(feature = "web-bot-auth", feature = "tls"))]
        if let Some(attempt) = attempt {
            attempt.sign(head, body)?;
        }
        #[cfg(not(all(feature = "web-bot-auth", feature = "tls")))]
        let _ = attempt;
        Ok(verifier.map(|verifier| {
            Box::new(Expected {
                verifier,
                request: head.clone(),
            })
        }))
    }

    /// Whether `request` will be signed.
    #[cfg(feature = "cache")]
    pub(super) fn will_sign(&self, request: &RequestHead) -> bool {
        #[cfg(all(feature = "web-bot-auth", feature = "tls"))]
        if self.inner.config.bot.for_request(request).is_some() {
            return true;
        }
        find(&self.inner.config.signatures.signers, request).is_some()
    }
}

/// The first of `entries` for the origin of `request`.
fn find<'a, T>(entries: &'a [(ProtectionSpace, T)], request: &RequestHead) -> Option<&'a T> {
    let mut entries = entries.iter();
    let (_, found) = entries.find(|(space, _)| space.contains(request))?;
    Some(found)
}

#[cfg(all(test, feature = "rustcrypto"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use whitetext_core::Uri;
    use whitetext_security::crypto::rustcrypto::provider;
    use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
    use whitetext_security::signatures::SIGNATURE;

    use super::*;
    use crate::message_signatures::VerifyKeys;

    /// A tunnel has no content to sign, and its target is no URI.
    #[test]
    fn tunnels_take_no_part() {
        let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
        let key = ed25519
            .signing_key(PrivateKeyFormat::Raw, &[1; 32])
            .unwrap();
        let space = ProtectionSpace::new("https://example.com").unwrap();
        let client = Client::builder()
            .sign_requests(space.clone(), MessageSigner::new(provider(), key))
            .verify_responses(space, MessageVerifier::new(provider(), VerifyKeys::new()))
            .build();
        for (method, signed) in [(Method::GET, true), (Method::CONNECT, false)] {
            let uri = Uri::from_bytes(b"https://example.com/a").unwrap();
            let mut head = RequestHead::from_uri(method, uri);
            let expected = client.sign(&mut head, &Body::empty(), None).unwrap();
            assert_eq!(expected.is_some(), signed);
            assert_eq!(head.headers.contains(SIGNATURE), signed);
            assert_eq!(head.headers.contains(ACCEPT_SIGNATURE), signed);
        }
    }
}
