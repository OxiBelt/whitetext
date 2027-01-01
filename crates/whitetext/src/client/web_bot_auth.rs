//! Requests that the client signs as those of an agent
//! (draft-ietf-webbotauth-httpsig-protocol-01).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use whitetext_core::date::HttpDate;
use whitetext_core::{HeaderName, Method, Request, RequestHead, Response, Scheme, StatusCode};
use whitetext_security::signatures::SignatureParams;

use super::{Builder, Client, OnInformational};
use crate::body::Body;
use crate::error::Error;
use crate::message_signatures::MessageSignatureError;
use crate::web_bot_auth::{Asked, BotSigner};

/// How many origins the client remembers the `Accept-Signature` of.
const MAX_ORIGINS: usize = 1024;

/// The agent that the client is, if it is one.
#[derive(Clone, Debug, Default)]
pub(super) struct Bot {
    signer: Option<BotSigner>,
    only_when_asked: bool,
    asked: Arc<Mutex<Origins>>,
}

/// What origins asked for, the oldest first.
#[derive(Debug, Default)]
struct Origins {
    asked: HashMap<String, Asked>,
    order: VecDeque<String>,
}

impl Origins {
    fn insert(&mut self, origin: String, asked: Asked) {
        if self.asked.insert(origin.clone(), asked).is_none() {
            self.order.push_back(origin);
        }
        if self.order.len() > MAX_ORIGINS
            && let Some(oldest) = self.order.pop_front()
        {
            self.asked.remove(&oldest);
        }
    }

    /// What `origin` asked for. A nonce is given out once.
    fn take(&mut self, origin: &str) -> Asked {
        let Some(asked) = self.asked.get_mut(origin) else {
            return Asked::default();
        };
        let lasting = asked.lasting();
        std::mem::replace(asked, lasting)
    }

    /// Takes back what no request was signed with, unless `origin` asked for
    /// something else since then.
    fn put_back(&mut self, origin: &str, unused: Asked) {
        if let Some(asked) = self.asked.get_mut(origin)
            && *asked == unused.lasting()
        {
            *asked = unused;
        }
    }
}

impl Builder {
    /// Signs all requests over TLS as those of the agent of `signer`
    /// (draft-ietf-webbotauth-httpsig-protocol-01), so that servers can tell
    /// it from other clients and know it again.
    ///
    /// A request is signed when it goes out, as
    /// [`sign_requests`](Self::sign_requests) does, whose signature it can
    /// have too: each hop of a redirect and each attempt after a challenge
    /// gets a signature of its own, and one that cannot be signed fails with
    /// [`ErrorKind::Signature`](crate::ErrorKind). Requests in cleartext,
    /// `CONNECT` requests and WebSocket handshakes are not signed.
    ///
    /// A server can ask for a signature with `Accept-Signature`: one with its
    /// nonce, or that covers more. The client remembers this for the origin,
    /// and signs its next requests to it in that way, the first of them with
    /// the nonce. A request that the server refused with 401, 403 or 429 and
    /// that field is sent once more, if its method is idempotent, its body in
    /// memory, and the signer can make a signature that is asked for and that
    /// the request did not have. After a 401 to a request with credentials,
    /// it is up to the `Authenticator` what comes next.
    ///
    /// Signatures tell servers that requests are from the same agent, also
    /// different servers. A shared `MemoryCache` neither stores nor answers
    /// requests that could be signed, which are all over TLS.
    ///
    /// ```no_run
    /// # fn run(
    /// #     tls: whitetext::tls::browntls::ClientConfig,
    /// #     signer: whitetext::web_bot_auth::BotSigner,
    /// # ) {
    /// use whitetext::client::Client;
    ///
    /// let client = Client::builder().tls(tls).web_bot_auth(signer).build();
    /// # }
    /// ```
    pub fn web_bot_auth(mut self, signer: BotSigner) -> Self {
        self.config.bot.signer = Some(signer);
        self
    }

    /// Whether [`web_bot_auth`](Self::web_bot_auth) signs only requests to
    /// origins that asked for it with `Accept-Signature` (default no). The
    /// others do not learn which agent the requests are from. The first
    /// request to an origin is then sent twice if it needs a signature.
    pub fn web_bot_auth_when_asked(mut self, only_when_asked: bool) -> Self {
        self.config.bot.only_when_asked = only_when_asked;
        self
    }
}

/// The host and port of an `https` request.
fn origin_of(head: &RequestHead) -> Option<String> {
    let authority = head.authority.as_ref()?;
    let host = authority.host().to_ascii_lowercase();
    Some(format!("{host}:{}", authority.port().unwrap_or(443)))
}

impl Bot {
    /// The agent, if the request with `head` can be one of its.
    pub(super) fn for_request(&self, head: &RequestHead) -> Option<Agent<'_>> {
        let signer = self.signer.as_ref()?;
        let is_signed = head.scheme == Some(Scheme::HTTPS) && head.method != Method::CONNECT;
        is_signed.then_some(Agent { bot: self, signer })
    }

    fn origins(&self) -> MutexGuard<'_, Origins> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The agent that a request is from.
pub(super) struct Agent<'a> {
    bot: &'a Bot,
    signer: &'a BotSigner,
}

/// The signature of one request.
pub(super) struct Attempt<'a> {
    bot: &'a Bot,
    signer: &'a BotSigner,
    origin: Option<String>,
    /// What the server asked for in its last response, until the request is
    /// signed. `None` to look up what the origin asked for before.
    asked: Option<Asked>,
    sent: Option<SignatureParams>,
    /// The head as it was signed, with the fields that the client adds.
    unsigned: Option<RequestHead>,
}

impl Attempt<'_> {
    /// Signs the request with `head` and `body`.
    pub(super) fn sign(
        &mut self,
        head: &mut RequestHead,
        body: &Body,
    ) -> Result<(), MessageSignatureError> {
        self.unsigned = Some(head.clone());
        // Only now: the request may have waited before.
        let asked = self.asked.take().unwrap_or_else(|| {
            let origin = self.origin.as_ref();
            origin.map_or_else(Asked::default, |origin| self.bot.origins().take(origin))
        });
        self.sent = self.signer.answer_head(head, body, &asked)?;
        if self.sent.is_none() && !self.bot.only_when_asked {
            self.sent = Some(self.signer.sign_head(head, body)?);
        }
        Ok(())
    }
}

impl Drop for Attempt<'_> {
    /// A nonce is still good if the request was given up before it was
    /// signed.
    fn drop(&mut self) {
        if let (Some(asked), Some(origin)) = (self.asked.take(), &self.origin) {
            self.bot.origins().put_back(origin, asked);
        }
    }
}

impl Agent<'_> {
    fn attempt(&self, origin: Option<String>, asked: Option<Asked>) -> Attempt<'_> {
        Attempt {
            bot: self.bot,
            signer: self.signer,
            origin,
            asked,
            sent: None,
            unsigned: None,
        }
    }

    /// Sends `request` with a signature, and once more if the server wants
    /// another one; the response, and when its request was sent.
    pub(super) async fn exchange(
        self,
        client: &Client,
        request: Request<Body>,
        on_informational: Option<&OnInformational>,
    ) -> Result<(Response<Body>, HttpDate), Error> {
        let origin = origin_of(&request.head);
        let mut attempt = self.attempt(origin.clone(), None);
        // Any other method needs the caller (RFC 9110 §9.2.2).
        let replay = request
            .body
            .try_clone()
            .filter(|_| request.head.method.is_idempotent())
            .map(|body| Request::new(request.head.clone(), body));
        let (response, sent_at) = client
            .transmit_once(request, on_informational, Some(&mut attempt))
            .await?;
        let asked = Asked::from_headers(&response.head.headers, self.signer);
        if asked.is_empty() {
            return Ok((response, sent_at));
        }
        let sent = attempt.sent.take();
        let mut head = attempt.unsigned.take();
        let is_refused = match response.head.status {
            // Credentials can be good for one request.
            StatusCode::UNAUTHORIZED => head
                .as_ref()
                .is_some_and(|head| !head.headers.contains(HeaderName::AUTHORIZATION)),
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => true,
            _ => false,
        };
        let wants_another = is_refused && !sent.is_some_and(|sent| asked.has(&sent));
        let replay = replay.filter(|request| {
            let can_answer = |head: &mut RequestHead| {
                let answer = self.signer.answer_head(head, &request.body, &asked);
                answer.is_ok_and(|answer| answer.is_some())
            };
            wants_another && head.as_mut().is_some_and(can_answer)
        });
        let Some(request) = replay else {
            if let Some(origin) = origin {
                self.bot.origins().insert(origin, asked);
            }
            return Ok((response, sent_at));
        };
        drop(response);
        if let Some(origin) = &origin {
            let lasting = asked.lasting();
            self.bot.origins().insert(origin.clone(), lasting);
        }
        let mut attempt = self.attempt(origin.clone(), Some(asked));
        let (response, sent_at) = client
            .transmit_once(request, on_informational, Some(&mut attempt))
            .await?;
        let asked = Asked::from_headers(&response.head.headers, self.signer);
        if let Some(origin) = origin.filter(|_| !asked.is_empty()) {
            self.bot.origins().insert(origin, asked);
        }
        Ok((response, sent_at))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_bounded() {
        let mut origins = Origins::default();
        for n in 0..=MAX_ORIGINS {
            origins.insert(n.to_string(), Asked::default());
        }
        origins.insert("1".into(), Asked::default());
        assert_eq!(origins.asked.len(), MAX_ORIGINS);
        assert_eq!(origins.order.len(), MAX_ORIGINS);
        assert!(!origins.asked.contains_key("0"));
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn unused_nonces_are_put_back() {
        use crate::{HeaderMap, HeaderValue};
        use whitetext_security::crypto::rustcrypto::provider;
        use whitetext_security::crypto::{PrivateKeyFormat, SignatureAlgorithm};
        use whitetext_security::signatures::ACCEPT_SIGNATURE;
        use whitetext_security::web_bot_auth::AgentUrl;

        let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
        let key = ed25519.signing_key(PrivateKeyFormat::Raw, &[1; 32]);
        let agent = AgentUrl::parse("https://bot.example/keys").unwrap();
        let signer = BotSigner::new(provider(), key.unwrap(), agent);
        let asked = |nonce: &str| {
            let value = format!(r#"a=("@authority");nonce="{nonce}";tag="web-bot-auth""#);
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_SIGNATURE, HeaderValue::try_from(value).unwrap());
            let asked = Asked::from_headers(&headers, &signer);
            assert!(!asked.is_empty());
            asked
        };
        let mut origins = Origins::default();
        // An origin that was forgotten stays so.
        origins.put_back("a", asked("1"));
        assert!(origins.asked.is_empty());
        origins.insert("a".into(), asked("1"));
        let unused = origins.take("a");
        origins.put_back("a", unused.clone());
        assert!(origins.take("a") == asked("1"));
        // A newer nonce stays.
        origins.insert("a".into(), asked("2"));
        origins.put_back("a", unused);
        assert!(origins.take("a") == asked("2"));
        assert!(origins.take("a") == asked("2").lasting());
    }
}
