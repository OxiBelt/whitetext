//! The Web Bot Auth scenarios (draft-ietf-webbotauth-httpsig-protocol-01),
//! which run with those of message protection (`tests/e2e/protection.py`).
//!
//! Every server publishes the client's key at the well-known URL, and
//! answers [`BOTS_PATH`] with the URL of the agent that signed the request,
//! whose keys it fetches from there. The agent of a request is that of the
//! other implementation's server, so that each reads the keys that the other
//! publishes.

use whitetext::client::Builder;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::jwk::Jwk;
use whitetext::security::web_bot_auth::{
    AgentUrl, DirectoryOptions, KeyDirectory, WELL_KNOWN_PATH,
};
use whitetext::server::{PublishBotKeys, Service, VerifyBots};
use whitetext::web_bot_auth::{BotSigner, BotVerifier, Bots, Directories, PublishedKeys};
use whitetext::{
    Authority, Body, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
};

use crate::protection::{private_key, show};
use crate::{MAX_BODY, transport};

/// The path for agents.
pub(crate) const BOTS_PATH: &str = "/bots";
/// The key of the agent, and one that no URL provides.
const KEY: &str = "ed25519";
const OTHER_KEY: &str = "p256";
/// The servers whose directories have the key of the agent: that of Python,
/// and ours, which the Python server fetches.
const PYTHON_HOST: &str = "protection-peer";
const OWN_HOST: &str = "protection-http1-tls";

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// [`BOTS_PATH`] and the keys of the agent, and `inner` for the rest.
pub(crate) fn service(authority: &str, inner: impl Service) -> Result<impl Service, String> {
    let agent = AgentUrl::parse(&format!("https://{authority}{WELL_KNOWN_PATH}")).map_err(text)?;
    let key = private_key(KEY)?;
    let jwk = Jwk::from_key(&*key.verifying_key()).map_err(text)?;
    let directory = KeyDirectory::new(provider(), [jwk]).map_err(text)?;
    let keys = PublishedKeys::new(provider(), &agent, &directory)
        .and_then(|keys| keys.sign_with([key]))
        .map_err(text)?;

    // The servers of the run are in a private network.
    let directories = Directories::builder(provider(), transport::client_config()?)
        .allow_addresses(|_| true)
        .build();
    let authority = Authority::from_bytes(authority.as_bytes()).map_err(text)?;
    let verifier = BotVerifier::new(provider())
        .authorities([authority])
        .directories(directories);
    let bots = |_: Request<Body>, bots: Bots| async move {
        let agents = bots
            .verified()
            .map(|bot| format!("from {}\n", bot.identity()));
        let agents: String = agents.collect();
        Response::new(ResponseHead::new(StatusCode::OK), Body::from(agents))
    };
    let bots = VerifyBots::new(verifier, bots)
        .require()
        .unique_nonces(10_000);
    let service = Split { bots, inner };
    Ok(PublishBotKeys::new(keys, service))
}

/// `bots` for [`BOTS_PATH`], and `inner` for the rest.
struct Split<B, S> {
    bots: B,
    inner: S,
}

impl<B: Service, S: Service> Service for Split<B, S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        match request.head.path.as_ref().map(|path| path.path()) {
            Some(BOTS_PATH) => self.bots.call(request).await,
            _ => self.inner.call(request).await,
        }
    }
}

fn get(url: &str) -> Result<Request<Body>, String> {
    let uri = Uri::from_bytes(url.as_bytes()).map_err(text)?;
    Ok(Request::new(
        RequestHead::from_uri(Method::GET, uri),
        Body::empty(),
    ))
}

/// Runs `case` with a client of `builder` against the server at `base`:
///
/// - `bot` signs the request; `bot-asked` does only when the server asks for
///   it, which refuses the first request; `bot-other-key` signs with a key
///   that the URL of the agent does not provide, `bot-changed` for another
///   path, and `bot-repeated` sends one signature twice;
/// - `bot-directory` gets the keys that the server publishes, and tells how
///   many have a proof that they are of the server.
pub(crate) async fn client(builder: Builder, base: &str, case: &str) -> Result<String, String> {
    let host = if base.contains(PYTHON_HOST) {
        OWN_HOST
    } else {
        PYTHON_HOST
    };
    let port = base.rsplit(':').next().unwrap_or_default();
    let agent = AgentUrl::parse(&format!("https://{host}:{port}{WELL_KNOWN_PATH}"));
    let key = private_key(if case == "bot-other-key" {
        OTHER_KEY
    } else {
        KEY
    })?;
    let signer = BotSigner::new(provider(), key, agent.map_err(text)?);
    let url = format!("{base}{BOTS_PATH}");
    let request = get(&url)?;
    let failed = |error| format!("request failed: {error}");
    match case {
        "bot" | "bot-other-key" => {
            let client = builder.web_bot_auth(signer).build();
            show(client.request(request).await.map_err(failed)?, "").await
        }
        "bot-asked" => {
            let builder = builder.web_bot_auth(signer).web_bot_auth_when_asked(true);
            let response = builder.build().request(request).await;
            show(response.map_err(failed)?, "").await
        }
        "bot-changed" => {
            let other = signer.sign_request(get(&format!("{base}/other"))?);
            let mut signed = other.map_err(text)?;
            signed.head.path = request.head.path;
            show(builder.build().request(signed).await.map_err(failed)?, "").await
        }
        "bot-repeated" => {
            let signed = signer.sign_request(request).map_err(text)?;
            let again = Request::new(signed.head.clone(), Body::empty());
            let client = builder.build();
            let first = client.request(signed).await.map_err(failed)?;
            if first.status() != StatusCode::OK {
                return show(first, "first: ").await;
            }
            show(client.request(again).await.map_err(failed)?, "").await
        }
        "bot-directory" => {
            let of = AgentUrl::parse(&format!("{base}{WELL_KNOWN_PATH}")).map_err(text)?;
            let response = builder.build().request(get(of.as_str())?).await;
            let (head, body) = response.map_err(failed)?.into_parts();
            let body = body.collect_limited(MAX_BODY).await.map_err(text)?;
            let now = whitetext::clock::now().unix_secs();
            let options = DirectoryOptions::new();
            let proven =
                KeyDirectory::from_redistributed(&head, &body, &of, provider(), &options, now);
            let count = proven.map_err(text)?.keys().len();
            let shown = Response::new(head, Body::from(format!("{count} with a proof\n")));
            show(shown, "").await
        }
        _ => Err(format!("unknown case {case}")),
    }
}
