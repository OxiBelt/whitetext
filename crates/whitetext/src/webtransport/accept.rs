//! Accepting sessions in a server's service.

use std::fmt;
use std::future::{Future, IntoFuture};
use std::pin::Pin;

use whitetext_core::origin::{Origin, OriginList};
use whitetext_core::webtransport::{
    Config, Limits, Role, Session, available_protocols, check_request, protocol_value,
};
use whitetext_core::{
    HeaderName, HeaderValue, Request, RequestHead, Response, ResponseHead, Scheme, StatusCode,
};

use super::carrier::Link;
use super::handle::WebTransport;
use crate::body::Body;
use crate::error::Error;
use crate::tunnel::Transport;

/// Pieces of capsules buffered in the response body of a session.
const TUNNEL_CHANNEL: usize = 4;

/// The web pages that may open sessions: those of which origins.
///
/// A browser sends the origin of the page in the `Origin` field, which a
/// server has to check (§3.2): any page can ask for a session with any
/// server otherwise, with the network access of its visitor. A request
/// without the field is not one of a page, and passes; sessions that need
/// more than that need authentication.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AllowedOrigins {
    /// Every page. Choose this only for what everybody may do, on a server
    /// that everybody can reach.
    Any,
    /// Pages of the origin that the request is for.
    Same,
    /// Pages of these origins.
    List(Vec<Origin>),
}

impl AllowedOrigins {
    /// Whether the `Origin` field of `head` allows the request. `None` if it
    /// is invalid.
    fn allow(&self, head: &RequestHead) -> Option<bool> {
        let field = head.headers.get_all(HeaderName::ORIGIN);
        let Some(list) = OriginList::parse_lines(field.map(HeaderValue::as_bytes)).ok()? else {
            return Some(true);
        };
        let own;
        let allowed = match self {
            Self::Any => return Some(true),
            Self::List(origins) => origins.as_slice(),
            Self::Same => {
                let authority = head.authority.as_ref()?.as_str();
                let origin = format!("{}://{authority}", Scheme::HTTPS.as_str());
                own = [Origin::parse(origin.as_bytes()).ok()?];
                &own
            }
        };
        let known = |origin: &Origin| allowed.iter().any(|a| a.same_origin(origin));
        Some(!list.is_null() && list.origins().iter().all(known))
    }
}

/// A request for a session that a service read.
///
/// The service checks the target and what else it needs, answers with the
/// response of [`accept`](Self::accept), and awaits the [`Upgrade`] in a
/// task of its own, which yields the session once the server sent that
/// response. Awaiting it before returning the response waits forever.
///
/// ```no_run
/// # async fn run(tls: whitetext::tls::browntls::ServerConfig)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::server::Server;
/// use whitetext::webtransport::{Accept, AllowedOrigins, Config, is_request};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// async fn service(request: Request<Body>) -> Response<Body> {
///     if !is_request(&request.head) {
///         return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty());
///     }
///     let accept = match Accept::read(request, &AllowedOrigins::Same) {
///         Ok(accept) => accept,
///         Err(refusal) => return refusal,
///     };
///     let (response, upgrade) = accept.accept();
///     tokio::spawn(async move {
///         let session = upgrade.await?;
///         while let Ok((mut send, mut recv)) = session.accept_bi().await {
///             tokio::spawn(async move {
///                 tokio::io::copy(&mut recv, &mut send).await?;
///                 send.finish().map_err(std::io::Error::other)
///             });
///         }
///         Ok::<(), whitetext::Error>(())
///     });
///     response
/// }
///
/// let server = Server::builder().tls(tls).webtransport(Config::default());
/// server.bind("0.0.0.0:443").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct Accept {
    head: RequestHead,
    body: Body,
    link: Link,
    offered: Vec<String>,
    protocol: Option<String>,
}

impl fmt::Debug for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accept")
            .field("head", &self.head)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl Accept {
    /// Reads a request for a session, for which
    /// [`is_request`](super::is_request) is true, of a page of one of
    /// `origins`.
    ///
    /// Any other request gets the response that refuses it, without
    /// content: 403 (Forbidden) for another origin; 400 (Bad Request) if it
    /// is malformed, or its `Origin` or `WebTransport-Init` field is
    /// invalid; and 501 (Not Implemented) if it did not come from a server
    /// with [`Builder::webtransport`](crate::server::Builder::webtransport)
    /// on a connection that can carry sessions.
    pub fn read(request: Request<Body>, origins: &AllowedOrigins) -> Result<Self, Response<Body>> {
        let (head, mut body) = request.into_parts();
        // The connection reads the limits; here they are only checked.
        if !check_request(&head) || Limits::from_init(&head.headers).is_err() {
            return Err(refusal(StatusCode::BAD_REQUEST));
        }
        match origins.allow(&head) {
            Some(true) => {}
            Some(false) => return Err(refusal(StatusCode::FORBIDDEN)),
            None => return Err(refusal(StatusCode::BAD_REQUEST)),
        }
        let Some(link) = body.take_webtransport() else {
            return Err(refusal(StatusCode::NOT_IMPLEMENTED));
        };
        Ok(Self {
            offered: available_protocols(&head.headers),
            head,
            body,
            link,
            protocol: None,
        })
    }

    /// The request.
    pub fn head(&self) -> &RequestHead {
        &self.head
    }

    /// The application protocols that the client offers, the most preferred
    /// first (§3.3).
    pub fn protocols(&self) -> &[String] {
        &self.offered
    }

    /// Chooses the application protocol of the session: the client's most
    /// preferred of those in `supported`. `None` if it offers none of them,
    /// which leaves the session without one, unless the service refuses the
    /// request.
    pub fn choose_protocol(&mut self, supported: &[&str]) -> Option<&str> {
        let supported = |name: &&String| supported.contains(&name.as_str());
        self.protocol = self.offered.iter().find(supported).cloned();
        self.protocol.as_deref()
    }

    /// What the client may send in this session before the application takes
    /// it, in place of what
    /// [`Builder::webtransport`](crate::server::Builder::webtransport) says.
    /// The settings of the connection told the client the windows of that,
    /// so only greater ones take effect.
    pub fn config(mut self, config: Config) -> Self {
        self.link.config = config;
        self
    }

    /// Accepts the session: the response to answer with, 200 (OK) with the
    /// chosen protocol in `WT-Protocol`, and the [`Upgrade`] that yields the
    /// session. Add fields to the response before sending it, but no content
    /// fields.
    pub fn accept(self) -> (Response<Body>, Upgrade) {
        let mut head = ResponseHead::new(StatusCode::OK);
        // Always valid, as the name came in a String as well.
        if let Some(value) = self.protocol.as_deref().map(protocol_value)
            && let Ok(value) = value
        {
            head.headers.append(HeaderName::WT_PROTOCOL, value);
        }
        let (sender, body) = Body::channel(TUNNEL_CHANNEL);
        let upgrade = Upgrade {
            transport: Transport::Tunnel(self.body, sender),
            link: self.link,
            protocol: self.protocol,
        };
        (Response::new(head, body), upgrade)
    }
}

fn refusal(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

/// The [`WebTransport`] of an accepted request, once the response is sent:
/// `.await` it in a task of its own. It fails with
/// [`ErrorKind::ConnectionClosed`](crate::ErrorKind::ConnectionClosed) if the
/// client left before, or if the response that was sent is not a 2xx one any
/// more. Dropping it resets the stream.
pub struct Upgrade {
    transport: Transport,
    link: Link,
    protocol: Option<String>,
}

impl fmt::Debug for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgrade")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl IntoFuture for Upgrade {
    type Output = Result<WebTransport, Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        let Self {
            transport,
            mut link,
            protocol,
        } = self;
        Box::pin(async move {
            let limits = match link.established().await {
                Ok(limits) => limits,
                Err(error) => {
                    // Something may have turned the response into a refusal,
                    // which ends without content.
                    if let Transport::Tunnel(_, sender) = transport {
                        sender.finish();
                    }
                    return Err(error);
                }
            };
            let config = link.config.clone();
            let session = Session::new(Role::Server, config, limits.local, limits.remote);
            Ok(WebTransport::linked(session, transport, link, protocol))
        })
    }
}
