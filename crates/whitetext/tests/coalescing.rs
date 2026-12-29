//! Origins share the HTTP/2 connections of the client (RFC 9113 §9.1.1),
//! within the origins that servers list (RFC 8336), over TLS on loopback.

#![cfg(all(feature = "h1", feature = "h2", feature = "tls"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod tls_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tls_support::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use whitetext::client::{Builder, Client, Coalescing};
use whitetext::h2::frame::StreamId;
use whitetext::h2::{Config, Connection, Event};
use whitetext::server::{Builder as ServerBuilder, Server};
use whitetext::tls::TlsInfo;
use whitetext::tls::browntls::tokio::TlsAcceptor;
use whitetext::{Body, HeaderName, Method, Request, RequestHead, Response, ResponseHead};
use whitetext::{StatusCode, Uri};

/// Answers with `name` and the server name of the connection: `None` if it
/// was opened for an address. `refuses` tells from the server name and the
/// host whether the request is misdirected.
async fn serve(
    name: &'static str,
    builder: ServerBuilder,
    refuses: impl Fn(Option<&str>, &str) -> bool + Send + Sync + 'static,
) -> (u16, Arc<AtomicUsize>) {
    let refused = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&refused);
    let refuses = Arc::new(refuses);
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let (counter, refuses) = (Arc::clone(&counter), Arc::clone(&refuses));
        async move {
            let head = &request.head;
            let host = match (&head.authority, head.headers.get(HeaderName::HOST)) {
                (Some(authority), _) => authority.host().to_string(),
                (None, Some(host)) => String::from_utf8(host.as_bytes().to_vec()).unwrap(),
                _ => String::new(),
            };
            let sni = TlsInfo::for_request(&request).and_then(TlsInfo::server_name);
            let status = if refuses(sni, &host) {
                counter.fetch_add(1, Ordering::SeqCst);
                StatusCode::MISDIRECTED_REQUEST
            } else {
                StatusCode::OK
            };
            let text = format!("{name} {sni:?}");
            Response::new(ResponseHead::new(status), Body::from(text))
        }
    }));
    (port, refused)
}

/// Takes every request.
async fn accept(name: &'static str, builder: ServerBuilder) -> u16 {
    serve(name, builder, |_, _| false).await.0
}

fn tls() -> ServerBuilder {
    Server::builder().tls(Pki::new().server_config())
}

fn builder(coalescing: Coalescing) -> Builder {
    Client::builder()
        .tls(Pki::new().client_config(&[]))
        .coalescing(coalescing)
}

fn request(method: Method, host: &str, port: u16, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(format!("https://{host}:{port}/").as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), body)
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

async fn get(client: &Client, host: &str, port: u16) -> String {
    let request = request(Method::GET, host, port, Body::empty());
    text(client.request(request).await.unwrap()).await
}

/// Serves HTTP/2 over TLS and lists `origins` if there are any, with
/// `answer` for the requests. Counts the connections opened and closed.
async fn scripted(
    origins: &[&str],
    answer: impl Fn(&mut Connection, StreamId, RequestHead) + Send + Sync + 'static,
) -> (u16, [Arc<AtomicUsize>; 2]) {
    let mut config = Pki::new().server_config();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let origins: Vec<String> = origins.iter().map(|&o| o.into()).collect();
    let answer = Arc::new(answer);
    let counts = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
    let [opened, closed] = counts.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            opened.fetch_add(1, Ordering::SeqCst);
            let (acceptor, answer) = (acceptor.clone(), Arc::clone(&answer));
            let (closed, origins) = (Arc::clone(&closed), origins.clone());
            tokio::spawn(async move {
                let mut io = acceptor.accept(tcp).await.unwrap();
                let mut conn = Connection::server(Config::default());
                #[cfg(feature = "origin-frame")]
                if !origins.is_empty() {
                    let origins: Vec<&str> = origins.iter().map(String::as_str).collect();
                    conn.send_origin(&origins).unwrap();
                }
                #[cfg(not(feature = "origin-frame"))]
                drop(origins);
                let mut buf = [0; 4096];
                loop {
                    while let Some(event) = conn.poll_event() {
                        if let Event::Request {
                            stream_id, head, ..
                        } = event
                        {
                            answer(&mut conn, stream_id, head);
                        }
                    }
                    let output = conn.pending_transmit().to_vec();
                    if io.write_all(&output).await.is_err() || io.flush().await.is_err() {
                        break;
                    }
                    conn.consume_transmit(output.len());
                    match io.read(&mut buf).await {
                        Ok(n) if n > 0 => {
                            let _ = conn.recv(&buf[..n]);
                        }
                        _ => break,
                    }
                }
                closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (port, counts)
}

fn answer_ok(conn: &mut Connection, stream_id: StreamId, _: RequestHead) {
    let head = ResponseHead::new(StatusCode::OK);
    conn.send_response(stream_id, &head, true).unwrap();
}

#[tokio::test]
async fn origins_have_their_own_connections_by_default() {
    let port = accept("a", tls()).await;
    let client = Client::builder().tls(Pki::new().client_config(&[])).build();
    assert_eq!(
        get(&client, "localhost", port).await,
        r#"a Some("localhost")"#
    );
    assert_eq!(get(&client, "127.0.0.1", port).await, "a None");
}

#[tokio::test]
async fn origins_at_one_address_share_a_connection() {
    let port = accept("a", tls()).await;
    let client = builder(Coalescing::SameAddress).build();
    for host in ["localhost", "127.0.0.1", "localhost", "127.0.0.1"] {
        let answer = get(&client, host, port).await;
        assert_eq!(answer, r#"a Some("localhost")"#, "{host}");
    }

    // The other way around the host is looked up.
    let client = builder(Coalescing::SameAddress).build();
    for host in ["127.0.0.1", "localhost"] {
        assert_eq!(get(&client, host, port).await, "a None", "{host}");
    }

    // Another port is another server (RFC 9113 §9.1.1).
    let other = accept("b", tls()).await;
    assert_eq!(
        get(&client, "localhost", other).await,
        r#"b Some("localhost")"#
    );
}

/// Waits until `counter` is `n`.
async fn count(counter: &AtomicUsize, n: usize) {
    let counted = async {
        while counter.load(Ordering::SeqCst) != n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let limit = Duration::from_secs(20);
    tokio::time::timeout(limit, counted).await.unwrap();
}

#[tokio::test]
async fn a_shared_connection_closes_with_the_client() {
    let (port, [opened, closed]) = scripted(&[], answer_ok).await;
    let client = builder(Coalescing::SameAddress).build();
    for host in ["localhost", "127.0.0.1"] {
        assert_eq!(get(&client, host, port).await, "");
    }
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    drop(client);
    count(&closed, 1).await;
}

#[tokio::test]
async fn http1_connections_are_not_shared() {
    let port = accept("a", tls().http2(false)).await;
    let client = builder(Coalescing::SameAddress).build();
    get(&client, "localhost", port).await;
    assert_eq!(get(&client, "127.0.0.1", port).await, "a None");
}

#[tokio::test]
async fn the_certificate_must_be_valid_for_the_host() {
    let certificate = Pki::new().server_config_for(&["127.0.0.1"]);
    let port = accept("a", Server::builder().tls(certificate)).await;
    let client = builder(Coalescing::SameAddress).build();
    get(&client, "127.0.0.1", port).await;
    // Its own connection fails for the same reason.
    let request = request(Method::GET, "localhost", port, Body::empty());
    assert!(client.request(request).await.is_err());
}

/// One origin may ask for the certificate and another not.
#[tokio::test]
async fn clients_with_a_certificate_do_not_share() {
    let port = accept("a", tls()).await;
    let client = Client::builder()
        .tls(Pki::new().mutual_client_config(&[]))
        .coalescing(Coalescing::SameAddress)
        .build();
    get(&client, "localhost", port).await;
    assert_eq!(get(&client, "127.0.0.1", port).await, "a None");
}

#[tokio::test]
async fn a_misdirected_request_gets_its_own_connection() {
    let elsewhere = |sni: Option<&str>, host: &str| sni.is_some_and(|sni| sni != host);
    let (port, refused) = serve("a", tls(), elsewhere).await;
    let client = builder(Coalescing::SameAddress).build();
    get(&client, "localhost", port).await;
    // Whatever the method (RFC 9110 §15.5.20).
    for _ in 0..3 {
        let request = request(Method::POST, "127.0.0.1", port, Body::from("content"));
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(text(response).await, "a None");
    }
    assert_eq!(refused.load(Ordering::SeqCst), 1);
    // The first origin keeps the connection.
    assert_eq!(
        get(&client, "localhost", port).await,
        r#"a Some("localhost")"#
    );

    // A body that is not kept cannot be sent again.
    let client = builder(Coalescing::SameAddress).build();
    get(&client, "localhost", port).await;
    let large = Body::from(vec![0; 64 * 1024 + 1]);
    let response = client.request(request(Method::POST, "127.0.0.1", port, large));
    let status = response.await.unwrap().status();
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(get(&client, "127.0.0.1", port).await, "a None");
}

/// The caller gets the 421 of the connection that was opened for the
/// request.
#[tokio::test]
async fn a_misdirected_request_is_sent_twice_at_most() {
    let (port, refused) = serve("a", tls(), |_, host| host != "localhost").await;
    let client = builder(Coalescing::SameAddress).build();
    get(&client, "localhost", port).await;
    for n in 2..5 {
        let request = request(Method::GET, "127.0.0.1", port, Body::empty());
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(text(response).await, "a None");
        assert_eq!(refused.load(Ordering::SeqCst), n);
    }
}

#[cfg(feature = "origin-frame")]
mod origin_sets {
    use super::*;
    use whitetext::origin::Origin;

    fn listing(builder: ServerBuilder, origins: &[String]) -> ServerBuilder {
        let origins = origins.iter().map(|o| Origin::parse(o.as_bytes()).unwrap());
        builder.origins(Some(origins.collect()))
    }

    #[tokio::test]
    async fn an_origin_that_is_not_listed_does_not_share() {
        let port = accept("a", listing(tls(), &["https://a.example".into()])).await;
        for coalescing in [Coalescing::SameAddress, Coalescing::OriginSet] {
            let client = builder(coalescing).build();
            for _ in 0..2 {
                assert_eq!(
                    get(&client, "localhost", port).await,
                    r#"a Some("localhost")"#
                );
                assert_eq!(get(&client, "127.0.0.1", port).await, "a None");
            }
        }
    }

    #[tokio::test]
    async fn a_listed_origin_may_have_another_port() {
        let other = accept("b", tls()).await;
        let port = accept("a", listing(tls(), &[format!("https://127.0.0.1:{other}")])).await;
        let client = builder(Coalescing::SameAddress).build();
        get(&client, "localhost", port).await;
        assert_eq!(
            get(&client, "127.0.0.1", other).await,
            r#"a Some("localhost")"#
        );
        // That one is not listed.
        assert_eq!(
            get(&client, "localhost", other).await,
            r#"b Some("localhost")"#
        );
        // Without the feature in use, nothing changes.
        let client = builder(Coalescing::Off).build();
        get(&client, "localhost", port).await;
        assert_eq!(get(&client, "127.0.0.1", other).await, "b None");
    }

    #[tokio::test]
    async fn a_listed_origin_needs_no_address() {
        let names = ["127.0.0.1", "a.invalid"];
        let origins = ["https://a.invalid".into(), "https://b.invalid".into()];
        let server = Server::builder().tls(Pki::new().server_config_for(&names));
        let port = accept("a", listing(server, &origins)).await;
        let send = async |client: &Client, host: &str| {
            let response = client.request(request(Method::GET, host, 443, Body::empty()));
            response.await.map(|response| response.status())
        };

        let client = builder(Coalescing::OriginSet).build();
        get(&client, "127.0.0.1", port).await;
        assert_eq!(send(&client, "a.invalid").await.unwrap(), StatusCode::OK);
        // The certificate is not valid for the other one.
        assert!(send(&client, "b.invalid").await.is_err());

        let client = builder(Coalescing::SameAddress).build();
        get(&client, "127.0.0.1", port).await;
        assert!(send(&client, "a.invalid").await.is_err());
    }

    /// A 421 takes an origin out of the set, also the one that the
    /// connection was opened for (RFC 8336 §2.3).
    #[tokio::test]
    async fn a_misdirected_origin_leaves_the_set() {
        let first = AtomicUsize::new(0);
        let once = move |_: Option<&str>, host: &str| {
            host == "localhost" && first.fetch_add(1, Ordering::SeqCst) == 1
        };
        let server = listing(tls(), &["https://a.example".into()]);
        let (port, refused) = serve("a", server, once).await;
        let client = builder(Coalescing::SameAddress).build();
        let status = async || {
            let request = request(Method::GET, "localhost", port, Body::empty());
            client.request(request).await.unwrap().status()
        };
        assert_eq!(status().await, StatusCode::OK);
        assert_eq!(status().await, StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(status().await, StatusCode::OK);
        assert_eq!(refused.load(Ordering::SeqCst), 1);
    }

    /// The request that got a 421 does not go to another shared connection,
    /// which a concurrent request found meanwhile.
    #[tokio::test]
    async fn a_misdirected_request_stays_off_all_shared_connections() {
        let own = accept("own", tls()).await;
        let list = [format!("https://localhost:{own}")];
        let mut ports = Vec::new();
        for name in ["x", "y"] {
            let server = listing(tls(), &list).bind("127.0.0.1:0").await.unwrap();
            ports.push(server.local_addr().unwrap().port());
            tokio::spawn(server.serve(move |request: Request<Body>| async move {
                let head = &request.head;
                let status = if head.authority.as_ref().unwrap().host() == "localhost" {
                    // One that has no body answers late.
                    if head.method == Method::GET {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    StatusCode::MISDIRECTED_REQUEST
                } else {
                    StatusCode::OK
                };
                Response::new(ResponseHead::new(status), Body::from(name))
            }));
        }
        let client = builder(Coalescing::SameAddress).build();
        for port in ports {
            get(&client, "127.0.0.1", port).await;
        }
        let late = || {
            let client = client.clone();
            tokio::spawn(async move { get(&client, "localhost", own).await })
        };
        let first = late();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Takes the first connection away; it cannot be sent again.
        let large = Body::from(vec![0; 64 * 1024 + 1]);
        let large = client.request(request(Method::POST, "localhost", own, large));
        let status = large.await.unwrap().status();
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        let second = late();
        assert_eq!(first.await.unwrap(), r#"own Some("localhost")"#);
        assert_eq!(second.await.unwrap(), r#"own Some("localhost")"#);
    }

    /// RFC 8336 §2.4: a connection whose set is a proper subset of
    /// another's gets no new requests.
    #[tokio::test]
    async fn a_connection_replaces_those_with_fewer_origins() {
        let few = accept("few", listing(tls(), &[])).await;
        let origins = [format!("https://127.0.0.1:{few}")];
        let many = accept("many", listing(tls(), &origins)).await;
        for order in [[few, many], [many, few]] {
            let client = builder(Coalescing::SameAddress).build();
            for port in order {
                get(&client, "127.0.0.1", port).await;
            }
            assert_eq!(get(&client, "127.0.0.1", few).await, "many None");
            assert_eq!(get(&client, "127.0.0.1", many).await, "many None");
        }

        let client = builder(Coalescing::Off).build();
        get(&client, "127.0.0.1", few).await;
        get(&client, "127.0.0.1", many).await;
        assert_eq!(get(&client, "127.0.0.1", few).await, "few None");
    }

    #[tokio::test]
    async fn a_replaced_connection_closes() {
        let (few, [few_opened, few_closed]) = scripted(&["https://127.0.0.1:1"], answer_ok).await;
        let listed = [&*format!("https://127.0.0.1:{few}"), "https://127.0.0.1:1"];
        let (many, [opened, closed]) = scripted(&listed, answer_ok).await;
        let client = builder(Coalescing::SameAddress).build();
        get(&client, "127.0.0.1", few).await;
        get(&client, "127.0.0.1", many).await;
        count(&few_closed, 1).await;
        get(&client, "127.0.0.1", few).await;
        assert_eq!(few_opened.load(Ordering::SeqCst), 1);
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        drop(client);
        count(&closed, 1).await;
    }
}

#[cfg(feature = "alt-svc")]
mod alternatives {
    use super::*;
    use whitetext::alt_svc::{AltSvc, Alternative};

    fn advertise(port: u16) -> Option<AltSvc> {
        let alternative = Alternative::new("h2", None, port).unwrap();
        Some(AltSvc::Alternatives(vec![alternative]))
    }

    /// Sends requests until one is answered by `name`.
    async fn until(client: &Client, host: &str, port: u16, name: &str) -> String {
        let requests = async {
            loop {
                let answer = get(client, host, port).await;
                if answer.starts_with(name) {
                    return answer;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, requests).await.unwrap()
    }

    #[tokio::test]
    async fn alternatives_do_not_share() {
        let other = accept("other", tls()).await;
        let a = accept("a", tls().alt_svc(advertise(other))).await;
        let b = accept("b", tls().alt_svc(advertise(other))).await;
        let client = builder(Coalescing::SameAddress)
            .use_alternatives(true)
            .build();
        until(&client, "localhost", a, "other").await;
        let second = until(&client, "127.0.0.1", b, "other").await;
        assert_eq!(second, "other None");
        // Nor does the server of the alternative as an origin.
        assert_eq!(get(&client, "127.0.0.1", other).await, "other None");
    }

    /// The connection of an origin that lists itself is not taken for the
    /// one of its alternative.
    #[cfg(feature = "origin-frame")]
    #[tokio::test]
    async fn an_origin_with_a_set_still_has_alternatives() {
        for coalescing in [Coalescing::SameAddress, Coalescing::OriginSet] {
            let other = accept("other", tls()).await;
            let server = tls().alt_svc(advertise(other)).origins(Some(Vec::new()));
            let origin = accept("origin", server).await;
            let client = builder(coalescing).use_alternatives(true).build();
            until(&client, "127.0.0.1", origin, "other").await;
        }
    }

    /// An `ALTSVC` frame on a stream is for the origin of the request on it
    /// (RFC 7838 §4), whichever the connection was opened for.
    #[tokio::test]
    async fn frames_are_for_the_origin_of_their_stream() {
        let (port, _) = scripted(&[], |conn, stream_id, head| {
            let named = head.authority.unwrap().host() == "localhost";
            let alternatives = advertise(if named { 1001 } else { 1002 });
            conn.send_altsvc(stream_id, None, &alternatives.unwrap())
                .unwrap();
            let head = ResponseHead::new(StatusCode::OK);
            conn.send_response(stream_id, &head, true).unwrap();
        })
        .await;
        let client = builder(Coalescing::SameAddress).build();
        for (host, alternative) in [("localhost", 1001), ("127.0.0.1", 1002)] {
            get(&client, host, port).await;
            let uri = Uri::from_bytes(format!("https://{host}:{port}").as_bytes()).unwrap();
            let known = client.alternatives(&uri);
            assert_eq!(known.len(), 1, "{host}");
            assert_eq!(known[0].port(), alternative, "{host}");
        }
    }

    /// A request that the alternative refuses goes to the origin, not to
    /// the alternative as a server that lists the origin.
    #[cfg(feature = "origin-frame")]
    #[tokio::test]
    async fn the_way_back_to_the_origin_is_not_the_alternative() {
        use whitetext::{HeaderValue, h2::frame::ErrorCode};

        let alternative = Arc::new(std::sync::OnceLock::new());
        let field = Arc::clone(&alternative);
        let server = tls().http2(false).bind("127.0.0.1:0").await.unwrap();
        let origin = server.local_addr().unwrap().port();
        tokio::spawn(server.serve(move |_: Request<Body>| {
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(
                HeaderName::ALT_SVC,
                HeaderValue::clone(field.get().unwrap()),
            );
            async move { Response::new(head, Body::from("origin")) }
        }));
        let own = format!("https://127.0.0.1:{origin}");
        let (other, _) = scripted(&[&own], |conn, stream_id, _| {
            conn.reset_stream(stream_id, ErrorCode::REFUSED_STREAM)
                .unwrap();
        })
        .await;
        let advertised = advertise(other).unwrap().to_header_value().unwrap();
        alternative.set(advertised).unwrap();
        // Without idle connections, each request opens one to the origin.
        let client = builder(Coalescing::SameAddress)
            .use_alternatives(true)
            .max_idle_per_host(0)
            .build();
        for _ in 0..5 {
            assert_eq!(get(&client, "127.0.0.1", origin).await, "origin");
        }
    }

    /// An alternative service that sends an `ORIGIN` frame without the
    /// origin is not for it (RFC 8336 §2.4).
    #[cfg(feature = "origin-frame")]
    #[tokio::test]
    async fn an_alternative_must_list_the_origin() {
        let config = || Server::builder().tls(Pki::new().server_config());
        let other = accept("other", config().origins(Some(Vec::new()))).await;
        let origin = accept("origin", tls().alt_svc(advertise(other))).await;
        let client = builder(Coalescing::SameAddress)
            .use_alternatives(true)
            .build();
        get(&client, "127.0.0.1", origin).await;
        get(&client, "127.0.0.1", origin).await;
        // The connection opens meanwhile.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for _ in 0..5 {
            assert_eq!(get(&client, "127.0.0.1", origin).await, "origin None");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
