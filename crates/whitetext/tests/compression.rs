//! Content codings of bodies and of the client.

#![cfg(all(feature = "gzip", feature = "zstd"))]
#![allow(clippy::unwrap_used)]

use whitetext::compression::{
    ContentCoding, DecodeError, DecodeOptions, EncodeOptions, content_codings, decode_body,
    encode_body, encode_request,
};
use whitetext::{Body, ErrorKind, Frame, HeaderMap, HeaderName, HeaderValue, Method};
use whitetext::{Request, RequestHead, Uri};

fn text(len: usize) -> Vec<u8> {
    b"whitetext encodes and decodes content. "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// A body that is not in memory.
fn streamed(data: Vec<u8>, trailers: Option<HeaderMap>) -> Body {
    let (mut tx, body) = Body::channel(1);
    tokio::spawn(async move {
        for piece in data.chunks(10_000) {
            if tx.send_data(piece).await.is_err() {
                return;
            }
        }
        match trailers {
            Some(trailers) => tx.send_trailers(trailers).await.unwrap(),
            None => tx.finish(),
        }
    });
    body
}

fn encode(body: Body, coding: ContentCoding) -> Body {
    encode_body(body, coding, &EncodeOptions::new()).unwrap()
}

fn decode(body: Body, codings: &[&str]) -> Body {
    decode_body(body, codings, &DecodeOptions::new()).unwrap()
}

#[tokio::test]
async fn bodies() {
    for len in [0, 1, 5000, 1 << 20] {
        for coding in ContentCoding::supported() {
            for body in [Body::from(text(len)), streamed(text(len), None)] {
                let decoded = decode(encode(body, coding), &[coding.name()]);
                assert!(decoded.collect().await.unwrap() == text(len));
            }
        }
    }
    let encoded = encode(Body::from(text(5000)), ContentCoding::Gzip);
    assert!(encoded.length().is_some_and(|length| length < 500));
    let twice = encode(
        encode(streamed(text(5000), None), ContentCoding::Gzip),
        ContentCoding::Zstd,
    );
    assert_eq!(twice.length(), None);
    let decoded = decode(twice, &["gzip", "zstd"]);
    assert_eq!(decoded.collect().await.unwrap(), text(5000));
}

/// A `frame` future that is dropped loses nothing.
#[tokio::test]
async fn cancelled_reads() {
    for coding in ContentCoding::supported() {
        let mut body = decode(
            encode(streamed(text(300_000), None), coding),
            &[coding.name()],
        );
        let mut data = Vec::new();
        loop {
            let frame = tokio::select! {
                biased;
                frame = body.frame() => frame,
                () = tokio::task::yield_now() => continue,
            };
            match frame {
                Some(frame) => match frame.unwrap() {
                    Frame::Data(piece) => data.extend_from_slice(&piece),
                    Frame::Trailers(_) => unreachable!(),
                },
                None => break,
            }
        }
        assert!(data == text(300_000), "{coding}");
    }
}

#[tokio::test]
async fn trailers_come_last() {
    let mut trailers = HeaderMap::new();
    for (name, value) in [("x-sum", "7"), ("content-digest", "sha-256=:AA==:")] {
        trailers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    let encoded = encode(streamed(text(50_000), Some(trailers)), ContentCoding::Gzip);
    let mut decoded = decode(encoded, &["gzip"]);
    let mut data = Vec::new();
    while let Some(piece) = decoded.data().await {
        data.extend(piece.unwrap());
    }
    assert!(data == text(50_000));
    let trailers = decoded.trailers().unwrap();
    assert_eq!(trailers.get("x-sum").unwrap(), "7");
    assert!(trailers.get("content-digest").is_none());
}

#[tokio::test]
async fn data_is_flushed_when_there_is_no_more() {
    let (mut tx, body) = Body::channel(4);
    let mut decoded = decode(encode(body, ContentCoding::Gzip), &["gzip"]);
    for message in ["one", "two", "three"] {
        tx.send_data(message).await.unwrap();
        assert_eq!(decoded.data().await.unwrap().unwrap(), message.as_bytes());
    }
    tx.finish();
    assert!(decoded.data().await.is_none());
}

#[tokio::test]
async fn invalid_content_ends_the_body() {
    let encoded = encode(Body::from(text(100_000)), ContentCoding::Gzip);
    let encoded = encoded.collect().await.unwrap();

    let mut short = decode(Body::from(encoded[..encoded.len() - 1].to_vec()), &["gzip"]);
    let error = loop {
        match short.frame().await.unwrap() {
            Ok(Frame::Data(_)) => {}
            Ok(Frame::Trailers(_)) => panic!("trailers"),
            Err(error) => break error,
        }
    };
    assert!(matches!(
        error.kind(),
        ErrorKind::ContentCoding(DecodeError::Truncated)
    ));
    assert!(short.frame().await.is_none());

    let options = DecodeOptions::new().max_output(Some(99_999));
    let long = decode_body(Body::from(encoded), &["gzip"], &options).unwrap();
    assert!(matches!(
        long.collect().await.unwrap_err().into_kind(),
        ErrorKind::ContentCoding(DecodeError::OutputLimit)
    ));

    // An error of the source stays what it is.
    let (mut tx, body) = Body::channel(1);
    tx.send_data([0x1f, 0x8b]).await.unwrap();
    drop(tx);
    assert!(matches!(
        decode(body, &["gzip"])
            .collect()
            .await
            .unwrap_err()
            .into_kind(),
        ErrorKind::BodyIncomplete
    ));
    assert!(decode_body(Body::empty(), &["compress"], &DecodeOptions::new()).is_err());
}

#[tokio::test]
async fn requests() {
    let uri = Uri::from_bytes(b"http://localhost/").unwrap();
    let mut head = RequestHead::from_uri(Method::POST, uri.clone());
    for (name, value) in [
        ("content-length", "5000"),
        ("repr-digest", "sha-256=:AA==:"),
        ("content-type", "text/plain"),
    ] {
        head.headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    let request = Request::new(head, Body::from(text(5000)));
    let request = encode_request(request, ContentCoding::Zstd, &EncodeOptions::new()).unwrap();
    assert_eq!(content_codings(request.headers()), ["zstd"]);
    assert_eq!(request.headers().len(), 2);
    let body = decode(request.body, &["zstd"]).collect().await.unwrap();
    assert_eq!(body, text(5000));

    let get = Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty());
    let get = encode_request(get, ContentCoding::Gzip, &EncodeOptions::new()).unwrap();
    assert!(get.headers().is_empty());
    assert!(get.body.is_empty());
}

#[cfg(feature = "h1")]
mod client {
    use std::net::SocketAddr;

    use whitetext::client::{Builder, Client};
    use whitetext::server::Server;
    use whitetext::{Response, ResponseHead, StatusCode};

    use super::*;

    /// Answers with the `Accept-Encoding` it got in `x-accept`, and content
    /// that depends on the path.
    async fn serve(request: Request<Body>) -> Response<Body> {
        let mut head = ResponseHead::new(StatusCode::OK);
        if let Some(accept) = request.headers().get(HeaderName::ACCEPT_ENCODING) {
            head.headers
                .insert(HeaderName::from_static("x-accept"), accept.clone());
        }
        let mut code = |names: &'static str| {
            head.headers.insert(
                HeaderName::CONTENT_ENCODING,
                HeaderValue::from_static(names),
            );
        };
        let path = request.head.path.clone().unwrap();
        let body = match path.as_str() {
            "/plain" => Body::from(text(5000)),
            "/gzip" => {
                code("gzip");
                encode(Body::from(text(5000)), ContentCoding::Gzip)
            }
            "/twice" => {
                code("gzip, zstd");
                let gzip = encode(streamed(text(200_000), None), ContentCoding::Gzip);
                encode(gzip, ContentCoding::Zstd)
            }
            "/unknown" => {
                code("compress");
                Body::from("LZW")
            }
            _ => {
                code("gzip");
                Body::from("not gzip")
            }
        };
        Response::new(head, body)
    }

    async fn get(client: &Client, addr: SocketAddr, path: &str) -> Response<Body> {
        client.get(&format!("http://{addr}{path}")).await.unwrap()
    }

    async fn check(builder: Builder) {
        let server = Server::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve(serve));
        let client = builder.decompress(DecodeOptions::new()).build();

        for (path, len) in [("/plain", 5000), ("/gzip", 5000), ("/twice", 200_000)] {
            let response = get(&client, addr, path).await;
            let accept = response.headers().get("x-accept").unwrap();
            assert!(accept.to_str().unwrap().contains("zstd, gzip"));
            assert!(!response.headers().contains(HeaderName::CONTENT_ENCODING));
            assert!(path == "/plain" || !response.headers().contains(HeaderName::CONTENT_LENGTH));
            assert!(response.body.collect().await.unwrap() == text(len));
        }

        let response = get(&client, addr, "/unknown").await;
        assert_eq!(content_codings(response.headers()), ["compress"]);
        assert_eq!(response.body.collect().await.unwrap(), b"LZW");

        let response = get(&client, addr, "/broken").await;
        assert!(matches!(
            response.body.collect().await.unwrap_err().into_kind(),
            ErrorKind::ContentCoding(DecodeError::Malformed(_))
        ));

        // Requests that say themselves what they want, and those for a part,
        // get what the server sends; `HEAD` has nothing to decode.
        let uri = Uri::from_bytes(format!("http://{addr}/gzip").as_bytes()).unwrap();
        for (method, field, accept) in [
            (Method::GET, Some(("accept-encoding", "gzip")), Some("gzip")),
            (Method::GET, Some(("range", "bytes=0-1")), None),
            (Method::HEAD, None, Some("")),
        ] {
            let mut head = RequestHead::from_uri(method, uri.clone());
            if let Some((name, value)) = field {
                head.headers.insert(
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                );
            }
            let response = client.request(Request::new(head, Body::empty())).await;
            let response = response.unwrap();
            assert_eq!(content_codings(response.headers()), ["gzip"]);
            let sent = response.headers().get("x-accept");
            assert_eq!(sent.is_some(), accept.is_some());
            if let Some(accept) = accept {
                assert!(sent.unwrap().to_str().unwrap().contains(accept));
            }
        }
    }

    #[tokio::test]
    async fn http1() {
        check(Client::builder()).await;
    }

    #[cfg(feature = "h2")]
    #[tokio::test]
    async fn http2() {
        check(Client::builder().http2_prior_knowledge(true)).await;
    }

    #[tokio::test]
    async fn off_by_default() {
        let server = Server::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve(serve));
        let response = get(&Client::new(), addr, "/gzip").await;
        assert!(response.headers().get("x-accept").is_none());
        assert_eq!(content_codings(response.headers()), ["gzip"]);
    }

    /// The cache keeps the encoded response, and serves it decoded.
    #[cfg(feature = "cache")]
    #[tokio::test]
    async fn cached() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use whitetext::client::MemoryCache;

        let server = Server::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        tokio::spawn(server.serve(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            async {
                let mut response = serve(request).await;
                for (name, value) in [
                    (HeaderName::CACHE_CONTROL, "max-age=60"),
                    (HeaderName::VARY, "accept-encoding"),
                ] {
                    let value = HeaderValue::from_static(value);
                    response.head.headers.insert(name, value);
                }
                response
            }
        }));
        let client = Client::builder()
            .cache(MemoryCache::new(1 << 20))
            .decompress(DecodeOptions::new())
            .build();
        for _ in 0..3 {
            let response = get(&client, addr, "/gzip").await;
            assert!(!response.headers().contains(HeaderName::CONTENT_ENCODING));
            assert_eq!(response.body.collect().await.unwrap(), text(5000));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
