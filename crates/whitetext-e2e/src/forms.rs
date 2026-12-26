//! Form and `multipart` scenarios (RFC 7578, RFC 2046).
//!
//! - `form-server <protocol> <port>` answers [`ECHO`] with a line per
//!   field of the form in the request, read as it arrives, and [`SMALL`]
//!   with the same for forms of up to [`SMALL_LIMIT`] bytes or with the
//!   response that refuses them. [`PARTS`] is a `multipart/alternative`
//!   body, sent part by part;
//! - `form-client <protocol> <base> <whitetext | httpd | nginx>` runs the
//!   client checks for that server and prints a `PASS` or `FAIL` line per
//!   check; it fails when any check failed. The suites' servers send
//!   `multipart/byteranges` for `/e2e.txt`; only httpd, with `mod_lua`,
//!   reads forms ([`LUA`]).

use std::fmt::Write as _;
use std::time::Duration;

use whitetext::client::Client;
use whitetext::form_data::{self, FieldHead, Form};
use whitetext::media_type::MediaType;
use whitetext::multipart::{self, PartSender};
use whitetext::range::ContentRange;
use whitetext::server::{self, Server};
use whitetext::{
    Body, Error, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

use crate::{BODY, H2C, MAX_BODY};

/// Answers with the fields of a form of any size.
const ECHO: &str = "/forms/echo";
/// Answers with the fields of a small form.
const SMALL: &str = "/forms/small";
/// The limit of [`SMALL`], in bytes.
const SMALL_LIMIT: usize = 1000;
/// Answers with a `multipart/alternative` body.
const PARTS: &str = "/forms/parts";
/// httpd's form handler (`peer/forms.lua`).
const LUA: &str = "/forms/lua";

/// Content up to this many bytes is echoed; longer content is summed up.
const ECHO_CONTENT: usize = 64;

/// The content of a streamed file: [`PIECE`] this many times.
const PIECES: usize = 3000;
/// CR, and what starts like a delimiter, now and then.
const PIECE: &[u8] = &{
    let mut piece = [b'\r'; 1000];
    piece[10] = b'\n';
    piece[11] = b'-';
    piece[12] = b'-';
    piece[500] = 0;
    piece[501] = 0xff;
    piece
};

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(60);

/// A line about a field: its name, file name, media type and content, each
/// with other bytes than visible ASCII and spaces escaped.
fn line(head: &FieldHead, content: &str) -> String {
    let filename = head
        .filename_bytes()
        .map_or("-".into(), |name| name.escape_ascii().to_string());
    format!(
        "{}|{filename}|{}|{content}\n",
        head.name_bytes().escape_ascii(),
        head.media_type()
    )
}

/// Content that is not echoed: its length and the sum of its bytes.
fn summary(len: usize, sum: u64) -> String {
    format!("{len} bytes, sum {sum}")
}

/// Runs the client checks for `server` at `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str, server: &str) -> Result<(), String> {
    let client = Client::builder()
        .http2_prior_knowledge(protocol == H2C)
        .build();
    let checks = async {
        let mut failed = Vec::new();
        let mut check = |name: &str, result: Result<(), String>| match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name.to_owned());
            }
        };
        match server {
            "whitetext" => {
                check("echo", echo(&client, base).await);
                check("streamed file", streamed(&client, base).await);
                check("refusals", refusals(&client, base).await);
                check("alternatives", alternatives(&client, base).await);
            }
            "httpd" => {
                check("byteranges", byteranges(&client, base).await);
                check("form", lua(&client, base).await);
            }
            "nginx" => check("byteranges", byteranges(&client, base).await),
            _ => return Err(format!("unknown server `{server}`")),
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

/// Sends a request and checks the status of its response.
async fn send(
    client: &Client,
    uri: &str,
    method: Method,
    headers: HeaderMap,
    body: Body,
    status: StatusCode,
) -> Result<Response<Body>, String> {
    let target = Uri::from_bytes(uri.as_bytes()).map_err(|error| format!("{uri}: {error}"))?;
    let mut head = RequestHead::from_uri(method, target);
    head.headers = headers;
    let response = client.request(Request::new(head, body)).await;
    expect(uri, response, status)
}

fn expect(
    uri: &str,
    response: Result<Response<Body>, Error>,
    status: StatusCode,
) -> Result<Response<Body>, String> {
    let response = response.map_err(|error| format!("{uri}: {error}"))?;
    if response.head.status == status {
        Ok(response)
    } else {
        Err(format!(
            "{uri}: {}, expected {status}",
            response.head.status
        ))
    }
}

/// Checks that the body of `response` is `expected`.
async fn body_is(response: Response<Body>, expected: &str) -> Result<(), String> {
    let body = response
        .body
        .collect_limited(MAX_BODY)
        .await
        .map_err(|error| format!("body: {error}"))?;
    if body == expected.as_bytes() {
        Ok(())
    } else {
        Err(format!(
            "{:?}, expected {expected:?}",
            String::from_utf8_lossy(&body)
        ))
    }
}

fn media(text: &'static str) -> MediaType {
    MediaType::parse(text.as_bytes()).unwrap_or_else(|_| unreachable!("a valid media type"))
}

/// Names and content that need care: other scripts, quotes, line breaks,
/// a delimiter that is not one, several files of one name, an empty file.
async fn echo(client: &Client, base: &str) -> Result<(), String> {
    let form = Form::new()
        .text("이름", "홍길동")
        .text("q\"uote\r\n", "--b\r\n--")
        .file(
            "file",
            "a \\ b.txt",
            media("text/plain; charset=utf-8"),
            "1",
        )
        .file("file", "", media("application/octet-stream"), "");
    let mut expected = String::new();
    for (field, name) in form.fields.iter().zip([
        "이름".as_bytes().escape_ascii().to_string(),
        "q%22uote%0D%0A".to_owned(),
        "file".to_owned(),
        "file".to_owned(),
    ]) {
        let content = field.data.escape_ascii().to_string();
        let line = line(&field.head, &content);
        let (_, rest) = line.split_once('|').unwrap_or_default();
        let _ = write!(expected, "{name}|{rest}");
    }
    let uri = format!("{base}{ECHO}");
    let response = client.post_form(&uri, &form).await;
    body_is(expect(&uri, response, StatusCode::OK)?, &expected).await?;
    // The server that keeps the form in memory reads the same.
    let uri = format!("{base}{SMALL}");
    let response = client.post_form(&uri, &form).await;
    body_is(expect(&uri, response, StatusCode::OK)?, &expected).await
}

/// A file that neither side holds in memory, of unknown length.
async fn streamed(client: &Client, base: &str) -> Result<(), String> {
    let boundary = multipart::random_boundary().map_err(|error| error.to_string())?;
    let headers = content_type(&boundary, "form-data")?;
    let (sender, body) = multipart::channel(boundary, 4);
    let head = FieldHead::file("file", "large.bin", media("application/octet-stream"));
    let sum = PIECE.iter().map(|&b| u64::from(b)).sum::<u64>() * PIECES as u64;
    let expected = line(&head, &summary(PIECE.len() * PIECES, sum));
    let uri = format!("{base}{ECHO}");
    let request = send(client, &uri, Method::POST, headers, body, StatusCode::OK);
    let (sent, response) = tokio::join!(large_file(sender, &head), request);
    body_is(response?, &expected).await?;
    sent.map_err(|error| format!("sending: {error}"))
}

async fn large_file(mut sender: PartSender, head: &FieldHead) -> Result<(), Error> {
    sender.part(&head.to_headers()).await?;
    for _ in 0..PIECES {
        sender.send_data(PIECE).await?;
    }
    sender.finish().await
}

fn content_type(boundary: &multipart::Boundary, subtype: &str) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CONTENT_TYPE,
        boundary
            .multipart_type(subtype)
            .map_err(|error| error.to_string())?,
    );
    Ok(headers)
}

/// What is not a form, not complete or too large is refused.
async fn refusals(client: &Client, base: &str) -> Result<(), String> {
    let uri = format!("{base}{SMALL}");
    for (content_type, content, status) in [
        ("text/plain", "", StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (
            "multipart/form-data; boundary=b",
            "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\ncut",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut headers = HeaderMap::new();
        let value = HeaderValue::from_static(content_type);
        headers.append(HeaderName::CONTENT_TYPE, value);
        let body = Body::from(content);
        let response = send(client, &uri, Method::POST, headers, body, status).await?;
        body_is(response, "").await?;
    }
    let form = Form::new().text("a", "a".repeat(SMALL_LIMIT));
    let response = client.post_form(&uri, &form).await;
    expect(&uri, response, StatusCode::CONTENT_TOO_LARGE)?;
    Ok(())
}

/// The parts of a `multipart/alternative` body and the choice among them.
async fn alternatives(client: &Client, base: &str) -> Result<(), String> {
    let uri = format!("{base}{PARTS}");
    let parts = parts(client, &uri, HeaderMap::new(), StatusCode::OK).await?;
    let types: Vec<MediaType> = parts
        .iter()
        .filter_map(|(headers, _)| MediaType::try_from(headers.get(HeaderName::CONTENT_TYPE)?).ok())
        .collect();
    let best = multipart::best_alternative(&types, |media| media.type_() == "text");
    let content = best.and_then(|best| parts.get(best)).map(|(_, data)| data);
    if types.len() == 3 && content.is_some_and(|data| data == BODY.as_bytes()) {
        Ok(())
    } else {
        Err(format!("parts {parts:?}, chose {best:?}"))
    }
}

/// Two ranges of `/e2e.txt` come in one `multipart/byteranges` response.
async fn byteranges(client: &Client, base: &str) -> Result<(), String> {
    let uri = format!("{base}/e2e.txt");
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::RANGE,
        HeaderValue::from_static("bytes=0-4,10-12"),
    );
    let parts = parts(client, &uri, headers, StatusCode::PARTIAL_CONTENT).await?;
    if parts.len() != 2 {
        return Err(format!("{} parts, expected 2", parts.len()));
    }
    for ((headers, data), (from, to)) in parts.iter().zip([(0, 4), (10, 12)]) {
        let range = headers
            .get(HeaderName::CONTENT_RANGE)
            .and_then(|range| ContentRange::parse(range.as_bytes()).ok());
        let expected = format!("bytes {from}-{to}/{}", BODY.len());
        if range != ContentRange::parse(expected.as_bytes()).ok() {
            return Err(format!("{range:?}, expected {expected}"));
        }
        if data != &BODY.as_bytes()[from..=to] {
            return Err(format!("{range:?} with {data:?}"));
        }
    }
    Ok(())
}

/// The parts of the response to a `GET` request.
async fn parts(
    client: &Client,
    uri: &str,
    headers: HeaderMap,
    status: StatusCode,
) -> Result<Vec<(HeaderMap, Vec<u8>)>, String> {
    let response = send(client, uri, Method::GET, headers, Body::empty(), status).await?;
    let limits = multipart::Limits::default();
    let mut reader = multipart::Reader::new(&response.head.headers, response.body, limits)
        .map_err(|error| format!("{uri}: Content-Type: {error}"))?;
    let mut parts = Vec::new();
    let failed = |error: Error| format!("{uri}: {error}");
    while let Some(part) = reader.next_part().await.map_err(failed)? {
        let headers = part.headers().clone();
        parts.push((
            headers,
            part.collect_limited(MAX_BODY).await.map_err(failed)?,
        ));
    }
    Ok(parts)
}

/// httpd reads a form of the client: `mod_lua` splits it into names and
/// values, and the handler prints them sorted by name.
async fn lua(client: &Client, base: &str) -> Result<(), String> {
    let form = Form::new()
        .text("text", "a=b & c")
        .text("한글", "값")
        .file("file", "1.txt", media("text/plain"), "one\r\n--\r\n")
        .file("file", "2.txt", media("text/plain"), "two");
    let uri = format!("{base}{LUA}");
    let response = client.post_form(&uri, &form).await;
    let expected = "file=one\r\n--\r\n\nfile=two\ntext=a=b & c\n한글=값\n";
    body_is(expect(&uri, response, StatusCode::OK)?, expected).await
}

/// Serves the form paths on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = Server::builder()
        .http2(protocol == H2C)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("form server on port {port} ({protocol})");
    server
        .serve(answer)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request
        .head
        .path
        .as_ref()
        .map_or("", |p| p.path())
        .to_owned();
    eprintln!("{} {path} {}", request.method(), request.head.version);
    let lines = match (path.as_str(), *request.method() == Method::POST) {
        (PARTS, false) => return alternative_body(),
        (ECHO, true) => echo_fields(request).await,
        (SMALL, true) => {
            let limits = form_data::Limits::default();
            server::form_data::read(request, limits, SMALL_LIMIT)
                .await
                .map(|form| {
                    let line = |field: &form_data::Field| {
                        line(&field.head, &field.data.escape_ascii().to_string())
                    };
                    form.fields.iter().map(line).collect()
                })
        }
        _ => return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
    };
    match lines {
        Ok(lines) => Response::new(ResponseHead::new(StatusCode::OK), Body::from(lines)),
        Err(refusal) => refusal,
    }
}

/// A line for each field of a form of any size.
async fn echo_fields(request: Request<Body>) -> Result<String, Response<Body>> {
    let refusal = |error: Error| {
        eprintln!("refused: {error}");
        server::form_data::refusal(&error)
    };
    let limits = form_data::Limits::default();
    let mut reader = form_data::Reader::new(&request.head.headers, request.body, limits)
        .map_err(|error| refusal(whitetext::ErrorKind::Form(error).into()))?;
    let mut lines = String::new();
    while let Some(mut field) = reader.next_field().await.map_err(refusal)? {
        let mut start = Vec::new();
        let mut len = 0;
        let mut sum = 0;
        while let Some(data) = field.data().await {
            let data = data.map_err(refusal)?;
            len += data.len();
            sum += data.iter().map(|&b| u64::from(b)).sum::<u64>();
            if len <= ECHO_CONTENT {
                start.extend(data);
            }
        }
        let content = if len <= ECHO_CONTENT {
            start.escape_ascii().to_string()
        } else {
            summary(len, sum)
        };
        lines.push_str(&line(field.head(), &content));
    }
    Ok(lines)
}

/// Text, better text, and an image that a client of text cannot show.
fn alternative_body() -> Response<Body> {
    let boundary = match multipart::random_boundary() {
        Ok(boundary) => boundary,
        Err(error) => {
            eprintln!("no random boundary: {error}");
            let head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
            return Response::new(head, Body::empty());
        }
    };
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers = content_type(&boundary, "alternative").unwrap_or_default();
    let (mut sender, body) = multipart::channel(boundary, 1);
    tokio::spawn(async move {
        for (media, data) in [
            ("text/plain", "plain"),
            ("text/html", BODY),
            ("image/png", "\u{89}PNG"),
        ] {
            let mut headers = HeaderMap::new();
            headers.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static(media));
            sender.part(&headers).await?;
            sender.send_data(data).await?;
        }
        sender.finish().await
    });
    Response::new(head, body)
}
