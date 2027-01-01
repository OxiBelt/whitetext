//! The message protection scenarios (`tests/e2e/protection.py`): message
//! signatures (RFC 9421), encrypted content (RFC 8188) and HOBA
//! authentication (RFC 7486), and with them those of Web Bot Auth
//! ([`bots`]).
//!
//! - `protection-server <protocol> <port> <host>`: answers `POST`
//!   [`SIGNED_PATH`] signed by the key of [`CLIENT_KEY`] with a response
//!   signed by that of [`SERVER_KEY`], and others with 403; `POST`
//!   [`ENCRYPTED_PATH`] with encrypted content with encrypted content, and
//!   others with 415; and [`HOBA_PATH`] with the name of the device to the
//!   clients that registered a key at the well-known URIs of HOBA. `host` is
//!   the name that clients reach it by, which HOBA signatures cover;
//! - `protection-client <protocol> <base> <case>`: runs a case of
//!   [`client`], and prints the status, a newline, the HTTP version, a
//!   newline and the content.
//!
//! The keys are those of the run's PKI (`tests/e2e/gen-pki.sh`), but for that
//! of the encrypted content.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, PoisonError};

use whitetext::client::{HobaAuthenticator, ProtectionSpace};
use whitetext::encryption::{Decryption, Encryption, EncryptionKey};
use whitetext::message_signatures::{MessageSigner, MessageVerifier, VerifyKeys};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::crypto::{
    PrivateKeyFormat, PublicKeyFormat, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use whitetext::security::hoba::{HOBAREG, HobaChallenge, Hobareg, Registration};
use whitetext::security::signatures::Verified;
use whitetext::server::{
    Decrypt, Encrypt, HobaChallenges, HobaEndpoints, HobaRegistration, RequireHoba,
    RequireSignature, Service, SignResponses,
};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::{CLIENT_TIMEOUT, MAX_BODY, auth, bots, transport};

/// The path of signed messages.
const SIGNED_PATH: &str = "/signed";
/// The path of encrypted content.
const ENCRYPTED_PATH: &str = "/encrypted";
/// The path for clients that authenticate with HOBA.
const HOBA_PATH: &str = "/hoba";
/// The identifier of the client's signing key, an Ed25519 one.
const CLIENT_KEY: &str = "e2e-client";
/// The identifier of the server's signing key, an ECDSA P-256 one.
const SERVER_KEY: &str = "e2e-server";
/// The identifier and the material of the key of encrypted content.
const CONTENT_KEY: (&str, &str) = ("e2e-content", "whitetext-e2e material");
/// The content that the client sends.
const CONTENT: &str = "a note";
/// The name of the client's device.
const DEVICE: &str = "whitetext";

/// The record size of encrypted content, so that there are several.
const RECORD_SIZE: u32 = 24;

fn text(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    Response::new(ResponseHead::new(status), body.into())
}

fn algorithm(name: &str) -> SignatureAlgorithm {
    match name {
        "ed25519" => SignatureAlgorithm::Ed25519,
        "p256" => SignatureAlgorithm::EcdsaP256Sha256,
        _ => SignatureAlgorithm::RsaPkcs1v15Sha256,
    }
}

/// The private key `name` of the run.
pub(crate) fn private_key(name: &str) -> Result<Box<dyn SigningKey>, String> {
    let path = format!("/pki/concealed-{name}.key.der");
    let key = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    provider()
        .signature(algorithm(name))
        .and_then(|scheme| scheme.signing_key(PrivateKeyFormat::Pkcs8Der, &key))
        .map_err(|error| format!("{path}: {error}"))
}

/// A verifier that knows the public key `name` of the run as `id`.
fn verifier(id: &str, name: &str) -> Result<MessageVerifier, String> {
    let path = format!("/pki/concealed-{name}.pub.der");
    let key = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    let key = provider()
        .signature(algorithm(name))
        .and_then(|scheme| scheme.verifying_key(PublicKeyFormat::SpkiDer, &key))
        .map_err(|error| format!("{path}: {error}"))?;
    let keys = VerifyKeys::new().with_key(id, key);
    Ok(MessageVerifier::new(provider(), keys))
}

fn content_key(id: &str) -> Result<EncryptionKey, String> {
    EncryptionKey::new(id, CONTENT_KEY.1).map_err(|error| error.to_string())
}

fn encryption(id: &str) -> Result<Encryption, String> {
    Encryption::new(provider(), content_key(id)?)
        .record_size(RECORD_SIZE)
        .map_err(|error| error.to_string())
}

fn decryption() -> Result<Decryption, String> {
    Ok(Decryption::new(provider(), [content_key(CONTENT_KEY.0)?]))
}

/// Answers with `what` and the content of the request, or 400 if it is not
/// good to its end.
async fn echo(what: &str, body: Body) -> Response<Body> {
    match body.collect_limited(MAX_BODY).await {
        Ok(content) => {
            let content = String::from_utf8_lossy(&content);
            text(StatusCode::OK, format!("{what}: {content}\n"))
        }
        Err(error) => text(StatusCode::BAD_REQUEST, format!("{error}\n")),
    }
}

/// [`SIGNED_PATH`].
fn signed() -> Result<impl Service, String> {
    let signer = MessageSigner::new(provider(), private_key("p256")?).keyid(SERVER_KEY);
    let verifier = verifier(CLIENT_KEY, "ed25519")?;
    let service = |request: Request<Body>, verified: Verified| async move {
        let who = verified.params().keyid().unwrap_or_default();
        echo(&format!("signed by {who}"), request.body).await
    };
    let service = RequireSignature::new(verifier, service);
    Ok(SignResponses::new(signer, service))
}

/// [`ENCRYPTED_PATH`].
fn encrypted() -> Result<impl Service, String> {
    let encryption = encryption(CONTENT_KEY.0)?;
    let service = |request: Request<Body>| echo("decrypted", request.body);
    let service = Decrypt::new(decryption()?, service);
    let select = move |_: &RequestHead| Some(encryption.clone());
    Ok(Encrypt::new(select, service))
}

/// [`HOBA_PATH`] and the well-known URIs of HOBA of `origin`.
fn hoba(origin: &str) -> Result<impl Service, String> {
    let mut secret = [0; 32];
    provider()
        .random
        .fill(&mut secret)
        .map_err(|error| error.to_string())?;
    let challenges =
        HobaChallenges::new(provider(), &secret, origin).map_err(|error| error.to_string())?;
    let challenges = Arc::new(challenges);
    // The name of the device and the key, by its identifier.
    let keys = Arc::new(Mutex::new(
        HashMap::<String, (String, Arc<dyn VerifyingKey>)>::new(),
    ));
    let known = Arc::clone(&keys);
    let service = RequireHoba::new(
        Arc::clone(&challenges),
        move |kid: &str| {
            let known = known.lock().unwrap_or_else(PoisonError::into_inner);
            known.get(kid).cloned()
        },
        |_: Request<Body>, device: String| async move {
            text(StatusCode::OK, format!("hello {device}\n"))
        },
    );
    let register = move |_: Request<Body>, new: HobaRegistration| {
        let mut keys = keys.lock().unwrap_or_else(PoisonError::into_inner);
        let status = match keys.entry(new.kid) {
            Entry::Vacant(entry) => {
                entry.insert((new.device.unwrap_or_default(), new.key));
                StatusCode::CREATED
            }
            Entry::Occupied(_) => StatusCode::CONFLICT,
        };
        async move {
            let mut response = text(status, Body::empty());
            if status == StatusCode::CREATED {
                let done = HeaderValue::from_static(Hobareg::RegOk.as_str());
                response.headers_mut().insert(HOBAREG, done);
            }
            response
        }
    };
    Ok(HobaEndpoints::new(
        provider(),
        challenges,
        register,
        service,
    ))
}

/// Runs the server of `protocol`, which is over TLS, on `port` until it
/// fails.
pub(crate) async fn server(protocol: &str, port: u16, host: &str) -> Result<(), String> {
    let origin = format!("{}://{host}:{port}", transport::scheme(protocol));
    let services = Arc::new((signed()?, encrypted()?, hoba(&origin)?));
    let service = move |request: Request<Body>| {
        let services = Arc::clone(&services);
        async move {
            let (signed, encrypted, hoba) = &*services;
            let path = request.head.path.as_ref().map_or("", |path| path.path());
            match path {
                SIGNED_PATH => signed.call(request).await,
                ENCRYPTED_PATH => encrypted.call(request).await,
                "/" => text(StatusCode::NOT_FOUND, Body::empty()),
                _ => hoba.call(request).await,
            }
        }
    };
    let service = bots::service(&format!("{host}:{port}"), service)?;
    let server = transport::server(protocol)?
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("listening on port {port} (message protection)");
    server
        .serve(service)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

/// `POST`s [`CONTENT`] to `url`.
fn post(url: &str) -> Result<Request<Body>, String> {
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|error| format!("{url}: {error}"))?;
    let mut head = RequestHead::from_uri(Method::POST, uri);
    let plain = HeaderValue::from_static("text/plain");
    head.headers.insert(HeaderName::CONTENT_TYPE, plain);
    Ok(Request::new(head, Body::from(CONTENT)))
}

/// Runs `case` against the server at `base`:
///
/// - `signed` signs the request and requires a signature of the response;
///   `unknown-key` signs with a key identifier that the server does not
///   know, and `changed` sends other content than it signed;
/// - `encrypted` encrypts the request and decrypts the response;
///   `unknown-content-key` does so with the identifier of a key that the
///   server does not know, and `plain` does not encrypt it;
/// - `hoba` registers a key and uses it ([`hoba_client`]);
/// - `bot` and the like are those of an agent ([`bots::client`]).
pub(crate) async fn client(protocol: &str, base: &str, case: &str) -> Result<String, String> {
    let exchange = async {
        let builder = transport::client(protocol)?;
        if case == "hoba" {
            return hoba_client(protocol, base).await;
        }
        if case.starts_with("bot") {
            return bots::client(builder, base, case).await;
        }
        let space = ProtectionSpace::new(auth::origin(base)?).map_err(|error| error.to_string())?;
        let signer = |id: &str| {
            let key = private_key("ed25519")?;
            Ok::<_, String>(MessageSigner::new(provider(), key).keyid(id))
        };
        let path = match case {
            "signed" | "changed" | "unknown-key" => SIGNED_PATH,
            _ => ENCRYPTED_PATH,
        };
        let mut request = post(&format!("{base}{path}"))?;
        let builder = match case {
            "signed" | "unknown-key" => {
                let id = if case == "signed" {
                    CLIENT_KEY
                } else {
                    "nobody"
                };
                builder
                    .sign_requests(space.clone(), signer(id)?)
                    .verify_responses(space, verifier(SERVER_KEY, "p256")?)
            }
            "changed" => {
                let signed = signer(CLIENT_KEY)?.sign_request(request);
                request = signed.map_err(|error| error.to_string())?;
                request.body = Body::from("another");
                builder
            }
            "encrypted" | "unknown-content-key" => {
                let id = if case == "encrypted" {
                    CONTENT_KEY.0
                } else {
                    "nobody"
                };
                let encrypted = encryption(id)?.encrypt_request(request);
                request = encrypted.map_err(|error| error.to_string())?;
                builder.decrypt(decryption()?)
            }
            "plain" => builder.decrypt(decryption()?),
            _ => return Err(format!("unknown case {case}")),
        };
        let response = builder.build().request(request).await;
        let response = response.map_err(|error| format!("request failed: {error}"))?;
        show(response, "").await
    };
    tokio::time::timeout(CLIENT_TIMEOUT, exchange)
        .await
        .map_err(|_| format!("no response within {CLIENT_TIMEOUT:?}"))?
}

/// The output for `response`, with `lines` before its content.
pub(crate) async fn show(response: Response<Body>, lines: &str) -> Result<String, String> {
    let (status, version) = (response.status().as_u16(), response.head.version);
    let body = response.body.collect_limited(MAX_BODY).await;
    let body = body.map_err(|error| format!("request failed: {error}"))?;
    let version = version.as_str().trim_start_matches("HTTP/");
    let body = String::from_utf8_lossy(&body);
    Ok(format!("{status}\n{version}\n{lines}{body}"))
}

/// Asks for [`HOBA_PATH`] with a key that the server does not know, registers
/// it, asks again, once more with a challenge that it got before, then with
/// the same signature and with one for another origin, and logs out. The
/// output is that of the last request, with a line for each of the
/// others before its content.
async fn hoba_client(protocol: &str, base: &str) -> Result<String, String> {
    let failed = |error: whitetext::Error| format!("request failed: {error}");
    let wrong = |error: whitetext::security::hoba::Error| error.to_string();
    let space = ProtectionSpace::new(auth::origin(base)?).map_err(failed)?;
    let key: Arc<dyn SigningKey> = private_key("rsa-pss")?.into();
    let authenticator =
        |space| HobaAuthenticator::new(provider(), space, Arc::clone(&key)).map_err(wrong);
    // One that answers no challenge.
    let plain = transport::client(protocol)?.build();
    let client = transport::client(protocol)?
        .authenticator(authenticator(space.clone())?)
        .build();
    let url = format!("{base}{HOBA_PATH}");
    let mut lines = String::new();

    let response = client.get(&url).await.map_err(failed)?;
    lines += &format!("unknown: {}\n", response.status().as_u16());
    let registration = Registration::new(&*key.verifying_key())
        .and_then(|registration| registration.with_device(DEVICE))
        .map_err(wrong)?;
    let response = client.hoba_register(base, &registration).await;
    let response = response.map_err(failed)?;
    let state = Hobareg::of_response(response.status(), response.headers());
    lines += &format!("registered: {}\n", state.map_or("no", Hobareg::as_str));
    let response = client.get(&url).await.map_err(failed)?;
    lines += &format!("known: {}\n", response.status().as_u16());

    let other = ProtectionSpace::new("https://other.example").map_err(failed)?;
    let mut value = HeaderValue::from_static("");
    for (name, space) in [
        ("fresh challenge", Some(space)),
        ("used challenge", None),
        ("other origin", Some(other)),
    ] {
        if let Some(space) = space {
            let challenge = plain.hoba_challenge(base).await.map_err(failed)?;
            let challenge = challenge.ok_or("no challenge")?;
            let challenge = HobaChallenge::with_challenge(&challenge, 0).map_err(wrong)?;
            let credentials = authenticator(space)?.answer(&challenge).map_err(wrong)?;
            value = credentials.to_header_value();
        }
        let uri = Uri::from_bytes(url.as_bytes()).map_err(|error| error.to_string())?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        head.headers
            .insert(HeaderName::AUTHORIZATION, value.clone());
        let request = Request::new(head, Body::empty());
        let response = plain.request(request).await.map_err(failed)?;
        lines += &format!("{name}: {}\n", response.status().as_u16());
    }

    let response = client.hoba_logout(base).await.map_err(failed)?;
    show(response, &lines).await
}
