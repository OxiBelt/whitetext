# whitetext

An HTTP library with high-level and low-level APIs for HTTP/1.1 and HTTP/2
(`h2` over TLS and `h2c` over cleartext TCP). HTTP/3 will follow once the
QUIC library it builds on exists.

This is the crate applications depend on. Its root holds the shared HTTP
types and the high-level API on Tokio: `client::Client`, with a pool of
persistent connections, `server::Server`, which answers requests with a
`server::Service`, and `Body`, in memory or streamed. The high-level API
speaks HTTP/1.1 and HTTP/2 over cleartext (`h2c`; the client with prior
knowledge) over TCP, and both over TLS with the `tls` feature
(`server::Builder::tls` and `client::Builder::tls`, with browntls).

```rust
let client = whitetext::client::Client::new();
let response = client.get("http://example.com/").await?;
let body = response.body.collect().await?;
```

Each protocol is also a feature that adds its low-level crate as a module,
for applications that drive the I/O themselves:

| Feature | Module | Crate | Protocol |
|---|---|---|---|
| `h1` (default) | `whitetext::h1` | `whitetext-h1` | HTTP/1.1 |
| `h2` (default) | `whitetext::h2` | `whitetext-h2` | HTTP/2 (`h2`, `h2c`) |
| `ws` | `whitetext::ws` | `whitetext-ws` | WebSocket (RFC 6455) |

With `ws` and `h1`, `whitetext::websocket` adds WebSocket connections to the
client and the server, over HTTP/1.1 and, with `extended-connect`, over
HTTP/2 (RFC 8441); `wss://` needs `tls`.

`webtransport` adds `whitetext::webtransport`, WebTransport over HTTP/2
(draft-ietf-webtrans-http2-16) without I/O, and with `h1` its sessions on
Tokio, `webtransport::WebTransport`, which `client::Client::webtransport`
opens over TLS and `webtransport::Accept` accepts in the server.

The `security` feature adds the HTTP security mechanisms of
`whitetext-security` as `whitetext::security`, with the cryptography provider
of the `rustcrypto` feature (on by default). Each mechanism is a feature
of the same name that turns `security` on: `basic`, `bearer`,
`concealed`, `digest-auth`, `digest-fields`, `ece`, `hoba`, `jwk`, `mutual`,
`precis`, `scram`, `signatures` and `web-bot-auth`. `digest-fields` also adds
`whitetext::integrity`, which adds the integrity fields (RFC 9530) to bodies
and checks them, and `signatures` `whitetext::message_signatures`, which signs
and verifies messages (RFC 9421), `web-bot-auth` `whitetext::web_bot_auth`,
by which crawlers and other agents identify themselves
(draft-ietf-webbotauth-httpsig-protocol-01), and `ece`
`whitetext::encryption`, which encrypts and decrypts content (RFC 8188). With
`h1`, the client and the server use them, and with `digest-problem-types`,
`server::CheckIntegrity` checks the integrity fields of requests and says what
is wrong with them. `basic`, `bearer`, `digest-auth`, `scram`, `mutual` and
`hoba` then add authenticators to the client
(`client::BasicAuthenticator`, `client::BearerAuthenticator`,
`client::DigestAuthenticator`, `client::ScramAuthenticator`,
`client::MutualAuthenticator`, `client::HobaAuthenticator`) and wrappers that
require the scheme to the server (`server::RequireBasic`,
`server::RequireBearer`, `server::RequireDigest`, `server::RequireScram`,
`server::RequireMutual`, `server::RequireHoba`); `concealed` adds
`client::ConcealedKeys`, `server::AcceptConcealed` and
`server::ForwardConcealed`, and `client-cert` `server::ForwardClientCert` and
`server::AcceptClientCert`.

The features `gzip`, `deflate`, `brotli` and `zstd` add the content codings
of `whitetext-compression` as `whitetext::compression`: decoders, encoders
and the choice of a response's coding, without I/O, and bodies that are
decoded or encoded as they are read. With `h1`,
`client::Builder::decompress` asks servers for encoded content and decodes
it, `server::Compress` encodes the responses of a service and
`server::Decompress` decodes its requests. `compression-dictionary` adds
the negotiation of compression dictionaries and the coding `dcz`, with
`brotli` also `dcb` (RFC 9842), and with `h1` `client::Dictionaries`, with
which a client keeps and uses them, and `server::Dictionaries`, with which
`server::Compress` does.

See the [project README](https://github.com/OxiBelt/whitetext#readme).

On x86-64, the x86-64-v3 CPU level is required (AVX2, BMI2 and FMA, among
others; Intel Haswell, AMD Excavator and later): the crates do not compile
for x86-64 below it. Add `-C target-cpu=x86-64-v3` to the rustc flags of
x86-64 builds, for example in the application's `.cargo/config.toml`:

```toml
[target.'cfg(target_arch = "x86_64")']
rustflags = ["-C", "target-cpu=x86-64-v3"]
```

Rust 1.101.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/whitetext/blob/main/LICENSE).
