# Roadmap

| Milestone | Scope | Status |
|---|---|---|
| Foundation | Workspace and crate layout, MSRV, CI, Docker end-to-end matrix, release workflow | In progress |
| Shared types | `whitetext-core`: RFC 9110 semantics | In progress |
| HTTP/1.1 | `whitetext-h1`: RFC 9112 low-level layer | Done over TCP and TLS, in the Docker end-to-end matrix |
| HTTP/2 | `whitetext-h2`: RFC 9113 and RFC 7541, `h2` and `h2c` | `h2c` and `h2` done, in the Docker end-to-end matrix |
| Security mechanisms | `whitetext-security`: HTTP authentication, message signatures, digests, encrypted content coding | In progress |
| Header fields | Optional field syntaxes of `whitetext-core`: Structured Fields, links, content disposition, origins and related RFCs | In progress |
| Content codings | `whitetext-compression`: `gzip`, `deflate`, `br` and `zstd` over `titanium-press`, compression dictionaries (RFC 9842) | In progress |
| High-level API | `whitetext`: client and server over the low-level layers | In progress (HTTP/1.1 and HTTP/2 over TCP and TLS) |
| HTTP extensions | RFC 8441, RFC 9218, RFC 7838, RFC 8336 as cargo features | In progress |
| Caching extensions | RFC 8246, RFC 5861, RFC 9211, RFC 9213, RFC 9875 on the RFC 9111 cache; RFC 8673, RFC 7089 | In progress |
| Internet-Drafts | draft-ietf-httpbis-resumable-upload-16, -unencoded-digest-05, -no-vary-search-11, -pre-denied-01, draft-ietf-httpapi-digest-fields-problem-types-06 as cargo features ([Architecture](Architecture.md#internet-drafts)) | In progress |
| WebSocket | `whitetext-ws`: RFC 6455 over HTTP/1.1 and HTTP/2 (RFC 8441), and the `whitetext` API | `ws://` and `wss://` done over HTTP/1.1 and HTTP/2, in the Docker end-to-end matrix |
| HTTP/3 | `whitetext-h3`: RFC 9114 and QPACK (RFC 9204) | Blocked on the QUIC library |

## Foundation

The foundation milestone sets up the repository only and implements no
library functionality:

- the Cargo workspace, crate layout and lint policy;
- Rust 1.101.0 as the MSRV, pinned in `rust-toolchain.toml`;
- CI: lint, MSRV check, a unit test matrix over toolchains and hosts,
  packaging and dependency policy;
- the Docker end-to-end matrix, whose whitetext scenarios are pending until
  the protocols are implemented;
- the crates.io release workflows with Trusted Publishing (OIDC) and a
  checksum-verified bootstrap of the first release;
- repository policies (contribution, security, maintenance).

## Shared types

`whitetext-core` holds the types that the protocol layers and the
high-level API share: methods, status codes, versions, header fields, the
target URI components and the request and response heads. It is `no_std`
with `alloc` and has no dependencies. Message bodies stay with the layers
that move them: the low-level crates hand out body bytes as they arrive,
and the high-level API defines its own body type.

## HTTP/2

The HTTP/2 milestone covered `h2c` first, over cleartext TCP, then `h2` over
TLS. The low-level layers of
[`whitetext-h2`](Architecture.md#http2-whitetext-h2) land in this order:

| Step | Scope | Status |
|---|---|---|
| Framing | Frame types, decoding and encoding (RFC 9113 §4, §6) | Done |
| HPACK | Header compression (RFC 7541) | Done |
| Connection | Streams, flow control, settings, field validation (RFC 9113 §5, §8) | Done, without server push |
| Upgrade | Starting from an HTTP/1.1 `Upgrade: h2c` (RFC 7540 §3.2) | Done |
| Server | `h2c` in the high-level server: prior knowledge and `Upgrade` | Done |
| Client | `h2c` in the high-level client, with prior knowledge | Done |
| TLS requirements | Versions and cipher suites of `h2` (RFC 9113 §9.2), feature `tls` | Done (sans-I/O) |
| Server over TLS | HTTPS with browntls: HTTP/1.1 and `h2` by ALPN, feature `tls` | Done |
| Client over TLS | The same in the client, with connections shared per origin | Done |
| Early data in the client | RFC 8470: `client::Builder::early_data`, features `tls` and `early-data` | Done over HTTP/1.1 and HTTP/2 |
| End-to-end | `h2c` both ways in the Docker matrix, against nginx, Apache httpd and curl | Done |

## Security mechanisms

`whitetext-security` lands one mechanism at a time, each sans-I/O first and
then in the high-level API
([Architecture](Architecture.md#security-whitetext-security)):

| Step | Scope | Status |
|---|---|---|
| Crypto provider | `CryptoProvider`, HMAC, HKDF, PBKDF2, the RustCrypto provider | Done |
| PRECIS | RFC 8265 profiles | Done |
| Basic, Bearer | RFC 7617, RFC 6750 (with RFC 9700), sans-I/O | Done |
| Digest | RFC 7616, `Authentication-Info`, sans-I/O | Done |
| SCRAM, HOBA, Mutual | RFC 7804, RFC 7486 (with the registration of keys), RFC 8120 | Done |
| Concealed | RFC 9729, sans-I/O | Done |
| Encrypted content coding | RFC 8188 | Done |
| Digest Fields | RFC 9530 | Done |
| Message Signatures | RFC 9421 | Done |
| JSON Web Keys | RFC 7517, RFC 7638 and the keys of RFC 7518 and RFC 8037 that sign: public keys, their sets and thumbprints, sans-I/O | Done |
| Web Bot Auth | draft-ietf-webbotauth-httpsig-protocol-01: signatures of agents and key directories, sans-I/O; `whitetext::web_bot_auth` signs and verifies requests, fetches and publishes keys, for the client (`client::Builder::web_bot_auth`) and the server (`server::VerifyBots`, `server::PublishBotKeys`) | Done |
| High-level API | Client and server integration: `Basic`, `Bearer`, `Digest`, SCRAM, Mutual and HOBA authenticators and server wrappers, message signatures, encrypted content and `Concealed` authentication bound to the TLS connection done; the Docker end-to-end matrix runs them, `Basic` with nginx and httpd and `Digest` with httpd too, and `Concealed` in both directions with an independent client and server on pyOpenSSL | In progress |

## Content codings

The content codings live in `whitetext-compression`
([Architecture](Architecture.md#content-codings-whitetext-compression)):

| Step | Scope | Status |
|---|---|---|
| Codings | `gzip` (RFC 1952), `deflate` (RFC 1950, RFC 1951), `br` (RFC 7932), `zstd` (RFC 8878, RFC 9659), sans-I/O | Done |
| Negotiation | `Accept-Encoding`, `Content-Encoding`, `Vary` and `ETag` (RFC 9110), sans-I/O | Done |
| Client | Decoded responses (`client::Builder::decompress`), coded bodies and requests (`whitetext::compression`) | Done |
| Server | Encoded responses (`server::Compress`), decoded requests (`server::Decompress`) | Done |
| Dictionaries, sans-I/O | RFC 9842: fields, URL Patterns, `dcb` and `dcz`, their negotiation | Done |
| Dictionaries, client | `client::Dictionaries`: keeps the dictionaries of responses, offers them and decodes `dcb` and `dcz` | Done |
| Dictionaries, server | `server::Dictionaries`: `server::Compress` encodes `dcb` and `dcz` for clients that offer one of them | Done |

## Header fields

Field syntaxes land in `whitetext-core` as optional modules
([Architecture](Architecture.md#header-fields)), each with its high-level
use in `whitetext` where one is needed:

| Step | Scope | Status |
|---|---|---|
| Structured Fields | RFC 9651 (`sf`) | Done |
| Extended parameter values | RFC 8187 (`ext-value`) | Done |
| Content disposition | RFC 6266 (`content-disposition`) | Done |
| Links | RFC 8288 (`link`, obsoletes RFC 5988) | Done |
| URI Templates | RFC 6570 (`uri-template`) | Done |
| `Link-Template` | RFC 9652 (`link-template`) | Done |
| IRIs and origins | RFC 3987 (`iri`), RFC 6454 (`origin`), on the RFC 3986 parser; no IDNA | Done |
| Client Hints | RFC 8942 (`client-hints`): `Accept-CH`, and the opt-ins of a user agent by origin, `HintStore` (sans-I/O) | Done |
| Client Hints in the client | RFC 8942 §2.1 and §3.1: `client::ClientHints` and `client::Builder::client_hints` send hints to the origins that opted in to them over `https`, for each hop and before the cache selects a response | Done |
| Deprecation and sunset | RFC 9745 (`deprecation`), RFC 8594 (`sunset`) | Done |
| Problem details | RFC 9457 (`problem-details`), JSON format | Done |
| Link sets | RFC 9264 (`linkset`) | Done |
| API catalogs | RFC 9727 (`api-catalog`); serving the well-known URI waits for TLS | Done |

## HTTP extensions

Each extension is a cargo feature with a sans-I/O part and a Tokio part,
landed in that order ([extensions](Architecture.md#extensions)). Where an
RFC defers to an older one that a newer RFC replaced, the newer one is
followed: RFC 9113 for RFC 7540, and RFC 9110 for RFC 7230 and RFC 7231.

| Extension | Scope | Status |
|---|---|---|
| Extended `CONNECT` (RFC 8441) | `SETTINGS_ENABLE_CONNECT_PROTOCOL`, `:protocol`, tunnels over `h2c` streams | Done (sans-I/O and Tokio), in the Docker end-to-end matrix with WebSockets through Apache httpd |
| Priorities (RFC 9218) | `Priority` field, `PRIORITY_UPDATE`, `SETTINGS_NO_RFC7540_PRIORITIES`, server scheduling | Done (sans-I/O and Tokio `h2c` server) |
| Alternative services (RFC 7838) | `Alt-Svc` and `Alt-Used` fields, `ALTSVC` frame, client cache | Done (sans-I/O and Tokio); the client uses `h2` and `http/1.1` alternatives of `https` origins, `h3` waits for HTTP/3 |
| `ORIGIN` frame (RFC 8336) | Frame and origin set | Done (sans-I/O and Tokio), over `h2` only |
| Secondary certificates of servers (draft-ietf-httpbis-secondary-server-certs-03) | `SERVER_CERTIFICATE` frame, `SETTINGS_HTTP_SERVER_CERT_AUTH`, exported authenticators (RFC 9261) of browntls | Done, over `h2` only; HTTP/3 waits for QUIC |

## WebSocket

The WebSocket Protocol (RFC 6455) lives in the published `whitetext-ws`
crate without I/O ([WebSocket](Architecture.md#websocket-whitetext-ws)), and
the `whitetext` crate adds the Tokio API on top. It lands in this order:

| Step | Scope | Status |
|---|---|---|
| Handshake and framing | Opening handshake over HTTP/1.1 and HTTP/2, frame headers, masking, close payloads | Done (sans-I/O) |
| Connection | Messages, fragments, control frames, UTF-8 checks, the closing handshake, limits | Done (sans-I/O) |
| URIs | `ws` and `wss` URIs (§3) and their well-known URIs (RFC 8307) | Done (sans-I/O) |
| Extensions | `Sec-WebSocket-Extensions` (§9.1) and `permessage-deflate` (RFC 7692) with `titanium-press` | Done: negotiation and message compression (sans-I/O), the Tokio API (`permessage-deflate` feature of `whitetext`), and the Docker end-to-end matrix, with the websockets library (zlib) as the other implementation |
| Tokio API | `ws://` and `wss://` client and server over HTTP/1.1 `Upgrade` and HTTP/2 extended `CONNECT` (`whitetext::websocket`) | Done |
| End-to-end tests | WebSocket scenarios in the Docker matrix: curl, and nginx and Apache httpd as proxies; subprotocol negotiation, a well-known URI (RFC 8307), `permessage-deflate` (RFC 7692) between whitetext peers and with the websockets library, and offers declined to curl (§5) | Done |

## HTTP extensions

| Step | Scope | Status |
|---|---|---|
| Optimistic protocol transitions | RFC 9931: refused `CONNECT` closes, no optimistic switch in the client, `whitetext-h1` and `whitetext` | Done |
| QUERY method | RFC 10008: `Method::QUERY`, `query` module (sans-I/O) | Done |
| QUERY in the high-level API | RFC 10008: `Client::query`, `server::query`, client caching keyed on the content (`cache`), end-to-end scenarios | Done |
| Incremental forwarding | RFC 10036: `Incremental` field and refusals, `incremental` module (sans-I/O) | Done |
| Incremental forwarding in the high-level API | RFC 10036: streaming both ways without buffering, end-to-end scenarios | Done |
| Delta encoding | RFC 3229: the formats `vcdiff` (RFC 3284), `gdiff` and `diffe`, `server::DeltaEncode` and `client::MemoryCache::deltas`, with end-to-end scenarios against xdelta3, GNU diff and ed | Done |

## Caching extensions

Extensions of HTTP caching and related RFCs, each a Cargo feature with a
sans-I/O part in `whitetext-core` and the Tokio part in `whitetext`
([Caching extensions](Architecture.md#caching-extensions)):

| Step | Scope | Status |
|---|---|---|
| Immutable responses | RFC 8246: `immutable` in the cache policy | Sans-I/O done |
| Immutable responses in the client | RFC 8246: `MemoryCache` on reloads | Done |
| Stale content | RFC 5861: `stale-while-revalidate` and `stale-if-error` in the cache policy | Sans-I/O done |
| Stale content in the client | RFC 5861: background revalidation and stale answers on errors in `MemoryCache` | Done |
| Cache status | RFC 9211: the `Cache-Status` field, `cache_status` module | Sans-I/O done |
| Cache status in the client | RFC 9211: a member for each response of `MemoryCache` | Done |
| Targeted cache control | RFC 9213: `CDN-Cache-Control` and other targeted fields in the cache policy | Sans-I/O done |
| Targeted cache control in the client | RFC 9213: `MemoryCache` with a target list | Done |
| Freshening with `HEAD` | RFC 9111 §4.3.5: `CachePolicy::after_head` | Sans-I/O done |
| Freshening with `HEAD` in the client | RFC 9111 §4.3.5: `MemoryCache` | Done |
| Cache groups | RFC 9875: `Cache-Groups` and `Cache-Group-Invalidation` in the cache policy | Sans-I/O done |
| Cache groups in the client | RFC 9875: group invalidation in `MemoryCache` | Done |
| Live content | RFC 8673: ranges of growing content, `range::live` | Sans-I/O done |
| Live content in the server and client | RFC 8673: serving growing content (`server::LiveContent`), asking for it (`Client::get_live`) | Done |
| Memento | RFC 7089: datetimes, TimeMaps, TimeGate answers, `memento` | Sans-I/O done |
| Memento in the server and client | RFC 7089: TimeGate and TimeMap responses, `Client::get_memento` | Done |

## Proxies and tunnels

The RFCs that intermediaries and tunnels use, each a cargo feature with a
sans-I/O module in `whitetext-core` and the Tokio part in `whitetext`
([proxies and tunnels](Architecture.md#proxies-and-tunnels)). Tunnels
run in cleartext and over TLS.

| Step | Scope | Status |
|---|---|---|
| `Forwarded` field | RFC 7239: elements, node identifiers, `forwarded` module (sans-I/O) | Done |
| `Forwarded` in the server | RFC 7239: `server::Builder::forwarded` adds an element for each connection, parameters configured one by one | Done |
| `Proxy-Status` field | RFC 9209 and RFC 9532: members, parameters, error types, `next-hop-aliases`, `proxy_status` module (sans-I/O) | Done |
| `Proxy-Status` for gateways | RFC 9209: client errors mapped to proxy error types, error responses | Done |
| `CDN-Loop` field | RFC 8586: entries, identifiers, counting, `cdn_loop` module (sans-I/O) | Done |
| `CDN-Loop` in the server | RFC 8586: `server::DetectCdnLoop` refuses loops and adds the entry | Done |
| Client certificate fields | RFC 9440: `Client-Cert`, `Client-Cert-Chain`, sanitizing and `Vary` rules, `client_cert` module (sans-I/O) | Done |
| Client certificates in the server | RFC 9440: `server::ForwardClientCert` for reverse proxies, `server::AcceptClientCert` for the servers behind them, in the Docker end-to-end matrix with nginx on either side | Done |
| Well-known URIs | RFC 8615: names, paths, URIs, `well_known` module (sans-I/O) | Done |
| Well-known URIs in the client and server | RFC 8615: `server::WellKnownRoutes`, `Client::well_known` | Done |
| Capsule Protocol | RFC 9297: capsules, `DATAGRAM`, `Capsule-Protocol`, `capsule` module (sans-I/O); HTTP/3 datagrams wait for HTTP/3 | Done |
| Capsule Protocol tunnels | RFC 9297: `capsule::Tunnel` over HTTP/1.1 `Upgrade` and HTTP/2 extended `CONNECT`, `capsule::Accept`, `Client::open_tunnel` | Done |
| UDP proxying | RFC 9298: URI templates, targets, request and response rules, UDP payloads in HTTP Datagrams, `connect_udp` module (sans-I/O) | Done |
| UDP proxying in the client and server | RFC 9298: `Client::connect_udp`, `connect_udp::UdpTunnel`, `server::UdpProxy`; setting the IPv4 don't-fragment bit explicitly needs a socket option outside Tokio | Done |
| ECN and DSCP in UDP tunnels | draft-ietf-masque-connect-udp-ecn-dscp-02: the `ECN-DSCP-Context-ID` field, the capsules and the Context IDs of both ends, `connect_udp::ecn_dscp` module (sans-I/O); the capsule types are experimental until the draft has numbers | Done |
| ECN and DSCP in UDP tunnels in the client | draft-ietf-masque-connect-udp-ecn-dscp-02: `Client::connect_udp_marked`, `connect_udp::MarkedUdpTunnel` | Done |
| ECN and DSCP in UDP tunnels in the server | draft-ietf-masque-connect-udp-ecn-dscp-02: `server::UdpProxy::ecn_dscp` with `server::EcnDscp`, on Linux and Android; active queue management in the proxy (§5.3) is not done | Done |
| IP proxying | RFC 9484: URI templates, scopes, address and route capsules, IP packet checks, the link state of both ends, route sets, address pools, ICMP errors, `connect_ip` module (sans-I/O) | Done |
| IP proxying in the client | RFC 9484: `Client::connect_ip` over TLS, `connect_ip::IpTunnel` with `relay` to a TUN interface or another `PacketDevice` of the application | Done |
| IP proxying in the server | RFC 9484: `server::IpProxy` over TLS, on a `connect_ip::IpNetwork` that joins the tunnels to a TUN interface or another `PacketDevice` of the application | Done |
| DNS configuration for IP proxying | draft-ietf-masque-connect-ip-dns-07: `DNS_ASSIGN` and `PREF64` capsules, nameservers with service parameters (RFC 9460, RFC 9461), internal and search domains, NAT64 prefixes (RFC 6052), in the `connect_ip` module (sans-I/O) | Done |
| DNS configuration for IP proxying in the client | draft-ietf-masque-connect-ip-dns-07: `connect_ip::IpTunnel` receives DNS configurations and NAT64 prefixes once `expect_dns` allows it, and sends them; resolving names and setting up the system's resolver are up to the application | Done |
| DNS configuration for IP proxying in the server | draft-ietf-masque-connect-ip-dns-07: `connect_ip::IpNetwork` announces nameservers and NAT64 prefixes to the clients of `server::IpProxy`, and changes of them | Done |
| TCP proxying (CONNECT-TCP) | draft-ietf-httpbis-connect-tcp-18: URI templates, targets, request and response rules, `DATA` and `FINAL_DATA` capsules, clean and abrupt ends, refusals of classic `CONNECT`, `connect_tcp` module (sans-I/O) | Done |
| TCP proxying in the client and server | draft-ietf-httpbis-connect-tcp-18: `Client::connect_tcp`, `connect_tcp::TcpTunnel` with `relay`, `server::TcpProxy` (Happy Eyeballs, 100 (Continue), `Proxy-Status`), clean and abrupt closures as `FINAL_DATA`, TCP RST and `CONNECT_ERROR`; not in TLS early data | Done |
| WebTransport over HTTP/2 | draft-ietf-webtrans-http2-16: capsules, stream IDs, flow control limits, negotiation fields, exporter context, a session with its streams, datagrams and flow control, `webtransport` module (sans-I/O); settings and session limits in `whitetext-h2` | Done |
| WebTransport over HTTP/2 in the client | draft-ietf-webtrans-http2-16: `Client::webtransport` over TLS, `webtransport::WebTransport` with streams on `AsyncRead` and `AsyncWrite`, datagrams, keying material and `GOAWAY`, also over a transport of the application | Done |
| WebTransport over HTTP/2 in the server | draft-ietf-webtrans-http2-16: `server::Builder::webtransport` over TLS, `webtransport::Accept` with the check of `Origin` and the choice of an application protocol | Done |
| Fuzzing and end-to-end tests of WebTransport | Fuzz targets for the capsules, fields and sessions, and Docker scenarios against an implementation of its own on the Python h2 library | Done |
| Binary HTTP messages | RFC 9292: known- and indeterminate-length encoding, strict decoding, `bhttp` module (sans-I/O) | Done |
| Binary HTTP messages in the client and server | RFC 9292: conversions from and to requests and responses with trailers and interim responses, `Client::send_binary`; Oblivious HTTP (RFC 9458) needs HPKE and is not planned here | Done |
| Building protocols with HTTP | RFC 9205 (BCP 56): a review of the library and its extensions against the guidance, with gaps, in [Building on HTTP](BuildingOnHttp.md) | Done |

## WebDAV extensions

The extensions of WebDAV (RFC 4918), each a Cargo feature with a sans-I/O
module in `whitetext-core` and the Tokio part in `whitetext`
([WebDAV extensions](Architecture.md#webdav-extensions)). CalDAV, CardDAV
and collection synchronization build on them in their own stack. Where RFCs
disagree, the newest one is followed (RFC 7237 for the safety and
idempotence of the methods).

| Step | Scope | Status |
|---|---|---|
| Methods and field names | RFC 3253, 3744, 3648, 4437, 5323, 7240 | Done |
| Reports | RFC 3253 §3.6, §3.8: `REPORT`, `DAV:supported-report-set`, `DAV:expand-property` (`webdav::report`) | Done (sans-I/O, client, server) |
| Preferences | RFC 7240 and RFC 8144: `prefer`, `webdav_prefer` | Done (sans-I/O, client, server) |
| Extended `MKCOL` | RFC 5689 | Done (sans-I/O, client, server) |
| `POST` to collections | RFC 5995 | Done (sans-I/O, client, server) |
| Quotas | RFC 4331 | Done (sans-I/O, client, server) |
| Ordered collections | RFC 3648 | Done (sans-I/O, client) |
| Redirect references | RFC 4437 | Done (sans-I/O, client) |
| `SEARCH` | RFC 5323 | Done (sans-I/O, client, server) |
| Access control | RFC 3744 | Done (sans-I/O, client) |
| Versioning | RFC 3253 | Done (sans-I/O, client) |
| Client and server | `webdav::DavClient` and `webdav::FileSystem` for the extensions | Client done; server done for reports, preferences, extended `MKCOL`, quotas, `POST` and `SEARCH` (ordering, redirect references, access control and versioning need state the file system server does not keep) |
| Fuzzing and end-to-end tests | Fuzz targets for the new bodies and fields, Docker scenarios | Done: `webdav_ext_xml`, `webdav_ext_fields` and `webdav_ext_eval`; the Docker matrix runs the `extensions` WebDAV profile (extended `MKCOL`, quotas, `POST`, `REPORT`, `SEARCH`, `Prefer`) against `webdav::FileSystem` with curl and `DavClient` |

## Cookies

HTTP state management after draft-ietf-httpbis-rfc6265bis-22, which
obsoletes RFC 6265, RFC 2965 and RFC 2109
([Cookies](Architecture.md#cookies)):

| Step | Scope | Status |
|---|---|---|
| Cookie fields | RFC 6265bis: `Set-Cookie` parsing and serialization, `cookie-date`, the `Cookie` field, `cookie` module (sans-I/O) | Sans-I/O done |
| Cookie store | RFC 6265bis: the storage and retrieval models, `cookie::Jar` (sans-I/O) | Sans-I/O done |
| Cookies in the client | RFC 6265bis: `client::CookieJar` and `Builder::cookie_jar` store and send cookies over HTTP/1.1, `h2c` and WebSocket handshakes; servers use the sans-I/O `SetCookie` and `request_cookies` | Done |
| Legacy cookies | RFC 2965 (`Set-Cookie2`, `Cookie2`) and RFC 2109 are obsolete: not supported | Done |

## Transport security

Keeping requests and credentials out of cleartext connections
([Transport security](Architecture.md#transport-security)):

| Step | Scope | Status |
|---|---|---|
| HSTS | RFC 6797: the `Strict-Transport-Security` field and the Known HSTS Hosts of a user agent, `hsts` module (sans-I/O) | Done |
| HSTS in the client | RFC 6797 §8: `client::Hsts` and `client::Builder::hsts`, with the hosts kept in a file | Done |
| HSTS in the server | RFC 6797 §7: `server::StrictTransport` sends the policy over TLS and redirects cleartext requests | Done |
| Credentials in the client | RFC 10095 §3: no credentials in cleartext without `client::Builder::allow_insecure_credentials` | Done |
| Credentials in the server | RFC 10095 §2.4, §4: `credential_protection` module (sans-I/O) and `server::ProtectCredentials` | Done |
| HTTPS records | RFC 9460, for clients (RFC 10095 §3.1); needs a DNS client | Open |

## Data formats

Structured data as message content
([Data formats](Architecture.md#data-formats)):

| Step | Scope | Status |
|---|---|---|
| JSON | RFC 8259 (`json`), strict with the I-JSON rules of RFC 7493 or, by option, the whole grammar; also the base of problem details and link sets | Done |
| CBOR tokens | RFC 8949 (`cbor`), which obsoletes RFC 7049: a pull decoder and an encoder | Done |
| CBOR values | RFC 8949 (`cbor`): a tree of values, validity checks, deterministic encoding | Done |
| CBOR and JSON | Diagnostic notation (RFC 8949 §8), conversion from and to JSON (§6) with `cbor` and `json` | Done |
| JSON and CBOR content | `whitetext::json` and `whitetext::cbor`: requests and responses with values as content, for the client and the server | Done |
| Fuzzing and end-to-end tests | Fuzz targets and Docker scenarios for both formats | Done |
| JSON Pointer | RFC 6901 (`json-pointer`), names a value within a JSON document | Done |
| JSON Patch | RFC 6902 (`json-patch`): patch documents, applied whole or not at all within limits | Done |
| JSON Merge Patch | RFC 7396 (`json-merge-patch`); with `json-patch`, patch documents in either format | Done |
| JSON patches in requests | `whitetext::json_patch`, `whitetext::json_merge_patch` and `whitetext::patch::read_json`: `PATCH` requests with patch documents, for the client and the server | Done |
| Fuzzing and end-to-end tests of JSON patches | Fuzz targets for the pointers and both formats, and Docker scenarios of `PATCH` requests | Done |

## MIME and multipart

MIME entities, multipart bodies and forms
([MIME and multipart](Architecture.md#mime-and-multipart)):

| Step | Scope | Status |
|---|---|---|
| Media type names | RFC 6838 and RFC 6839: structured syntax suffixes, registration trees, restricted names (`media_type`) | Done |
| MIME entities | RFC 2045: header fields of body parts, `quoted-printable` and `base64` (`mime`, sans-I/O) | Done |
| Message types | RFC 2046 §5.2: messages, fragments, external bodies (`mime::message`, sans-I/O) | Done |
| Multipart bodies | RFC 2046 §5.1: streaming parser, writer, boundaries, subtypes (`multipart`, sans-I/O); reader and sender for message bodies (`whitetext::multipart`) | Done |
| Forms | RFC 7578 (obsoletes RFC 2388): `multipart/form-data` fields, files and default charset (`form_data`, sans-I/O); `Client::post_form`, streaming reader, `server::form_data` | Done |

## HTTP/3

HTTP/3 runs over QUIC. It will be implemented once the project's own QUIC
library exists; until then `whitetext-h3` is an unpublished placeholder and
the `whitetext` crate has no `h3` feature.
