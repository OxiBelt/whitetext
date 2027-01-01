# whitetext-core

Protocol-independent HTTP types (RFC 9110 semantics) shared by the whitetext
crates. Applications normally use them through the
[`whitetext`](https://crates.io/crates/whitetext) crate.

It holds `Method`, `StatusCode`, `Version`, the field types `HeaderName`,
`HeaderValue` and `HeaderMap`, the target URI components `Scheme`, `Authority`,
`PathAndQuery` and `Uri`, the `RequestHead` and `ResponseHead` of a message, and
the RFC 4648 data encodings (base64, base32, base16) that field values carry
binary data in. The types validate what every HTTP version shares; each protocol
layer adds its own wire rules. Optional field syntaxes come by feature: `sf`,
Structured Field Values (RFC 9651), `ext-value`, extended parameter values (RFC
8187), `content-disposition` (RFC 6266), `link` (RFC 8288), `uri-template` (RFC
6570), `link-template` (RFC 9652), `client-hints` (RFC 8942), `deprecation` (RFC
9745), `sunset` (RFC 8594), `json` (RFC 8259), `json-pointer` (RFC 6901),
`json-patch` (RFC 6902), `json-merge-patch` (RFC 7396), `cbor` (RFC 8949),
`problem-details` (RFC 9457), `linkset` (RFC 9264), `api-catalog` (RFC 9727),
`query` (RFC 10008),
`incremental` (RFC 10036); `priority`, the `Priority` field (RFC 9218); and
`alt-svc`, the `Alt-Svc` field and a cache of alternative services (RFC 7838);
`forwarded`, the `Forwarded` field of proxies (RFC 7239);
`proxy-status`, the `Proxy-Status` field (RFC 9209, RFC 9532); `cdn-loop`, the
`CDN-Loop` field (RFC 8586); `client-cert`, the `Client-Cert` and
`Client-Cert-Chain` fields of reverse proxies (RFC 9440); `well-known`,
well-known URIs (RFC 8615); `capsule`, the Capsule Protocol and HTTP Datagrams
(RFC 9297); `connect-udp`, proxying UDP in HTTP (RFC 9298);
`connect-udp-ecn-dscp`, ECN and DSCP in UDP tunnels
(draft-ietf-masque-connect-udp-ecn-dscp-02); `connect-ip`,
proxying IP in HTTP (RFC 9484); `connect-tcp`, template-driven TCP proxying
(draft-ietf-httpbis-connect-tcp-18); `webtransport`, WebTransport over HTTP/2
(draft-ietf-webtrans-http2-16); `bhttp`, binary HTTP messages (RFC 9292);
`resumable-upload`, resumable uploads (draft-ietf-httpbis-resumable-upload-16);
`no-vary-search`, the `No-Vary-Search` field
(draft-ietf-httpbis-no-vary-search-11); `pre-denied`, the 419 (Purpose Declined)
status code and the `Sec-Purpose` field (draft-ietf-httpbis-pre-denied-01);
`byterange-patch`, `PATCH` requests that write ranges of bytes
(draft-ietf-httpapi-patch-byterange-05);
`cookie`, HTTP cookies and a cookie store (RFC 6265bis, which obsoletes RFC
6265, RFC 2965 and RFC 2109); `hsts`, HTTP Strict Transport Security and the
Known HSTS Hosts of a user agent (RFC 6797); `credential-protection`,
credentials that a server received over an insecure channel (RFC 10095);
`tls`, the ALPN identifiers of HTTP and the server identity of `https` URIs (RFC
9110 §4.3.4); `mime`, MIME entities and their
content transfer encodings (RFC 2045); `multipart`, `multipart` bodies (RFC
2046); `form-data`, forms in `multipart/form-data` (RFC 7578).
Extensions of the `cache` module (RFC 9111) come by feature as well:
`immutable` (RFC 8246), `stale-content` (RFC 5861), `targeted-cache-control`
(RFC 9213), `cache-groups` (RFC 9875), and so does the `Cache-Status` field,
`cache-status` (RFC 9211); `live-ranges` adds ranges of live content to the
`range` module (RFC 8673), and `memento` time-based access to past states of
resources (RFC 7089).
The crate is `no_std` (it needs `alloc`) and has no dependencies. See the
[project
README](https://github.com/OxiBelt/whitetext#readme).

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
