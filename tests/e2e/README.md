# Docker end-to-end tests

The end-to-end matrix runs HTTP clients and servers in separate containers on
a Docker network created for each run. `e2e.py` defines the matrix, the
suites, the scenarios and the checks; the
[Docker E2E workflow](../../.github/workflows/e2e.yml) runs one suite on one
architecture per job.

## Matrix

| Architecture | Runner | Rust target |
|---|---|---|
| `amd64` | `ubuntu-26.04` | `x86_64-unknown-linux-musl` |
| `arm64` | `ubuntu-26.04-arm` | `aarch64-unknown-linux-musl` |

The matrix runs on Linux runners only. Windows and macOS have no Docker E2E
jobs; their CI coverage is the unit test matrix of the
[Rust workflow](../../.github/workflows/rust.yml).

| Suite | Server | Protocols |
|---|---|---|
| `nginx` | nginx 1.31 | `http1`, `h2c`, `http1-tls`, `h2`, `ws`, `wss` |
| `httpd` | Apache httpd 2.4 | `http1`, `h2c`, `h2c-upgrade`, `http1-tls`, `h2`, `ws`, `ws-h2c`, `wss`, `wss-h2` |

The protocols are HTTP/1.1 over TCP (`http1`), h2c with prior knowledge
(`h2c`), h2c by the HTTP/1.1 `Upgrade` of RFC 7540 (`h2c-upgrade`, deprecated
by RFC 9113 and run as a peer baseline only), and HTTP/1.1 and h2 over TLS
selected with ALPN (`http1-tls`, `h2`). The WebSocket protocols are RFC 6455
over HTTP/1.1 (`ws`) and over `h2c` by the extended `CONNECT` of RFC 8441
(`ws-h2c`), and both over TLS (`wss`, `wss-h2`). curl 8.24 is the reference
client of every suite; it has no WebSocket over HTTP/2. The peer images are
the official images, pinned by digest in `tests/e2e/peer/` and updated by
Dependabot.

## Scenarios

- **Baseline**: curl against the suite's server, for each protocol that
  the server answers itself (not the WebSocket ones below). These check
  the matrix itself (images, network, test PKI, ports) and that the
  expected protocol version was negotiated.
- **whitetext**: the `whitetext-e2e` peer (`crates/whitetext-e2e`) as the client
  against the suite's server (`whitetext -> nginx`), and as the server for
  curl (`curl -> whitetext`). Both check the body and the HTTP version, as
  the baseline does. They run for the protocols that
  `whitetext-e2e capabilities` reports and are pending for the others; the
  run fails if the binary reports a name no protocol of the harness has.
- **Header fields**: `GET /fields` from curl against the suite's server for
  every protocol but the WebSocket ones (`curl -> nginx (h2, fields)`), and
  the two whitetext directions for the protocols whitetext reports
  (`whitetext -> nginx (http1, fields)`). The suites' servers and the
  `whitetext-e2e` server answer it with fixed `Link`, `Link-Template`,
  `Content-Disposition`, `Accept-CH`, `Deprecation` and `Sunset` fields
  (`FIELDS` in `e2e.py`). The whitetext client parses them and prints one line
  per field, which the harness compares with `FIELDS_SUMMARY` before it checks
  the body and the version; curl reports what it received with
  `%{header_json}`, which must match `FIELDS`.
- **Semantics** (`semantics.py`): HTTP semantics and caching for `http1`,
  `h2c`, `http1-tls` and `h2`. `whitetext-e2e semantics-client` checks
  conditional requests (`If-None-Match` and `If-Modified-Since`, matching
  and not), a range, a redirect (unfollowed, then followed) and a hit of
  the client cache against the suite's server and against the whitetext
  semantics server (`semantics-server`, reachable as
  `semantics-<protocol>` on port 8090), with a line per check. curl then
  checks the semantics server: 304, 412, 206 with one or more ranges,
  `If-Range` with a tag and a date, 416, a redirect, content negotiation
  with 406, and an HTTP/1.0 request. The suites' servers serve `/e2e.txt`
  as a static file and redirect `/redirect` to it. The semantics server
  also serves the caching extension routes under `/caching/`, which
  `whitetext-e2e caching-client` checks with the client cache (immutable
  reloads, `stale-while-revalidate`, `Cache-Status`, `CDN-Cache-Control`,
  cache groups, freshening with `HEAD`), `Client::get_live` and
  `Client::get_memento`; curl checks an immutable response, a range of
  live content (`bytes 0-5/*`) and the Memento TimeGate (`302`, `400`,
  followed), TimeMap and Memento fields.
- **Cookies** (`cookies.py`, draft-ietf-httpbis-rfc6265bis-22): for the
  same protocols. The suites' servers
  (`peer/nginx-cookies.conf`, `peer/httpd.conf`) and the whitetext cookie
  server (`cookie-server`, reachable as `cookies-<protocol>` on port 8091)
  set `a`, `b` (`HttpOnly`), `s` (`Secure`) and `__Host-h` on
  `/cookies/set`, remove `a` on `/cookies/clear`, and echo the request's
  `Cookie` value in `x-echo-cookie` on `/cookies/echo`. curl's cookie
  engine gets `/cookies/set` then `/cookies/echo` from both servers and
  must send `a` and `b` only over TCP, which is not secure, and all four
  over TLS;
  `whitetext-e2e cookie-client` does the same with a `client::CookieJar`
  and checks the removal. curl's own `Cookie` field with a `$Version`
  item, a quoted value and a nameless cookie must come back parsed by the
  whitetext server (`x-cookie-names`).
- **Content codings and dictionaries** (`codings.py`): for the
  same protocols. The suites' servers
  (`peer/nginx-compression.conf`, `peer/httpd.conf`) and the whitetext
  compression server (`compression-server`, reachable as
  `compression-<protocol>` on port 8094) serve two versions of a text,
  `/compression/v1` and `/compression/v2`: nginx in `gzip` (RFC 1952),
  httpd also in `br` (RFC 7932), whitetext in `deflate` (RFC 1950,
  RFC 1951) and `zstd` (RFC 8878, RFC 9659) too. curl asks for each coding,
  decodes it, and checks `Content-Encoding`, `Vary` and the size. The first
  version says that it is a dictionary for the second (RFC 9842), which all
  servers then send as `dcb` or `dcz`: the suites' servers as the reference
  implementations of Shared Brotli and Zstandard compressed it, and
  whitetext with its own encoders. curl has neither coding, so it sends the
  fields, and the harness compares the bytes of the suites' servers, and
  checks the header and the size of those of whitetext. It decodes `dcz`
  with Python's Zstandard (from Python 3.14). `whitetext-e2e
  compression-client` keeps the dictionary and decodes both codings of all
  servers. curl also posts content that Python encoded in
  `gzip`, `deflate` and both to the whitetext server, and `compress`, which
  gets 415 (Unsupported Media Type); the whitetext client posts every
  coding.
- **Forms and `multipart` bodies** (`forms.py`, RFC 7578 and RFC 2046):
  for the cleartext protocols whitetext has. curl sends forms to the
  whitetext form server (`form-server`, reachable as `forms-<protocol>` on
  port 8093), whose answer lists the name, file name, media type and
  content of each field: text and files, names with quotes in both of
  curl's spellings, several files in a `multipart/mixed` value,
  `quoted-printable` and `base64` content, a file of several megabytes
  that waits for 100 (Continue) and is not sent at all where it is too
  large, and forms that must be refused with 415,
  413 and 400. `whitetext-e2e form-client` sends forms in memory and
  streamed to the same server and reads a `multipart/alternative` body
  from it. From the suites' servers it reads two ranges of `/e2e.txt` in a
  `multipart/byteranges` body, and `mod_lua` of httpd (`peer/forms.lua`)
  reads a form of the client. nginx has no form parser.
- **JSON and CBOR content** (`data.py`, RFC 8259 and RFC 8949): for the
  HTTP protocols whitetext has. `whitetext-e2e data-client` stores a
  value in both formats with `PUT` under `/dav/` of the suites' servers,
  which return the files as `application/json` and `application/cbor`,
  reads it back and removes it. The whitetext data server (`data-server`,
  reachable as `data-<protocol>` on port 8095) answers JSON on
  `/data/from-json` with CBOR and CBOR on `/data/from-cbor` with JSON;
  `data-client` and curl send it both, and curl also the requests it must
  refuse: another media type (415 with `Accept`), a content coding (415
  with `Accept-Encoding: identity`), malformed content (400) and content
  over the limit (413).
- **JSON Patch and JSON Merge Patch** (`patches.py`, RFC 6902 and RFC
  7396): for the HTTP protocols whitetext has. The whitetext patch server
  (`patch-server`, reachable as `patch-<protocol>` on port 8096) has one
  JSON document with an `ETag`, on `/document` for both formats and on
  `/document/json-patch` and `/document/merge-patch` for one of them.
  curl changes it with a patch of each format, on every path that takes the
  format, and checks the returned and the stored document; then it asks for
  `Accept-Patch` with `OPTIONS` and sends the requests that must be refused
  and leave the document as it was: another media type (415 with
  `Accept-Patch`), a content coding (415), malformed patches (400), a
  failed `test` and a missing target (409), an `If-Match` for another state
  (412), content over the limit (413), and removing the whole document and
  copies that double it (422). `whitetext-e2e patch-client` makes the same
  changes with the library's client. nginx and httpd do not apply patches
  to JSON, so no server other than whitetext's takes part; the library's
  tests run the JSON Patch test suite of other implementations.
- **WebSocket**: neither nginx nor httpd is a WebSocket server, so the suite's
  server is a proxy on port 8082 (8444 over TLS) to the `whitetext-e2e` server
  of `ws`, reachable as `whitetext-ws`: nginx and httpd over HTTP/1.1, and httpd
  also takes RFC 8441 from the client (`H2WebSockets`) and turns it into an
  HTTP/1.1 `Upgrade`. The scenarios of `ws` are curl and the `whitetext-e2e`
  client through the proxy (`whitetext -> httpd -> whitetext`), and curl against
  the `whitetext-e2e` server. curl cannot speak `ws-h2c`, so its scenarios are
  the `whitetext-e2e` client through httpd, and that client against a
  `whitetext-e2e` server of `ws-h2c` (`whitetext-ws-h2c`). `wss` and `wss-h2`
  have the same scenarios with TLS between the client and the proxy, which httpd
  ends for `wss-h2` too, and with whitetext servers over TLS for the direct
  ones. The whitetext server sends the body as a text message first. On
  `/greeting` it then closes with no status code, for curl, which cannot send
  and writes the payload of every frame it receives, close frames included, to
  its output. On any other path it echoes messages; the whitetext client uses
  the well-known URI `/.well-known/whitetext-e2e` (RFC 8307), which it parses as
  a WebSocket URI (RFC 6455 §3), sends a short message of its own and one of
  about 45 KiB, expects the greeting and the echoes, closes normally and prints
  the greeting. The client sends first because httpd 2.4.72 may hold the
  server's first message of an RFC 8441 tunnel until the client sends (seen with
  a plain Python backend too). The version checked is the one of the handshake's
  response: `1.1` for the 101 of `ws` and `wss`, `2` for the 200 of the others.
  Subprotocols: the whitetext client offers `whitetext-e2e-unknown`, then
  `whitetext-e2e`, and fails unless the server, through the proxies too, chose
  `whitetext-e2e`. Extensions: the whitetext client offers `permessage-deflate`
  (RFC 7692) and fails unless the server accepted it, which the whitetext server
  does off `/greeting` with the default settings, so the whitetext pairs
  compress their messages through the proxies too. curl offers it as well, but
  cannot decompress, so the whitetext server declines it on `/greeting`; curl
  writes the response head (`--dump-header -`), and the scenario fails if it
  names any extension (RFC 7692 §5: a server declines by naming none). The
  [WebSocket compression scenarios](#websocket-compression-scenarios) check what
  whitetext compresses against another implementation.

- **QUERY** (RFC 10008): for each protocol whitetext runs, curl and the
  `whitetext-e2e` client send `QUERY` with `BODY` as `text/plain` content
  to the `whitetext-e2e` server, which answers with that content
  (`curl -> whitetext (http1, QUERY)`, `whitetext -> whitetext (http1,
  QUERY)`). The check is the same as for `GET`. The suites' servers serve
  static files and are not sent `QUERY`.
- **Incremental POST** (RFC 10036): curl and the `whitetext-e2e` client
  send a `POST` marked `Incremental: ?1` with `BODY` as content to the
  `whitetext-e2e` server, which echoes each piece as it arrives. The
  whitetext client sends `BODY` in two pieces and the second only after the
  first came back, so it fails unless both directions move content while
  the request is open (`whitetext -> whitetext (http1, incremental POST)`).

The capability names are `http/1.1` (`http1`), `h2c` (`h2c`),
`http/1.1-tls` (`http1-tls`), `h2` (`h2`), and `ws`, `ws-h2c`, `wss` and
`wss-h2`, which are the names of their protocols; `h2c-upgrade` is a peer
baseline only. whitetext reports all of them, both ways: the `h2c` client
uses prior knowledge, and the `h2c` server also accepts `Upgrade: h2c`,
which the harness does not run against it. Over TLS, ALPN selects the
version: the `http/1.1-tls` client and server offer HTTP/1.1 only, and
those of `h2` offer both.

The peer's commands are `client <capability> <url>`, which prints the body,
a newline and the HTTP version as the harness runs curl,
`query <capability> <url>` and `incremental <capability> <url>`, which do
the same for a `QUERY` request and an incremental `POST`, and
`server <capability> <port>`, which answers `GET` and `HEAD` for any path
with the same body as the suites' servers (and, for the WebSocket ones,
WebSocket handshakes as above), `QUERY` with its content, an incremental
`POST` with an echo, and adds the
header fields for `/fields`. `fields <capability> <url>` fetches like
`client` and prints the parsed fields before what `client` prints. The
harness starts one `whitetext-e2e` server per protocol, reachable as
`whitetext-<protocol>` on port 8080, when the first scenario needs it.
`semantics-client <capability> <base>` and `semantics-server <capability>
<port>` run the semantics scenarios, and `caching-client <capability>
<base>` the caching ones against the semantics server. When a protocol
lands, add it to `CAPABILITIES` and to these commands in the same change,
and to `semantics.HTTP` if it should run the semantics scenarios; the
harness unit tests check that every capability runs both ways in some
suite, and QUERY and the incremental POST from curl and from whitetext.

## Authentication scenarios

[`security.py`](security.py) defines the scenarios of HTTP authentication,
which run after the plain and semantics ones, over TCP and TLS (`http1`,
`h2c`, `http1-tls`, `h2`):

- **Peer servers**: curl and `whitetext-e2e auth-client` against the
  schemes the suite's server has on `/auth/<scheme>`: `Basic` (RFC 7617)
  on nginx ([nginx-auth.conf](peer/nginx-auth.conf)) and httpd
  ([httpd.conf](peer/httpd.conf)), with the test user of
  [htpasswd](peer/htpasswd), and `Digest` (RFC 7616) on httpd, whose
  `mod_auth_digest` has only `MD5` (the user of [htdigest](peer/htdigest)).
- **whitetext server**: curl and the whitetext client against
  `whitetext-e2e auth-server`, reachable as `auth-<protocol>` on port 8091,
  for `Basic`, `Bearer` (RFC 6750), `Digest` with `SHA-256`,
  `SCRAM-SHA-256` (RFC 7804) and `Mutual` (RFC 8120, `validation=host`,
  bound to the name `auth-<protocol>`). curl has neither SCRAM nor Mutual:
  for those it only checks the scheme of the first challenge, and the
  whitetext client runs the exchanges.

The whitetext `Digest` client answers `MD5` too, for httpd, and requires
the server's proof of the password (`rspauth` in `Authentication-Info`),
which httpd and the whitetext server both send.

Except for curl's SCRAM and Mutual challenge checks, every scenario runs twice:
with the right secret, where the response must be 200 with the plain scenarios'
body, and with a wrong one, where it must be 401 (curl also checks the scheme of
`WWW-Authenticate`). The whitetext client answers the challenges with its
authenticator, so its requests start without credentials; curl sends `Basic`
and `Bearer` credentials on the first request and answers the `Digest`
challenge. The credentials are test values: `allow_insecure_http` lets the
whitetext client send them over `http` on the run's own network, and is not
set over TLS.

The peer's commands are `auth-server <protocol> <port> <host>`, where `host`
is the name the clients reach it by (Mutual binds its verifiers to it), and
`auth-client <protocol> <scheme> <url> <secret>`, which prints the final
status, a newline, the HTTP version, a newline and the body, and exits with
1 only when no response came or the authenticator refused the response.

## Client identity scenarios

[`identity.py`](identity.py) defines the scenarios of the two mechanisms
that take a client's identity from its TLS connection: the `Client-Cert`
field (RFC 9440), with which a TLS terminating reverse proxy tells the
server behind it the client's certificate, and the `Concealed`
authentication scheme (RFC 9729). Their peers are the same on every suite,
so they run in the jobs of the `nginx` suite only, over `http1-tls` and
`h2`.

curl asks for `/client-cert` through a reverse proxy, with and without a
certificate, with fields that forge one, and with a `Connection` field that
names it (HTTP/1.1 only). The answer must show the certificate of the
connection, or none, and have `Vary: *`:

| Reverse proxy | Server behind it |
|---|---|
| nginx ([nginx-identity.conf](peer/nginx-identity.conf)) | whitetext (`server::AcceptClientCert`) |
| whitetext (`server::ForwardClientCert`) | nginx, which shows the field as it came |
| whitetext | whitetext, with the certificate chain, over HTTP/1.1 and `h2c` |

The Concealed clients ask for `/concealed`, which a server shows only to
those who prove one of the keys it knows, and everyone else gets 404:

| Client | Server | Protocols | Cases |
|---|---|---|---|
| whitetext | whitetext, directly and behind a whitetext frontend | `http1-tls`, `h2` | Ed25519, ECDSA P-256 and RSA-PSS keys, the key of another ID, an unknown ID |
| curl | whitetext | `http1-tls`, `h2` | no credentials |
| Python | whitetext, directly and behind a whitetext frontend | `http1-tls` | each key with TLS 1.3, TLS 1.2 and TLS 1.2 without the extended master secret, a proof made for another connection |
| whitetext | Python | `http1-tls` | each key with each TLS version |
| Python | Python | `http1-tls` | each TLS version, a proof made for another connection |

Python is [concealed_peer.py](peer/concealed_peer.py), a client and server
of the scheme on pyOpenSSL and cryptography that shares no code with
whitetext, in the identity image
([identity.Dockerfile](peer/identity.Dockerfile)); its packages are pinned
with their hashes in
[identity-requirements.txt](peer/identity-requirements.txt), compiled from
[identity-requirements.in](peer/identity-requirements.in) with pip-tools.
Without the extended master secret (RFC 7627) the scheme must not be used
(RFC 9729 §7): the Python peer does so all the same, and whitetext must
neither accept its credentials nor send any.

The whitetext servers are `whitetext-e2e identity-server <capability>
<port>` and `identity-frontend <capability> <port> <backend capability>
<backend>`, the client `concealed-client <capability> <url> <algorithm>
<key ID>`, which prints the status, a newline, the HTTP version, a newline
and the body. The keys are made for each run
([gen-pki.sh](gen-pki.sh)).

## Message protection scenarios

[`protection.py`](protection.py) defines the scenarios of message signatures
(RFC 9421), encrypted content (RFC 8188), HOBA authentication (RFC 7486) and
Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01). Their peers are the
same on every suite, so they run in the jobs of the `nginx` suite only, over
`http1-tls` and `h2`:

| Client | Server | Protocols |
|---|---|---|
| whitetext | whitetext | `http1-tls`, `h2` |
| curl, which knows none of them | whitetext | `http1-tls`, `h2` |
| whitetext | Python | `http1-tls` |
| Python | whitetext | `http1-tls` |
| Python | Python | `http1-tls` |

Each client but curl runs every case:

| Case | Response |
|---|---|
| `signed`: an Ed25519 signature of the request and its content | 200, signed with ECDSA P-256, which the client checks |
| `unknown-key`: a signature of a key that the server does not know | 403, signed |
| `changed`: other content than was signed | 400, or 403 by the Python server |
| `encrypted`: content of several records | 200, encrypted, which the client decrypts |
| `unknown-content-key`: encrypted with the identifier of another key | 400, encrypted |
| `plain`: content that is not encrypted | 415 |
| `hoba`: a key that the client registers | 401 before the registration, then 200 for a challenge of a response, for one that the client asked for, and for the logout; 401 for the same signature again and for one for another origin |
| `bot`: a signature of an agent | 200 with the URL of the agent, whose keys the server fetched from there |
| `bot-asked`: the same, once the server asks for it | the same, after 403 with `Accept-Signature` |
| `bot-other-key`: a signature with a key that the URL does not provide | 403 |
| `bot-changed`: a signature for another path | 403 |
| `bot-repeated`: the same signature a second time | 429 |
| `bot-directory`: the keys that the server publishes | 200, with a proof that the client checks |

The URL of the agent is on the server of the other implementation, so that
whitetext reads the keys that Python publishes and the other way around.

Python is [protection_peer.py](peer/protection_peer.py), a client and server
on the packages http-message-signatures, http-ece and cryptography that
shares no code with whitetext, in the protection image
([protection.Dockerfile](peer/protection.Dockerfile)); its packages are pinned
with their hashes in
[protection-requirements.txt](peer/protection-requirements.txt), compiled from
[protection-requirements.in](peer/protection-requirements.in) with pip-tools.

The whitetext server is `whitetext-e2e protection-server <capability> <port>
<host>`, where the host is the name that clients use, and the client
`protection-client <capability> <base> <case>`, which prints the status, a
newline, the HTTP version, a newline and the content. The signing keys are
the Concealed keys of the run ([gen-pki.sh](gen-pki.sh)).

## Connection scenarios

[`connections.py`](connections.py) defines the scenarios of which connection
a client uses: that of an alternative service (RFC 7838), or an HTTP/2
connection that several origins share (RFC 9113 §9.1.1) within the origins
that a server lists (RFC 8336), also by secondary certificates of the server
(draft-ietf-httpbis-secondary-server-certs-03). They run in the jobs of the
`nginx` suite only, over `http1-tls` and `h2`. Each server answers with its
name, the HTTP version, the TLS server name of the connection and the
`Alt-Used` field, so the answers to requests that a client sends one after
the other tell which connection each of them took.

| Client | Server | Protocols | Cases |
|---|---|---|---|
| whitetext | whitetext | `http1-tls`, `h2` | an alternative service, one that takes no connections, one that answers 421, alternatives turned off |
| whitetext | nginx ([nginx-connections.conf](peer/nginx-connections.conf)) | `http1-tls`, `h2` | an alternative service |
| curl | nginx | `http1-tls`, `h2` | an alternative service |
| curl | whitetext | `http1-tls` | an alternative service |
| whitetext | Node.js | `h2` | an alternative service in an `ALTSVC` frame |
| whitetext | whitetext, nginx | `h2` | two names of one server, with connections shared and not, and 421 on a shared connection |
| whitetext | whitetext | `h2` | an `ORIGIN` frame without the other name |
| whitetext | whitetext, Node.js | `h2` | an `ORIGIN` frame with another name, and with one that has no address |
| Node.js | whitetext, Node.js | `h2` | the `ORIGIN` and `ALTSVC` frames that arrive |
| whitetext | whitetext, Python | `h2` | three names with a certificate each, of which the server proves one on every connection; the client uses that or not |
| whitetext | Python | `h2` | an authenticator that is not for the connection, which has to end it |
| Python | whitetext, Python | `h2` | the certificate that the server proves |

Node.js is [connections_peer.mjs](peer/connections_peer.mjs), a client and
server on its `http2` module, which has both frames of nghttp2, in the
connections image ([connections.Dockerfile](peer/connections.Dockerfile),
the official `node` image pinned by digest); it needs no package. curl
reads the `Alt-Svc` field but not the frame, which whitetext sends over
`h2`.

Python is [certificates_peer.py](peer/certificates_peer.py) in the
certificates image
([certificates.Dockerfile](peer/certificates.Dockerfile)): a client and a
server that make and check the exported authenticators (RFC 9261) of the
`SERVER_CERTIFICATE` frames on pyOpenSSL, independently of whitetext and
browntls. They have the experimental code points of whitetext, since the
draft has none. The packages are pinned with their hashes in
[certificates-requirements.txt](peer/certificates-requirements.txt),
compiled from
[certificates-requirements.in](peer/certificates-requirements.in) with
pip-tools. The servers of these scenarios have certificates of their own
(`certified-<a | b | c>` of [gen-pki.sh](gen-pki.sh)), since that of the
others names every host.

The whitetext server is `whitetext-e2e connections-server <capability>
<port> <name> <any | strict | none | certified> <alternative> <origin>...`,
and the client `connections-client <capability> <off | address | origins |
certified> <on | off> <url>...`, whose settings are how it shares
connections and whether it uses alternative services; it prints the answers.

## Groupware scenarios

[`groupware.py`](groupware.py) defines the scenarios of CalDAV (RFC 4791)
with scheduling (RFC 6638), CardDAV (RFC 6352) and collection
synchronization (RFC 6578). Their third-party peers are the same on every
suite, so they run in the jobs of the `nginx` suite only, once per
architecture. The groupware image
([groupware.Dockerfile](peer/groupware.Dockerfile), the official
`python` image pinned by digest) holds Radicale 3.9, a CalDAV and CardDAV
server ([radicale.conf](peer/radicale.conf)), and
[groupware_client.py](peer/groupware_client.py), a client on python-caldav
3.7, the `caldav` library; its packages are pinned with their hashes in
[groupware-requirements.txt](peer/groupware-requirements.txt), compiled
from [groupware-requirements.in](peer/groupware-requirements.in) with
pip-tools, and installed from wheels only.

| Client | Server | Protocols | Kinds |
|---|---|---|---|
| Python | Radicale | `http1` | `caldav`, `carddav` |
| Python | whitetext | `http1` | `caldav`, `carddav`, `scheduling` |
| whitetext | Radicale | `http1` | `caldav`, `carddav` |
| whitetext | whitetext | `http1`, `h2c` | `caldav`, `carddav`, `scheduling` |

The whitetext server is `whitetext-e2e caldav-server`, a
`webdav::FileSystem` with every extension on, one per client and
protocol (reachable as `groupware-<client>-<protocol>` on port 8092, on an
empty tmpfs): the principal `/principals/alice/` with the calendar home
`/calendars/alice/` and the address book home `/addressbooks/alice/`, and
a second calendar user, `mailto:bob@example.com`, with the home
`/calendars/bob/`; it makes the homes, Inboxes and Outboxes before it
serves. The whitetext clients are `caldav-client`, `carddav-client` and
`schedule-client` on `webdav::DavClient`; Radicale asks them for `Basic`
credentials, the test user of the authentication scenarios. Each client
runs the steps of its kind (`STEPS` in `groupware.py`) and prints the
name of each that passed:

- **caldav**: discovery of the principal and calendar home
  (`DAV:current-user-principal`, `CALDAV:calendar-home-set`),
  `MKCALENDAR`, `PUT` of a single event, a weekly one with a `VTIMEZONE`
  and one outside the range, `If-None-Match: *` and `If-Match` conflicts
  (412), a `calendar-query` with a time range, the same with `expand` (the
  weekly event's three instances in the range, in UTC), a
  `calendar-multiget` (with a missing member, 404, from whitetext), a
  `free-busy-query` (four busy periods), a conditional `DELETE`, and a
  `sync-collection` from scratch and from its token, which reports the
  changed event and the removed one (404).
- **carddav**: discovery of the address book home
  (`CARDDAV:addressbook-home-set`), an address book made with an extended
  `MKCOL` (RFC 5689), `PUT` of two vCards with the same conflicts, an
  `addressbook-query` on `FN`, an `addressbook-multiget` with a missing
  member, a conditional `DELETE` and an initial and incremental
  `sync-collection`. The Python client sends raw requests through the
  session of the `caldav` library (there is no maintained Python CardDAV
  client library) and writes and reads the vCards with `vobject`.
- **scheduling**: the principal's Inbox and Outbox, an event of the
  principal inviting the second user (a `Schedule-Tag` and
  `SCHEDULE-STATUS=1.2`), the `REQUEST` in the attendee's Inbox and its
  copy, the attendee's acceptance with `If-Schedule-Tag-Match` and the
  same with the old tag (412), the `REPLY` in the organizer's Inbox and
  its `PARTSTAT` in the organizer's copy, whose schedule tag stays, a busy
  time `POST` to the Outbox, and the `CANCEL` that the organizer's
  `DELETE` sends.

Radicale has no scheduling, so its scheduling scenarios are logged as
`SKIP`. Radicale and the Python client speak HTTP/1.1 only: Radicale's
default server answers HTTP/1.0 and closes every connection, so it runs on
cheroot, and its hypercorn server, the only one with h2c, answers 500 to
`MKCALENDAR` in Radicale 3.9.3. Radicale's delays after a request without
credentials are off: the whitetext client sends credentials only to
answer a challenge. The scenarios with whitetext stay pending until
`whitetext-e2e capabilities` names the extensions they need after its
protocols: `caldav`, `carddav`, `webdav-sync` and `caldav-scheduling`.

The peer's groupware commands are `caldav-server <capability> <port>
<root>`, and `caldav-client <capability> <base> <whitetext | radicale>`,
`carddav-client` with the same arguments and `schedule-client <capability>
<base>`, which print the name of each step that passed; the
capability sets the HTTP version and the third argument of the first
two the server's credentials. The client script runs as `python
/opt/whitetext-e2e/groupware_client.py <caldav | carddav | scheduling>
<base> [<user> <password>]`.

## WebSocket compression scenarios

[`wsinterop.py`](wsinterop.py) defines the scenarios of
`permessage-deflate` (RFC 7692) between whitetext and the websockets
library, whose compression is zlib's: without them only whitetext would
read what whitetext compresses. They are the same on every suite, so they
run in the jobs of the `nginx` suite only, once per architecture, over
`ws` and `wss` (websockets has no HTTP/2). The websockets image
([websockets.Dockerfile](peer/websockets.Dockerfile), the official
`python` image pinned by digest) holds
[websockets_peer.py](peer/websockets_peer.py), a client and an echo server
on websockets 17.4, pinned with its hashes in
[websockets-requirements.txt](peer/websockets-requirements.txt), compiled
from [websockets-requirements.in](peer/websockets-requirements.in) with
pip-tools, and installed from wheels only.

| Client | Server | Protocols | Offers |
|---|---|---|---|
| Python | websockets | `ws`, `wss` | `default` |
| Python | whitetext | `ws` | `default`, `window`, `window-takeover` |
| Python | whitetext | `wss` | `default` |
| whitetext | websockets | `ws`, `wss` | |

The Python client asks for the subprotocol `whitetext-e2e`, offers
`permessage-deflate` with the parameters of its offer, sends a short
message, one of 1000 bytes and one of about 45 KiB, and expects the
greeting and the echoes. It checks which of the two longer echoes came
compressed (RSV1): `default` offers the library's defaults and both must;
`window` offers `server_max_window_bits=10`, `server_no_context_takeover`
and `client_no_context_takeover`, and only the 1000-byte one must, since
the whitetext compressor has a 32 KiB window and compresses only what fits
the agreed window on its own; `window-takeover` offers the same window
with context takeover, and neither may. It prints the greeting and the
agreed extension. The whitetext server is the `whitetext-e2e` server of
the protocol on `/.well-known/whitetext-e2e`. The Python server
(`websockets-<protocol>` on port 8094) greets, echoes, limits its own
window to 4 KiB unasked (RFC 7692 §7.1.2.1; the whitetext client offers no
`client_max_window_bits`, so its own window stays 32 KiB) and closes with
1008 when a message of 1 KiB or more comes uncompressed or the client
offered no `permessage-deflate`; the whitetext client against it is the
one of the WebSocket scenarios above. The client script runs as `python
/opt/whitetext-e2e/websockets_peer.py client <offer> <url>`, the server as
`python /opt/whitetext-e2e/websockets_peer.py server <port> [tls]`.

## Delta encoding scenarios

[`deltas.py`](deltas.py) defines the scenarios of delta encoding (RFC
3229) between whitetext and other implementations of the delta formats:
without them only whitetext would apply the deltas that it makes. They are
the same on every suite, so they run in the jobs of the `nginx` suite only,
once per architecture. The delta image
([delta.Dockerfile](peer/delta.Dockerfile), the official `ubuntu` image
pinned by digest, with packages of that release) holds
[delta_peer.py](peer/delta_peer.py), a client on curl and a server on
Python's standard library:

| Coding | Other implementation |
|---|---|
| `vcdiff` (RFC 3284) | xdelta3 |
| `diffe` | GNU `diff -e` makes it, GNU ed applies it |
| `gdiff` (W3C NOTE-gdiff-19970901) | code of the script, written from the specification |

| Client | Server | Protocols |
|---|---|---|
| Python | Python | `http1`, `http1-tls` |
| Python | whitetext | `http1`, `h2c`, `http1-tls`, `h2` |
| whitetext | Python | `http1`, `http1-tls` |
| whitetext | whitetext | `http1`, `h2c`, `http1-tls`, `h2` |

Both servers (`delta-python-<protocol>`, and `whitetext-e2e delta-server`
as `delta-<protocol>`, on port 8095) have two resources in three versions,
`/delta/text`, whose lines change, and `/delta/data`, which does not
compress. They answer with the version after the one in `If-None-Match`, so
that a client sees all of them in turn. The Python client applies each delta
and compares the result; it also asks for deltas that are compressed with
gzip, and expects a 200 without `A-IM`, for a coding that nobody knows and
for `/delta/data` in `diffe`, which only has whole lines, and a 304 for the
last version. The whitetext client (`delta-client`) has a cache that asks
for deltas (`client::MemoryCache::deltas`), and checks the content and that
`Cache-Status` names the 226, 200 or 304. Each prints a `PASS` or `FAIL`
line per coding and resource. The script runs as `python3
/opt/whitetext-e2e/delta_peer.py client <protocol> <base>` and `python3
/opt/whitetext-e2e/delta_peer.py server <port> [tls]`.

## WebTransport scenarios

[`webtransport.py`](webtransport.py) defines the scenarios of WebTransport
over HTTP/2 (draft-ietf-webtrans-http2-16). Neither the suites' servers nor
curl have it, so the WebTransport image
([webtransport.Dockerfile](peer/webtransport.Dockerfile), the official
`python` image pinned by digest) holds an implementation written from the
draft, [webtransport_peer.py](peer/webtransport_peer.py), with only the
HTTP/2 framing from the h2 library (pinned with its hashes in
[webtransport-requirements.txt](peer/webtransport-requirements.txt),
compiled from
[webtransport-requirements.in](peer/webtransport-requirements.in) with
pip-tools). The scenarios are the same on every suite, so they run in the
jobs of the `nginx` suite only, once per architecture, over `h2`: the
Python and the whitetext client, each against the Python server
(`webtransport-python-h2`) and `whitetext-e2e webtransport-server`
(`webtransport-h2`), on port 8096.

Both clients make the same checks, each with a `PASS` or `FAIL` line:

| Check | What happens |
|---|---|
| `session` | The server chooses the second of two application protocols |
| `echo` | A bidirectional stream comes back; the Python client sends padding and an unknown capsule before it |
| `bulk` | Three streams at a time of 512 KiB each way, through windows of 9 to 100 kB at both ends |
| `unidirectional` | Five streams of the client, each answered on one of the server's, where two are allowed at first |
| `datagrams` | An empty one, a short one and one of 1200 bytes come back |
| `reset`, `stop` | The server resets and stops a stream with the codes 42 and 43 |
| `drain` | The server asks to end the session soon, which goes on |
| `close` | The server saw the code and message with which the client closed, and the client those of the server |
| `refused` | 404 for another path, and 403 for a page of another origin |

The Python peer also ends a session, with its log on standard error, when
the other end goes over a limit, uses a stream in the wrong state or sends
anything after the end. The peer's commands are `webtransport-server
<capability> <port>` and `webtransport-client <capability> <origin>`; the
script runs as `python /opt/whitetext-e2e/webtransport_peer.py server
<port>` and `python /opt/whitetext-e2e/webtransport_peer.py client <host>
<port>`.

## Extension scenarios

[`extensions.py`](extensions.py) defines scenarios of HTTP extensions. As
with the plain ones, those with whitetext on a side run for the protocols
whitetext reports and stay pending for the others, and curl runs them
against the suite's server for every protocol, which checks the peer's
configuration:

- **WebDAV** (RFC 4918): a client runs a fixed sequence of requests in a new
  collection and checks each answer: `MKCOL`, `PUT`, `GET`, `PROPFIND`,
  `PROPPATCH` of a dead property, `COPY`, `MOVE`, `LOCK`, a `PUT` without
  the lock token (423) and with it, `UNLOCK` and `DELETE`. curl sends them
  one at a time and checks exact statuses; `whitetext-e2e dav-client` sends
  them with the whitetext WebDAV client, which accepts every success status
  RFC 4918 allows for a method (200 or 204 for `UNLOCK`, for example).
  The servers are the suite's (`curl -> nginx`, `whitetext -> nginx`)
  and `whitetext-e2e dav-server`, the whitetext file system server
  (`curl -> whitetext`, `whitetext -> whitetext`). The whitetext server
  also runs the `extensions` profile after the dead property: `OPTIONS`
  with the `extended-mkcol` class and `DASL`, an extended `MKCOL`
  (RFC 5689) that sets a display name, the quota properties of the new
  collection (RFC 4331), `POST` to the collection with a `Slug` (RFC 5995)
  and a `GET` of the member it made, a `DAV:expand-property` `REPORT`
  (RFC 3253), a `DAV:basicsearch` `SEARCH` for files of the test content's
  length that must find exactly the two files (RFC 5323) and a `PROPPATCH`
  with `Prefer: return=minimal`, answered with 204 (No Content) and
  `Preference-Applied` (RFC 8144). nginx's WebDAV module has no properties
  or locks, so the nginx suite runs the `basic` profile without them, and
  accepts its 204 (No Content) for a new `COPY` or `MOVE` destination where
  RFC 4918 asks for 201 (Created). The peers serve WebDAV under `/dav/`
  ([nginx](peer/nginx-dav.conf), [httpd](peer/httpd.conf)).
- **Early Hints** (RFC 8297): `GET /hints` from a server that sends 103
  (Early Hints) with a `Link` field first: the `whitetext-e2e` server, and
  httpd on HTTP/2 (`H2EarlyHint`). curl and `whitetext-e2e hints` both
  check the interim and the final response. nginx sends Early Hints only
  from a proxied backend and httpd none on HTTP/1.1, so those have no
  hints scenarios.

## Proxy and tunnel scenarios

[`proxy.py`](proxy.py) defines the scenarios of intermediaries, over
TCP and TLS (`http1`, `h2c`, `http1-tls`, `h2`). Their server is
`whitetext-e2e proxy-server` (`crates/whitetext-e2e/src/proxy.rs`), which
the harness starts per protocol as `whitetext-proxy-<protocol>`: a CDN-loop
check, well-known routes and UDP and TCP proxies wrapped around a few
routes.

- **Well-known URIs** (RFC 8615): curl and the whitetext client `GET
  /.well-known/whitetext-e2e` and get its document; curl's `POST` there gets
  405.
- **CDN-Loop** (RFC 8586): curl sends `CDN-Loop: other.example,
  whitetext-e2e` and gets 502 with `Proxy-Status: whitetext-e2e;
  error=proxy_loop_detected`.
- **Proxy-Status** (RFC 9209): curl's `GET /unreachable`, which the peer
  forwards to a `.invalid` host, gets 502 with `error=dns_error`.
- **Binary HTTP** (RFC 9292): the harness encodes a binary `GET` of the
  suite's file with its own encoder, curl posts it to `/gateway` as
  `message/bhttp`, the peer sends it to the suite's server with
  `Client::send_binary` and answers with the binary response, which the
  harness decodes: 200 with `BODY`.
- **UDP proxying** (RFC 9298): `whitetext-e2e udp-client` opens a tunnel
  with the default template to the UDP echo on the peer's loopback
  (`127.0.0.1:9000`, the only one that it allows there), sends `BODY` and
  expects `echo:` and `BODY` back; over HTTP/2 with the extended
  `CONNECT`.
- **ECN and DSCP in UDP tunnels**
  (draft-ietf-masque-connect-udp-ecn-dscp-02): `whitetext-e2e
  udp-ecn-client` opens a tunnel with the extension to a second echo on the
  peer's loopback (`127.0.0.1:9002`), which reads the TOS byte of each
  packet from the kernel, answers with it, and marks its answer CE where
  the packet was ECT(1). The client sends EF with ECT(1), assigned in its
  request, AF41 with ECT(0), assigned by capsule, CE and no marking, and
  prints each as sent, as the echo saw it and as it came back. The proxy
  passes EF and maps AF41 to AF42 and back. No other implementation of the
  draft was found to run against.
- **TCP proxying** (CONNECT-TCP, draft-ietf-httpbis-connect-tcp-18):
  `whitetext-e2e tcp-client` opens a tunnel with the default template to
  the TCP echo on the peer's loopback (`127.0.0.1:9001`), sends `BODY` in a
  `DATA` capsule and a `FINAL_DATA` (the client's FIN), and reads `echo:`
  and `BODY` until the echo's `FINAL_DATA`. It then asks for
  `127.0.0.1:9`, which the peer prohibits, and expects 403 with
  `Proxy-Status: whitetext-e2e; error=destination_ip_prohibited`.
- **Through the suites' proxies**: nginx and httpd proxy port 8083, and 8445
  over TLS, to `whitetext-proxy-http1` over HTTP/1.1, adding a `Forwarded`
  element (RFC 7239: `for` the client's address, `by` an obfuscated `_nginx`
  or `_httpd`, `proto`) and passing `Upgrade: connect-udp` and `connect-tcp`
  on (nginx with `$http_upgrade`, httpd with `upgrade=connect-udp` and
  `upgrade=connect-tcp` on the templates' paths), as a CONNECT-TCP gateway
  must (§5.3). nginx takes the 100 (Continue) that the peer sends before its
  101 for the final response and then never passes the upgrade on, so it
  sends CONNECT-TCP requests to `/no-continue` and the template's path,
  where the peer's `TcpProxy` has `send_continue(false)`. curl's `GET
  /forwarded` gets the element as whitetext parsed and wrote it, and the
  whitetext UDP (with and without ECN and DSCP) and TCP clients tunnel
  through them. Neither proxy forwards an HTTP/2 extended `CONNECT`, so
  HTTP/2 tunnels reach the peer directly.

## IP proxying scenarios

[`tunnels.py`](tunnels.py) defines the scenarios of `connect-ip`
(RFC 9484), on every suite. whitetext opens no network interface, so each
end of a tunnel has a container with a TUN interface
([ip_stack.py](peer/ip_stack.py), in the tunnels image,
[tunnels.Dockerfile](peer/tunnels.Dockerfile)) that passes its packets to
and from whitetext in UDP datagrams:

```text
source (TUN) - ip-client = HTTP over TLS = ip-server - target (TUN)
```

| Client | Through | Server | Protocols |
|---|---|---|---|
| whitetext | | whitetext | `http1-tls`, `h2` |
| whitetext | nginx or httpd, which end TLS and pass `Upgrade: connect-ip` on | whitetext, in cleartext (`IpProxy::allow_cleartext`) | `http1-tls` |

The client asks for a target that the proxy does not route and expects 502
with `error=destination_ip_prohibited`. Then the source takes the addresses
that the proxy assigned and uses the kernel's sockets, for IPv4 and IPv6: a
UDP echo, a TCP echo of about 256 KiB, a packet over the proxy's MTU, an
answer whose hop limit runs out at the tunnel, and one from the target to
an address that is not leased. The last three must get the right ICMP
error. The kernels at both ends check every packet, checksum and ICMP
message that whitetext made or changed.

The interface containers need `/dev/net/tun` and `NET_ADMIN` in their own
network namespace. Where the kernel of the Docker host has no IPv6, the run
says so and checks IPv4 only. httpd answers paths with `%2F`, as in an IP
prefix for a target, with 404 unless it has `AllowEncodedSlashes NoDecode`
and `nocanon` ([httpd.conf](peer/httpd.conf)).

The peer's commands are `ip-server <capability> <port> <interface>` and
`ip-client <capability> <template> <interface>`, which prints the refusal's
status and `Proxy-Status` error, the HTTP version and the results of the
source, a line each.

## Bound UDP proxying scenarios

[`binds.py`](binds.py) defines the scenarios of UDP tunnels to any number
of peers (draft-ietf-masque-connect-udp-listen-16), on every suite.
[bind_peer.py](peer/bind_peer.py), in the tunnels image, is a client, a
proxy and a UDP peer that share no code with whitetext and need only
Python's standard library; the container `bind-peer` runs its proxy and its
UDP peer.

| Client | Through | Server | Protocols |
|---|---|---|---|
| whitetext | | whitetext (`whitetext-proxy-<protocol>`) | `http1`, `h2c`, `http1-tls`, `h2` |
| whitetext | nginx or httpd, which pass `Upgrade: connect-udp` on | whitetext | `http1`, `http1-tls` |
| whitetext | | Python | `http1`, `http1-tls` |
| Python | | whitetext | `http1`, `http1-tls` |

The UDP peer answers each datagram first from another port, as a stranger,
and then from its own with the address it saw. Every client checks that

- the proxy grants a tunnel for `*` and names one public address, which is
  the one that the peer sees;
- both answers arrive while the uncompressed context is open, and only the
  peer's own through a context for it once the uncompressed one is closed
  (§8.1);
- the proxy refuses a context for a peer that it does not allow,
  `127.0.0.1:9`;
- a tunnel with the peer as the target of its request reaches it without a
  context.

The Python proxy also opens contexts of its own, which the whitetext client
accepts and closes. The Python client compares every capsule byte by byte,
and expects the proxy to refuse an IPv6 peer, for which it has no address,
to abort the stream for a repeated Context ID and to answer a request with
only one `*` with 400. There is no independent peer over HTTP/2; the
capsules are the same there.

The peer's command is `bind-client <capability> <template> <peer>`, which
prints the name of each check that passed and the HTTP version, a line
each.

## Internet-Draft scenarios

[`drafts.py`](drafts.py) defines the scenarios of the HTTP Internet-Drafts
whitetext implements, over TCP and TLS (`http1`, `h2c`, `http1-tls`,
`h2`). Their server is `whitetext-e2e drafts-server`
(`crates/whitetext-e2e/src/drafts.rs`), which the harness starts per
protocol as `whitetext-drafts-<protocol>` on port 8092.

- **Resumable uploads** (draft-ietf-httpbis-resumable-upload-16): the
  whitetext client uploads 256 KiB to `/files` optimistically and
  carefully; curl's upload with `Upload-Draft-Interop-Version: 11` must
  show the 104 (Upload Resumption Supported) response with the upload
  resource, one without it gets a plain 201, a creation with `Upload-Complete:
  ?0` gets the resource and its offset, `OPTIONS` gets `Upload-Limit` and
  an unknown resource gets 404.
- **419 (Purpose Declined)** (draft-ietf-httpbis-pre-denied-01): a
  prefetch (`Sec-Purpose: prefetch`) gets an empty, uncacheable 419; a
  preview does not.
- **`Unencoded-Digest`** (draft-ietf-httpbis-unencoded-digest-05): the
  server answers `Want-Unencoded-Digest`, and verifies the field the
  whitetext client sends.
- **Problem types of digest fields**
  (draft-ietf-httpapi-digest-fields-problem-types-06): `/problems` is behind
  `server::CheckIntegrity`. curl sends a right digest, a wrong one, one that
  is too short, one with `md5` and a preference for `md5`, and must get
  exactly the problem details of the draft and the `Want-*` field, the wrong
  digest also through nginx and httpd. The whitetext client sends the
  request that was refused for `md5` again with an algorithm of `Want-*`,
  and a wrong digest in the trailer section.
- **`No-Vary-Search`** (draft-ietf-httpbis-no-vary-search-11): the
  whitetext client cache serves `/search?q=...&utm=...` for another `utm`
  value, and curl sees the field.
- **Through the suites' proxies**: nginx and httpd proxy port 8084 to
  `whitetext-drafts-http1` over HTTP/1.1 (nginx streams request bodies).
  httpd passes the 104 response on. nginx forwards no 1xx response but 100
  and 103 and takes any other one for the final response, so it removes
  `Upload-Draft-Interop-Version` and the server sends no 104 (Appendix B);
  the whitetext client's uploads and curl's must complete either way.

The peer's commands are `drafts-server <capability> <port>` and
`drafts-client <capability> <base> <all | upload>`, which prints `PASS
<check>` or `FAIL <check>: <why>` per check and fails if any failed.

## Transport security scenarios

[`strict.py`](strict.py) defines the scenarios of HTTP Strict Transport
Security (RFC 6797), of credentials in cleartext (RFC 10095) and of Client
Hints (RFC 8942), for `http1-tls` and `h2`. Their server is `whitetext-e2e
strict-server` (`crates/whitetext-e2e/src/strict.rs`), `ProtectCredentials`
around `StrictTransport` on ports 80 and 443, which the harness starts per
protocol as `strict-<protocol>`.

- **HSTS**: the whitetext client follows the redirect of an `http` URI,
  learns the policy, saves it, and with the saved hosts asks over TLS at
  once; curl does the same with its own store (`--hsts`). Against nginx and
  httpd, the client takes the policy of `/hsts` over TLS and ignores the same
  field in cleartext.
- **Credentials**: the whitetext client refuses to send a token in cleartext.
  Told to, it gets the same 403 for a good and an unknown token, and the good
  one no longer works over TLS. curl sees the same for tokens, a cookie, an
  API key and a token in the query.
- **Client Hints**: the whitetext client sends `Sec-CH-UA-Platform` from the
  second request on to a server that asks for it with `Accept-CH`, and no
  more once its opt-ins are cleared. Against nginx and httpd, which ask for
  it on `/client-hints` over TLS and in cleartext, only TLS opts in and only
  TLS carries the hint.

The peer's commands are `strict-server <capability> <cleartext port> <TLS
port>`, `strict-client <capability> <cleartext base> <TLS base> <file>`,
`hsts-client <capability> <cleartext base> <TLS base>` and `hint-client` with
the same arguments; the clients print `PASS <check>` or `FAIL <check>: <why>`
per check.

## Early data scenarios

[`early_data.py`](early_data.py) defines the scenarios of requests in TLS
early data (0-RTT, RFC 8470), for `http1-tls` and `h2`. Their servers are two
of nginx ([nginx-early-data.conf](peer/nginx-early-data.conf)) that share the
key of their session tickets: the one on port 8447 accepts early data, the
one on port 8448 declines it. They answer with `$ssl_early_data` and
`$ssl_session_reused`. httpd has no early data and the whitetext server does
not accept it, so the scenarios run in the jobs of the nginx suite only.

nginx reads early data and the end of the handshake at once if both have
arrived, which happens on a busy machine without a network between the
containers. `$ssl_early_data` is then empty for a request that was early. So
the clients reach nginx through `whitetext-e2e relay`
(`crates/whitetext-e2e/src/relay.rs`), reachable as `early-data`, which holds
what nginx sends for 250 ms: a client cannot finish the handshake before nginx
had the time to read the early data.

- **curl** checks the server with its own early data (`--tls-earlydata`),
  over HTTP/1.1: the first request is not early, the second is, and the third
  gets 425 (Too Early).
- **whitetext** sends the `GET` that opens a connection early, but no `POST`
  and nothing that follows on the connection. A 425 makes it send the request
  again after the handshake, unless the request has an `Early-Data` field. It
  also sends the request again if the server declines the early data.

The peer's commands are `early-data-client <capability> <base> <declining
base>`, which prints `PASS <check>` or `FAIL <check>: <why>` per check, and
`relay <host> <port>...`.

The httpd suite uses the Debian image of httpd: mod_dav_fs keeps dead
properties in a database of APR's default DBM driver, which the Alpine
image lacks.

The peer's proxy commands are `proxy-server <capability> <port>` and
`udp-client <capability> <template> <target>`, which prints the echo, a
newline and the HTTP version, and `tcp-client <capability> <template>
<target>`, which prints the echo, a newline, the status and
`Proxy-Status` error of the prohibited destination, a newline and the
HTTP version.

The peer's extension commands are `dav-server <capability> <port> <root>`
(the harness starts one per protocol, as `whitetext-dav-<protocol>`, on an
empty tmpfs), `dav-client <capability> <url> <basic | class2 | extensions>`,
which prints the name of each step that passed, and `hints <capability> <url>`,
which prints each interim response as `<status> <Link fields>` before the
output of `client`.

Every run builds and starts the `whitetext-e2e` image (a static musl binary in
a `scratch` image) and checks its version, so the image pipeline is tested on
each architecture even for protocols whose scenarios are pending.

## Test PKI

`gen-pki.sh` generates a CA on the host for each run and one certificate for
the network aliases of its servers: `server` and those of the `whitetext-e2e`
servers over TLS (`certificate_names` in `e2e.py`). curl and the whitetext
client trust only that CA. It also makes a client certificate and the
Concealed keys of the client identity scenarios, with which the message
protection scenarios sign too. The harness copies them
into a Docker volume of the run with `docker cp`, which also works with a
remote daemon, and mounts the volume read-only at `/pki`. No key is
committed.

## Running locally

Docker, Python 3.11 or newer, OpenSSL and the musl target of the host
architecture are needed. Run from the repository root:

```sh
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
rustup target add x86_64-unknown-linux-musl
python3 -B tests/e2e/e2e.py run --arch amd64 --suite nginx
```

The groupware, identity, protection, websockets and WebTransport images
install their Python packages from PyPI while they are built; behind a proxy
that intercepts TLS, give pip the proxy's CA (`PIP_CERT`) in a local copy of
the Dockerfiles and build the images yourself before `run --skip-build`. The
delta image installs packages from the Ubuntu archive in the same way.

`run` builds the images first unless `--skip-build` is given (then build them
with `build --arch` and `build-peer --suite`). `--arch` must match the host;
cross-architecture runs are not supported yet. Every network, volume and
container of a run carries the label `whitetext-e2e.run` with the run's name
and is removed at the end of the run, also when it fails; `--artifact-dir`
keeps the container logs of a failed run.
