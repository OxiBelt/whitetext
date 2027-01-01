# Architecture

whitetext is an HTTP library with two levels of API:

- **Low level**: one crate per protocol version that implements its wire
  format and connection state machine. These crates are meant to be usable
  on their own by applications, proxies and test tools that drive the I/O
  themselves.
- **High level**: a client and a server in the `whitetext` crate that
  negotiate the protocol version, manage connections and drive the low-level
  layers.

This document records the structure; the [roadmap](Roadmap.md) tracks
which layers are implemented.

## Crates

| Crate | Level | Contents | Published |
|---|---|---|---|
| `whitetext-core` | shared | Methods, status codes, versions, header fields, target URI components, request and response heads, field value syntax, dates, media types, entity tags (RFC 9110), URI references, resolution, normalization and percent-encoding (RFC 3986), data encodings (RFC 4648), and by feature authentication (`auth`), HTTP caching (`cache`), conditional requests (`conditional`), content negotiation (`negotiation`), range requests (`range`) and redirects (`redirect`); optional field syntaxes by feature ([Header fields](#header-fields)); `no_std` with `alloc` | yes |
| `whitetext-compression` | shared | The HTTP content codings `gzip`, `deflate`, `br` and `zstd` over the codecs of `titanium-press`: decoding, encoding and the negotiation of a response's coding ([Content codings](#content-codings-whitetext-compression)); `no_std` with `alloc` | yes |
| `whitetext-h1` | low | HTTP/1.1 message syntax, body framing, persistent connections, `Upgrade` (RFC 9112) | yes |
| `whitetext-h2` | low | HTTP/2 framing, HPACK, streams, flow control, settings (RFC 9113, RFC 7541) | yes |
| `whitetext-ws` | low | The WebSocket Protocol (RFC 6455): opening handshake over HTTP/1.1 and HTTP/2 (RFC 8441), framing, the connection state machine, `ws` and `wss` URIs with their well-known URIs (RFC 8307); `no_std` with `alloc` | yes |
| `whitetext-h3` | low | Placeholder for HTTP/3 (RFC 9114) | no |
| `whitetext-security` | low | HTTP authentication schemes, message signatures, digests and encrypted content coding, behind a cryptography provider interface | yes |
| `whitetext` | high | Client and server API; re-exports the low-level crates by feature | yes |
| `whitetext-e2e` | test tool | HTTP peer of the [Docker end-to-end tests](../tests/e2e/README.md) | no |

The cargo-fuzz project in `fuzz/` is not a workspace member: it depends on
`whitetext-core`, `whitetext-h1`, `whitetext-h2`, `whitetext-ws` and
`whitetext-security` by path and fuzzes their untrusted-input surfaces
([Fuzz targets](../fuzz/README.md)).

The dependency graph points one way: `whitetext` depends on the protocol
crates and re-exports `whitetext-core` at its root, and each protocol crate
depends on `whitetext-core` once it has items. No protocol crate depends on
another, and the shared types do not depend on any protocol.
Of the workspace crates, `whitetext-security` depends on `whitetext-core`
only; it is re-exported as `whitetext::security` by the `security`
feature. So does `whitetext-compression`, re-exported as
`whitetext::compression` by the features of its codings. Dependencies
are declared when the first item that uses them lands (Cargo warns about
unused ones).

## Protocols

| Protocol | Transport | How it is selected | Crate | Status |
|---|---|---|---|---|
| HTTP/1.1 | TCP or TLS | Default; ALPN `http/1.1` over TLS | `whitetext-h1` | Implemented |
| HTTP/2 (`h2`) | TLS | ALPN `h2` | `whitetext-h2` | Implemented |
| HTTP/2 (`h2c`) | TCP | Prior knowledge of HTTP/2 support; HTTP/1.1 `Upgrade: h2c` | `whitetext-h2` | Implemented; the client uses prior knowledge only |
| HTTP/3 | QUIC | ALPN `h3`, `Alt-Svc` / HTTPS records | `whitetext-h3` | Waits for the QUIC library |

`h2c` means prior knowledge first. RFC 9113 deprecates the HTTP/1.1
`Upgrade: h2c` mechanism of RFC 7540, but older peers such as
`curl --http2` still use it, so `whitetext-h2` can also start a connection
from an upgrade (see [Upgrade](#upgrade-from-http11)).

## I/O model

The low-level crates are sans-I/O state machines, like the connections of
`browntls-core`: the caller feeds them the bytes read from a transport,
takes events out, sends messages in, and writes the bytes they produce.
They never block, spawn or time out on their own, so they work over any
transport and runtime, and they bound what a peer can make them buffer.
`whitetext-core` is `no_std` with `alloc`; the protocol crates use `std`.

The high-level API of `whitetext` drives them on Tokio, as `browntls-tokio`
does for `browntls-core`:

- `client::Client` sends requests over a pool of persistent connections;
  each exchange runs in a task that streams the request body out and the
  response body in, and a request whose body is in memory is sent again
  once when a pooled connection turns out to be closed. With HTTP/2 prior
  knowledge on, requests to a host share one `h2c` connection driven by a
  task of its own, which takes requests through a bounded channel, holds
  those beyond the server's concurrency limit; requests a closing
  connection did not send go to a new one, small in-memory requests the
  server refused unprocessed are sent once more, and complete responses
  are still delivered after the connection ends;
- `server::Server` accepts connections and answers requests with a
  `server::Service` (an async function from request to response), one
  task per connection, with time limits on idle connections and slow
  request heads; `server::serve_connection` serves one connection over
  any transport, and connections that switch protocols are handed to an
  `on_upgrade` hook. With HTTP/2 on, a connection that starts with the
  HTTP/2 preface, or an HTTP/1.1 request without content that asks for
  `Upgrade: h2c`, continues in HTTP/2: the connection task polls the
  transport and, for each stream, a future that runs the service call
  and then streams the response body, and moves what became ready
  through the connection state machine. Request data is released to the
  peer's flow control as it enters the body's channel of a few frames,
  response data enters the connection only while little output waits to
  be written, and input is not read while much output waits;
- `Body` is a body in memory or streamed through a bounded channel, so a
  peer is read only as fast as its body is consumed.
- interim responses other than 100 (Continue), such as 103 (Early Hints,
  RFC 8297), go from a service through the request's
  `server::Informational` sender, a bounded channel that the connection
  task drains before it sends the final response; the client passes them
  to the callback of `Client::request_with_informational`.

HTTP/1.1 is the first protocol of the high-level API; the server and the
client also speak `h2c`, and both protocols over TLS (see [TLS](#tls)).

## HTTP/2 (`whitetext-h2`)

`whitetext-h2` is sans-I/O: it never reads or writes a socket. The caller
hands it the bytes it received and sends the bytes it produces, so the same
code serves any transport, runtime or test harness. It is built in layers,
each usable on its own:

| Module | Contents | Status |
|---|---|---|
| `frame` | Frame header, the ten RFC 9113 frame types and unknown ones, decoding with the checks a frame needs on its own, encoding | Done |
| `hpack` | HPACK (RFC 7541): static and dynamic tables, integer, string and Huffman coding, `Encoder` and `Decoder` | Done |
| `conn` | The connection state machine for clients and servers: preface, settings, streams, flow control, field validation, mapping onto `whitetext-core` heads, abuse limits | Done (no server push) |

`frame::decode_frame` reads one frame from the front of a buffer and returns
the frame, borrowing its payload, or the error RFC 9113 §4 and §6 call for
on a frame of its own: a connection error (`GOAWAY`) or a stream error after
which decoding goes on. How a stream error is answered depends on the
stream's state, which only the connection layer knows: an idle stream cannot
be reset (§6.4), and a `WINDOW_UPDATE` on an idle stream is a connection
error (§5.1). The decoder checks the length against the advertised
`SETTINGS_MAX_FRAME_SIZE` as soon as the header is there, the stream
identifier each type allows, fixed payload sizes, padding (padding at least
as long as the payload is a `PROTOCOL_ERROR`) and the ranges of the known
settings. The reserved bits of stream identifiers and window increments are
ignored. The deprecated priority fields are parsed only to reject a stream
that depends on itself (RFC 7540 §5.3.1). A `HEADERS` frame that does is
returned as is: its field block must still be decoded to keep the HPACK
state in step, so the connection layer resets the stream.

The connection layer checks what depends on connection or stream state or
on the endpoint's role: which frames a stream may receive, field block
continuation, flow control, a client receiving `SETTINGS_ENABLE_PUSH` set to
1, and a `PUSH_PROMISE` received by a server, with push disabled or with an
invalid promised stream.

The encoders write no padding and no priority fields, split a field block
that does not fit one frame into `CONTINUATION` frames, and refuse
(`EncodeError`) a frame the peer would have to reject: a stream frame on
stream 0, a push promise on a server-initiated stream or of a stream that
is not server-initiated, a window increment out of range, a setting value
out of range or an oversized payload.

### HPACK

Each direction of a connection has its own compression context: an endpoint
encodes with `hpack::Encoder` and decodes the peer's blocks with
`hpack::Decoder`. Field blocks are decoded whole and in the order they
arrive. The decoder bounds what a peer controls:

- integers above 2^32 - 1, or with more than five continuation octets, are
  refused, so a run of zero continuation octets cannot loop;
- string lengths must fit in the block, Huffman strings must not contain
  EOS and must end in at most seven padding bits, all ones (RFC 7541 §5.2);
- table indexes must exist; the dynamic table never exceeds the size this
  endpoint advertised (`SETTINGS_HEADER_TABLE_SIZE`), and an entry larger
  than the table empties it (§4.4);
- dynamic table size updates must come first in a block, at most two of
  them, within the advertised size; after the advertised size is lowered,
  the next block must start with one (§4.2);
- the decoded list is bounded by a maximum field list size counted as
  `SETTINGS_MAX_HEADER_LIST_SIZE` counts it, which callers set even when
  they advertise none. A block over it is still decoded to the end, so that
  the dynamic table stays in step, but fields past the limit are dropped,
  and table entries they refer to are not copied unless an indexed literal
  needs them for the table. That error is a stream error
  (`DecodeError::HeaderListTooLarge`); every other decoding error is a
  connection error (`COMPRESSION_ERROR`).
- A decoder starts at the initial table size of 4,096 octets, which the
  peer's encoder uses until it acknowledges another
  `SETTINGS_HEADER_TABLE_SIZE`; the connection layer applies the new size
  on the acknowledgement (RFC 9113 §4.3.1). Since an indexed literal copies
  up to a table entry per few input octets, the table size also bounds the
  decoding work per octet, and the connection layer bounds the size of a
  buffered field block.

The encoder signals table size changes the peer's settings call for at the
start of the next block (the smallest size since the last block, then the
final one), and can be given a lower limit than the peer allows. It indexes
fields unless their values change with nearly every message (`:path`,
`content-length`, dates, validators and similar) or the entry would take
more than three quarters of the table. Fields marked sensitive,
`authorization`, `proxy-authorization` and cookies shorter than 20 octets
are sent as never-indexed literals (§7.1.3), and the decoder reports which
fields arrived that way so that an intermediary can keep them so. Strings
are Huffman-coded when that is shorter. The Huffman table is generated from
the RFC 7541 text and the decoder relies on the code being canonical, which
the generator checked. Every block an encoder produces must be sent, in
order, so the connection layer checks that a block can be sent before
encoding it. The encoder's own limit bounds its table whatever size the
peer allows.

### Connection

`conn::Connection` is one endpoint, created with `Connection::client` or
`Connection::server` and a `conn::Config`. The caller hands received bytes
to `recv`, sends what `pending_transmit` returns and reports it with
`consume_transmit`, and takes `Event`s from `poll_event`: requests (server),
interim and final responses (client), data, trailers, resets, `GOAWAY`,
ping acknowledgements and settings changes. `send_request`,
`send_response`, `send_data`, `send_trailers`, `reset_stream`, `ping`,
`go_away` and `abort` queue what the application sends. Requests and
responses are `whitetext_core::RequestHead` and `ResponseHead`; bodies are
bytes.

- Preface and settings: a client queues the preface and its settings when
  created, a server its settings; the peer's first frame must be `SETTINGS`.
  Increases of our settings (initial stream window, HPACK table size)
  apply at once, since the peer may use them before its acknowledgement
  arrives; decreases apply once it acknowledges them. A
  client sends `SETTINGS_ENABLE_PUSH` 0 and refuses `PUSH_PROMISE` and a
  server enabling push; a server refuses `PUSH_PROMISE` and never pushes.
- Streams (RFC 9113 §5.1): a frame on an idle stream other than `HEADERS` and
  `PRIORITY` is a connection error, as is a stream identifier that goes
  backwards or has the wrong parity. Frames on streams this endpoint reset
  lately (the last 1,024) are ignored, since they may have been in flight; on
  other closed streams (closed by the peer's `RST_STREAM` or `END_STREAM`, or
  forgotten), `DATA` resets the stream with `STREAM_CLOSED` and `HEADERS` is a
  connection error, while `PRIORITY`, `WINDOW_UPDATE` and `RST_STREAM` are
  ignored. A `PRIORITY` frame that is invalid on its own resets even an idle
  stream, the stream error of RFC 7540 §5.3.1 that h2spec checks, although RFC
  9113 §6.4 never resets idle streams; other frames on idle streams are
  connection errors. A field block must be followed by its `CONTINUATION` frames
  and nothing else. A new stream beyond `max_concurrent_streams` is refused with
  `REFUSED_STREAM`, which the peer may retry.
- Flow control (§5.2, §6.9): received data counts against the stream and
  connection windows until the application calls `release_capacity`;
  `WINDOW_UPDATE` frames are sent once half a window was released, and the
  connection window is raised to `connection_window_size` at the start.
  Padding is released at once, as is data the application will never see
  (reset or closed streams). `send_data` takes what the peer's windows
  allow, and a change of the peer's `SETTINGS_INITIAL_WINDOW_SIZE` moves
  every stream window, possibly below zero. Windows above 2^31 - 1 are flow
  control errors.
- Messages (§8): received field sections are checked as §8.2 and §8.3
  require (lowercase names, no connection-specific fields, `te` only with
  `trailers`, no whitespace around values, pseudo-header fields first, once,
  only the ones of a request or response, `CONNECT` with `:authority` only,
  `:path` `*` only for `OPTIONS`, `host` agreeing with `:authority`, no 101,
  no `END_STREAM` on 1xx, trailers ending the stream without pseudo-header
  fields), and `content-length` must match the data except in responses to
  `HEAD` and 204 and 304 responses, which must have no data at all. A
  malformed message resets its stream with `PROTOCOL_ERROR`. A client keeps
  a complete response that the server follows with `RST_STREAM`, which a
  server sends to stop a request body it does not need (§8.1). The data
  of a `CONNECT` stream is the tunnel's: `content-length` does not
  describe it (RFC 9110 §9.3.6). `:protocol` is accepted only as described
  in [Extended CONNECT](#extended-connect-rfc-8441). Outgoing heads get
  their pseudo-header fields from the head, and connection-specific fields
  are dropped.
- Limits (`conn::Config`): the field section size (`max_header_list_size`,
  answered with 431 by a server, with the HPACK state kept), the buffered
  field block (`max_field_block_size`, a connection error since the block
  cannot be skipped), streams cancelled beyond those completed
  (`max_cancelled_streams`, against the "rapid reset" attack; streams the
  peer makes this endpoint reset before it answered count too, against
  "MadeYouReset"), resets this endpoint sends for the peer's errors
  (`max_error_resets`), answers to pings and settings the peer does not
  read (`max_control_backlog`), and
  runs of empty `DATA` or `CONTINUATION` frames (`max_empty_frames`). Each
  ends the connection with `ENHANCE_YOUR_CALM`. A request the peer cancels
  before the application took it is dropped with its events and no
  `Reset` event, and streams answered with 431 earn no cancellation budget.
  Only answers that are still unsent count towards the control backlog,
  and dropping the events of a reset stream costs no scan of the queue.
- `GOAWAY` (§6.8): `go_away` lets open streams finish and ignores newer
  ones with every frame sent on them (their data still counts against the
  connection window); a received `GOAWAY` resets this endpoint's streams
  above its last stream with `REFUSED_STREAM`, and no stream can be opened
  after either.
  `is_closed` tells when the transport can be closed.

Not covered yet: server push, and the `SETTINGS` acknowledgement timeout
and other timers (the caller owns time). `HEADERS` on a lower peer stream
identifier that is not among the recently closed streams is a
`PROTOCOL_ERROR` (§5.1.1); one that is gets `STREAM_CLOSED`. Both end
the connection.

### Extensions

HTTP extensions are cargo features of the crate that implements them, as
in browntls: the sans-I/O part lives in `whitetext-core` or the protocol
crate behind the feature, and the `whitetext` crate passes the feature
through and adds the Tokio part, which lands after the sans-I/O part.
Without its feature, an extension costs nothing and the protocol behaves
as RFC 9113 alone says.

| Extension | Feature | Sans-I/O | Tokio | Status |
|---|---|---|---|---|
| Extended `CONNECT` (RFC 8441) | `extended-connect` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done |
| WebTransport (draft-ietf-webtrans-http2-16) | `webtransport` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done |
| Extensible priorities (RFC 9218) | `priority` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done |
| Alternative services (RFC 7838) | `alt-svc` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done, `h3` waits for HTTP/3 |
| `ORIGIN` frame (RFC 8336) | `origin-frame` | `whitetext-h2` | `whitetext` | Done; unused over `h2c` |
| Secondary certificates of servers (draft-ietf-httpbis-secondary-server-certs-03) | `secondary-certificates` | `whitetext-h2` | `whitetext` | Done; HTTP/3 waits for QUIC |

#### Extended CONNECT (RFC 8441)

`RequestHead::protocol` holds the `:protocol` pseudo-header field of an
extended `CONNECT` request, such as `websocket`; HTTP/1.1 refuses to write
a head that has one. With the `extended-connect` feature of `whitetext-h2`:

- a server with `Config::enable_connect_protocol` sends
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1 and accepts `CONNECT` requests with
  `:protocol`, which must then have `:scheme` and `:path` like other
  requests, and an authority from `:authority` or else `host` (RFC 8441
  §4, RFC 9113 §8.3.1); `:protocol` on another method, or without the
  setting, makes the request malformed (`PROTOCOL_ERROR`);
- a client sends a head with a protocol only once the server's settings
  enabled it (`Connection::peer_enables_connect_protocol`), and
  `SendError::ExtendedConnectDisabled` otherwise, including before the
  server's first `SETTINGS` (`Connection::peer_settings_received`);
- a server that turns the setting back to 0 ends the connection with
  `PROTOCOL_ERROR` (§3);
- after a 2xx response, the `DATA` of the stream both ways is the tunnel,
  and `END_STREAM` closes it; the WebSocket Protocol (RFC 6455) that runs
  in it is not part of whitetext.

In the `whitetext` crate, `server::Builder::extended_connect` turns the
setting on, and the service gets the tunnel as the request body and answers
with the response body; a 2xx answer loses `Content-Length` and
`Transfer-Encoding`. The `h2c` client holds an extended `CONNECT` request
until the server's first `SETTINGS`, then sends it or fails it with
`SendError::ExtendedConnectDisabled`; the response body of a 2xx answer has
no length.

For every `CONNECT` stream, plain or extended (RFC 9110 §9.3.6, RFC 9113
§8.5): a request with a `content-length` above 0 is malformed, a 2xx
response cannot be sent with `content-length` or `transfer-encoding`, and a
client ignores them in a received one; trailers are malformed in a request
and after a 2xx response, and cannot be sent there. A plain `CONNECT`
needs an authority with a port.

#### WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16)

A WebTransport session is the tunnel of an extended `CONNECT` request with
the protocol `webtransport`, and `whitetext_core::webtransport::Session`
holds its state. With the `webtransport` feature, `whitetext-h2` does what
concerns the connection:

- a server with `Config::webtransport` sends `SETTINGS_WT_ENABLED` 1 and
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1 (§3.1), and both ends send their
  limits that are not 0 (§4.3.1);
- a client sends a request for a session only while the server's settings
  allow it (`Connection::peer_enables_webtransport`), and fails with
  `SendError::WebTransportDisabled` otherwise; a server's
  `SETTINGS_WT_ENABLED` above 1 ends the connection with `PROTOCOL_ERROR`,
  a client's is ignored;
- `Connection::webtransport_limits` gives the limits with which a session
  starts: the greater of those in settings that were acknowledged before the
  request (the server's) or the response (the client's) was sent and those
  in the `WebTransport-Init` field of the request;
- `webtransport::error_code` maps the errors of a session. The draft has no
  numbers for `WT_ERROR`, `WT_STREAM_STATE_ERROR` and
  `WT_FLOW_CONTROL_ERROR` yet (§11.3), so `PROTOCOL_ERROR`,
  `STREAM_CLOSED` and `FLOW_CONTROL_ERROR` stand in for them.

The Tokio part is `whitetext::webtransport::WebTransport`. A task of its own
moves a `Session` over its transport: the bodies of the extended `CONNECT`
exchange (`Client::webtransport`, `webtransport::Accept`), or any
`AsyncRead + AsyncWrite` that the application gives to `WebTransport::new`.
The handles of the session and of its streams share the `Session` under a
lock that is never held across an `await`, and are woken by its events once
the lock is released.

- The task always reads, unless 256 KiB of output wait, so one session cannot
  hold up the HTTP/2 connection that others share: what a peer may send is
  bounded by the windows of the session, not by the window of the stream.
- The HTTP/2 connection task gives a session its limits, tells it of `GOAWAY`
  (which counts as `WT_DRAIN_SESSION`, §6.13) and exports keying material of
  the TLS connection for it (§5.3).
- A request goes out only on a connection whose TLS keying material can be
  exported, which is TLS 1.3, or TLS 1.2 with the extended master secret
  (§7). A server announces WebTransport only on such connections, whatever
  its HTTP/2 configuration says, and resets the stream of a request for a
  session on another one with `PROTOCOL_ERROR`, as a malformed one.
- `Accept::read` takes the origins whose pages may open sessions as an
  argument, so that no service leaves the check out by accident (§3.2). A
  request without an `Origin` field passes.
- A session that ended has 10 seconds to send what is left with
  `END_STREAM` and to read the peer's. After an error of the peer the stream
  is reset with the code of `error_code`.
- The client sends no capsules before the response (§3.2 allows it), and
  sends its limits for streams in `WebTransport-Init` besides the settings.

#### Extensible priorities (RFC 9218)

`whitetext_core::priority` (feature `priority`, on the structured fields of
`sf`) holds `Priority`, an urgency from 0 to 7 and an incremental flag, and
`PriorityParams`, the parameters as received: the `Priority` field is a
Dictionary whose unknown members and values out of range or of another
type are ignored (§4), and a field that does not parse is ignored as a
whole (RFC 9651 §4.2). Missing parameters take their defaults in requests
and keep the client's value in responses (§8). With the `priority`
feature of `whitetext-h2`:

- each endpoint sends `SETTINGS_NO_RFC7540_PRIORITIES` 1, since it ignores
  the priority signals of RFC 7540, and a peer that changes the value of
  its first `SETTINGS` ends the connection with `PROTOCOL_ERROR` (§2.1);
- a server keeps the priority of each request, from its `Priority` field
  and then from each `PRIORITY_UPDATE` (`Connection::stream_priority`,
  `Event::PriorityUpdate`, at most one queued per stream, which reports
  the latest priority, so a flood of updates costs no memory). An update
  for a stream the client has not opened yet is kept, the latest one per
  stream, and applied when the stream opens. Priorities are kept for at
  most 128 such streams, but every one counts: the streams prioritized
  while idle and the open streams together may not exceed
  `max_concurrent_streams` (§7.1). Updates for closed streams, or streams
  whose response was sent, are ignored, as are values that do not parse.
  A change of `SETTINGS_NO_RFC7540_PRIORITIES` between the `HTTP2-Settings`
  of an h2c upgrade and the first `SETTINGS` frame is accepted;
- `PRIORITY_UPDATE` on a stream other than 0, for stream 0, for a push
  stream, or received by a client is a connection error (§7.1);
- a client sends one with `Connection::send_priority_update`;
- `priority::Scheduler` orders responses after §10: urgency first, then
  non-incremental responses in request order, then incremental ones in
  turn. Incremental responses thus wait for non-incremental ones of the
  same urgency, a case §10 says can be suboptimal.

In the `whitetext` crate, the `h2c` server moves the response bodies that
have data in hand into the connection in the scheduler's order, each turn
of its task: a response's priority is the client's
(`Connection::stream_priority`), with the parameters of the response's own
`Priority` field, if the service set one, replacing the client's (§8).
Each body moves at most one chunk of its channel per turn, which may
become several `DATA` frames as flow control allows, so the order decides
who goes first when flow control or the output buffer limit leaves room
for only some; a response without data in hand does not hold
back the ones after it. The client sends the `Priority` field like any
other, and the HTTP/1.1 server, which sends one response at a time, does
not schedule.

#### Alternative services (RFC 7838)

`whitetext_core::alt_svc` (feature `alt-svc`) parses and writes the
`Alt-Svc` field (§3) on the field syntax of RFC 9110 (`field`):

- `AltSvc` is `clear` or a list of `Alternative`s, the most preferred
  first. A value that holds `clear` is `Clear` whatever else it holds,
  since `clear` invalidates the rest of the reply too; otherwise a
  malformed element makes the whole value invalid, and
  `AltSvc::from_headers` ignores it.
- An `Alternative` is an ALPN protocol name, decoded from its percent
  encoding (lowercase hex digits accepted, uppercase written), an
  optional URI host and a port other than 0, `ma` (24 hours by default,
  at most 2^31 as for any `delta-seconds`, RFC 9111 §1.2.2) and
  `persist`. Protocol names and hosts have at most 255 bytes (RFC 7301
  §3.1). Other parameters and `persist` values other than `1` are
  ignored; an `ma` that is not `delta-seconds` makes the alternative
  stale, as invalid freshness information should be (RFC 9111 §4.2.1).
- `AltSvc::from_response` ignores the field of a 421 (Misdirected
  Request) response (§6).
- `alt_svc::Cache` keeps what each origin advertised (keyed by
  `alt_svc::origin`, the ASCII serialization of RFC 6454 §6.2), on a
  clock in seconds that the caller chooses: an advertisement replaces the
  origin's entries, its freshness shortened by the response's age
  (§3.1); `clear` removes them; `Cache::network_changed` keeps only the
  `persist` ones (§2.2), and `Cache::clear` nothing. It holds at most 16
  distinct alternatives per origin and the number of origins it was
  created with; a new origin in a full cache first drops the stale
  alternatives of every origin, then the origin whose last alternative
  expires first.
- The cache also remembers what did not work, so that a client falls back
  to the origin (§2.4) without trying again for each request:
  `Cache::failed` leaves an alternative out of `Cache::usable` for 5
  minutes, twice as long each time it fails again and at most a day, and
  `Cache::succeeded` ends that. `Cache::misdirected`, for one that
  answered 421, removes it (§6) and counts as a failure too. A new
  advertisement does not shorten the wait, since an origin repeats them.
- `Alternative::alt_used` is the `Alt-Used` field (§5) of the requests to
  an alternative.

With the `alt-svc` feature of `whitetext-h2`, the `ALTSVC` frame (§4):

- a client reports one as `Event::AltSvc`: on stream 0 with the origin of
  the frame, normalized like `alt_svc::origin`, which the client ignores
  unless the connection is authoritative for it; on another stream for
  the origin of that stream's request, keeping the first 16
  alternatives, as many as the cache does. Frames on stream 0 without an
  origin (which must be `http` or `https`), on another stream with one,
  on a stream that is reset or whose response ended, or whose origin or
  field value does not parse are ignored;
- a payload too short for its origin is a `FRAME_SIZE_ERROR` (RFC 9113
  §4.2), of the connection on stream 0 and of the stream otherwise;
- a server ignores the frame, and sends one with
  `Connection::send_altsvc`, for an origin on stream 0 or on the stream
  of a request it is still answering, within the client's frame size.

In the `whitetext` crate, `server::Builder::alt_svc` advertises
alternatives in every response without an `Alt-Svc` field of its own,
except 421, interim responses and the 2xx response to a plain
`CONNECT`: as the field in HTTP/1.1, and in HTTP/2 as an `ALTSVC` frame
on the stream of the first response for each authority of a connection,
again once half the shortest `ma` passed, or as the field past 16
authorities. The client keeps what origins advertise in a cache of 256
origins by default (`client::Builder::alt_svc_origins`): the field of
every response but
421, aged by its `Age`, and over HTTP/2 the `ALTSVC` frames for the
connection's origin, the one origin a cleartext connection is
authoritative for, or on a shared connection for the origin of the
stream's request. `Client::alternatives` returns the fresh ones and
`Client::network_changed` drops those without `persist`.

A client may use an alternative only with reasonable assurance that it
speaks for the origin, such as a TLS certificate (§2.1). With `tls` and
`client::Builder::use_alternatives` (off by default, since it lets servers
name hosts to connect to), the client sends `https` requests to them:

- it takes the first alternative that is fresh, did not fail lately and
  has a protocol it offers over TLS, `h2` or `http/1.1`; one at the
  origin's own host and port means the origin. `http` requests, plain
  `CONNECT`, WebSocket connections and tunnels over HTTP/1.1 go to the
  origin, and so does everything without SNI (§2.3);
- a connection to an alternative is one to the origin over another route:
  the pool, the HTTP/2 connections and the shared attempts keep it under
  the origin's key with the alternative in it. The server name, the
  certificate check and `Host` are the origin's, ALPN offers only the
  advertised protocol, which the server has to select (§2.4), and requests
  carry `Alt-Used` (§5);
- while the origin has a connection, requests use it until the one to the
  alternative is there (§2.4). With `https_http2` off, the request that
  finds no connection to the alternative makes it;
- when connecting fails, requests go to the origin, and
  `alt_svc::Cache::failed` keeps the alternative out for a while. Without
  a connect timeout, an alternative has 10 seconds. A connection that ends
  before it answered anything counts as failed too. A request whose
  connection broke goes to the origin if it is idempotent, and one that
  got a 421 or was refused unprocessed whatever its method (§6), if the
  body is in memory and at most 64 KiB;
- the origin is reached with the same checks, so falling back to it gives
  up no security. A server can make the client open connections to any
  host and port, which carry a TLS handshake only, unless the certificate
  is valid for the origin.

#### The `ORIGIN` frame (RFC 8336)

The `ORIGIN` frame (0xc) lets a server list the origins a client may use
an `h2` connection for: its Origin Set (§2.3). It applies only to `h2`;
over `h2c` a client MUST ignore it (§2.2), and so must a client talking to
a proxy. With the `origin-frame` feature of `whitetext-h2`:

- `frame::OriginFrame` reads the frame on stream 0 and `frame::encode_origin`
  writes one; a frame on another stream is ignored, and an entry longer
  than the rest of the payload is a `FRAME_SIZE_ERROR` unless a reserved
  flag (0x1 to 0x8) makes the client ignore the frame;
- `origin::OriginSet` is the set: uninitialized until the first frame
  without a reserved flag (0x1 to 0x8), which adds the initial origin
  (`https`, the TLS server name and the port) and the frame's origins;
  entries that are not `http` or `https` origins are skipped, a 421
  response removes the origin of its request (`misdirected`), and the set
  holds at most 128 origins of at most 269 octets;
- a client given `Config::initial_origin` processes the frames into
  `Connection::origin_set`, with `Event::OriginSetChanged` when one changes
  it, and `Connection::origin_misdirected` applies a 421; without it, which
  is the only correct setting over `h2c`, the frames are ignored like any
  unknown frame;
- a server sends one with `Connection::send_origin` and ignores the ones
  it receives. In the `whitetext` crate, `server::Builder::origins` sends
  the server's origins on every `h2` connection over TLS right after its
  settings, before any response (Appendix B).

`origin::parse` and `origin::serialize` give the ASCII serialization of
origins (RFC 6454 §6.2) that `ALTSVC` uses too.

The `whitetext` client uses the Origin Set to choose connections (§2.4)
when `client::Builder::coalescing` lets `https` origins share HTTP/2
connections (RFC 9113 §9.1.1), which is off by default:

- an origin joins a connection that was opened for another one if the
  certificate is valid for its host, and the host resolves to the address
  that the connection goes to. Without an `ORIGIN` frame the port must be
  the same too; with one, the origin must be in the set.
  `Coalescing::OriginSet` skips the DNS for origins in the set, with the
  risk that §4 describes;
- a 421 response takes the connection away from the origin, and the request
  is sent once more on a connection of its own if its body is in memory and
  at most 64 KiB;
- a connection whose set is a proper subset of the set of another
  connection to the same address gets no new requests, and closes when its
  requests are done;
- connections to alternative services (RFC 7838) are not shared. One whose
  server sends an `ORIGIN` frame without the origin counts as an
  alternative that does not work.

Only the names of the handshake's certificate are compared again, not what
else a custom verifier checks, and never for a client whose TLS
configuration has client certificates.

#### Secondary certificates (draft-ietf-httpbis-secondary-server-certs-03)

A server can prove on an `h2` connection that it has further certificates
than that of the TLS handshake, so that clients use the connection for
their hosts too. Each proof is an exported authenticator (RFC 9261), bound
to the TLS connection, in a `SERVER_CERTIFICATE` frame on stream 0. With
the `secondary-certificates` feature of `whitetext-h2`:

- both ends agree with `Config::server_certificates`, which sends
  `SETTINGS_HTTP_SERVER_CERT_AUTH` 1; `Connection::takes_server_certificates`
  tells whether they did. The setting is 0 or 1 and does not go back to 0;
- a server sends an authenticator with
  `Connection::send_server_certificate`. It has to fit in one frame, so in
  the client's `SETTINGS_MAX_FRAME_SIZE` (16,384 octets by default). A
  client that sends a frame ends its connection;
- a client gets `Event::ServerCertificate`, at most
  `Config::max_server_certificates` times. The crate knows nothing of TLS:
  the application validates each authenticator, and ends the connection
  with `ErrorCode::SERVER_CERTIFICATE_INVALID` if that fails;
- without the setting, the frame and the setting of the peer are ignored
  like unknown ones, whatever they hold.

In the `whitetext` crate, `whitetext::tls` makes and checks the
authenticators on the TLS connections of browntls, without I/O:

- `SecondaryCertificates` holds the certificates of a server, which can be
  replaced while it runs, and makes their authenticators for a connection;
- `SecondaryVerifier` checks them in a client in two steps. `validate`
  tells whether an authenticator is genuine, which the connection must end
  over otherwise (§5.3), and `verify` whether the certificate names a host
  and the verifier of the client takes it for that host, without which it
  is only not used (§6.2).

browntls verifies the certificate of an authenticator for the server name of
the connection only. So `SecondaryVerifier::install` puts a verifier in the
TLS configuration that passes everything on to the one given, but leaves the
certificates to `verify` while `validate` runs. The configuration does not
give its verifier away, so `install` replaces it: the application passes the
one for all certificates. browntls refuses authenticators whose certificates
carry an OCSP response or other extensions; the client then does not use the
certificate and goes on.

The Tokio server sends the authenticators of
`server::Builder::secondary_certificates` as soon as the settings of a
client agree, once on each connection. A certificate too large for the
frames of the client is left out. The server does not check which hosts
requests are for, as without secondary certificates.
`Config::server_certificates` has no effect there: the server announces
the setting over TLS and with certificates only, never in cleartext.

The Tokio client takes the certificates with
`client::Builder::secondary_certificates`, which has the verifier that
`SecondaryVerifier` needs. They widen
[`coalescing`](#the-origin-frame-rfc-8336), and mean nothing without it:
another origin may join a connection if a secondary certificate is good for
its host, but the DNS or the Origin Set has to agree as for the certificate
of the handshake (§7.1). The client agrees on the setting only on
connections that origins share, so not on those to alternative services,
with client certificates or in cleartext. What a server proved counts for
its connection only and not after a resumption (§7.1). The certificate is
verified for the host when an origin is about to join; no further origin
joins by one that the verifier refused; it gets a connection of its own
instead (§6.2). Origins that joined stay until the connection closes, as
with the certificate of the handshake. An authenticator that proves nothing
ends the connection with `SERVER_CERTIFICATE_INVALID`.

The draft has no code points yet. The crate uses experimental ones (RFC
9113 §11): 0xf5 for the frame, 0xf5ce for the setting and the error code.
They will change, and work only between peers that use the same.

### Upgrade from HTTP/1.1

The HTTP/1.1 side of an upgrade (RFC 7540 §3.2) belongs to `whitetext-h1`:
the request with `Upgrade: h2c`, `Connection: Upgrade, HTTP2-Settings`
and one `HTTP2-Settings` field, and the 101 (Switching Protocols)
response. The connections then start in HTTP/2 with the request as
stream 1, sent and half closed:

- `Config::upgrade_settings` gives a client the `HTTP2-Settings` value,
  its settings in base64url, and `Connection::client_upgraded` the
  connection that sends the preface after the 101 response and receives
  the response on stream 1;
- `Connection::server_upgraded` checks the request: HTTP/1.1, `h2c` in
  `Upgrade`, `upgrade` and `http2-settings` in `Connection`, exactly one
  `HTTP2-Settings` field of at most 1,024 octets holding a valid
  `SETTINGS` payload, and no content. It applies the client's settings at
  once without an acknowledgement, and turns the HTTP/1.1 head into an
  `Event::Request` of stream 1: the authority from `host`, the scheme
  `http`, and the connection-specific fields, those that `connection`
  names and `HTTP2-Settings` dropped. It then expects the client
  preface. A server that gets `UpgradeError` answers the request in
  HTTP/1.1 instead.

A request with content is not upgraded: RFC 7540 would have its content
read in HTTP/1.1 before the switch while stream 1 is reported without
content, an inconsistency that a proxy could forward.

## TLS

The sans-I/O part of `https` is the decisions around a TLS library. They
depend on none:

- `whitetext_core::tls` (feature `tls`): `ApplicationProtocol` maps the
  ALPN identifiers `h2` and `http/1.1` to the protocol of a connection. A
  handshake without a selected protocol means HTTP/1.1, since HTTP/2 over
  TLS needs ALPN (RFC 9113 §3.2), and any other selection is an error,
  `h2c` included (§3.1). `ServerIdentity::of` gives the identity that a
  client checks the certificate against (RFC 9110 §4.3.4): the domain name
  or IP address of the URI's authority, without its port. A host that no
  certificate can name is refused before a connection is made, and so is a
  name that ends in a number, which a resolver could take for an IPv4
  address;
- `whitetext_h2::tls` (feature `tls`): `check` applies RFC 9113 §9.2 to the
  negotiated TLS version and cipher suite. HTTP/2 needs TLS 1.2 or newer,
  and in TLS 1.2 none of the 276 suites of Appendix A; the caller ends the
  connection with `INADEQUATE_SECURITY` otherwise.

The Tokio part is in `whitetext`, with
[browntls](https://github.com/OxiBelt/browntls) (feature `tls`; `tls12` adds
TLS 1.2, which a configuration must still enable). `whitetext::tls` holds the
types above, the `browntls` that whitetext uses, so that applications build
their configurations with the same version, and `TlsError`.

In the server:

- `server::Builder::tls` takes a browntls `ServerConfig`: the application
  owns certificates, client authentication, versions and cipher suites. The
  server works on a copy in which it sets what HTTP depends on: the ALPN list
  (`h2` with HTTP/2 on, then `http/1.1`), no early data, since requests in it
  can be replayed (RFC 8470), and client authentication during the handshake,
  not after it (RFC 9113 §9.2.3).
- The handshake runs in the connection's task under a time limit of its own
  (`tls_handshake_timeout`, 10 seconds). ALPN alone then selects the
  protocol: the HTTP/2 preface is not looked for, and `Upgrade: h2c` is
  ignored. An `h2` connection with prohibited TLS parameters gets `GOAWAY`
  with `INADEQUATE_SECURITY`.
- `server::serve_tls_connection` serves a browntls stream whose handshake the
  application ran, such as one that chose the certificate configuration by
  server name, and refuses one with early data or an unfinished handshake.
- An HTTP/1.1 request over TLS gets the scheme `https` (RFC 9112 §3.3), and
  `TlsInfo::for_request` tells the service about the connection: protocol,
  version, cipher suite, server name and client certificates. It is the only
  proof of TLS, since a client can write any scheme in a request. An origin
  server must refuse requests for hosts that the connection's certificate is
  not valid for (RFC 9110 §7.4). The server does not know which hosts those
  are, so a service whose TLS configuration depends on the server name
  checks it itself: answering 421 unless `TlsInfo::is_for` tells that the
  connection was made for the request's host is the strict way.
- `Forwarded` elements say `proto=https`, and connections that switched
  protocols go to `on_tls_upgrade`.

In the client:

- `client::Builder::tls` takes a browntls `ClientConfig`, which decides what
  certificates are trusted; without one, `https` is refused. The client sets
  the ALPN list and turns off client authentication after the handshake, and
  early data unless `early_data` turns it on.
- `client::Builder::early_data` (feature `early-data`, off by default) sends
  requests in TLS early data (RFC 8470, `client/tls/early.rs`). Only the
  request that a connection is opened for goes out in it, whole, and only if
  its method is safe, it has no content, a TLS session of the server allows
  that much early data, and its credentials do not depend on the handshake
  (`ConcealedKeys`). The client completes the handshake before it sends or
  reads anything else, within the connect timeout. If the server declines
  the early data, the connection starts anew with the protocol that ALPN
  selected, and the request goes out again; a 425 (Too Early) makes the
  client repeat the request once after the handshake, unless the request has
  an `Early-Data` field, whose 425 a gateway must forward; and a handshake
  that fails after early data is tried once more without, on a new
  connection (RFC 8446 §D.3). The TLS session tells which protocol the
  request goes out in, HTTP/1.1 or HTTP/2 with the client's preface before
  it. Of the requests that share an attempt to connect, only the one that
  started it goes out early. Alternative services (RFC 7838) get no early
  data: they may be other servers than the one that the session is from.
- The certificate must be valid for the host of the request
  (`ServerIdentity`), a name or an IP address. A host that no certificate can
  name fails before anything is sent.
- ALPN selects HTTP/2 or HTTP/1.1 (`https_http2` turns the offer of `h2` off).
  A request takes the host's HTTP/2 connection, then an idle HTTP/1.1
  connection, and otherwise waits for a new one. Requests that need a new
  connection to a host at the same time share one attempt, since only its
  handshake tells whether they can share the connection (RFC 9113 §9.1); if
  the server selects HTTP/1.1, the first takes it and the others open their
  own. The attempt runs in a task of its own, so that a request that gives up
  does not end it for the others. Without a connect timeout, it ends with the
  last request that waits.
- `connect_timeout` covers the TCP connection and the handshake. An `h2`
  connection with prohibited TLS parameters fails with
  `TlsError::InadequateSecurity`.
- Connections are not shared between origins, whatever their certificates
  allow (RFC 9113 §9.1.1), and `http` and `https` never share one.
- `TlsInfo::for_response` tells about the connection of a response.
- With `redirect`, redirects between `http` and `https` are followed as any
  change of origin; a `RedirectPolicy` can refuse the ones to `http`.
- WebSocket connections (`wss`) and tunnels (`open_tunnel`, `connect_udp` and
  `connect_tcp` for `https` URIs) open an HTTP/1.1 connection of their own,
  which offers only `http/1.1` by ALPN. `https_extended_connect` makes them
  extended `CONNECT` streams of the host's `h2` connection instead (RFC
  8441); since a server tells whether it accepts them only after the
  handshake, that is a setting, and nothing falls back to HTTP/1.1.
  `http2_prior_knowledge` has no say over `https`.
- A connection handed to such a protocol sends its closure alert only when
  the protocol closes it cleanly. An aborted CONNECT-TCP tunnel, or one
  dropped early, ends without the alert, as
  draft-ietf-httpbis-connect-tcp-18 §3.5 asks, and the peer reads an error. The
  alert may wait for a peer that does not read, so a clean close takes at most
  five seconds.

A TLS stream may hold records back until it is flushed, so the connection
drivers flush after they write. Closing one writes a closure alert, which a
peer that does not read would hold up, so closing has a time limit too. A
response whose body failed ends without the alert, so that the client can
tell that it is cut short, and a client that closes without one is still
answered (RFC 9112 §9.8). The client sends the alert when it drops a
connection, as far as the transport takes it at once, and reports a response
that the close delimits as incomplete when the alert is missing.

## WebSocket (`whitetext-ws`)

`whitetext-ws` holds the WebSocket Protocol (RFC 6455) without I/O, on the
heads of `whitetext-core`; it does not depend on `whitetext-h1` or
`whitetext-h2`, so the same code serves a connection opened with either.
Its updates are followed: RFC 8441 carries the opening handshake in an
HTTP/2 extended `CONNECT`, the close codes 1012 to 1014 registered with
IANA after RFC 6455 are accepted, and RFC 9110 replaces RFC 2616 for the
HTTP semantics (a 426 response carries `Upgrade`, and `Upgrade` in an
HTTP/1.0 request is ignored), RFC 8307 allows well-known URIs (RFC 8615)
in `ws` and `wss`, and RFC 7936 only changes the IANA procedure of the
subprotocol registry. `wss` runs over [TLS](#tls). The one extension
(§9) negotiated is `permessage-deflate` (RFC 7692), with the
`permessage-deflate` feature (`deflate`); every other offer is declined
by not naming it in the response.

Extensions (`extension`, §9.1): `parse` reads a `Sec-WebSocket-Extensions`
value into `Extension`s, each a token with parameters (a token and an
optional value, a token or a quoted string holding one), skipping empty
list elements and allowing whitespace around `;` and `=`, as RFC 2616,
which RFC 6455 builds on, did; `parse_all` joins the fields of a request,
and `to_value` writes a list. Names compare without regard to case, as
parameter names do in RFC 9110 §5.6.6. Repeated parameters are kept for
the extension to judge.

`permessage-deflate` negotiation (`deflate`, RFC 7692 §5 and §7.1): a
`deflate::Config` says whether the endpoint gives up context takeover for
itself (`no_context_takeover`) and asks the peer to
(`peer_no_context_takeover`). A client offers one element with those
parameters (`ClientHandshake::with_deflate`); a server takes the first
`permessage-deflate` offer whose parameters are all known, valid and not
repeated (`ServerHandshake::accept_deflate`), grants the requests for no
context takeover, accepts `server_max_window_bits` as offered, and puts no
limit on the client's window. The client fails the connection on a
response element with an unknown, invalid or repeated parameter, on
`client_max_window_bits`, which it never offers, and on any other
extension (`HandshakeError::InvalidExtension` and
`UnexpectedExtension`). Both ends then hold the `deflate::Params` of the
response, which `Connection::with_deflate` takes with the
`deflate::Config`. The compressor of `titanium-press` cannot shrink its 32 KiB
window, so an endpoint whose peer limits its window sends uncompressed
messages where the limit could be passed, which per-message compression
allows; it decompresses with a 32 KiB window, which every limit fits.

Compressed messages (`deflate`, RFC 7692 §6 and §7.2): a message of at
least `Config::min_size` octets (32 by default) is compressed at
`Config::level` (6) with a sync flush whose final `00 00 ff ff` is
removed, and sent in one frame with RSV1. Within a limited window, it is
compressed only if the compressor starts over for it and the message is
no longer than the window. Without context takeover the compressor is
made for each message and dropped after it, and a message that does not
shrink goes uncompressed; with it, the compressor (about 640 KiB at
levels 2 to 9) stays, and what it compressed must be sent compressed. The
receiver decompresses each frame as it arrives, into the message, with
`00 00 ff ff` appended at the end. The message limit applies to the
decompressed size, checked as the output grows, and the payload of a
compressed message is bounded by twice the limit and 1 KiB, which keeps
empty blocks from going on without end. A stream that ends with a block
whose BFINAL is set (§7.2.3.4) continues in a new stream on the same
window: the decompressor of `titanium-press` takes no preset window, so
the last 32 KiB (the earlier messages, kept when the peer keeps its
window, and the message so far) go through it as a stored block whose
output is dropped. That copy is up to 32 KiB, so a message may start two
new streams and one more per KiB of its payload, which keeps final blocks
of two octets from costing more than the data they come in; a peer that
ends a stream in every message still has each message cost a copy of
the window, and one that ends a stream in each of many small fragments
of a message (more than two per KiB) is refused. `titanium-press` would
need a way to start a stream on a kept window to lift both. A message
that ends inside a block (the appended `00 00 ff ff` decodes to data) is
invalid. Invalid compressed data fails the connection with 1007. Without
peer context takeover, the last 32 KiB of messages are kept for such a
new stream. Which of several problems in one message is reported first may
depend on how its octets are split, since a piece is decompressed whole
before its text is checked.

WebSocket URIs (`uri`, §3): `WebSocketUri::parse` takes `ws` and `wss` (in
any case) with a host, an optional port, a path and a query, and refuses
other schemes, user information and fragments, which §3 forbids (a `#` in
the resource is written `%23`); it parses the rest as the equivalent `http`
or `https` URI of `whitetext-core`. It gives the /host/, the /port/ (80 or
443 by default), the /resource name/ (`/` for an empty path, `?` only
before a non-empty query) and the /secure/ flag, and `request_head` makes
the `GET` head with the `http` or `https` scheme that
`ClientHandshake::apply` turns into the handshake. The path and query are
checked as request targets are, and nothing is normalized.
`well_known_name` reads the registered name of a well-known URI (the first
segment after `/.well-known/`, RFC 8615 §3), none if a segment of the path
is `.` or `..`, which would resolve elsewhere; `WebSocketUri::well_known`
builds one from a `segment-nz` name other than `.` and `..`.

The opening handshake (`handshake`, §4):

- `ClientHandshake::http1` makes a `GET` with `Upgrade: websocket`,
  `Connection: Upgrade`, a `Sec-WebSocket-Key` from 16 octets that the
  caller draws from a source the server cannot predict, and
  `Sec-WebSocket-Version: 13`; `ClientHandshake::http2` makes an extended
  `CONNECT` with the `websocket` protocol, a scheme (`http` unless set)
  and no key. Both offer distinct subprotocols. `check` fails the
  connection unless the response is 101 with `Upgrade: websocket`,
  `Connection: upgrade` and the matching `Sec-WebSocket-Accept`
  (HTTP/1.1) or a 2xx (HTTP/2), names no extension beyond those offered,
  in at most one field line, and chooses at most one subprotocol among
  those offered, in one field line; `accepted` gives the subprotocol and
  the extensions accepted.
- `ServerHandshake::is_websocket` tells which requests to route to it;
  `ServerHandshake::read` checks a request the same way (§4.2.1): an
  HTTP/1.1 `GET` with the upgrade fields and a key that decodes to
  16 octets, or an HTTP/2 extended `CONNECT`; an authority; version 13; and
  subprotocols that are tokens. `response` accepts it with 101 or 200 and a
  subprotocol among those offered. A failed request gets
  `HandshakeError::response`: 426 with `Sec-WebSocket-Version: 13`,
  `Upgrade` and `Connection` for another version, 400 otherwise.
- `accept_key` is the base64 of the SHA-1 digest of the key and the GUID;
  the crate's SHA-1 serves only this, which needs no collision resistance.

The framing (`frame`, §5.2) reads and writes frame headers, with lengths
in the fewest octets when writing and accepted in any number when reading,
and a 64-bit length with its top bit set refused; masks and unmasks
payloads in pieces; and reads and writes close payloads: empty, or a code
an endpoint may send (1000 to 1003, 1007 to 1014, 3000 to 4999) and a UTF-8
reason.

The connection (`conn`, §5 to §7) runs after the handshake, for a client
(`Connection::client`, given a source of masking keys the server cannot
predict, §5.3) or a server. The caller passes the octets it reads to
`recv` in any pieces, polls `Event`s (whole messages, pings, pongs and the
peer's close frame), sends with `send_text`, `send_binary`, `send_ping`,
`send_pong` and `close`, and writes `pending_transmit`. It enforces:

- masking: every frame from a client masked, none from a server;
- no reserved opcodes, and no reserved bits except RSV1 on the first frame
  of a data message with `permessage-deflate`;
- control frames final and at most 125 octets, possibly between the
  fragments of a message;
- fragments in order: a continuation only inside a message, a new message
  only after the last one ended;
- text in UTF-8, checked as it arrives so that invalid text fails at once,
  with a character allowed to span fragments (§8.1);
- `Config::max_message_size` (16 MiB by default) for a message, all
  fragments together, checked at each frame header (1009).

A broken rule fails the connection (§7.1.7): a close frame with 1002, 1007
or 1009 is queued, and `recv` keeps returning the `Error`. A ping is
answered with a pong until the peer's close frame, even after this
endpoint's (§5.5.2). While an automatic pong is in the output, the pong
for a later ping waits until it is written, and a still later ping
replaces the waiting one (§5.5.3 allows answering only the latest ping),
so a peer that never reads cannot grow the output, and octets of the
output never change once returned. Events are queued per `recv` call, so
the caller polls them after each one. A close frame is answered with the
same code, after which nothing is received and no pong is sent;
`is_closed` says when the transport may be closed, by the server first
(§7.1.1). Messages are sent
in one frame each.

### Tokio API (`whitetext::websocket`)

With the `ws` and `h1` features, `whitetext::websocket` runs a `whitetext-
ws` connection in a Tokio task of its own. A `WebSocket` is a handle to
that task: a bounded channel of commands (messages and pings) and one of
events, so sending and receiving can go on in separate tasks after
`split`. A close skips that queue: the task takes it with the commands
queued before it, whatever the output holds, and fails the senders still
waiting, so its deadline starts at once. The task reads only while the
application has room for events, takes commands only while less than 64
KiB of output waits, answers pings and the closing handshake, and fails
the connection as `whitetext-ws` says. After a close frame it waits at most
`CLOSE_TIMEOUT` (10 s) for the peer; after both close frames the server
closes the transport, and the client waits that long for it to (§7.1.1).
Dropping every handle closes with 1000 once the queued commands are
written, and gives the connection `CLOSE_TIMEOUT` to do so even if the
peer stops reading.

The transport is either the TCP or TLS connection after an HTTP/1.1 101
response, split into halves, or the request and response bodies of an
HTTP/2 extended `CONNECT` stream (RFC 8441), where finishing the outgoing
body (`END_STREAM`) takes the place of closing TCP. The output goes into
that body in pieces of at most 16 KiB, copied only once the body has
room.

- The client (`Client::websocket`, `Client::websocket_with`) maps `ws` to
  `http` and `wss` to `https`. `Client::websocket` parses `ws` and
  `wss` URIs with `whitetext_ws::uri` and fails on an invalid one, such as
  one with a fragment (§4.1 step 1). Over HTTP/1.1 the handshake opens a
  connection of its own, never pooled, and checks the 101 response
  before the frames flow; with HTTP/2 prior knowledge, or for
  `wss` with `https_extended_connect`, it sends the extended `CONNECT` on the
  host's shared connection. Over HTTP/1.1 the client resolves the host itself
  and holds a lock per IP address and port from before the TCP connection until
  the handshake succeeded or failed, so at most one of its WebSocket
  connections to an address is CONNECTING at a time, whatever host name each
  used (§4.1 step 2); the lock is forgotten once nobody holds or waits for it.
  Keys and masks come from the operating system through `getrandom`, as RFC
  6455 asks for a strong source of entropy (§10.3): masks are drawn 64 at a
  time, and a key or first batch of masks that cannot be drawn fails the
  handshake before the request is sent. Should a later batch fail, the
  connection goes on with masks from SipHash keyed with the standard library's
  `RandomState` rather than stop mid-connection.
- The server's service reads the handshake with `Accept::read`, which
  answers an invalid one with 400 or 426, and answers with the response of
  `Accept::accept`. Over HTTP/1.1 that response's body carries a one-shot
  channel: once the connection wrote the 101 response, `Server` hands the
  transport and the bytes read past the request to it
  (`Upgraded::deliver`, which callers of `serve_connection` use) before
  the `on_upgrade` hook sees other switches. The `Upgrade` the service
  got resolves to the `WebSocket` then. Over `h2c` the bodies are the
  transport at once.
- With the `permessage-deflate` feature, a client offers compression
  (RFC 7692) with `Options::deflate` and a server accepts it with
  `Accept::deflate`, each with a `DeflateConfig`; `WebSocket::deflate`
  gives the agreed `DeflateParams`, and the task's `whitetext-ws`
  connection compresses and decompresses. Neither end does by default:
  the compressor that keeps its window takes about 640 KiB a connection,
  and the receiving side about 64 KiB of windows.
  `Accept::extensions` lists what the client offered.

## Header fields

Field syntaxes that only some applications need are optional modules of
`whitetext-core`, each behind a Cargo feature of the same name that the
`whitetext` crate passes through, as `browntls-core` and `browntls` do with
their features. They are sans-I/O: they parse field values into types and
serialize them back, and the protocol crates and the high-level API build
on them.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `sf` | `sf` | Structured Field Values (RFC 9651): Items, Lists, Dictionaries, every bare item type, canonical serialization | Done |
| `ext-value` | `ext_value` | Extended parameter values (RFC 8187): `charset'language'value-chars`, decoding UTF-8 and ISO-8859-1, encoding UTF-8 | Done |
| `content-disposition` | `content_disposition` | `Content-Disposition` (RFC 6266): disposition type, `filename` and `filename*`, sanitized file names; enables `ext-value` | Done |
| `link` | `link` | Web Linking, the `Link` field (RFC 8288, which obsoletes RFC 5988): permissive parsing as in its Appendix B, building, common relation types; enables `ext-value` | Done |
| `uri-template` | `uri_template` | URI Templates (RFC 6570), levels 1 to 4: parsing and expansion | Done |
| `link-template` | `link_template` | The `Link-Template` field (RFC 9652): templated links in a Structured Field, expanded to `Link`s; enables `sf`, `uri-template` and `link` | Done |
| `iri` | `iri` | Internationalized Resource Identifiers (RFC 3987): IRI references on `uri::Reference`, resolution, mapping to URIs and back | Done; no IDNA, Unicode normalization or bidirectional checks, which need Unicode tables |
| `origin` | `origin` | The Web origin concept (RFC 6454): origins of URI references, comparison, ASCII serialization and the `Origin` field | Done; no IDNA and no Unicode serialization |
| `client-hints` | `client_hints` | HTTP Client Hints (RFC 8942): the `Accept-CH` field, and `HintStore`, a user agent's store: the values of the hints it is willing to send and what each origin opted in to. Only a request over `https` gets hints, those that its own origin named in the last valid `Accept-CH` over `https` (§3.1); an empty list takes the opt-in back. Bounded: 1000 origins by default, the one unused the longest gives way, and 64 names of up to 64 octets for each. With `h1` and `tls`, `client::ClientHints` shares it among clients; `client::Builder::client_hints` adds the hints to each attempt and redirect hop before the cache looks, never to tunnels or WebSocket handshakes, and notes the opt-ins of final responses from the network; enables `sf` and `origin` | Done; the application clears the opt-ins with its cookies or cache (§4.1); `Critical-CH`, the `ACCEPT_CH` frame and delegation to other origins are not part of RFC 8942 |
| `deprecation` | `deprecation` | The `Deprecation` field (RFC 9745): a Structured Field Date, compared with a `Sunset` date; enables `sf` | Done |
| `sunset` | `sunset` | The `Sunset` field (RFC 8594): an HTTP-date in any of its formats, written as an IMF-fixdate, compared with the current time and a `Deprecation` date | Done |
| `problem-details` | `problem_details` | Problem Details for HTTP APIs (RFC 9457, which obsoletes RFC 7807): `application/problem+json`, members of the wrong type ignored, extensions kept; enables `json` | Done; the XML format is not supported |
| `linkset` | `linkset` | Link sets (RFC 9264): `application/linkset` and `application/linkset+json`, converted to and from `Link`s; enables `link` and `json` | Done |
| `api-catalog` | `api_catalog` | API catalogs (RFC 9727): the `/.well-known/api-catalog` path, the profile, catalog documents and `api-catalog` links; enables `linkset` | Done; serving the well-known URI is meant for HTTPS and waits for TLS |
| `query` | `query` | The QUERY method (RFC 10008): `Accept-Query` and its media ranges (on the shared `MediaType`), request checks, redirect methods; needs `sf` | Done |
| `incremental` | `incremental` | Incremental forwarding (RFC 10036): the `Incremental` field, `Proxy-Status` refusals (RFC 9209); needs `sf` | Done |

`sf` parses exactly as RFC 9651 §4.2 says, without recursion and with
allocations proportional to the input, so the field size limits of the
protocol layers bound its cost; a field sent as several lines is parsed
as their combination. Byte Sequences accept missing padding and non-zero
pad bits, which §4.2.7 asks parsers not to refuse. The HTTP working
group's structured-field-tests run in its tests, as the uritemplate-test
suite does for `uri-template`. It is on by default in
`whitetext`.
## Proxies and tunnels

What intermediaries disclose and how tunnels are opened through them.
Each RFC is a cargo feature: a sans-I/O module of `whitetext-core`, which
the `whitetext` crate passes through and extends with the Tokio side.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `forwarded` | `forwarded` | The `Forwarded` field (RFC 7239): elements with `for`, `by`, `host`, `proto` and extension parameters, node identifiers (IPv4, bracketed IPv6, `unknown`, obfuscated names and ports), lists over several field lines, appending an element as a new line; a malformed value or a repeated parameter invalidates the field. Tokio: `server::Builder::forwarded` with a `server::Forwarding` that sets what `for` and `by` disclose of the connection's addresses (nothing, `unknown`, a new obfuscated identifier per request, the IP address, or the address and port), `host`, `proto` and whether the incoming field is kept (a kept field that does not parse is removed) | Done |
| `proxy-status` | `proxy_status` | The `Proxy-Status` field (RFC 9209): members with String or Token names, `error` with every registered proxy error type (and `incremental_refused` of RFC 10036), their recommended status and whether only intermediaries generate them, `next-hop`, `next-protocol` (Token or Byte Sequence), `received-status`, `details`, extra parameters, trailer promotion; `next-hop-aliases` (RFC 9532) with its percent-encoding and DNS escapes; parameters of the wrong type are ignored; needs `sf`. Tokio: `whitetext::proxy_status::error_type` maps client errors (refused, reset and timed-out connections, unreachable addresses, failed name lookups, HTTP/1.1 and HTTP/2 errors, too large heads and bodies, incomplete responses) to error types, and `error_response` answers with the recommended status and the member, without the error message (§4) | Done |
| `cdn-loop` | `cdn_loop` | The `CDN-Loop` field (RFC 8586): entries with host or pseudonym identifiers and parameters, strict parsing, a lenient `count` of an identifier that garbage elsewhere in the field cannot hide (§3), appending an entry as a new line. Tokio: `server::DetectCdnLoop` answers a request that carries the CDN's identifier `max_hops` times (once by default) with 502 and `Proxy-Status: <id>; error=proxy_loop_detected` (RFC 9209), and adds the CDN's entry to the others before its service forwards them | Done |
| `client-cert` | `client_cert` | The `Client-Cert` and `Client-Cert-Chain` fields (RFC 9440), which carry the certificate of a TLS client from the reverse proxy that terminates the connection to the server behind it: one Byte Sequence and a List of them, each checked to be a DER SEQUENCE but not parsed as a certificate; `replace` and `remove` for the proxy, which also take names with `_` for `-` out (CGI-style gateways merge them) and the names in `Connection`, with which a client could have the next hop drop the fields; `vary` and `hide_vary` for the `Vary` rules of §2.4; `Client-Cert` is sent as a never-indexed literal (§3.1); needs `sf`. Tokio: `server::ForwardClientCert` wraps the service of a reverse proxy: every request loses the fields it came with (or is refused with 400) and gets the certificate of its TLS connection, if it has one, and optionally the chain that the client sent, and a response that varies on them reaches the client with `Vary: *`; `server::AcceptClientCert` wraps the service behind the proxy, which gets the certificate as an `Option` with each request, answers 400 to malformed fields and adds `Vary: Client-Cert` to responses | Done |
| `well-known` | `well_known` | Well-known URIs (RFC 8615): registered names as `segment-nz`, the `/.well-known/` prefix only at the top of the path, splitting a path into the name and what follows, well-known URIs for `http`, `https`, `ws` and `wss` (RFC 8307). Tokio: `server::WellKnownRoutes` routes well-known names to fixed documents (at their own URI only; `GET` and `HEAD`, 405 otherwise) or handlers (which also take the paths below the name) and everything else to the wrapped service; `Client::well_known` fetches a name of an origin | Done |
| `capsule` | `capsule` | The Capsule Protocol (RFC 9297): variable-length integers (RFC 9000 §16), capsules, a streaming `Decoder` that buffers one capsule up to a maximum value length and skips longer ones without buffering them (§3.5), truncation at the end of the data stream (§3.3), the `DATAGRAM` capsule, `Capsule-Protocol` (§3.4) and the content fields and statuses that a message using the protocol must not have (§3.2); HTTP/3 datagrams wait for HTTP/3; needs `sf`. Tokio (with `h1`): `capsule::Tunnel` carries capsules over an HTTP/1.1 connection after 101 or the bodies of an `h2c` extended `CONNECT` stream (`extended-connect`), with `send`, `send_datagram`, `finish` (TCP write shutdown or `END_STREAM`), cancel-safe `recv` and `split`; `capsule::Accept` reads the carrier of a request for an upgrade token (`GET` with `Connection: upgrade` and the token in `Upgrade`, or `:protocol`), refuses others with 400 and answers with 101 or 200 and `Capsule-Protocol: ?1`; `Client::open_tunnel` sends such a request and sends no capsule before the response (RFC 9298 as updated by RFC 9484 and RFC 9931); refusals fail with `ErrorKind::TunnelRefused`, malformed streams and responses with `ErrorKind::Capsule`. The WebSocket and capsule tunnels share the crate-private `tunnel` transport and the server's `Upgraded::deliver` | Done |
| `connect-udp` | `connect_udp` | Proxying UDP in HTTP (RFC 9298): the `connect-udp` upgrade token (`Protocol::CONNECT_UDP`), URI templates of UDP proxies checked against every rule of §2 (level 3 or lower, absolute, variables only in the path and query, no `+`, `#`, `.`, `/` or `;` operators, ASCII 0x21-0x7E), the default `/.well-known/masque/udp/{target_host}/{target_port}/` template, expansion for a target (IPv6 colons percent-encoded) and matching of a request's path and query that finds the target (names, IPv4 and IPv6 addresses without zone identifiers, ports 1-65535), the HTTP/1.1 and HTTP/2 request rules (§3.2, §3.4) and responses (§3.3, §3.5), UDP payloads in HTTP Datagrams with Context ID 0 and their 65,527-byte bound (§5); needs `capsule` and `uri-template`. Tokio (with `h1`; the facade feature enables `proxy-status`): `connect_udp::UdpTunnel` sends and receives UDP payloads, drops other capsule types and contexts, and fails on payloads over the bound, which aborts the stream; `Client::connect_udp` expands the template and opens the tunnel over HTTP/1.1 or `h2c` with no datagram before the response; `server::UdpProxy` serves matching requests (400 for malformed ones, 404 outside the template), resolves names before answering (10-second limit), filters destinations as IPv4 when IPv4-mapped (unspecified, broadcast and multicast always refused; `allow` for the rest, by default refusing loopback and link-local), relays each direction on its own over a connected UDP socket, closes the stream when the socket fails or after an optional idle timeout of at least two minutes, closes HTTP/1.1 connections after refusals, and reports `dns_error`, `dns_timeout`, `destination_ip_prohibited` and `destination_ip_unroutable` in `Proxy-Status`; the don't-fragment bit is left to the operating system | Done |
| `connect-udp-ecn-dscp` | `connect_udp::ecn_dscp` | ECN and DSCP in UDP tunnels (draft-ietf-masque-connect-udp-ecn-dscp-02): each `Marking` (DSCP and ECN) of a packet has a Context ID of its own, so it costs no bytes. The `ECN-DSCP-Context-ID` field (§4.2) and the `ECN_DSCP_CONTEXT_ASSIGN`, `ECN_DSCP_CONTEXT_ACK` and `ECN_DSCP_CONTEXT_CLOSE` capsules (§4.3-§4.5), with checks of what they assign (no Context ID twice, 0 only for Not-ECT with DSCP 0); `Contexts`, the state of one end, which offers or takes up the extension, assigns Context IDs to DSCPs when they are first used, confirms those of the peer up to 256 markings at a time, refuses them for a DSCP that it closed, never reuses a closed one, and tells which Context ID to send a marking with. A marking that cannot be sent falls back to DSCP 0 with the same ECN value, then to no marking, but a payload marked CE is dropped rather than sent without it. The draft has no capsule type numbers yet, so `CapsuleTypes` has random experimental ones and takes others; needs `connect-udp`. Tokio (with `h1`): `Client::connect_udp_marked` offers the extension and opens a `connect_udp::MarkedUdpTunnel`, which carries each UDP payload with its marking and which a server can make too, with `capsule::Accept`; a task of the tunnel writes, so that assignments are confirmed even if the application only receives, and receiving never waits for sending; `server::UdpProxy::ecn_dscp` takes up the extension on Linux and Android, where the proxy reads the markings of its packets from the ancillary data of the socket (`nix`) and sets them, while on other systems it leaves the extension out, as §5.1 asks of a proxy that cannot read them. `server::EcnDscp` makes the application say what becomes of DSCPs at the border of the two networks (§5.2): `ecn_only` sets them to 0, `with_dscp` maps them per direction. The proxy marks no packet itself when it falls behind: the active queue management that §5.3 recommends is not there | Done |
| `connect-ip` | `connect_ip` | Proxying IP in HTTP (RFC 9484): the `connect-ip` upgrade token (`Protocol::CONNECT_IP`), URI templates with optional `target` and `ipproto` (the same §3 rules as `connect-udp`, shared in a crate-private `masque` module with the HTTP/1.1 and HTTP/2 request and response rules), the default `/.well-known/masque/ip/{target}/{ipproto}/` template, request `Scope`s (`*`, names, IP addresses and prefixes with zero host bits, protocol numbers; `*` accepted encoded or literal) and whether a packet's peer and protocol fall in one (ICMP always), `ADDRESS_ASSIGN`, `ADDRESS_REQUEST` and `ROUTE_ADVERTISEMENT` capsules with their checks (non-empty requests, nonzero Request IDs, ordered non-overlapping ranges), IPv4 and IPv6 headers with the IPv6 extension header chain walked to the upper layer (§4.8), hop limit decrement with the IPv4 checksum update (§7.2), IP packets in HTTP Datagrams; a `Link` with the assigned addresses and advertised routes of both ends that checks each packet's source, destination and protocol (§7.2, §11; ICMP from the proxy may have any source, link-local addresses pass only for ICMPv6 to the link's multicast addresses and echo replies, packets with a source route never, and a proxy counts the routes and addresses of a client only once it accepted them) and refuses protocol-0 routes that overlap others, `RouteSet` arithmetic, an `AddressPool` that goes round its leases, ICMP errors under the rules for when to send none (§7.2.1, RFC 1812, RFC 4443) and the echo that probes the IPv6 minimum MTU (§7.2); needs `capsule` and `uri-template`. Tokio (with `h1`; the facade feature enables `proxy-status`, and `tls`, since IP proxying must run over TLS or QUIC, §4): `Client::connect_ip` expands the template for a scope and opens the tunnel over HTTP/1.1 or HTTP/2, never in cleartext; `connect_ip::IpTunnel` sends and receives packets that fit the `Link`, reports the others and every change of addresses and routes as events, and fails on malformed capsules, which aborts the stream; `forward` takes one off the hop limit; `IpTunnel::relay` joins a tunnel to a `PacketDevice`, an interface that the application opened (this crate opens none and sets no routes), answers MTU probes and reports refused packets with rate-limited ICMP errors. `server::IpProxy` serves matching requests over TLS (403 in cleartext unless `allow_cleartext` says that a proxy in front ended TLS, 400 for malformed ones, 404 outside the template, 425 for those marked as sent in early data), resolves names before answering (10-second limit), refuses protocol numbers of IPv6 extension headers, and reports `dns_error`, `dns_timeout`, `destination_ip_prohibited`, `http_request_denied`, `connection_limit_reached` and `destination_unavailable` in `Proxy-Status`; it runs the tunnels on a `connect_ip::IpNetwork`, which joins one `PacketDevice` to all of them: each client gets an address per IP version from the pools at once and more on request up to a limit, the routes of the network within its scope without unroutable ranges, and packets for its own addresses only; routes that a client advertises count where `accept_routes` allows them and no other client has them; addresses that it assigns to the proxy never; dropped packets are reported with rate-limited ICMP errors, and a client that answers none of ten 1280-byte echo requests loses its tunnel (§7.2) | Done |
| `connect-tcp` | `connect_tcp` | Template-driven TCP proxying (CONNECT-TCP, draft-ietf-httpbis-connect-tcp-18): the `connect-tcp` upgrade token (`Protocol::CONNECT_TCP`) and the `connect-tcp-12` token of interoperability tests (§8.1.1, `Token`), URI templates of TCP proxies under the rules of UDP proxying (shared with `connect_udp` in the crate-private `masque` module, with `Target`), the registered default `/.well-known/masque/tcp/{target_host}/{target_port}/` template (§5.2), the HTTP/1.1 and HTTP/2 request rules (§3.2, §3.3) and responses, the `DATA` and `FINAL_DATA` capsules (§3.1) with a `Decoder` that hands TCP payload on without buffering it and tells a clean end from a truncated, unfinished or invalid stream (§3.5, §3.5.1) and an `Encoder` that refuses payload after `FINAL_DATA`, `Cache-Control: no-store` on heuristically cacheable HTTP/1.1 refusals (§3.4.3), and the 426 or 501 refusal of a classic `CONNECT` with the client's check for it (§5.2); needs `capsule` and `uri-template`. Tokio (with `h1`; the facade feature enables `proxy-status`): `connect_tcp::TcpTunnel` sends payload in `DATA` capsules (16 KiB each), `FINAL_DATA` on `finish`, receives payload as it arrives without buffering whole capsules, drops capsules of other types unread, and closes the data stream cleanly only once `FINAL_DATA` went both ways; dropping or aborting it before that resets the HTTP/1.1 connection (a TCP RST through a zero linger) or the HTTP/2 stream (`CONNECT_ERROR`, which the HTTP/2 drivers now use for a body that fails that way); `TcpTunnel::relay` joins it to a TCP connection, a FIN becoming `FINAL_DATA` and back and an RST or an invalid stream resetting the other side; `Client::connect_tcp` (and `connect_tcp_with` for the `connect-tcp-12` token) expands the template and opens the tunnel over HTTP/1.1 or `h2c` with no payload before the response; `server::TcpProxy` serves matching requests with either token (400 for malformed ones with `http_request_error`, 404 without `Proxy-Status` outside the template), sends 100 (Continue), resolves names (10-second limit), filters destinations as `UdpProxy` does, races up to eight addresses 250 ms apart with IPv6 and IPv4 in turn under a connect timeout (30 s by default), answers 403 with `destination_ip_prohibited` and the recommended status of other failures with `Proxy-Status`, adds a member to success responses, keeps HTTP/1.1 refusals out of caches and closes their connections, and relays with an optional idle timeout that counts as an abrupt closure | Done |
| `datagram-compression` | `datagram_compression` | Compressing HTTP Datagrams (draft-ietf-masque-http-datagram-compression-02): the `HTTP-Datagram-Contexts` field (`Capabilities`, §3; a field with a known member of the wrong type is ignored whole), the nine capsules that assign, acknowledge and close template, derived field and checksum offload contexts (`ContextCapsule`, §4) with the checks of each capsule on its own; what the contexts do to a packet (§5, §6), one step at a time: static bytes, the ten derived fields (lengths, Internet checksums and the Ethernet frame check sequence, found behind IPv4 options, IPv6 extension headers and one 802.1Q tag, never in fragments) and partial checksums, where a sender takes out only what the receiver computes to the very same bytes; `Contexts`, the contexts of both ends of a tunnel (§4.1, §5): Context IDs are used once, chains have one context of a kind and end at Context ID 0 or a context that another extension registered, limits come from the capabilities (and 64 more contexts without a template, for which the field has no member), closed contexts are kept for 5 seconds, datagrams of unknown contexts are dropped rather than buffered, the templates of an end may take 256 KiB together (or 2 KiB for each that the other end takes, if that is more), and what they add beyond 64 bytes and the length of the payload is limited to 1 MiB a second (§8.2); `Compressor`, which sets the contexts up by itself: one that derives lengths and checksums per kind of packet, a template per flow from its third packet on (addresses, ports, protocol and hop limit; for opaque payloads the bytes near the start that 8 payloads in a row have in common), used once acknowledged and only for packets that come back unchanged, idle templates closed for new flows when the peer takes no more, and no checksum offload of its own, though it completes the peer's; `DatagramCompression`, what an end offers in its field and how it makes its compressor of the other's; needs `capsule`. Tokio (with `h1`): `datagram_compression::CompressedTunnel` over any `capsule::Tunnel` sends packets through the compressor and hands out reconstructed ones, changes of contexts, dropped datagrams and other capsules as events; its receiving half cannot write, so acknowledgements (at most 1024, or the tunnel fails) wait for the next packet, for `acknowledge`, or for whoever waits on `unacknowledged`; `assign`, `close` and `with_contexts` define contexts by hand; malformed capsules abort the stream, and a call that is cancelled while it writes contexts ends the tunnel. With `connect-ip`, `client::Builder::datagram_compression` and `IpProxy::datagram_compression` make IP tunnels offer the extension and use what the other end takes (`IpTunnel::with_compression` for other servers): the `Link` checks reconstructed packets like any others, relays and the proxy acknowledge contexts at once, `IpTunnel::peer_mtu` and ICMP errors of the proxy tell the peer's `mtu`. With `connect-udp`, the client option and `UdpProxy::datagram_compression` do the same for UDP payloads (`UdpTunnel::with_compression`), but not in tunnels that keep the ECN and DSCP bits (`connect-udp-ecn-dscp`): a UDP tunnel uses one of the two extensions, and the proxy takes up ECN and DSCP if a client offers both | Done |
| `webtransport` | `webtransport` | WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16): the `webtransport` upgrade token (`Protocol::WEBTRANSPORT`) with the rules for the request and response (§3.2), all capsules of §6 with a `Decoder` that hands stream data out as it arrives, drops datagrams above a limit and skips `PADDING` and unknown capsules, stream IDs (§5.2), flow control `Limits` with the `WebTransport-Init` field (§4.3), `WT-Available-Protocols` and `WT-Protocol` (draft-ietf-webtrans-http3-17 §3.3) and the TLS exporter context of a session (§5.3). A `Session` is one end with its streams, datagrams and end, driven by bytes in and out and events: it checks the state of each stream and all limits at the start of a capsule, before its data arrives, keeps the windows of its `Config` open, bounds buffered data by them and output by about 64 KiB, beyond which writes are refused and no credit is given, takes streams in the order of their IDs, and remembers stopped streams to find a second `WT_STOP_SENDING`; needs `capsule` | Done |
| `bhttp` | `bhttp` | Binary Representation of HTTP Messages (RFC 9292, `message/bhttp`): requests and responses (with interim responses) as control data, header fields, content and trailer fields, encoded with known lengths or indeterminate lengths (§3.1, §3.2); decoding is strict and refuses field names that are not lowercase tokens, values with surrounding whitespace or forbidden bytes, pseudo-fields other than a request's `:protocol` (RFC 8441), invalid control data (CONNECT targets, missing scheme or path, `:protocol` outside an extended CONNECT with an authority), non-zero padding and truncation other than of empty content and trailer sections (§3.8); encoding refuses the same control data and values with surrounding whitespace; connection-specific fields are kept when decoding and left out when encoding (§3.6); each field line stays its own line; `remove_connection_fields`, and `prepare_forwarding` for decoded requests (authority from `Host`; several `Host` fields or one that differs from the authority fail) and responses to a method, which checks `Content-Length` against the content and leaves one value (kept without content for `HEAD` and 304; a 204 has neither content nor `Content-Length`) and removes it when trailer fields follow. Tokio: `bhttp::read_request` and `read_response` read a message with its body and trailers (a request without a scheme gets `http`), `into_request` and `into_response` turn decoded messages into ones to send (trailers in a chunked body, interim responses for `server::Informational`), and `Client::send_binary` (with `h1`) sends a binary request and returns the response with up to 32 interim responses; invalid messages fail with `ErrorKind::BinaryMessage` | Done |


WebDAV (RFC 4918) and its binding extensions (RFC 5842) follow the same
split as the protocols: `whitetext-core` holds what a client and a server
share, without I/O, in `whitetext_core::webdav` behind its `webdav`
feature, and the `whitetext` crate's `webdav` feature enables it and adds
the Tokio side. RFC 2518 is obsoleted by RFC 4918 and not implemented
separately; the 102 (Processing) status it defined was removed by RFC
4918 and has no constant.

| Module | Contents | Status |
|---|---|---|
| `webdav::xml` | XML 1.0 with namespaces for request and response bodies: a reader without recursion that refuses document type declarations (so no entity expansion or external entities, RFC 4918 §20.6), accepts UTF-8 only and bounds depth, element, attribute and namespace counts and namespace name length; namespace names shared and compared by identity; a writer that declares every namespace once, on the root, and refuses names that would not read back | Done |
| `webdav` bodies | `PropFind`, `PropPatch` (in document order), `MultiStatus` / `Response` / `PropStat`, `LockInfo`, `ActiveLock` / `LockDiscovery`, `SupportedLock`, `Condition` (`DAV:error`, RFC 4918 §16 and RFC 5842 names), `Bind` / `UNBIND` / `DAV:resource-id` / `DAV:parent-set`, and the values `Depth`, `Timeout` and `Overwrite`; unknown elements are ignored (RFC 4918 §17) | Done |
| `webdav` header fields | `IfHeader` (tagged and untagged lists, evaluated through an `IfResolver` that answers for entity tags and state tokens, and the tokens it submits), `DAV` compliance classes, `Destination` and `Lock-Token`, with `SimpleRef` (RFC 4918 §8.3) checked against the URI characters of RFC 3986 and without dot segments; `IfHeader` builds and writes values too and keeps each resource tag once | Done |
| `webdav::LockTable` | The write locks of a server, by root path: conflicts (exclusive and shared, depth 0 and infinity), refresh, unlock, expiry on a caller's clock, `covering` for `DAV:lockdiscovery` and `If`, `check_write` for the tokens a `Content`, `Create` or `Remove` write must submit (one token for each locked resource, including the parent collection's membership), lock creators and per-principal counts, a lock count limit, and `urn_uuid` tokens from caller-supplied random bytes | Done |
| `webdav::report` | The `REPORT` method of the WebDAV extensions (RFC 3253 §3.6): the request body's root names the report; `SupportedReportSet` (`DAV:supported-report-set`), the `DAV:supported-report` precondition, and the `DAV:expand-property` report (§3.8) with `ExpandProperty::expand`, which replaces each `DAV:href` of a property value by the response of the resource it names through a caller's `PropertySource`, bounded by a budget of resources and properties read, since values can refer to each other in cycles. In the base `webdav` feature, since access control, CalDAV, CardDAV and collection synchronization report without versioning | Done |
| `webdav::Resource` | The common live properties of a resource (collection, length, type, entity tag, dates, display name) read from a `PROPFIND` answer | Done |
| `whitetext::webdav::DavClient` (Tokio) | The WebDAV and binding methods on `Client`, with `If` conditions, `DAV:error` conditions and 207 answers reported as errors, XML limits and a response body size limit | Done |
| `whitetext::webdav::FileSystem` (Tokio) | A class 1 and 2 WebDAV `Service` over a directory: `GET`, `HEAD`, `PUT` (written to a file of a hidden staging directory at the root, or next to the target on another file system, and renamed), `DELETE`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND` (depth 0 and 1), `PROPPATCH` with dead properties kept in memory, `If` entity tags and lock tokens; `LOCK` (new, refresh, unmapped paths) and `UNLOCK` on a `LockTable` in memory, with 423 and `DAV:lock-token-submitted` for writes without the tokens, `DAV:lockdiscovery` and `DAV:supportedlock`, lock count and timeout limits; paths are decoded once and checked segment by segment, symbolic links below the root and names Windows cannot hold (device names, on Windows) are refused, and request, upload, listing (`with_max_members`, `with_max_propfind_bytes`) and property sizes are bounded | Done |
| `webdav_sync` (feature `webdav-sync`) | Collection synchronization (RFC 6578): the `DAV:sync-collection` report body (`SyncCollection`: token, `SyncLevel`, `DAV:limit`, properties; a missing level left for the `Depth` fallback of Appendix A), `SyncResponse` (`DAV:multistatus` with `DAV:sync-token`, truncation by a 507 response), the property and condition names, and `SyncLog`: the latest change of each member path by revision, per-collection tokens, `since` for level 1 and infinite with limits and paging, removed collections' members left out, tokens refused once their changes are forgotten or their collection was removed | Done (sans-I/O) |
| `icalendar` (feature `icalendar`) | The iCalendar format (RFC 5545) that CalDAV stores: `Component` trees of `Property`s parsed from content lines (unfolding also inside UTF-8 sequences and after bare LF, RFC 6868 parameter escapes, `BEGIN`/`END` matched without recursion, line, depth and parameter `Limits`) and written with CRLF and 75-octet folding; values read on demand: `Date`, `Time`, `LocalDateTime`, `DateTime` (floating, UTC, `TZID`), `Duration` (nominal days, exact seconds), `Period`, `UtcOffset`, `TEXT` escapes and lists. The content line layer is crate-private and shared with `vcard`. `recur`: `RRULE` values (`Recur`, strict §3.3.10 grammar but one trailing `;` accepted, RFC 7529 parts refused) expanded on the wall clock of `DTSTART` (`Occurrences`: every `BYxxx` expand/limit rule, `BYSETPOS`, `WKST`, ISO weeks, invalid dates skipped, `DTSTART` counted first, inclusive `UNTIL`, lower and upper bounds, periods past them not built, `BYSECOND=60` generating nothing, `YEARLY` with `BYWEEKNO` by calendar year, a `Budget` of instances and steps, year 9999 as the end). `tz`: `VTIMEZONE` observances (`TimeZone`: a `TZID` of at most 1024 bytes, at most 256 observances, one `RRULE` each, `DAILY` or slower with one `BYHOUR`, `BYMINUTE` and `BYSECOND` value at most, 4096 `DTSTART`, `RDATE` and `COUNT` onsets expanded within 200 000 steps when read; other rule onsets computed by calendar year as lookups need them, each year once per conversion or expansion, at most 64 per observance and year, within a step budget, runs of computed years passed with one query so that the time spent follows the steps, a conversion that runs out failing rather than answering from part of the onsets) with gaps read with the offset before them and repeated times as the first (§3.3.5); `Timezones` resolves UTC, `TZID` and floating values (a default zone or UTC; a `TZID` shared by the values of a property and the instances of a set, looked up once for them), failing with a `TzError` (unknown `TZID`, budget run out, year out of range). `instances`: the instances of a master and its overrides that touch a UTC range, edges included, for the caller's RFC 4791 §9.9 test (`Instance::overlaps` for `VEVENT`) (`expand_instances`): `RDATE` dates and periods, `EXDATE`, `RECURRENCE-ID` matched by instant or date, `RANGE=THISANDFUTURE` moves, default and nominal durations, whether an end was explicit (for the strict `DTEND` test of RFC 4791 §9.9), one step budget for all rules and the time zone work, a truncation flag | Done (sans-I/O) |
| `caldav` (feature `caldav`) | CalDAV (RFC 4791), its protocol elements: the `CALDAV:` names (`CALENDAR` resource type, the reports, `read-free-busy`), `Method::MKCALENDAR` (not safe, idempotent, as the IANA registry has it), the properties with typed values (`SupportedCalendarComponentSet`, `SupportedCalendarData` with iCalendar 2.0 by default, `SupportedCollationSet`, the home set, UTC date-time limits, positive integer limits), the preconditions and postconditions (`SupportedFilter` carries the unsupported filter elements), `MkCalendar` / `MkCalendarResponse`, `CalendarQuery` (properties through `PropFind`, `CALDAV:timezone` kept as text and read into a `TimeZone` on demand), `CalendarMultiget`, `FreeBusyQuery`, `CalendarDataRequest` (`comp` trees, `expand` or `limit-recurrence-set`, `limit-freebusy-set`) and `CalendarData` of responses; `Filter` trees (`CompFilter`, `PropFilter`, `ParamFilter`, UTC `TimeRange`, `TextMatch`, `Collation`) with invalid filters reported apart from malformed XML (`InvalidFilter`, the `valid-filter` precondition): top level not `VCALENDAR`, RFC 5545 components nested as it does not nest them, time ranges not in UTC, with neither end, not ending after they start or on timeless components and properties, at most 16 levels; `validate_object` checks a calendar object resource against §4.1 (one component type, one `UID`, one master, distinct `RECURRENCE-ID`s, no `METHOD`, a `VTIMEZONE` for each `TZID`, `TZID`s of at most 1024 bytes) and the supported component set. On calendar data: `Filter::matches` (§9.7; time ranges of §9.9 on every instance of a recurrence set grouped by `UID`, overrides and `THISANDFUTURE` included, the `VEVENT`, `VTODO`, `VJOURNAL` and `VFREEBUSY` tables, `VALARM` triggers of every instance of the parent with `REPEAT` in constant time, property time ranges with the effective `DTEND`/`DUE`, text matches on unescaped `TEXT` values and list items in linear time, `i;ascii-casemap` and `i;octet`, `Filter::unsupported_collation` for `supported-collation`, unreadable times not matching), `CalendarDataRequest::shape` (`comp` selection and `novalue`, `expand` into one UTC component per instance without `VTIMEZONE`, `limit-recurrence-set` keeping the overrides whose current or original time impacts the range, `limit-freebusy-set`) and `FreeBusy` (§7.10: busy types from `TRANSP` and `STATUS`, stored `FREEBUSY` periods by `FBTYPE`, clipped and coalesced, at most 100 000 kept by default); floating times in a caller-given zone; time ranges without an end tested, for the sets whose rules have no end and their alarms, over consecutive growing windows expanded once each that stop when every component has a passing instance or all its instances (other sets expanded once), one expansion of a set shared by its alarms; an `EvalBudget` of steps, instances and output bytes, `EvalBudget::for_report` for a report (`PER_OBJECT` per object up to `REPORT_MAX`, 200 million steps) of which each object takes a share capped at `EvalBudget::DEFAULT` (one million steps, about 0.03 s) with `take`/`restore`, charging the bytes read and compared and the expanded output written, failing with `EvalError::Exhausted` rather than answering from part of the data | Done (sans-I/O) |
| `caldav_scheduling` (feature `caldav-scheduling`) | Scheduling extensions to CalDAV (RFC 6638), without I/O: the `CALDAV:` names (`schedule-inbox` and `schedule-outbox` resource types, the eight scheduling privileges as names only, without ACL machinery, the `calendar-auto-schedule` class), the principal and collection properties (Inbox and Outbox URLs, `calendar-user-address-set` as hrefs, `CalendarUserType`, `ScheduleCalendarTransp` opaque by default, `schedule-default-calendar-URL`, `schedule-tag`), the preconditions of §3.2.4, §4.3.1 and §5.2, the `Schedule-Reply`, `Schedule-Tag` and `If-Schedule-Tag-Match` fields (`ScheduleTag` with `etagc` characters, a tag list read leniently, `check_if_schedule_tag_match` answering 400 or 412, `merge_attendee_changes` for §3.2.10.1), the `SCHEDULE-AGENT`, `SCHEDULE-FORCE-SEND` and `SCHEDULE-STATUS` parameters and `ItipStatus` codes, `classify` (organizer or attendee copy by the owner's addresses, `mailto:` compared without regard to case; same organizer and agent in all components, same agent for each attendee, no instance named twice; charged to an `EvalBudget`). `Scheduler` computes implicit scheduling for one owner: `put`/`delete` follow the PUT table of §3.2.3.1 and the `SCHEDULE-AGENT` tables of §3.2.1 and §3.2.2 (attendee views per §3.2.6 with `EXDATE`s for the overrides that do not list them, recipients grouped by view, `CANCEL`s of instances when only instances go, up to `Limits::max_instances_per_change`, `PARTSTAT` reset on a §3.2.8 reschedule with times compared by instant and rules as written, `SEQUENCE` raised per RFC 5546 §2.1.4 and on `CANCEL` and never below the stored one (a new override's never below the old master's, a master that cancels overrides never below theirs), `SCHEDULE-STATUS` per `Delivery` (a client's dropped) from a caller's `Resolver`, the revision held by an attendee not sent a `REQUEST` kept in the server-owned `X-WHITETEXT-SENT-SEQUENCE` parameter that orders their replies (none for one sent a `REQUEST`, delivered or not, or whose last delivery failed, so their replies to older times are ignored), a `REQUEST` rather than a `CANCEL` of instances for an attendee whose last delivery failed and while an override has `RANGE=THISANDFUTURE`, 3.7 for users not on the server since there is no iMIP, 2.3 for an unknown `SCHEDULE-FORCE-SEND`, organizer-set `PARTSTAT`s refused; attendee `REPLY`s for `PARTSTAT` changes (and the overrides whose status differs from a changed master's), added `EXDATE`s of instances, overrides removed by the client (the master's status replied for the instance and the override stored back, or the instance declined without a master) and removal unless `Schedule-Reply: F`, `ORGANIZER` changes (whatever the `SCHEDULE-AGENT`), new overrides of no instance, `RANGE`s added and `EXDATE`s over a `RANGE` override and too many distinct added `EXDATE`s refused, the stored `SEQUENCE`, `DTSTAMP` and `RANGE` kept over the client's, so a `PUT` gets no strong `ETag`; `attendee_change_allowed` for §3.2.2.1), `deliver` processes `REQUEST`, `CANCEL` and `REPLY` into the owner's copy (§4; ordered by `SEQUENCE` and `DTSTAMP` per RFC 5546 §2.1.5; alarms, `TRANSP` and an unrescheduled `PARTSTAT` kept; a `CANCEL` of instances raising the copy's `SEQUENCE` to its own; overrides made from the master only for replies naming its instances and `SERVER` attendees; a reply's component for other times than the copy's instance ignored; replies forwarded to the other attendees without a new schedule tag; another organizer's message, and a `REQUEST` or `CANCEL` from the owner as organizer, refused; only the server's own messages delivered); `FreeBusyRequest` validates a busy time `POST` (RFC 5546 §3.3.2) and answers it once per recipient address with `caldav::FreeBusy` over opaque calendars, in a `ScheduleResponse` read and written. No recursion; instances are components and `EXDATE` and `RDATE` values keyed in every copy by what names them as RFC 5545 §3.8.4.4 has it (a small copied key: a `DATE` by day, a floating time by reading, UTC and `TZID` times by instant, read once in the object's zones, a date-time `RECURRENCE-ID` of a master starting on a date by its day as expansions match it; a time in an unknown zone by its reading, apart), whatever form each is written in (in a new scheduling object or a message, a `RECURRENCE-ID` floating where the master's `DTSTART` is fixed or the reverse refused, so that keys agree with expansions; stored and non-scheduling objects not refused; each `VTIMEZONE` read on its own and charged the memory of its zone), so a reply, decline, override, `CANCEL` or kept stamp in UTC reaches an instance in a zone, copies converge and the server's overrides take the master's form, `THISANDFUTURE` not followed (an attendee does not add or remove one), and a master is expanded only to check that values name its instances, around each value (values within a day share an expansion, `RDATE`s read once; budget exhaustion is 507), and for busy time; `Limits` of 1000 attendees per component, 1000 components and 100 instances per change, indexes, comparisons, `EXDATE` and `RDATE` values (read once for all attendees), expansions, property walks and each message component, override and copy charged to an `EvalBudget` before they are made, with what it takes in memory (overheads per component, property and parameter besides the text; keys and texts held only to compare given back once compared); objects near the limits need about 10 000 000 steps and 128 MiB of output rather than `EvalBudget::DEFAULT` | Done (sans-I/O) |
| `vcard` (feature `vcard`) | The vCard format, 4.0 (RFC 6350) and 3.0 (RFC 2426), that CardDAV stores: `VCard`s of `Property`s with their groups (`item1.EMAIL`), parsed with the content line layer of `icalendar` (unfolding, RFC 6868 parameter escapes in vCard 4.0 only, line and parameter `Limits`, no recursion), exactly one `VERSION` without a group each, written with CRLF and 75-octet folding (line breaks of values escaped as `\n`, other control characters left out, vCard 3.0 parameter values without RFC 6868 escapes); text escapes, lists, compound values (`N`, `ADR`) and `TYPE` lists read on demand; `Property::is_named` matches names with or without a group as CardDAV does. vCards do not nest: a `BEGIN:VCARD` inside one (vCard 2.1 agents) is refused, the vCard 3.0 `AGENT` text value is kept as text; only versions 3.0 and 4.0 are interpreted: another `VERSION`, such as 2.1, parses where its lines follow the vCard 3.0 syntax, its values kept as written, and `carddav::validate_object` refuses it | Done (sans-I/O) |
| `carddav` (feature `carddav`) | CardDAV (RFC 6352), its protocol elements: the `CARDDAV:` names (`ADDRESSBOOK` resource type, the reports, the `addressbook` compliance class), the properties with typed values (`SupportedAddressData` with vCard 3.0 by default, `SupportedCollationSet`, the home set, the principal address, the size limit), the preconditions and postconditions (`SupportedFilter` carries the unsupported filter elements), `AddressbookQuery` (properties through `PropFind`, `CARDDAV:limit`), `AddressbookMultiget`, `AddressDataRequest` (`allprop` or `prop`s with `novalue`, shaping a vCard into the answer with the ungrouped `VERSION` always kept, no conversion between versions) and `AddressData` of responses; `Filter`s (`anyof`/`allof` at filter and property level, `PropFilter`, `ParamFilter`, `TextMatch` with the four match types, `Collation`: `i;octet`, `i;ascii-casemap` and `i;unicode-casemap` as case folding without NFKD, `ẞ` folded like `ß`) evaluated against a `VCard` per property occurrence (a parameter of one occurrence tested as a whole, `negate-condition` negating the whole test), at most 64 tests and text matches of at most 1024 bytes per parsed filter (403 `supported-filter` beyond), in time linear in the tests times the vCard (texts folded once, `PreparedFilter` across vCards, values unescaped and folded once per vCard, only the parameters that tests name folded, linear searches), invalid filters reported apart from malformed XML (`InvalidFilter`); `validate_object` checks a stored address object resource (size, media type and version, exactly one vCard, one `UID`, an `FN`). The extended `MKCOL` that creates address books is the `webdav-mkcol` work | Done (sans-I/O) |
| `whitetext::webdav::DavClient` extensions (Tokio) | `current_user_principal` (RFC 5397) and, by feature: `sync_collection` (`webdav-sync`, RFC 6578: `Depth: 0`, a level required, truncation and token refusal reported); `mkcalendar`, `calendar_query`, `calendar_multiget` (no `Depth`), `free_busy_query`, `calendar_home_set` and `GET`/`PUT`/`DELETE` of calendar object resources with `If-None-Match: *` or `If-Match` and the `ETag` (`caldav`, RFC 4791; `caldav::ObjectCondition`, `CalendarObject`, `Stored`); `Schedule-Tag` and `If-Schedule-Tag-Match`, the Outbox and Inbox URLs and busy time requests to an Outbox, checked with `FreeBusyRequest` before they are sent (`caldav-scheduling`, RFC 6638); `addressbook_query`, `addressbook_multiget` (`Depth: 0`) and `addressbook_home_set` (`carddav`, RFC 6352). Bodies built and read by the sans-I/O modules, `REPORT` through `Method::from_bytes`, response bodies within the client's size and XML limits, calendar data within the default iCalendar limits. No extended `MKCOL` for address books (`webdav-mkcol`), no `Schedule-Reply`, no `GET`/`PUT` helpers for vCards | Done |
| `whitetext::webdav::FileSystem` extensions (Tokio) | Opt-in builder methods, a plain WebDAV server otherwise: `with_sync` (`webdav-sync`, RFC 6578): `DAV:sync-collection` on every collection (levels 1 and infinite, the `Depth` fallback of Appendix A, `DAV:limit` paging, a synchronization from a token truncated past the report result and byte limits, one from scratch refused with 507, removed collections reported with their `/`) and `DAV:sync-token`, also an `If` state token, from a `SyncLog` in memory fed by every `PUT`, `DELETE`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE`, `PROPPATCH` and `LOCK` that creates, its tokens refused after a restart; `with_caldav` (`caldav`, RFC 4791): calendar collections made with `MKCALENDAR` or an extended `MKCOL` (RFC 5689), none below another typed collection, their type and kept properties in a hidden XML file of the collection (requests cannot name it; `COPY` and `MOVE` take it along), objects checked before `PUT`, `COPY` and `MOVE` store them as sent (`validate_object`, the zones read within a budget, the component set, the size limit, `no-uid-conflict` from a `UID` index built on demand, checked against file length and time and bounded in bytes, under one lock for object writes), `If-Match` and `If-None-Match` on objects, `calendar-query` (`Depth` 0 or 1), `calendar-multiget` and `free-busy-query` (a year past the start for an open range; no access control) within `EvalBudget::for_report`, each object a share capped at `EvalBudget::DEFAULT`; `with_carddav` (`carddav`, RFC 6352): address books made with an extended `MKCOL`, vCard 3.0 and 4.0 objects checked with `validate_object` and for `UID`s, `addressbook-query` with `CARDDAV:limit` and `addressbook-multiget`, address data as stored unless a version is asked (no conversion: `supported-address-data-conversion` for the property); `with_principal` and the home sets (one principal for every request; multi-user servers wrap the service); `DAV:supported-report-set`; limits on object size, report results and bytes (truncation with `DAV:number-of-matches-within-limits`), the bytes of objects a report reads (`with_max_report_input`), and the `UID` index (`UID`s of at most 4 KiB, entries checked against inode numbers on Unix, built before the lock is taken). Multigets answer each resource once, on typed collections and their objects only, and refuse hrefs outside the request URI; objects advertise the reports. Typed collections are made under a temporary name and renamed into place (removed if the request is dropped); kept properties the server could not read back (over 64 KiB) get 507, and a listing reports an unreadable member with 500. With typed collections, one global hold on the writes, taken after the bodies are read, orders the writes that depend on collection types or locks: `LOCK`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE`, and `DELETE` and `PROPPATCH` of a collection hold it from before their checks of the tree, `If` and locks to the end, so no lock is granted between a write's lock check and the write; `PUT` stages and syncs its file first and takes it to check again and rename. A long copy or removal holds every other write and `LOCK` up. The `UID` index drops the least recently used collections for room. `DAV:sync-token` is computed only when asked for, from a tree of path segments with the latest change below each collection, mirroring the `SyncLog` at a step per segment. `with_scheduling` and `with_calendar_user` (`caldav-scheduling`, RFC 6638): calendar users of the server, each a home with its calendars and `inbox/` and `outbox/` members as Inbox and Outbox (only server deliveries and owner removals there), the principal's `calendar-user-address-set` and Inbox and Outbox URLs, the Inbox's `schedule-default-calendar-URL`, kept `schedule-calendar-transp`; implicit scheduling on `PUT`, `DELETE` (also of a calendar), `COPY` and `MOVE` per the tables of §3.2.3 through `caldav_scheduling::Scheduler`, planned in memory under the hold on the writes and then written (the stored object, each message in each recipient's Inbox, the recipients' copies, forwarded replies), recipients on the server only (3.7 otherwise, 5.3 for a full or missing Inbox), `unique-scheduling-object-resource` across the owner's calendars, schedule tags kept in the object (`X-WHITETEXT-SCHEDULE-TAG`) for `Schedule-Tag`, `CALDAV:schedule-tag` and `If-Schedule-Tag-Match` with the merge of §3.2.10.1, `Schedule-Reply`; Outbox `POST` busy time requests answered from the recipients' opaque calendars within the report limits; bounded attendees, Inbox size, message and object size, work (4 000 000 steps, 32 MiB) and deliveries per request (507). No iMIP, no ACL, no reports on Inboxes | Done |

## WebDAV extensions

The extensions of WebDAV each have a feature of their own in
`whitetext-core` that enables `webdav`, with a module named after it at the
crate root, and the `whitetext` crate passes each feature through and adds
what its `webdav::DavClient` and `webdav::FileSystem` do with it. The
generic `REPORT` method sits in the base feature (`webdav::report`), since
several extensions use it.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `prefer` | `prefer` | The `Prefer` and `Preference-Applied` fields (RFC 7240): preferences with optional values and parameters (BWS around `=`, empty values as none), names compared without case, the first of a repeated preference kept, malformed list elements skipped since a server may ignore any preference, at most 64 kept; `return`, `respond-async`, `wait` and `handling` read; values written as tokens or quoted strings | Done (sans-I/O) |
| `webdav-prefer` | `webdav_prefer` | `Prefer` in WebDAV (RFC 8144): `minimize` leaves 404 properties out of a `PROPFIND` or `REPORT` answer and gives an emptied response a 200 propstat (§2.1), `proppatch_succeeded` tells when a minimal `PROPPATCH` may answer 204 (§2.2), `applies_noroot` for `depth-noroot` with `Depth` 1 or infinity (§4); the `Brief` field is ignored (Appendix A); enables `webdav` and `prefer` | Done (sans-I/O) |
| `webdav-mkcol` | `webdav_mkcol` | Extended `MKCOL` (RFC 5689): `ExtendedMkcol` (one or more `DAV:set`, properties in document order with their `xml:lang`, the requested `DAV:resourcetype` and whether it includes `DAV:collection`), `MkcolResponse` (`DAV:mkcol-response` propstats), both also under another root for CalDAV's `MKCALENDAR`; the `extended-mkcol` compliance class and the `DAV:valid-resourcetype` precondition; enables `webdav` | Done (sans-I/O) |
| `webdav-add-member` | `webdav_add_member` | `POST` to add collection members (RFC 5995): the `DAV:add-member` property, the `DAV:allow-client-defined-uri` precondition with the Add-Member URI (written, and read back from a `DAV:error`), `Slug` values (RFC 5023 §9.7) decoded and encoded; enables `webdav` | Done (sans-I/O) |
| `webdav-quota` | `webdav_quota` | Quota and size properties (RFC 4331): `Quota` with `DAV:quota-available-bytes` (none without a limit) and `DAV:quota-used-bytes`, written and read as decimal octet counts up to `u64::MAX`; the `DAV:quota-not-exceeded` and `DAV:sufficient-disk-space` preconditions of 507; enables `webdav` | Done (sans-I/O) |
| `webdav-ordering` | `webdav_ordering` | Ordered collections (RFC 3648): `DAV:ordering-type` (`DAV:custom`, `DAV:unordered`), the `Ordering-Type` field (an absolute URI), `Position` as a field and as `DAV:position` (segments checked as path segments), `OrderPatch`, the preconditions and postconditions, the `ordered-collections` compliance class; `Ordering` keeps a collection's order as a server does: new members at the end, replaced ones in place, positions applied or refused without a change, `ORDERPATCH` all or none with each failing instruction reported (moved members first after a change of ordering type), `sync` with the stored members and sorting a listing; enables `webdav` | Done (sans-I/O) |
| `webdav-redirectref` | `webdav_redirectref` | Redirect reference resources (RFC 4437): `MkRedirectRef` and `UpdateRedirectRef` bodies, `DAV:reftarget` (a URI or relative reference) and `DAV:redirect-lifetime` (`Lifetime`, 301 or the default 302), `Apply-To-Redirect-Ref`, the redirection head with `Location` and `Redirect-Ref`, 207 responses with `DAV:location`, how `Depth` methods treat member references (`PROPFIND` and `REPORT` inherit, others apply to them), relative targets resolved against the reference and the remainder of a request URI appended (§11), the preconditions and the `redirectrefs` compliance class; enables `webdav` | Done (sans-I/O) |
| `webdav-search` | `webdav_search` | `SEARCH` (RFC 5323): `SearchRequest` (`DAV:searchrequest` or `DAV:query-schema-discovery`), the `DASL` field and `DAV:supported-query-grammar-set`; the `DAV:basicsearch` grammar (`BasicSearch`: select, scopes with depth, conditions with every operator of §5, `orderby`, `limit`) and its evaluation over the caller's `Candidate`s in three-valued logic (`Truth`), with integer and date comparisons for the RFC 4918 properties, `caseless`, `xml:lang` matching and a `DAV:like` matcher whose patterns are checked when read and capped at `MAX_LIKE_PATTERN` characters, so matching stays linear in the value; candidates lend their properties (`Cow`); a total sort with undefined values first in ascending order; `DAV:typed-literal`, unknown operators and `DAV:contains` without content search fail with `Unsupported` (422); `BasicSearchSchema` and the query schema answer (§4, §5.19); the preconditions; enables `webdav` | Done (sans-I/O) |
| `webdav-acl` | `webdav_acl` | Access control (RFC 3744): privilege, principal and property names, `SupportedPrivilegeSet` (aggregation, abstract privileges, the RFC privilege tree), `Acl`/`Ace`/`Principal` (href, all, authenticated, unauthenticated, property, self, invert, protected, inherited), `AclRestrictions`; evaluation in ACE order (§6) for the caller's `User` and `AclTarget` through a `PrivilegeIndex` (a lookup per privilege; a deny of `DAV:all` denies every privilege, listed or not) with `DAV:current-user-privilege-set`, `NeedPrivileges` for 403 answers, `AclPolicy::apply` for the `ACL` method and its preconditions (protected and inherited ACEs kept, `deny-before-grant` over the resulting ACL when restricted, inherited conflicts left to evaluation), the four reports of §9 (caseless substring matching per character run) and the `access-control` compliance class; enables `webdav` | Done (sans-I/O) |
| `webdav-versioning` | `webdav_versioning` | Versioning (RFC 3253), all packages: compliance classes, property and precondition names, `Checkout`/`Checkin`/`VersionControl`/`Update`/`LabelRequest`/`OptionsRequest`/`OptionsResponse` bodies, the `Label` field, `DAV:auto-version` with what a write does around it, fork policies, `DAV:supported-method-set` and `DAV:supported-live-property-set`, the `DAV:version-tree` and `DAV:locate-by-history` reports, and `VersionHistory` with `CheckState`: checkout and checkin with the fork preconditions, `keep-checked-out`, `UNCHECKOUT`, `UPDATE`, labels and version deletion; the advanced packages: the `MERGE` and `BASELINE-CONTROL` bodies with `merge_kind` (ancestor, descendant or conflict with the nearest common ancestor), `MKWORKSPACE`/`MKACTIVITY` bodies, the `DAV:merge-preview`, `DAV:compare-baseline` and `DAV:latest-activity-version` reports, and the workspace, baseline, activity and version-controlled collection properties; enables `webdav` | Done (sans-I/O) |

The client side is `webdav::DavClient` in `whitetext`, whose methods for
an extension sit in a submodule of its own behind the extension's feature
and share the client's request and response handling:

| Feature | `DavClient` methods |
|---|---|
| `webdav` | `report` (207 answers), `report_document` (200 answers with a body of their own), `expand_property`, `supported_reports`, `properties` (the found properties of one resource) |
| `webdav-prefer` | `propfind_minimal` (with `depth-noroot` on request), `report_minimal`, `proppatch_minimal` (204, 200 or an all-success 207); answers are minimized by the client too, so they do not depend on the server applying the preference |
| `webdav-mkcol` | `mkcol_extended`; a refusal with a `DAV:mkcol-response` body becomes `DavError::Properties` (status and propstats), and its request path takes another method and roots so that CalDAV's `MKCALENDAR` can share it |
| `webdav-add-member` | `add_member_uri` (`DAV:add-member`, resolved), `post_member` (`Slug` encoded, `Location` resolved), `add_member` (both) |
| `webdav-quota` | `quota`: `Quota` from the two properties, `None` without `DAV:quota-used-bytes` |
| `webdav-ordering` | `ordering_type`, `mkcol_ordered` (`Ordering-Type` and `Position`), `orderpatch` (207 refusals as `DavError::Partial`), `copy_to_position`, `move_to_position`; ordering types and segments are checked before sending; a positioned `PUT` goes through `client::Client` with the `Position` field |
| `webdav-redirectref` | `mkredirectref`, `update_redirectref` (illegal targets refused before sending), `redirect_target` (`RedirectTarget`, read with `Apply-To-Redirect-Ref: T`), `apply_to_redirect_refs` (a client whose every request carries that field, for `DELETE`, `MOVE`, `LOCK` and the rest on references) |
| `webdav-acl` | `read_acl`, `set_acl` (the `ACL` method), `supported_privileges`, `current_user_privileges`, `principal_collections`, and the reports of §9 with `Depth: 0`: `acl_principal_prop_set`, `principal_match`, `principal_property_search`, `principal_search_property_set` |
| `webdav-versioning` | `labeled` (a client whose `PROPFIND`, `COPY`, `CHECKOUT` and `LABEL` requests carry the `Label` field; other methods are refused), `version_control`, `checkout` (the working resource from `Location`, or none in place), `checkin` (the new version from `Location`), `uncheckout`, `update`, `label`, `version_tree`, `locate_by_history`, `versioning_options` (`DAV:options` body); the advanced packages: `mkworkspace`, `mkactivity`, `merge`, `baseline_control`, `merge_preview`, `compare_baseline`, `latest_activity_version` |
| `webdav-search` | `search_grammars` (`DASL`), `supported_query_grammars`, `search` (any grammar element), `basic_search`, `query_schema` |

The server side is `webdav::FileSystem` in `whitetext`, whose support for
an extension sits in a module of its own behind the extension's feature:

| Feature | `FileSystem` support |
|---|---|
| `webdav` | `REPORT` with `DAV:expand-property` at `Depth` 0 or 1 (reports the server does not serve 403 with `DAV:supported-report`, `Depth: infinity` 403): `DAV:href`s in property values, dead ones included, resolved against the request URI and expanded when they name the server's own resources, on a thread of their own (at most four expansions and searches at once), within a budget of 100 000 property reads and 16 MiB of copied property values per request (507 beyond it); `DAV:supported-report-set` on every resource, reported when named or by `DAV:propname` and left out of `DAV:allprop` (RFC 3253 §3.1) |
| `webdav-prefer` | `return=minimal` for `PROPFIND` and the expand-property `REPORT` (404 propstats left out) and `PROPPATCH` (204 when every instruction succeeded), `depth-noroot` for `PROPFIND` and the expand-property `REPORT` at `Depth: 1`, `return=representation` for `PUT` outside calendars and address books (201 or 200 with the stored file, `Content-Location` and validators); the CalDAV, CardDAV and sync reports ignore preferences; `Preference-Applied` names what was applied |
| `webdav-mkcol` | Extended `MKCOL` with a `DAV:mkcol` body (other XML roots and bodies declared as something else 415): dead properties set on the new collection all or none, the collection removed again when they do not fit (507); a resource type other than a plain collection (403 `DAV:valid-resourcetype`) or a live property (403 `DAV:cannot-modify-protected-property`) refused before anything is created, with a `DAV:mkcol-response` body; `extended-mkcol` in the `DAV` field |
| `webdav-quota` | `FileSystem::with_quota`, a limit on the total size of the tree's files; every collection reports the usage of the whole tree in `DAV:quota-used-bytes` and, with a quota, the space left in `DAV:quota-available-bytes` (both left out of `DAV:allprop`, protected); `PUT` (declared and streamed lengths, a replaced file counted as freed; calendar and address book objects too), `POST` and `COPY` beyond the quota get 507 with `DAV:quota-not-exceeded`, while scheduling deliveries to other principals' inboxes are not checked; the usage is counted off the runtime's threads, one count at a time, over at most a million entries (507 beyond): anew for each write, while the properties use a count up to a second old unless the server changed the tree since; concurrent writes are each checked against the usage before them |
| `webdav-add-member` | `POST` to a collection, whose own URI is its `DAV:add-member` (left out of `DAV:allprop`): the body is stored as a new member named after the `Slug` field when it makes a usable name (numbered `-2`, `-3` before the extension when taken), else a name the server makes up, with 201 and `Location`; the body is written to a temporary file, within the `PUT` size limit and the quota, and linked to the first free name, so a `POST` never replaces another resource and a failed one leaves nothing (the file system must support hard links); names the file system refuses, such as too long ones, are passed over; `POST` to a file, a calendar or an address book 405 (with `Allow`); to a scheduling Inbox or Outbox, the `POST` of scheduling (RFC 6638); `DAV:supported-live-property-set` on every resource (RFC 5995 §3.2.1) |
| `webdav-search` | `SEARCH` with `DAV:basicsearch` over one or more scopes of the server (relative ones resolved against the request URI; others, missing ones and `DAV:include-versions` 409 with `DAV:search-scope-valid`), depth 0, 1 or infinity, each resource once; queries see the properties of `DAV:allprop`, are sorted and limited as asked, and stop after 100 000 resources with 507 for the search arbiter (RFC 5323 §2.3.1); collections listed within the member limit, as for `PROPFIND`; the resources are described, tested and sorted on a thread of their own (at most four expansions and searches at once); `DAV:contains` and other grammars 422; the query schema (`DAV:query-schema-discovery`) types the length and dates; `DASL` in `OPTIONS` and `DAV:supported-query-grammar-set` on collections |

`FileSystem` does not serve ordered collections, redirect references,
access control or versioning: they need state beside the files (member
orders, reference resources, ACLs and principals, version histories)
that a server of a plain directory tree does not keep. Applications that
need them build their server on the sans-I/O modules.

## Cookies

HTTP state management: the `Set-Cookie` and `Cookie` fields and a user
agent's cookie store, after
draft-ietf-httpbis-rfc6265bis-22 (RFC 6265bis). The newest specification
wins: RFC 6265bis obsoletes RFC 6265, which obsoleted RFC 2965 and RFC
2109, so `Set-Cookie2` and `Cookie2` are not supported and RFC 2109's
attributes are unknown ones. The feature is a sans-I/O module of
`whitetext-core`, which the `whitetext` crate passes through.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `cookie` | `cookie` | Servers: `SetCookie` checks the grammar and rules of §4.1 when it writes a field (token names, `cookie-octet` values, positive `Max-Age`, host-name `Domain`, `SameSite=None` and the `__Secure-` and `__Host-` prefixes only with `Secure`, no second cookie of one name in a response), `request_cookies` and `find_cookie` read the `Cookie` field lines leniently (§4.2). User agents: `SetCookie::parse` is the lenient algorithm of §5.6 (control characters other than a tab and name-value pairs over 4096 bytes ignore the line, attribute values over 1024 bytes are skipped, the last of repeated attributes counts), `parse_cookie_date` the `cookie-date` algorithm (§5.1.1), and `Jar` the storage model (§5.7: host canonicalization of ASCII hosts, domain and path matching, public suffixes through `PublicSuffixes` with single-label domains as the fallback, the 400-day lifetime limit, `Secure` cookies only from secure origins and never overlaid from insecure ones, `HttpOnly` against non-HTTP APIs, `SameSite` with `Context`'s same-site status and top-level navigations, the prefixes, replacement keeping the creation time, eviction of expired, then insecure, then least recently used cookies over 50 per domain and 3000 in all) and retrieval (§5.8.3: longest paths first, then oldest; optional Lax-allowing-unsafe enforcement). Tokio (with `h1`): `client::CookieJar`, a shared `Jar` on the system clock, and `client::Builder::cookie_jar`: every response but interim ones other than 101 stores its cookies (redirect hops and attempts after a challenge included, cache answers excluded), and requests without a `Cookie` field get the jar's cookies, over HTTP/1.1, `h2c` and WebSocket handshakes, tunnels (`CONNECT`) excepted; requests are same-site, and `https`, `wss` and (by default) `localhost` and loopback addresses count as secure | Done |

## Transport security

What keeps clients from talking to a host in cleartext, on top of
[TLS](#tls):

| Feature | Module | Contents | Status |
|---|---|---|---|
| `hsts` | `hsts` | HTTP Strict Transport Security (RFC 6797). `Policy` is the `Strict-Transport-Security` field: a strict parser (§6.1: any syntax error, repeated directive, missing `max-age` or valued `includeSubDomains` refuses the field, unknown directives are skipped), of the first field of a response only (§8.1). `KnownHosts` is the user agent's store (§8): congruent and superdomain matches label by label, without regard to case or a final dot, never for IP addresses; policies that end, are renewed or are ended by `max-age=0`; hosts the application declares (§12.2, §12.3), which no response changes; `upgrade` rewrites a request's scheme and port (§8.3); at most 10,000 hosts from responses, the domain with the most hosts giving way first, so that made-up subdomains do not push out other sites (a domain is the last two labels: there is no public suffix list, so hosts below `co.uk` count as one domain); and a text form to save them. `https_location` is where a server redirects a cleartext request (§7.2, §9). Tokio (with `h1`, enables `tls`): `client::Hsts`, a shared `KnownHosts` on the system clock that `load`s from and `save`s to a file (replaced as a whole, readable by its owner only), and `client::Builder::hsts`: each request, redirect hop, WebSocket handshake and tunnel is upgraded before cookies, cache and authentication see it, fails without a TLS configuration rather than go out in cleartext, and only responses over TLS set policies; `server::StrictTransport`, a service that sends one policy over TLS (`TlsInfo`, or what the application says of a proxy in front) and answers cleartext requests with 308 to `https`, never with the service (§7) | Done |
| `credential-protection` | `credential_protection` | Servers that receive credentials in cleartext (RFC 10095, BCP 249, §2.4, §4). `Detector` finds them, valid or not, well-formed or not: by default `Authorization`, `Proxy-Authorization`, `Cookie` and the query parameter `access_token`, more fields and parameters or fewer cookies by configuration; content is not looked at. `Credential` tells derived ones (Digest, SCRAM, Mutual, HOBA, Concealed, HTTP signatures) from secrets, `forbidden` is the 403 that every such request gets, `RateLimit` a token bucket on the caller's clock. Tokio (with `h1`): `server::ProtectCredentials`, a service that gives these requests one answer without calling the inner service, closes HTTP/1.1 connections, and passes the credentials to a hook in tasks of their own, 10 per minute by default for all clients, since a service does not know the client's address; it goes around `StrictTransport`, not inside | Done |

Host names must be ASCII (A-labels): U-labels are not mapped, since that
needs the IDNA tables, and `Uri` cannot hold them.

The client keeps credentials off cleartext channels by itself, without a
feature (RFC 10095 §3): it does not send an `http` or `ws` request with
`Authorization`, `Proxy-Authorization` or a value marked sensitive
(`ErrorKind::InsecureCredentials`, before it connects), follows no redirect
to one, and gives challenges of an `http` origin no credentials, unless
`client::Builder::allow_insecure_credentials` or, for challenges, the
authenticator (`allow_insecure_http`) says so. Loopback hosts are exempt. The
check comes after the HSTS upgrade. It is about request fields only: secrets
in the URI or the content are the caller's to keep off `http`, and cookies
follow their `Secure` attribute.

This also holds for reverse proxies: `Client-Cert` (RFC 9440) and
`Concealed-Auth-Export` (RFC 9729) are marked sensitive, so a proxy that sends
them in cleartext to a server on another host has to allow that, for a network
that is protected otherwise (RFC 9440 §4, RFC 9729 §6.2).

Left to the deployment: not to listen for cleartext at all (RFC 10095 §2.2),
which is safer than to answer it, and HTTPS records for the server's name
(§2.1). Over `h2c` a refused request does not end the connection.

Not done of RFC 10095 §3.1: HTTPS records (RFC 9460), which a client SHOULD
query for, need a DNS client; the client resolves names through the operating
system. Nor does the client read the `secret-token` URIs of RFC 8959 (§2.3
of RFC 10095, a MAY).

A client that takes URLs from others can be used to reach hosts in its own
network (server-side request forgery). `client::Builder::allow_addresses`
gives it a function that decides on each address that a host resolves to,
right before the connection. Every connection of the client goes that way, in
cleartext and over TLS, also after redirects, to alternative services and for
WebSocket. `client::is_public_address` is such a function: it refuses the
addresses that the IANA registries have for special purposes.

## Data formats

Formats of message content that carry structured data. Each is a sans-I/O
module of `whitetext-core` without dependencies, behind a feature of the
same name that the `whitetext` crate passes through and extends with
requests and responses that carry the format as their content.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `json` | `json` | JSON (RFC 8259), also the base of problem details and link sets: `Value` with objects in member order, numbers kept as text; `Value::parse` applies the I-JSON rules (RFC 7493 §2.1, §2.3: no surrogates, noncharacters or repeated names), and `ParseOptions` accepts every text of the RFC 8259 grammar where one must be read (a repeated name keeps its first or last member, unpaired surrogates become U+FFFD); nesting is limited to 128 levels; compact serialization | Done |
| `json-pointer` | `json_pointer` | JSON Pointer (RFC 6901): `JsonPointer` from text, from tokens and from a URI fragment, with the `~0` and `~1` escapes, resolved against a `Value` (also to change it); `-` and indices past the end name nothing; enables `json` | Done |
| `json-patch` | `json_patch` | JSON Patch (RFC 6902): `Patch`, a list of `Operation`s read from and written to `application/json-patch+json`; `Patch::apply` returns the changed document and leaves the original as it is, so a patch applies whole or not at all (§5). `test` compares as §4.6 says (`json::Value::is_equivalent`: numbers by value, exactly, and members in any order). Removing the whole document, which the RFC leaves open (erratum 4787), is refused. `ApplyLimits` bounds what a small patch can cost: the steps (elements and members moved, values and texts read) and the memory of `copy`; the result nests at most 128 levels deep. `ApplyError` has the failed operation, the reason and the status (RFC 5789 §2.2): 409 if the patch does not fit the document, 422 for one the server does not process; enables `json-pointer` and `patch` | Done |
| `json-merge-patch` | `json_merge_patch` | JSON Merge Patch (RFC 7396): `apply` sets, merges and removes (`null`) members of a document in time proportional to the document and the patch; any other patch replaces the document. With `json-patch` too, `patch::JsonPatchFormat` and `patch::JsonPatchDocument` take a patch document in the format of its `Content-Type`; enables `json` and `patch` | Done |
| `cbor` | `cbor` | CBOR (RFC 8949, which obsoletes RFC 7049): `Decoder` reads a slice token by token without allocating (definite and indefinite lengths, integers from -2^64 to 2^64-1, binary16, binary32 and binary64 numbers with the bits of a NaN, unknown simple values and tags) and `Decoder::skip` checks that an item is well-formed (Appendix C) within 128 levels of nesting; data that ends early is told from malformed data, so a caller can read more and decode again; `Encoder` writes tokens in preferred serialization (§4.1) and refuses calls that do not make up one item. `Value` holds a whole item; `Value::decode` accepts only valid data (§5.3: UTF-8, no equivalent keys in a map, with bignums as integers, and the content that RFC 8949 asks of its tags; unknown tags and simple values pass), and `DecodeOptions` turns the key and tag checks off, lowers the nesting limit or asks for deterministic encoding; `Value::to_cbor` writes preferred serialization and `Value::to_deterministic` the deterministic encodings (§4.2.1, and §4.2.3 as in RFC 7049); `Display` is the diagnostic notation (§8), and with `json`, `Value::to_json` and `Value::from_json` convert as §6 advises | Done |

In `whitetext`, `json` and `cbor` each add the same functions:
`request` and `response` make a message with a value as its content and
set `Content-Type` unless the caller did; `read` and `read_with` take the
header section and the body of a message, refuse any media type but
`application/json` or `application/cbor` and those with the `+json` or
`+cbor` suffix, refuse a content coding, collect the body within a size
limit that the caller must give, and parse it. `content::ReadError` tells
these failures apart and gives the 415, 413 or 400 response of a server.
They need no protocol feature, so they work the same over HTTP/1.1 and
HTTP/2.

`json_patch` and `json_merge_patch` have `request` and `read` too, for
`PATCH` requests. They take the media type of the format only, because
plain JSON does not say which patch it is, and with both features
`patch::read_json` takes either; the 415 response then has `Accept-Patch`
(RFC 5789 §2.2). The server applies the patch to its document, stores the
result if nobody else changed the document since, and answers a patch that
does not apply with `ApplyError::status`.

## MIME and multipart

Media type names, MIME entities and multipart bodies: RFC 2045 and RFC
2046 as HTTP uses them, RFC 6838 with RFC 6839 for the names, and RFC 7578
for forms. Where they disagree with a newer RFC, the newer one is followed:
RFC 9110 for `Content-Type` in HTTP messages, RFC 6657 for the default
`charset` of `text` types, RFC 7303 for XML, and RFC 7578 for what RFC 2388
said about forms.

| Part | Feature | Specification | Contents | Status |
|---|---|---|---|---|
| `media_type` | none | RFC 9110 §8.3.1, RFC 6838, RFC 6839 | `MediaType` with its parameters; the structured syntax suffix (`suffix`, `syntax`: `+json`, `+xml`, `+cbor` and the others that RFCs registered), the registration tree, the names that can be registered, composite types | Done |
| `mime` | `mime` | RFC 2045, RFC 2046 §5.2 | `Entity`: media type, transfer encoding, `Content-ID` and `Content-Description` of a body part, with the defaults; header sections; fields with RFC 822 comments; streaming `quoted-printable` and `base64`; `message`: `message/rfc822`, the reassembly of `message/partial`, the description in `message/external-body`, which nothing fetches | Done |
| `multipart` | `multipart` | RFC 2046 §5.1 | `Parser`: a body in pieces of any size to header sections and data, without holding the data; `Writer`; `Boundary`, shared with `range`; `Subtype` with the default media types, `best_alternative`. Tokio (without `h1` too): `Reader`, the parts of a `Body` one after the other as they arrive, `multipart/byteranges` responses included; `channel`, a `Body` whose parts a `PartSender` sends; `random_boundary` from the random numbers of the system | Done |
| `form_data` | `form-data` | RFC 7578 | `Parser`: a form in pieces of any size to `FieldHead`s and decoded content, files in `multipart/mixed` values included; `Form`: a form in memory with `_charset_`; enables `multipart` and `content-disposition`. Tokio (without `h1` too): `encode`, with a random boundary; `Reader`, the fields of a `Body` as they arrive or a whole `Form` within a limit. With `h1`: `client::Client::post_form`; `server::form_data`, which reads a form or answers 415 with `Accept`, 413 or 400 | Done |

A suffix says which syntax content claims to have and nothing about its
meaning, so nothing in the library picks a security decision by suffix.

`mime` accepts what RFC 2045 asks receivers to accept (comments, folded
lines, characters outside the `base64` alphabet, white space at the end of
`quoted-printable` lines) and refuses what recipients read differently: a
repeated `Content-Type` or `Content-Transfer-Encoding`, an encoded
`multipart` or `message`, bare CR and LF, white space before the colon of a
field, data after `base64` padding, and escapes that are not hexadecimal.
Content in an unknown transfer encoding is `application/octet-stream`
(§6.4), and content with a `Content-Type` that does not parse is
`text/plain`, as §5.2 recommends; a form refuses the latter. The extensions
of RFC 2231 and RFC 2047 are not supported: RFC 7578
rules out the former in forms, and RFC 8187 replaces both in HTTP fields.

`multipart::Parser` looks for CRLF, `--` and the boundary, in time linear in
the body. Such a line must end after the boundary or its closing `--`, up to
white space: RFC 2046 forbids senders to write `--boundaryX` in a part, some
recipients take it for a delimiter and others for data, so it is an error
here, as is a delimiter inside a header section. A bare CR or LF ends no line,
but some recipients take it for a line break, so one before `--` and the
boundary is an error too. The end of a part and of the body is reported at the
delimiter after it; the body is valid only once `Parser::finish` says so,
which also refuses a body without its closing delimiter. The preamble and the
epilogue are ignored, each up to a limit. Bodies nest by giving a part's data
to another parser, whose depth the caller bounds. A body without parts (only
the closing delimiter), which the grammar excludes and browsers send for empty
forms, is accepted and written.

`form_data` writes what RFC 7578 and browsers agree on: names in UTF-8 without
`filename*`, `"` and control characters percent-encoded so that no name can
end its value or line, no transfer encoding, and one part for each file. It
reads more: transfer encodings (§4.7), several files in a `multipart/mixed`
value (§4.3, can be turned off), and `filename*` when there is no `filename`,
so that the content of a file is not taken for text. A part without a `name`,
or with a repeated `Content-Disposition`, `name` or `filename`, is an error.
In quoted values only `\"` and `\\` are escapes, since browsers do not escape
backslashes. Some clients send `filename` and `filename*` together: `filename`
counts then, and `extended_filename` gives the other. `filename*0` (RFC 2231),
a `Content-Type` that does not parse, a `multipart/mixed` value without files
and a part of it without a file name are errors. File names are given as sent,
with `safe_filename` for the reduced form and `decoded_filename` for the
percent-encoding of §2, which cannot be told from a literal `%`.

## Caching extensions

Extensions of HTTP caching (RFC 9111) extend the `cache` module of
`whitetext-core`, or add a module of their own, each behind a Cargo
feature of its own that the `whitetext` crate passes through, adding what
its `client::MemoryCache` does with it. The policy stays sans-I/O: it decides
from request and response heads and the caller's clock, and the client's
cache acts on its decisions.

| Feature | Specification | Policy (`whitetext-core`) | Client cache (`whitetext`) |
|---|---|---|---|
| `immutable` | Immutable responses (RFC 8246) | A fresh response with `immutable` is not revalidated on a reload (request `max-age`), only on a force reload (`no-cache`); honoured for `https` targets and content with a known end (§3), for `http` targets only with `CacheOptions::immutable_over_http` | Reloads served from the cache, force reloads revalidated |
| `stale-content` | `stale-while-revalidate` and `stale-if-error` (RFC 5861) | `BeforeRequest::StaleWhileRevalidate` within the response's window; `stale-if-error` of the request, else of the response, bounds `serves_stale_on_error`; RFC 9111 wins where it forbids stale responses (`must-revalidate`, `no-cache`, shared `proxy-revalidate` and `s-maxage`, request `no-cache`, `max-age`, `min-fresh`), and no `Warning` is added | Stale responses within `stale-while-revalidate` served and revalidated in the background, one revalidation per stored response at a time, foreground for requests with `Authorization`; stale answers to errors and `5xx` within `stale-if-error` |
| `cache-status` | The `Cache-Status` field (RFC 9211) | `cache_status` (needs `sf`, not `cache`): members read with unknown parameters kept and malformed ones skipped, a member written as a new field line after those of earlier caches | `MemoryCache::cache_status(name)` adds a member to each response: `hit` and `ttl`, or `fwd` (`uri-miss`, `vary-miss`, `stale`, `request`, `method`, `bypass`), `fwd-status=304`, `ttl` and `stored`; none on its own `504` |
| `targeted-cache-control` | Targeted cache control (RFC 9213) | `CacheOptions::targets` is the target list (empty by default); the first listed field with a valid, non-empty Structured Field Dictionary replaces `Cache-Control` and `Expires`, mapped to directives with values that break their types ignored (`targeted_control`); a `304` reads it again | `MemoryCache::with_options` with a target list; none by default, since a client's cache is no CDN |
| none (`cache`) | Freshening with `HEAD` (RFC 9111 §4.3.5) | `CachePolicy::after_head`: a `200` to `HEAD` with the stored `GET` response's `ETag` and `Last-Modified` (each equal or absent from both) and its content length updates it like a `304` (§3.2); any difference makes it stale (`Revalidation::Unmatched`) | A stored `GET` response that a `HEAD` request revalidated is updated by a matching `200`, and removed after one that differs |
| `cache-groups` | Cache groups (RFC 9875) | `CachePolicy::groups` from `Cache-Groups` (Strings only, each once; a `304` updates them), `group_invalidations` from `Cache-Group-Invalidation` on responses to unsafe methods, `CachePolicy::in_groups` for a group of an origin | Invalidating a stored response (RFC 9111 §4.4) also invalidates those of its groups, and `Cache-Group-Invalidation` on a response to an unsafe request those of the named groups; neither cascades |

## Smaller extensions

These follow the same split, each in a module of `whitetext-core` that
the `whitetext` crate re-exports:

| Item | Feature | Specification | Status |
|---|---|---|---|
| Methods, status codes and field names | none | RFC 5789, 6585, 7725, 8297, 8470, 4918, 5842, 3229, 2295 | Done |
| 103 Early Hints: `server::Informational`, `Client::request_with_informational` | none | RFC 8297 | Done |
| `patch::AcceptPatch`: `Accept-Patch` parsing and writing, media type matching, the 415 answer | `patch` | RFC 5789 | Done |
| `early_data`: marking, the default 425 policy for unsafe methods, removal from responses, `Connection` check; `server::RejectEarlyData` and, with `tls`, `client::Builder::early_data` ([in the client](#tls)) (Tokio); the server accepts no early data in its own TLS | `early-data` | RFC 8470 | Done |
| `legal`: 451 answers with a `blocked-by` link | none | RFC 7725 | Done |
| `delta`: `A-IM` with weights, `IM`, `Delta-Base`, a server's view of a delta request (`A-IM` with a delta coding and `If-None-Match` entity tags), the 226 and 406 heads, the `retain` hint (with `cache`); the cache never stores a 226 | `delta` | RFC 3229 | Done |
| `delta::vcdiff`: applies deltas within a limit on the result, application-defined code tables included, without secondary compressors (none is registered) or the extensions of xdelta3; encodes in linear time with one index of the base, in windows of 1 MiB with the default code table; `delta::DeltaCoding` has the delta codings by name | `delta-codings` | RFC 3284 | Done |
| `delta::gdiff`: the Generic Diff Format, with the index of `vcdiff`; `delta::diffe`: the output of `diff -e`, applied without an editor: only the commands that `diff -e` uses, from the last change to the first, and only text of whole lines | `delta-codings` | RFC 3229 §10.1, W3C NOTE-gdiff-19970901 | Done |
| `server::DeltaEncode`: keeps the last versions of each resource that a service sent, within limits and only what a shared cache may keep, and turns a 200 into a 226 for a client that has one of them; content in memory with a strong `ETag`; `no-store, im` on every 226; `gzip` or `deflate` after the delta coding in the order of `A-IM`; 406 for `identity;q=0` | `delta-codings`, `h1` | RFC 3229 §10 | Done |
| `client::MemoryCache::deltas`: `A-IM` on the revalidation of a stored 200 with a strong `ETag`, unless its `retain` has run out; undoes compressions, content codings of the base (§10.7.2) and the delta within the largest body of the cache, and stores and returns the current version as a 200; sends the request again without `A-IM` if a delta cannot be used | `delta-codings`, `cache`, `h1` | RFC 3229 §10 | Done |
| `tcn`: `Negotiate`, `TCN`, `Variant-Vary`, structured entity tags, list and choice responses with the 506 check; feature tags, sets, predicates and features attributes, `Accept-Features` with three-valued truth; `Alternates` with variant descriptions; no remote variant selection algorithm (RFC 2295 defines none) | `tcn` | RFC 2295 | Done |
| `range::live`: live content of unknown length, `LIVE_LAST_BYTE_POS` (2^53 - 1), `ByteRanges::live`, reading `bytes a-b/*` answers, and the server's choice between a live answer, what is held now (shift buffers that dropped their start included) and `416`; `server::LiveContent` (Tokio), a shift buffer in memory that serves live `206` responses as content is appended, and `Client::get_live` | `live-ranges` | RFC 8673 | Done |
| `memento`: `Accept-Datetime` and `Memento-Datetime` (IMF-fixdates only, strictly), TimeMaps in `application/link-format` (reading, writing, choosing the closest Memento), the 302 answer of a TimeGate with its `400` and `404`, the fields of Mementos and Original Resources, reading Memento links; `server::timegate_response` and `server::timemap_response` (Tokio), and `Client::get_memento`, which goes from an Original Resource through its TimeGate to the Memento | `memento` | RFC 7089 | Done |
| 428, 429, 431, 511 | none | RFC 6585 | Constants; `whitetext-h1` and `whitetext-h2` answer 431 to field sections over their limits |

`Method::QUERY` is not behind `query`: a registered method's safety and
idempotence (RFC 9110 §16.1) do not depend on the features of a build, so
the client retries a QUERY request like any idempotent one in every build.
## Internet-Drafts

Some HTTP extensions are implemented from Internet-Drafts of the HTTP
working group, each pinned to one revision: when a newer revision or the
RFC changes the protocol, the module follows it in a change of its own.
They follow the same split as the RFCs: a sans-I/O module behind a Cargo
feature of the same name, off by default and passed through by
`whitetext`, then what the client and the server do with it.

| Feature | Draft | Sans-I/O | Tokio (`whitetext`) | Status |
|---|---|---|---|---|
| `unencoded-digest` | draft-ietf-httpbis-unencoded-digest-05 | In `digest_fields` of `whitetext-security` (enables `digest-fields`): `UNENCODED_DIGEST` and `WANT_UNENCODED_DIGEST`, read and built with `DigestField`, `Digests` and `WantDigest` like `Repr-Digest`; `IntegrityField` names the three integrity fields and their preference fields and reads them from a header or trailer section; `content_codings`, `is_unencoded` (no coding: the value equals `Repr-Digest`), `unencoded_digest_is_sensitive` (`aes128gcm`: omit the field, §7) | `whitetext::integrity::Integrity`: adds `Content-Digest`, `Repr-Digest` and `Unencoded-Digest` to requests and responses (`answer_preferences` answers the `Want-*` fields with the most preferred supported algorithm), in the header section of a body in memory and the trailer section of a streamed one; checks received bodies as they are read, ending them with `ErrorKind::Integrity` on a mismatch or a missing required field. Only fields whose bytes the content is are added or checked: `Repr-Digest` not on `HEAD`, 204, 206, 304 or `Content-Range` requests; `Unencoded-Digest` only without a content coding, or once it was decoded (`compression`), and never with `aes128gcm` | Done |
| `digest-problem-types` | draft-ietf-httpapi-digest-fields-problem-types-06 | `digest_fields::problem` in `whitetext-security` (enables `digest-fields` and `problem-details`): `DigestProblem`, the problem types `digest-unsupported-algorithms`, `digest-invalid-values` and `digest-mismatched-values` with their entries, found in a header or trailer section, written as `ProblemDetails` and read from them (every member is optional, §3), at most 16 unsupported algorithms for each field; an algorithm next to a supported one, or with the preference 0, is no problem; `preferences` gives the `Want-*` fields for the response (§3.1); the computed digest is never in a problem (§3.3) | `server::CheckIntegrity` (with `h1`) checks the integrity fields of requests with an `Integrity` and refuses with 400 and `application/problem+json`: invalid digests, and unsupported algorithms of required fields (of all fields, or preferences too, by opt-in) before the service is called if they are in the header section (for unsupported algorithms, unless a trailer section may bring a supported one); mismatches, and problems of the trailer section, after the service read the content, whose response is dropped then, or before it is called if the content is empty. `Want-*` fields tell the supported algorithms; a missing required field is `about:blank`; `without_details` answers every failure alike (§4). `integrity::read_problem` reads such a response, and `Integrity::accepted_by` takes the algorithm from its `Want-*` field for another try | Done |
| `resumable-upload` | draft-ietf-httpbis-resumable-upload-16 (interop version 11) | `resumable_upload` in `whitetext-core` (enables `sf` and `problem-details`): `StatusCode::UPLOAD_RESUMPTION_SUPPORTED` (104, always available); `Upload-Offset`, `Upload-Complete`, `Upload-Length` and `Upload-Draft-Interop-Version` read as Items (other values ignored) and written; `Limits` of `Upload-Limit`, refused whole on an invalid member or combined range, `min-size=0` for `OPTIONS` without limits (§5.2), limit checks and changes (§5.3); `application/partial-upload`; the problem types of §14; `server::Upload` (creation, 104 interim responses, offset retrieval, append checks, deactivation past the length or `max-size`, cancellation, supersession of the transfer in progress, §10) and `client::ClientUpload` (request fields, interim and final response checks, next step with the heuristics of §11) | `server::ResumableUploads` (with `h1`): upload resources in memory at unguessable URIs (`getrandom`), 104 announcements and progress, the representation handed to the wrapped service once complete, `Upload-Limit` on `OPTIONS`, transfers ended with the resource's lifetime, completed uploads kept without data until it ends, 503 for a partial creation without room; `Client::upload`: optimistic or careful creation, resumption with the heuristics of §11, cancellation when giving up | In progress |
| `no-vary-search` | draft-ietf-httpbis-no-vary-search-11 | `no_vary_search` in `whitetext-core` (enables `sf`): `VariationConfig` obtained from a response (anything unexpected gives the default config, §5), built by origins (`ignoring`, `only`, `ignoring_key_order`) and written in its conventional form with names percent-encoded so that "parse a key" gives them back; `equivalent` compares normalized URIs (§6: also user information) and their queries parsed as WHATWG `application/x-www-form-urlencoded` (U+FFFD for invalid UTF-8, stable sort by UTF-16 code units); `simplified_query` gives a cache an index key (§7) | `client::MemoryCache` (the feature enables `cache`): a stored response with a non-default config also serves requests for equivalent URIs with the same request content; the most recently received match wins; a new response replaces the stored ones its request matched; unsafe requests also invalidate equivalent responses (§7 allows it) | Done |
| `pre-denied` | draft-ietf-httpbis-pre-denied-01 | `pre_denied` in `whitetext-core`: `StatusCode::PURPOSE_DECLINED` (419, always available), the `Sec-Purpose` field of WHATWG Fetch (an Item whose value is a Token, with parameters such as `prerender`), the 419 head with `Cache-Control: no-store`, which parties may send it | `server::DeclinePurpose` answers requests whose purpose a callback refuses (`DeclinePurpose::prefetch`: every prefetch) with 419, no content and `no-store`, before the service; the client discards the content of 419 responses | Done |

## Content codings (`whitetext-compression`)

`whitetext-compression` holds the HTTP content codings (RFC 9110 §8.4.1)
without I/O. The formats themselves are those of `titanium-press`, the
project's compression library; the crate wraps them, so that no type of
`titanium-press` is part of the API. Each coding is a feature, which the
`whitetext` crate passes through (off by default there); any of them adds
`whitetext::compression`.

| Feature | Coding | Specification |
|---|---|---|
| `gzip` | `gzip`, and `x-gzip` when read | RFC 1952: one or more members, each checked against its CRC-32 and length |
| `deflate` | `deflate` | RFC 1950 around RFC 1951, checked against its Adler-32. `DecodeOptions::raw_deflate` also reads the bare RFC 1951 data that some servers send (RFC 9110 §8.4.1.2); off by default |
| `brotli` | `br` | RFC 7932: windows of at most 16 MiB, no large-window extension |
| `dictionary` (`compression-dictionary` in `whitetext`) | `dcz`, and `dcb` with `brotli` | RFC 9842 ([Dictionaries](#compression-dictionaries-rfc-9842)) |
| `zstd` | `zstd` | RFC 8878, as updated by RFC 9659: a frame whose window is over 8 MB is refused, and the encoder's levels stop at 19, the last one without a larger window |

- **Decoding.** A `Decoder` is one streaming state machine for all of a
  message's `Content-Encoding`, at most three codings (`MAX_CODINGS`). It
  writes into the caller's buffer, so what it holds is bounded by the
  window of the format and 16 KiB between two codings, whatever the
  content claims. A few bytes can still stand for gigabytes:
  `DecodeOptions::max_output` ends such content with an error. Data between
  codings that decodes to next to nothing has a limit of its own. Every split
  of the input gives the same result, but for where exactly that limit lies,
  and content that stops early, has data after its end or fails a checksum is
  an error.
- **Encoding.** An `Encoder` takes content in pieces; `flush` makes what it
  was given decodable at once, for content that is produced over time.
  Without a level, the codings use one that suits content compressed for
  each response (6 for `gzip` and `deflate`, 5 for `br`, 3 for `zstd`).
- **Negotiation.** `negotiate::ResponsePolicy` chooses the coding with the
  highest weight in the request's `Accept-Encoding`, the server's order
  deciding between equal ones, for content of a compressible media type
  and a minimum length. It leaves alone partial and already encoded
  content, `Cache-Control: no-transform` and content with a digest of its
  encoded bytes. It adds `Accept-Encoding` to `Vary` also when the
  response stays as it is, and turns a strong `ETag` into a weak one. A
  request without `Accept-Encoding` gets no coding, although it allows
  any: such clients are often unable to decode.

The `compress` coding (LZW) is not supported.

### Compression dictionaries (RFC 9842)

The `dictionary` module of `whitetext-compression` holds Compression
Dictionary Transport without I/O.

- `UseAsDictionary` is the field with which a response offers itself as a
  dictionary. Its `match` is a URL Pattern: `MatchPattern` follows the URL
  Pattern Standard (constructor strings, `*`, `:name`, `{}` groups and
  modifiers, inheritance from the dictionary's URL) and refuses regular
  expressions as §2.1.1 asks. It compiles each component to an automaton
  that follows all alternatives at once, so no pattern makes it backtrack.
  Patterns have at most 1024 characters and 32 groups, and comparing them
  with a URL has a budget, over which none matches.
- `offer` adds `Available-Dictionary`, `Dictionary-ID` and the codings of
  the build (`DictionaryCoding`) to a request, and `Offer` reads them on a
  server. `encoded_with` and `vary` set the fields of the response, and
  `is_readable` is the check of §9.3.3 for cross-origin requests.
- `Dictionary` holds 8 bytes to 128 MiB, which its clones and the codecs
  share, and their hash.
- `Decoder::with_dictionary` decodes `dcb` and `dcz`. Content for another
  dictionary than the one that the decoder has is an error before any of it
  is decoded. The window of `dcb` is at most 16 MB (§4), and that of `dcz` 8
  MB or 1.25 times the dictionary, whichever is greater, and 128 MB in all
  (§5).
- `Encoder::with_dictionary` encodes both, with the level of `br` for `dcb`
  and that of `zstd` for `dcz`. It takes a `PreparedDictionary`: the
  dictionary with an index of at most 16 MiB, which a server makes once and
  all its encoders share.
- `ResponsePolicy::apply_with_dictionary` chooses the coding of a response:
  the client's weights decide, and between equal ones a dictionary that the
  server finds. It uses none if `is_readable` says that the client may not
  read the response, and adds `Available-Dictionary` to `Vary`.
- `Store` keeps the dictionaries of a client while their responses are fresh
  and chooses the one for a request (§2.2): at most 32 for each origin and
  1024 in all, with a limit on their bytes, URLs and patterns included.

`client::Dictionaries` puts a store into the Tokio client. It works on both
sides of the cache: a response from the cache can become a dictionary, and
`dcb` and `dcz` content is decoded before the cache stores it, so the cache
never depends on a dictionary. The content of a response with
`Use-As-Dictionary` is copied while the application reads it, up to a limit,
and kept at its end; nothing is fetched only for its use as a dictionary.
Dictionaries are used for `https`, `localhost` and loopback addresses, and
for origins that the application names (§8).

`server::Dictionaries` holds the prepared dictionaries of a server by their
hash, and `server::Compress` uses the one that a request offers. The
application chooses them, and can add and remove them while the server runs:
nothing becomes a dictionary on its own, since its content has to be public
to all who get responses compressed with it (§9.2). `Use-As-Dictionary` is
the service's to send. A server can also send content that another tool
compressed, after `DictionaryCoding::header`.

In `whitetext`, a coded body wraps another one and codes its data as it is
read, in the reader's task: there is no task or queue in between, so
backpressure, dropping and errors work as they do without a coding, and the
work gives way to other tasks regularly.

- `compression::decode_body` and `decode_response` decode, and end the body
  with `ErrorKind::ContentCoding` on invalid content.
- `compression::encode_body` and `encode_request` encode. When the body that
  is read has nothing more for now, the encoder is flushed, so that content
  sent bit by bit (`Incremental`, event streams) reaches the recipient bit
  by bit.
- `client::Builder::decompress` (off by default) adds `Accept-Encoding` to
  requests and decodes their responses, outside of redirects, challenges and
  the cache, which keeps the encoded content that validators, digests and
  ranges are about. Requests with an `Accept-Encoding` or a `Range` of their
  own are left alone, and so are their responses. A decoded response loses
  `Content-Encoding`, `Content-Length`, `Content-Digest` and `Repr-Digest`;
  `Unencoded-Digest`, which is about the decoded content, can still be
  checked with `integrity`.
- `server::Compress` wraps a service and encodes its responses as a
  `ResponsePolicy` says. Compressing a secret next to data that an attacker
  chooses leaks the secret through the length (BREACH); the service opts
  such responses out with `Cache-Control: no-transform`.
- `server::Decompress` wraps a service and decodes the content of requests,
  up to 64 MiB by default. Other codings get 415 (Unsupported Media Type)
  with the `Accept-Encoding` of RFC 9110 §12.5.3.

## Security (`whitetext-security`)

`whitetext-security` holds the HTTP security mechanisms without I/O: it
parses and builds the field values of authentication, signatures and
digests, keeps the state of a mechanism between messages where it has
one, and transforms body bytes for encrypted content coding. The caller
owns time, storage (nonce counters, credentials, keys) and the transport.
It is `no_std` with `alloc`.

The cryptography sits behind a provider interface, as in `browntls-core`:
the `crypto` module defines `CryptoProvider`, a table of the primitives the
mechanisms need (hashes, AEADs, signature algorithms, random numbers), and
builds HMAC, HKDF, PBKDF2 and constant-time comparison over its hashes.
The signature table lists `SignatureScheme`s (RSASSA-PSS, RSASSA-PKCS1-v1_5,
ECDSA P-256 and P-384, Ed25519), which load private keys from PKCS #8 and
other encodings and public keys from SPKI and others, write public keys,
and sign and verify with them; ECDSA signatures are the fixed-length
`r || s` that RFC 9421 uses. The KAM3 group table lists `KamGroup`s (the
MODP groups of RFC 3526 and P-256 and P-521) with the operations of the key
exchange of Mutual authentication (RFC 8121), which check every received
element. The `rustcrypto` feature (on by default) provides
`crypto::rustcrypto::provider()`, built on the RustCrypto crates. A provider
built on browntls's own primitives can follow once browntls is released
([dependencies](Maintenance.md#dependencies)).

Each mechanism is a feature that adds its module. The protocol rules come
from the newest RFC where two disagree:

| Module | Mechanism | Status |
|---|---|---|
| `crypto` | Provider interface, HMAC (RFC 2104), HKDF (RFC 5869), PBKDF2 (RFC 8018) | Done |
| `precis` | PRECIS username and password profiles (RFC 8265, obsoleting RFC 7613; RFC 8264) | Done |
| `basic` | `Basic` authentication (RFC 7617), with the PRECIS profiles of RFC 8265 for `charset="UTF-8"` and a bound on decoded credentials | Done |
| `bearer` | `Bearer` tokens (RFC 6750 as updated by RFC 9700): `Authorization`, the form body (only with methods whose content has defined semantics, ASCII only), the URI query by server opt-in only (RFC 9700 §4.3.2 forbids clients to send it), and `WWW-Authenticate` challenges with error codes | Done |
| `concealed` | `Concealed` authentication (RFC 9729): the exporter context and signed content, credentials and their verification with ECDSA P-256 and P-384, RSASSA-PSS and Ed25519 keys, `Concealed-Auth-Export` between frontend and backend; the caller exports the keying material from its TLS connection | Done |
| `digest_auth` | `Digest` access authentication (RFC 7616) with `Authentication-Info` (RFC 9110 §11.6.3, obsoleting RFC 7615): `MD5`, `SHA-256`, `SHA-512-256` and `-sess`, `auth` and `auth-int`, `userhash`, `username*`, client sessions with `rspauth` checks, server verification against a password or `H(A1)`, and stateless HMAC nonces | Done |
| `scram` | SCRAM authentication (RFC 7804): SCRAM-SHA-256 and the legacy SCRAM-SHA-1, client and server, without channel binding | Done |
| `hoba` | HTTP Origin-Bound Authentication (RFC 7486): challenges, the to-be-signed blob, client results signed and verified with RSA-SHA256 or RSA-SHA1, registrations of keys (§6.1) and their key identifiers, `Hobareg`, challenges that a server knows again without keeping them (`ChallengeKey`); not the JavaScript flow | Done |
| `jwk` | Public keys as JSON Web Keys (RFC 7517; RFC 7518 §6, RFC 8037 §2), sets of them and SHA-256 thumbprints (RFC 7638): Ed25519, ECDSA P-256 and P-384 and RSA keys to and from those of the provider, in the one encoding that the RFCs allow, with `use`, `key_ops`, `alg`, `nbf` and `exp`. A key with a private part is refused | Done |
| `mutual` | Mutual authentication (RFC 8120) with the KAM3 algorithms of RFC 8121 (2048- and 4096-bit MODP groups, P-256, P-521) through the provider's KAM3 groups: every message and parameter of §4 with strict value parsing and bounds, `Optional-WWW-Authenticate` (RFC 8053), client and server state machines, stored `J(pi)` credentials, fake sessions for unknown users, a bounded `nc` window, `host` validation; `tls-server-end-point` and `tls-unique` only with caller-given channel binding data until the TLS integration | Done |
| `ece` | The `aes128gcm` encrypted content coding (RFC 8188); `whitetext::encryption` applies it to bodies, and the client and the server to messages ([Encrypted content](#encrypted-content-rfc-8188)) | Done |
| `digest_fields` | `Content-Digest`, `Repr-Digest` and `Want-*` (RFC 9530, obsoleting RFC 3230's `Digest` and `Want-Digest`, which are not implemented); `whitetext::integrity` (Tokio) adds and checks them on bodies | Done |
| `signatures` | HTTP Message Signatures (RFC 9421): component values, signature bases, `Signature-Input`, `Signature`, `Accept-Signature`, signing and verification with a caller-given policy and time; `whitetext::message_signatures` signs and verifies whole messages ([Message signatures](#message-signatures-rfc-9421)) | Done |
| `web_bot_auth` | Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01): the URL of an agent and `Signature-Agent`, signatures of requests, on their own or for `Accept-Signature`, that also cover other signatures, their checks before and after the key is known, key directories and the proof that their server has the keys. The caller fetches the directories; keys are looked up by the URL and the thumbprint | Done |

The authentication framework of RFC 9110 §11 (challenges, credentials and
their parameters) and Structured Fields (RFC 9651), which signatures and
digests are written in, belong to `whitetext-core`. The high-level API
drives these modules for the client (answering challenges, signing,
encrypting and digesting bodies) and the server (checking credentials,
signatures and digests), one mechanism at a time; the protocol logic stays
in `whitetext-security`, and `whitetext` moves it between requests,
responses and bodies.

With `h1`, the `auth` feature gives the client `client::Authenticator`. An
authenticator answers one `401` per request with `respond`, or, by returning a
`client::AuthSession` from `session`, drives the request's authentication over
as many round trips as its scheme needs: credentials before any challenge
(`initial`), an answer to each `401` (`respond`), and a check of the response
returned to the caller (`finish`, which sees whether the client's cache
answered; the cache stores a response, or updates a stored one from a `304`,
only once `finish` accepts it). The client sends a request at most
`client::MAX_ROUNDS` (4) more times, only while its body is held in memory, and
never sends again credentials that the server refused. SCRAM and Mutual need
these sessions, and the Digest authenticator uses one to check the server's
proof.

With `h1`, the `basic` and `bearer` features of `whitetext` add:

- to the client, `client::BasicAuthenticator` and
  `client::BearerAuthenticator`, which implement `client::Authenticator`
  for one `client::ProtectionSpace`: an origin (scheme, host and port)
  and, optionally, a realm (RFC 9110 §11.5). They answer only the `401`
  challenges of requests to that origin and realm, so a server cannot
  obtain credentials meant for another. Since passwords and tokens travel
  in clear text over `http` (RFC 7617 §4, RFC 6750 §5.3), they answer an
  `http` origin only after `allow_insecure_http`. The client has no hook
  that adds fields to every request, so a token sent before any challenge
  goes in `Authorization` on the request.
- to the server, `server::RequireBasic` and `server::RequireBearer`,
  wrappers of a `server::AuthenticatedService` (a service that also gets
  the identity the check returned, since requests carry no extensions).
  The caller's async check gets the decoded user-id and password (compared
  in constant time by `server::BasicLogin::password_matches`) or the
  token, and returns the identity or refuses. A refused `Basic` request
  gets `401` with the challenge (`charset="UTF-8"` by default) whatever
  was wrong. `RequireBearer` reads the token from `Authorization`, and
  from the form body or the URI query only by opt-in, and answers `401`,
  `400` or `403` with the `Bearer` challenge and error code of RFC 6750
  §3.1. The form body is read into memory, up to a caller-given bound,
  only for requests without a `Bearer` `Authorization`; a token in the
  query stays in the target that the service and its logs see.

With `h1`, `digest-auth` adds `client::DigestAuthenticator` and
`server::RequireDigest` in the same way:

- The authenticator answers the strongest `Digest` challenge of its
  protection space (`MD5` only by opt-in) with `qop=auth`, since it does not
  see the request body. It keeps one `DigestClient` session per realm (at
  most 8) behind a lock, so that the same challenge again continues the
  nonce count instead of replaying it, `stale=true` renews the nonce, and
  any other challenge starts a new session. Against forged challenges, it
  refuses a challenge of a realm with a weaker algorithm or without the
  `userhash` of the realm's session, and a challenge of a realm without a
  session that is below the strongest algorithm, or without the
  `userhash`, the authenticator has used; such a refusal lasts until the
  server offers what it expects or the caller resets the authenticator
  (`DigestAuthenticator::reset`). Each request gets a session
  (`client::AuthSession`) that answers up to two challenges (the second
  after a stale nonce) and checks the response: a `rspauth` in
  `Authentication-Info` must prove the password, or the request fails with
  `ErrorKind::Authentication`; a missing one fails only with
  `require_server_proof` (which then also refuses its `nextnonce`). Its
  `nextnonce` replaces the realm session's nonce. When the cache answers
  with a stored response that the server confirmed, the `304` is
  checked, and the cache takes its fields only once the session accepts
  it, so a forged `304` cannot make a stored response fresh. A challenge
  of the realm without `stale=true` after an answer is a refusal and goes
  to the caller. With `preemptive`, a request to the
  challenge's `domain` (the whole origin without one; a target with a dot
  segment matches no list) goes out with credentials of the only matching
  session that the server accepted before, without a challenge, which
  saves a round trip and puts `nextnonce` to use. A challenge without
  `stale=true` to such credentials stops the realm's preemption until the
  server accepts its credentials again, and gets one answer if its nonce
  is new, since the server may only have forgotten the old one: a
  departure from RFC 7616 §3.3, which reads it as a refusal, at the cost
  of a second try of a password that the server did refuse.
- The wrapper drives the caller's `DigestServer` with `qop=auth` only
  (`auth-int` would need whole bodies before the service runs and before
  the response head). Nonces come from the caller's `NonceKey`, bound to
  the realm and valid for a set lifetime. The nonce counts of verified
  requests go into a bounded in-memory store (a window of 64 counts per
  nonce, at most 16384 nonces by default), and so do those of requests
  refused for the nonce's age or for a nonce from further in the future
  than the key's clock skew. A nonce is forgotten once it is stale
  anyway, or, when a new nonce of the same second or later needs room in
  a full store, the oldest by issue time (from `NonceKey::check_issued`)
  makes way. The store keeps the latest issue time of a nonce it forgot
  or refused as stale without holding it, and answers any nonce it does
  not hold that was issued then or before as stale, so a request it
  recorded is never accepted again, whatever the system clock does. The
  one request it does not record is one on a nonce further ahead of the
  clock than both the skew and the lifetime (after the clock stepped
  back by more than the lifetime, or from a server sharing the key whose
  clock is that far ahead): it is refused, but accepted if replayed once
  the clock is within the skew of the nonce's time. The client of this
  crate answers one `401` per request, so a stale answer makes its
  request fail: a client that can authenticate and sustains more than
  `max_nonces` verified requests in one issue second makes other
  clients' requests fail as stale, so servers size `max_nonces` to their
  peak of verified requests per second and, when their users do not
  trust each other, limit requests per identity (the default is far
  above what one server verifies in practice). A server sharing the key
  whose clock is ahead within the skew can push that issue time past the
  clock, and the server's own nonces are then stale until its clock
  catches up. Expired nonces get `stale=true`, other failures a new
  challenge or `400`, and verified requests `Authentication-Info` with
  `rspauth`. The lookup of passwords
  or `H(A1)` is synchronous, as `DigestServer::verify` calls it between
  steps whose timing it equalizes.

With `h1`, `scram` adds `client::ScramAuthenticator` and
`server::RequireScram` (RFC 7804, SCRAM-SHA-256 of RFC 7677 over the
messages of RFC 5802):

- The authenticator works only through the request's session, since an
  exchange takes two round trips: a `SCRAM-SHA-256` challenge of its protection
  space gets the client-first-message (with the challenge's `realm`), and the
  challenge of the same mechanism with `sid` and the server-first-message gets
  the client-final-message, after PBKDF2 with the server's iteration count,
  bounded by `scram::Limits` (4096 to 1,000,000 by default). Nothing else is
  answered: a `401` to the client-final-message, a malformed or unexpected
  challenge and any third challenge go to the caller. `SCRAM-SHA-1` is answered
  only by opt-in, and never when the `401` holds a `SCRAM-SHA-256` challenge.
  The response to the client-final-message must carry the server-final-message
  in `Authentication-Info` (field lines joined), with the exchange's `sid` if it
  names one and a signature that verifies: otherwise the request fails with
  `ErrorKind::Authentication`, with no opt-out, since RFC 5802 makes the
  server's authentication part of the exchange. A response other than `401` to
  the client-first-message fails too; a response to a request the server never
  challenged is not authenticated, and the client cannot mark which ones were. A
  `304` that confirms a stored response is checked the same way; a response the
  cache answered on its own is not. PBKDF2 runs synchronously in the request's
  task, so a hostile iteration count holds a runtime worker thread up to the
  limit. Like the `Digest` authenticator, it answers an `http` origin only after
  `allow_insecure_http`: an eavesdropper can run an offline dictionary attack on
  an exchange (RFC 7804 §8). Reauthentication (RFC 7804 §5.1) is not
  implemented, so every request runs a full exchange.
- The wrapper offers `SCRAM-SHA-256` (and `SCRAM-SHA-1` if the caller adds
  it) in a realm. A client-first-message is looked up once with the
  caller's synchronous lookup, which returns the identity and the stored
  credentials, so the server never runs PBKDF2; an unknown user gets
  made-up credentials (`StoredCredentials::fake`: a salt from an HMAC of
  the name under the server's secret, random keys, a configurable
  iteration count of at least 4096), which the wrapper computes for every
  user, so that a wrong password and an unknown user get the same
  answers. The lookup and the made-up salt get the same name, mapped by
  case with `username_case_mapped`, so that spellings of a name do not
  tell known users from unknown ones; credentials of the wrong mechanism
  count as an unknown user. A client-first-message is limited to 512
  octets (`server::MAX_CLIENT_FIRST_LEN`), which bounds what a session
  keeps for a client that proved nothing. The state of
  each exchange waits for its client-final-message in a bounded in-memory
  store under its random `sid` (4096 sessions and 60 s by default), which
  the client-final-message takes out whatever the outcome, so each `sid`
  is used once. When the store is full, the oldest session is dropped,
  which can only make its exchange fail; a client that starts more
  exchanges per lifetime than the store holds makes those of others
  fail. A verified exchange reaches the service with the identity, and
  its response gets `Authentication-Info`; a failed one gets the first
  challenge again, and a malformed message `400`.

With `h1`, `hoba` adds `client::HobaAuthenticator` and `server::RequireHoba`
(RFC 7486):

- The authenticator signs the first `HOBA` challenge of its protection space
  with an RSA key that is for this space only, over the space's origin with
  its port. A request answers one challenge, and an `http` origin needs
  `allow_insecure_http`. With `preemptive`, credentials for a challenge whose
  `max-age` is not 0 go with later requests too, for half of that time.
- The wrapper finds the key and whose it is by the `kid` with the caller's
  lookup, and checks the signature over the origin that the application names,
  since a request can name any, and that the request went to its host and port
  (§3; `any_host` for a proxy that changes `Host`). `HobaChallenges` makes
  the challenges, with an HMAC (`hoba::ChallengeKey`) instead of a store, so
  that clients that never answer cost no memory. By default a challenge takes
  one signature within a minute: the server remembers the used ones until they
  expire, and if there are too many, it refuses unused ones that are as old as
  those that it forgot, whose clients then get a new one. A failed signature
  does not use a challenge up. Several servers with one secret know each other's
  challenges but not which ones are used: that takes `max_age` or one server. A
  server that restarts with the same secret has forgotten them too.
- `Client::hoba_register`, `hoba_challenge` and `hoba_logout` use the
  well-known URIs of §6, and `server::HobaEndpoints` serves them: it reads and
  checks the registration form, whose key goes to a service of the application,
  and answers with new challenges. Logging out goes on to the service that
  `RequireHoba` wraps. The client does not send these requests in cleartext,
  nor follow redirects to it, and the server refuses them with 403, as §6
  requires TLS. Ending TLS session resumption for a session that logged out
  (§6.3) is left to the application.

With `h1`, `mutual` adds `client::MutualAuthenticator` and
`server::RequireMutual` (RFC 8120, with the KAM3 algorithms of RFC 8121):

- The authenticator works only through the request's session. A 401-INIT of
  its protection space whose validation method is `host` (the TLS methods need
  channel bindings that the client does not give) and whose `auth-scope` covers
  the origin gets a req-KEX-C1, built by `mutual::Client` for the request's
  scheme, host and port (the `vh` of `validation=host`), and the 401-KEX-S1 of
  that realm gets the session's req-VFY-C. The response must then carry `vks` in
  `Authentication-Info` for the session's `sid` and the request's nonce number,
  or the request fails with `ErrorKind::Authentication`; so does a response
  other than `401` to a req-KEX-C1 (RFC 8120 §2.2, §10.1). Unlike the RFC's step
  3 to 11, a response without `vks` to a req-VFY-C sent before any challenge
  fails too: accepting it as unauthenticated would let an attacker strip the
  proof, and the client cannot tell the caller which responses were
  authenticated. A request sends one req-KEX-C1 at most; a `401` to a req-VFY-C
  goes to the caller (the server refused the password), but for a 401-STALE to a
  reused session, which gets one new key exchange, and a `401` to a reused
  session's req-VFY-C that holds only 401-INIT of other realms: the request was
  in another realm than the session guessed (§5.1), so the session stays and the
  request answers once as it would without credentials. Responses to requests
  sent without Mutual credentials are not checked, since nothing tells a public
  resource from a stripped challenge. Verified sessions are kept behind a lock
  (at most 8, one per server and realm, for the `time` of the 401-KEX-S1) and
  reused (§2.3, case B): a request to the session's server whose path the `path`
  of the 401-KEX-S1 covers (`mutual::ClientSession::covers`: absolute paths or
  URIs of that server, segment-wise prefixes, nothing for a path with a dot
  segment) or that the session authenticated before (§5.1, the last 16) goes out
  from `initial` with the session's next req-VFY-C, when exactly one session
  matches; a 401-INIT of a kept session's realm to a request without credentials
  gets that session's req-VFY-C (§10.2, steps 7 and 8). Any other `401` to a
  reused session's req-VFY-C, a failed check or exhausted nonce numbers discard
  the session. Over `http` the password is not exposed to eavesdroppers or
  offline guessing, but the verifiers cover neither requests nor responses,
  which an attacker on the path can read and change: the authenticator answers
  an `http` origin only after `allow_insecure_http`, like the other password
  schemes.
- The wrapper drives a `mutual::Server` for one realm at one
  `mutual::Target`, with `validation=host` only. A request without Mutual
  credentials gets 401-INIT; a req-KEX-C1 gets 401-KEX-S1 from the user's stored
  `J(pi)` that the caller's synchronous lookup returns, or from the module's
  fake session for an unknown user, so that a wrong password and an unknown user
  both end in the same 401-INIT with `auth-failed`. Sessions wait in a bounded
  in-memory store under their random `sid` (4096 and the configuration's `time`,
  at least 60 s, by default), each behind its own lock, in two queues: a full
  store drops the oldest session still in its key exchange, and the oldest
  verified one only when there is none, since anyone can start (or replay) key
  exchanges but only users who know their password verify sessions (§17.3). They
  serve each req-VFY-C through the module's `nc` window: an unknown or expired
  `sid` and a repeated or out-of-window `nc` get 401-STALE (the latter ends the
  session), a wrong verifier 401-INIT with `auth-failed` (a session not yet
  verified is then dropped), malformed credentials `400`. A verified request
  reaches the service with the identity of a second lookup, and its response
  gets `Authentication-Info` with `vks`; a user that the lookup no longer knows
  loses the session. A dropped session can only make its requests meet
  401-STALE; a client that starts more key exchanges per lifetime than the store
  holds pushes out the key exchanges of others, so that new logins fail while it
  lasts.

With `h1`, `concealed` adds `client::ConcealedKeys`,
`server::AcceptConcealed` and `server::ForwardConcealed` (RFC 9729). The
scheme works over TLS only, which the feature turns on, and without
challenges, so none of them is like the authenticators and wrappers above:

- Credentials are a signature of keying material of the TLS connection, so
  the client makes them when a request goes out on one, below the cache,
  redirects and authenticators, which see the request without them, and
  leaves out those of a request that is sent again on another connection.
  A connection signs once for each key and target and repeats the value. A
  request that has an `Authorization` field keeps it. A shared
  `MemoryCache`, which could not tell from the request that the answer is
  for one user (RFC 9111 §3.5), is passed by.
- The server exports the keying material when it gets a request with
  well-formed `Concealed` credentials, whatever its service is, and keeps it
  with the request's body as it does `TlsInfo`: the connection is not there
  any more when the service asks. The export costs a few hashes, the
  signature is only checked by `AcceptConcealed`.
- `AcceptConcealed` never answers by itself. What is wrong with credentials,
  if anything, shows in nothing but the time it takes: the service gets the
  request without them (§6.3), and gives the answer it gives to everyone.
- `ForwardConcealed` puts the keying material into `Concealed-Auth-Export`
  for a server whose `AcceptConcealed` is told that it is behind a
  frontend, and removes what the client wrote there. Without being told so,
  `AcceptConcealed` ignores the field.
- browntls refuses to export from a TLS 1.2 connection without the extended
  master secret, on which the scheme must not be used (§7): the client then
  sends no credentials, and the server ignores them.

On `http`, the opt-in above stands in for rules such as sending `Bearer`
tokens over TLS only. Other authenticators, closures included, need one too
([Transport security](#transport-security)).

### Message signatures (RFC 9421)

`whitetext::message_signatures` (feature `signatures`, which turns
`digest-fields` on) puts the `signatures` module to use on whole messages.
`MessageSigner` signs a request or a response with a private key or a shared
HMAC-SHA256 key, and `MessageVerifier` checks signatures against the keys of a
`KeyLookup`, for which `VerifyKeys` is a simple one.

- **Covered by default:** `@method` and `@target-uri` of a request; `@status`
  of a response with `@method` and `@target-uri` of its request, so that it
  cannot pass for that to another method or URI; `content-digest` if there is
  content, and `content-type` and `content-encoding` if they are there. The
  verifier requires the same, without the two fields, and a signature at most
  5 minutes old. Both sides can be told otherwise.
- **Content** is covered through `Content-Digest` (RFC 9530), which the signer
  adds for a body in memory. The head of a streamed body goes out before its
  digest is known, so the caller has to give the digest, or signing fails. The
  verifier refuses content that the signature does not cover, requires a
  digest in the header section that it can compute, and checks it with
  `Integrity` while the body is read. An emptied message is refused at once.
  For a response that cannot have content (to `HEAD`, 204, 304), the digest is
  signed if the service gives one, and not compared with anything.
- **`Accept-Signature`:** the verifier writes the field for either kind of
  message. A response gets the signature that its request asks for, with that
  label, if the signer has the key, algorithm and tag; otherwise it gets the
  signer's own. Either covers what the signer covers by itself, and the first
  also the components asked for that the response has. §5.2 would have it cover
  those alone, but then nobody could rely on `content-type` being covered: a
  verifier cannot ask for a field that a response may lack, and whoever is on
  the path could add an `Accept-Signature` that asks for less.
- **Recorded responses** pass for the answer to a later request with the same
  method and URI until they are too old. `MessageVerifier::ask_nonce` asks for
  a random nonce and refuses a signature without it. It is off by default,
  since servers need not heed `Accept-Signature`.
- **Redirects** to another origin take `Signature` and `Signature-Input` off a
  request, as they do credentials.
- **Proxies:** scheme and authority of the target can be set on both sides,
  for servers that see others than the client.

With `h1`, `client::Builder::sign_requests` and `verify_responses` take a
signer or a verifier for one origin:

- A request is signed last, when it goes to the network, so that the signature
  covers what the client added. Each redirect hop within the origin, each
  attempt after a challenge and each revalidation gets its own; a request that
  leaves the origin gets none. Only what the client sends again by itself
  repeats a signature: on a new connection after a pooled one turned out to be
  closed, after `REFUSED_STREAM`, and after early data. A request that cannot
  be signed is not sent.
- `verify_responses` asks with `Accept-Signature` and fails the request with
  `ErrorKind::Signature` when the response from the network has no good
  signature, before cookies, policies, redirects, challenges or the cache see
  it.
- A shared `MemoryCache` bypasses requests that will be signed, as it does for
  the `Concealed` scheme.
- `CONNECT` requests and WebSocket handshakes take no part in this.

On the server, two wrappers:

- `server::RequireSignature` lets only requests with a good signature reach a
  `server::AuthenticatedService`, which gets the `Verified` result. Others get
  403 (Forbidden) with `Accept-Signature`: a 401 needs a challenge of an
  authentication scheme, and signatures are none. `unique_nonces` accepts each
  signature once. The bounded store keeps a nonce until its signature is too
  old. Without room, the key with the most nonces loses its oldest, and its
  signatures from then or before are refused, so nothing is accepted twice and
  a busy key gets in the way of no other.
- `server::SignResponses` signs all responses, with `Accept-Signature` in
  `Vary`. A response that cannot be signed, above all a streamed one without
  `Content-Digest`, becomes a 500 without content.

Signatures in trailers, and `Signature` fields that a proxy adds over those of
the client, need the sans-I/O module.

### Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01)

By this draft of the IETF webbotauth group, crawlers and other automated
clients sign their requests (RFC 9421) and name the `https` URL that provides
their public keys in `Signature-Agent`. The URL is the identity of the agent.
The feature `web-bot-auth` is off by default.

`security::web_bot_auth` has the protocol without I/O, on which the types of
`whitetext::web_bot_auth` and those of the client are built:

- **`BotSigner`** signs a request with one key. By default it covers
  `@method`, `@authority`, `@path` and `@query`, although the draft asks for
  the authority only: such a signature would be good for any request to the
  host. `content-type`, `content-encoding` and the digest of content in memory
  are covered if they are there. The content of a streamed body is not, and
  the request is signed nevertheless, since the signature says who sends it.
- **`client::Builder::web_bot_auth`** (with `tls`) signs all requests over
  TLS, last and together with those of `sign_requests`, whose label the
  signature never takes. The draft asks for TLS, since others could use a
  signature that they see; requests in cleartext stay unsigned.
- **`Accept-Signature`** of a response is remembered for the origin, up to
  1024 of them. A nonce in it is used once, and later signatures have one of
  the client. A request that was refused with 401, 403 or 429 is sent again
  once, unless its signature was what the server asks for, the signer cannot
  make that, its body is gone or its method is not idempotent. After a 401 to
  a request with credentials, the authenticator goes on instead. As with
  other signatures, that of the answer covers what the signer covers by itself
  too. With `web_bot_auth_when_asked`, origins that do not ask get no
  signature.
- **Redirects** to another origin take `Signature-Agent` off a request, as
  they do `Signature` and `Signature-Input`.
- **`DirectoryCache`** (sans-I/O) keeps the key directories of agents and says
  when to fetch one: if it is not there or stale, or if it lacks a key and is
  a minute old. Freshness is that of HTTP caching (RFC 9111, with
  revalidation), between a minute and a day. A fetched directory replaces the
  one before. A failure leaves the keys as they are, however stale (§6.10 of
  the draft), and puts the next attempt off for up to 5 minutes, or as long as
  `Retry-After` says. Entries are kept by the URL with its query, so that a
  request with a made-up query cannot make the fetch of the right one wait;
  keys that a newer directory of the same agent lacks are dropped from all, as
  §4.4 has it. An agent whose server gives other keys for other queries can
  thus have its right ones fetched again by whoever names those. A directory
  that others pass on is as good as whoever does: its signatures show that the
  keys were meant for the host, not that the host made them.
- **`Directories`** (Tokio, with `h1` and `tls`) fetches them with a client of
  its own, to public addresses only and without following redirects, within 5
  seconds and 64 KiB. Requests that need the same directory wait for one
  fetch, and there are bounds on the fetches in all, for a host at a time and
  for a host in a minute. Beyond them a signature stays unverified. The last
  bound also protects the hosts that made-up URLs name; other agents on such a
  host then wait too, unless their directories are there already. Someone who
  names many slow hosts can take up the fetches of new agents, for which
  three quarters of all are, so that a server that refuses unverified requests
  should limit fetches to known agents with `allow_agents`.
- **`BotVerifier`** verifies the signatures of a request with the keys that
  `Directories` or the caller has, at most 4 of them, whose keys it gets at the
  same time. Each has one of the outcomes that the draft keeps apart: verified,
  invalid, or unverified for lack of the key. A signature by a key that is
  known by other means belongs to the key, not to the URL that the request
  names. `authorities` lists the hosts of the server: the signature covers the
  host, but any server that got a request could pass it on to one that takes
  requests for all.
- **`server::VerifyBots`** (with `h1`) gives the outcomes to an
  `AuthenticatedService`, since most requests have no such signature and what
  to make of them is up to the service. With `require`, requests without a
  verified signature get 403. Those answers, and the 403 and 429 of the service,
  have `Accept-Signature`. A replayed signature passes until it expires, unless
  `unique_nonces` is on, which answers a repeated one with 429. It keeps the
  nonces as `RequireSignature` does, but by the host of the agent and not by
  the key, and without room, the oldest of all gives way unless a host has
  more than a sixteenth of them. Nonces of signatures from the future, which
  clocks allow for, take half of the room at most. So anyone who has many keys
  and hosts must send half of what there is room for while a request of
  someone else is under way to have that refused.
- **`PublishedKeys`** answers requests for the keys of an agent, with
  `Cache-Control`, an `ETag` and the proof by which others can pass the keys on
  (Appendix B). The proof is made anew after half its time. A 304 has it too, so
  that a stored copy does not end up with a proof that is over. Only the
  well-known directory of a host can have one, since it does not say the path.
  `server::PublishBotKeys` is the wrapper that goes around everything that
  could refuse such a request.

### Encrypted content (RFC 8188)

`whitetext::encryption` (feature `ece`) encrypts and decrypts the content of
messages in the `aes128gcm` coding, with keys that the application shares with
the other end. `Encryption` has one key, and `Decryption` finds the key of a
message by the key ID in its content.

- **Bodies.** Content in memory is encrypted at once, so that its length is
  known and the message can be signed; streamed content as it is read, in the
  reader's task, like the content codings. A decrypted body hands out the data
  of whole records only, and ends with `ErrorKind::Encryption` if a record does
  not decrypt or the last one is missing.
- **Plain content is refused** (§4.1), and so are parts of encrypted content,
  which this module does not decrypt. What passes without encryption is what
  has no content by its status or method, a request without content, and an
  error response. `accept_plain` turns the check off.
- **Fields.** Encryption is the last entry of `Content-Encoding`, and
  decryption takes only that one off, so that compressed content under it goes
  on to `decompress`. `Content-Length`, `Content-Digest` and `Repr-Digest` go
  in both directions. Encryption also removes `Unencoded-Digest`, which would
  tell what short content is. An encrypted response has a weak `ETag`, since
  the same content is encrypted differently each time.
- **Client.** `client::Builder::decrypt` asks for the coding and decrypts
  responses, above redirects and the cache, which stores the encrypted
  content, and below `decompress`. Requests with `Range` pass unchanged. The
  caller encrypts requests with `Encryption::encrypt_request`: which key a
  server knows is up to the application.
- **Server.** `server::Decrypt` answers content that is not encrypted with 415
  and `Accept-Encoding: aes128gcm`. `server::Encrypt` encrypts responses with
  the key that a function gives for the request. It hides `Range` from the
  service and turns a partial response into a 500 rather than let it out in
  cleartext. The order is `SignResponses(Encrypt(Compress(service)))`.

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the interface to the QUIC library that `whitetext-h3` will build on;
- whether the high-level client supports other protocol switches
  (`Upgrade`, plain `CONNECT` tunnels) than WebSocket; it refuses them for
  now.
