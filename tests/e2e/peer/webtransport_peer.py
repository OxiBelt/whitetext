"""WebTransport peer of the scenarios of tests/e2e/webtransport.py: its own
implementation of draft-ietf-webtrans-http2-16 on the h2 library.

    webtransport_peer.py server <port>
    webtransport_peer.py client <host> <port>

h2 does the HTTP/2 framing; the settings, capsules, stream states and flow
control of WebTransport are written here from the draft, with nothing in
common with whitetext.

Both speak HTTP/2 over TLS with the run's PKI (/pki). The server accepts
sessions at `/` from its own origin, or without one, and chooses the
application protocol `whitetext-e2e`. It sends what comes on a
unidirectional stream back on one of its own, and datagrams back as they
are. The first byte of a bidirectional stream says what it does with it:

    e  sends the rest back as it comes
    r  resets its side with the code 42
    s  asks to stop with the code 43, and ends its side
    d  asks to end the session soon, and ends its side
    c  closes the session with the code 9 and the message `bye`
    l  sends the code and message with which a client last closed a session

The client has the server do each of them, prints `PASS <check>` or `FAIL
<check>: <why>` per check and exits with status 1 if any failed. Its flow
control windows, like those of the server, are small next to what it sends,
all different, and any byte or stream over them is an error.
"""

from __future__ import annotations

import socket
import ssl
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from typing import Callable

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.settings

CA = "/pki/ca.crt"
CERTIFICATE = "/pki/server.crt"
KEY = "/pki/server.key"
PROTOCOL = "whitetext-e2e"
TIMEOUT = 30

# Section 11.2, and RFC 8441.
ENABLE_CONNECT_PROTOCOL = 0x8
WT_ENABLED = 0x2B67
MAX_DATA = 0x2B61
MAX_STREAM_DATA_UNI = 0x2B62
MAX_STREAM_DATA_BIDI_LOCAL = 0x2B63
MAX_STREAMS_UNI = 0x2B64
MAX_STREAMS_BIDI = 0x2B65
MAX_STREAM_DATA_BIDI_REMOTE = 0x2B66
# Section 11.4, RFC 9297 and draft-ietf-webtrans-http3.
C_DATAGRAM = 0x00
C_CLOSE_SESSION = 0x2843
C_DRAIN_SESSION = 0x78AE
C_PADDING = 0x190B4D38
C_RESET_STREAM = 0x190B4D39
C_STOP_SENDING = 0x190B4D3A
C_STREAM_FIN = 0x190B4D3B
C_STREAM = 0x190B4D3C
C_MAX_DATA = 0x190B4D3D
C_MAX_STREAM_DATA = 0x190B4D3E
C_MAX_STREAMS_BIDI = 0x190B4D3F
C_MAX_STREAMS_UNI = 0x190B4D40
C_DATA_BLOCKED = 0x190B4D41
C_STREAM_DATA_BLOCKED = 0x190B4D42
C_STREAMS_BLOCKED = (0x190B4D43, 0x190B4D44)
# A type that nobody has, to be skipped (RFC 9297, 5.4).
C_UNKNOWN = 0x29 * 1000 + 0x17

# What the peer may send at first: by settings, and for streams more by the
# header field of a request.
WINDOWS = {
    MAX_DATA: 60_000,
    MAX_STREAM_DATA_UNI: 9_000,
    MAX_STREAM_DATA_BIDI_LOCAL: 11_000,
    MAX_STREAM_DATA_BIDI_REMOTE: 13_000,
    MAX_STREAMS_UNI: 2,
    MAX_STREAMS_BIDI: 3,
}
INIT = {"u": 15_000, "bl": 17_000, "br": 19_000}
CHUNK = 5_000


class Failure(Exception):
    """The peer broke a rule, or a check failed."""


def ensure(condition: object, why: str) -> None:
    if not condition:
        raise Failure(why)


def varint(value: int) -> bytes:
    for size, prefix in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if value < 1 << (8 * size - 2):
            return (value | prefix << (8 * size - 2)).to_bytes(size, "big")
    raise ValueError(value)


def read_varint(data: bytes, at: int = 0) -> tuple[int, int] | None:
    """The integer at `at` and where it ends, if it is all there."""
    if at >= len(data):
        return None
    size = 1 << (data[at] >> 6)
    if at + size > len(data):
        return None
    value = int.from_bytes(data[at:at + size], "big")
    return value & ((1 << (8 * size - 2)) - 1), at + size


def capsule(kind: int, *parts: int | bytes) -> bytes:
    value = b"".join(varint(p) if isinstance(p, int) else p for p in parts)
    return varint(kind) + varint(len(value)) + value


@dataclass
class Stream:
    id: int
    sends: bool
    receives: bool
    # What the peer may send, and by how much that grows.
    window: int
    limit: int
    # What this side may send.
    max_send: int
    # Received and not read.
    data: bytearray = field(default_factory=bytearray)
    received: int = 0
    ended: bool = False
    reset: int | None = None
    # To send.
    out: bytearray = field(default_factory=bytearray)
    end: bool = False
    end_sent: bool = False
    sent: int = 0
    stopped: int | None = None
    blocked_at: int = -1
    # Of the server: what the first byte said, and where data goes.
    command: str = ""
    answer: Stream | None = None


class Session:
    """One WebTransport session: the capsules that come in and go out."""

    def __init__(self, client: bool, given: dict[int, int], got: dict[int, int]) -> None:
        self.client = client
        self.given = given
        self.got = got
        self.out = bytearray()
        self.pending = bytearray()
        self.streams: dict[int, Stream] = {}
        # Streams of the peer that the application has not seen.
        self.accepted: list[Stream] = []
        self.datagrams: list[bytes] = []
        self.draining = False
        # The code and message with which the peer closed.
        self.closed: tuple[int, str] | None = None
        self.close_sent = False
        self.reported = False
        self.received = 0
        self.max_receive = given[MAX_DATA]
        self.sent = 0
        self.max_send = got.get(MAX_DATA, 0)
        self.blocked_at = -1
        # By whether they are unidirectional.
        self.opened = [0, 0]
        self.max_open = [got.get(MAX_STREAMS_BIDI, 0), got.get(MAX_STREAMS_UNI, 0)]
        self.peer_opened = [0, 0]
        self.max_peer = [given[MAX_STREAMS_BIDI], given[MAX_STREAMS_UNI]]

    # The application's side.

    def open(self, uni: bool) -> Stream | None:
        if self.opened[uni] >= self.max_open[uni]:
            return None
        stream_id = self.opened[uni] << 2 | uni << 1 | (not self.client)
        self.opened[uni] += 1
        return self.stream(stream_id, own=True)

    def stream(self, stream_id: int, own: bool) -> Stream:
        uni = bool(stream_id & 2)
        if uni:
            window = self.given[MAX_STREAM_DATA_UNI]
            max_send = self.got.get(MAX_STREAM_DATA_UNI, 0)
        elif own:
            window = self.given[MAX_STREAM_DATA_BIDI_LOCAL]
            max_send = self.got.get(MAX_STREAM_DATA_BIDI_REMOTE, 0)
        else:
            window = self.given[MAX_STREAM_DATA_BIDI_REMOTE]
            max_send = self.got.get(MAX_STREAM_DATA_BIDI_LOCAL, 0)
        stream = Stream(stream_id, own or not uni, not own or not uni, window, window, max_send)
        self.streams[stream_id] = stream
        return stream

    def read(self, stream: Stream) -> bytes:
        """What arrived on a stream, for which the peer may send more."""
        data = bytes(stream.data)
        stream.data.clear()
        if not stream.ended and stream.limit - stream.received < stream.window // 2:
            stream.limit = stream.received + stream.window
            self.out += capsule(C_MAX_STREAM_DATA, stream.id, stream.limit)
        window = self.given[MAX_DATA]
        if self.max_receive - self.received < window // 2:
            self.max_receive = self.received + window
            self.out += capsule(C_MAX_DATA, self.max_receive)
        return data

    def reset(self, stream: Stream, code: int) -> None:
        stream.out.clear()
        stream.end = stream.end_sent = True
        self.out += capsule(C_RESET_STREAM, stream.id, code, stream.sent)

    def close(self, code: int, reason: str) -> None:
        self.out += capsule(C_CLOSE_SESSION, code.to_bytes(4, "big"), reason.encode())
        self.close_sent = True

    def flush(self) -> None:
        """Turns the data of the streams into capsules, as far as the peer
        lets them."""
        if self.close_sent or self.closed:
            return
        for stream in list(self.streams.values()):
            while stream.sends and not stream.end_sent and (stream.out or stream.end):
                room = min(stream.max_send - stream.sent, self.max_send - self.sent, CHUNK)
                if stream.out and room <= 0:
                    if self.max_send == self.sent and self.blocked_at != self.max_send:
                        self.blocked_at = self.max_send
                        self.out += capsule(C_DATA_BLOCKED, self.max_send)
                    if stream.max_send == stream.sent and stream.blocked_at != stream.max_send:
                        stream.blocked_at = stream.max_send
                        self.out += capsule(C_STREAM_DATA_BLOCKED, stream.id, stream.max_send)
                    break
                data = bytes(stream.out[:max(room, 0)])
                del stream.out[:len(data)]
                stream.sent += len(data)
                self.sent += len(data)
                stream.end_sent = stream.end and not stream.out
                kind = C_STREAM_FIN if stream.end_sent else C_STREAM
                self.out += capsule(kind, stream.id, data)

    # The peer's side.

    def receive(self, data: bytes) -> None:
        self.pending += data
        while True:
            head = read_varint(self.pending)
            length = head and read_varint(self.pending, head[1])
            if not head or not length or len(self.pending) < length[0] + length[1]:
                return
            value = bytes(self.pending[length[1]:length[1] + length[0]])
            del self.pending[:length[1] + length[0]]
            ensure(self.closed is None, "a capsule after WT_CLOSE_SESSION")
            self.capsule(head[0], value)

    def capsule(self, kind: int, value: bytes) -> None:
        if kind == C_DATAGRAM:
            self.datagrams.append(value)
            return
        if kind == C_CLOSE_SESSION:
            ensure(4 <= len(value) <= 4 + 1024, "bad length of WT_CLOSE_SESSION")
            self.closed = int.from_bytes(value[:4], "big"), value[4:].decode()
            return
        if kind == C_DRAIN_SESSION:
            ensure(not value, "WT_DRAIN_SESSION with a value")
            self.draining = True
            return
        if kind == C_PADDING or not C_PADDING < kind <= C_STREAMS_BLOCKED[1]:
            return
        integers, at = [], 0
        count = 1 if kind in (C_STREAM, C_STREAM_FIN) else 8
        while at < len(value) and len(integers) < count:
            integer = read_varint(value, at)
            ensure(integer, f"capsule {kind:#x} with half an integer")
            assert integer
            integers.append(integer[0])
            at = integer[1]
        expected = {C_RESET_STREAM: 3, C_STOP_SENDING: 2, C_MAX_STREAM_DATA: 2,
                    C_STREAM_DATA_BLOCKED: 2}.get(kind, 1)
        ensure(len(integers) == expected, f"capsule {kind:#x} with {len(integers)} integers")
        if kind == C_MAX_DATA:
            ensure(integers[0] >= self.max_send, "WT_MAX_DATA went down")
            self.max_send = integers[0]
        elif kind in (C_MAX_STREAMS_BIDI, C_MAX_STREAMS_UNI):
            uni = kind == C_MAX_STREAMS_UNI
            ensure(integers[0] >= self.max_open[uni], "WT_MAX_STREAMS went down")
            self.max_open[uni] = integers[0]
        elif kind == C_DATA_BLOCKED or kind in C_STREAMS_BLOCKED:
            pass
        else:
            self.stream_capsule(kind, self.known(integers[0]), integers[1:], value[at:])

    def known(self, stream_id: int) -> Stream:
        """The stream of a capsule, which it may start."""
        if stream_id in self.streams:
            return self.streams[stream_id]
        ensure(stream_id & 1 == self.client, f"stream {stream_id} was never opened")
        uni = stream_id >> 1 & 1
        ensure(stream_id >> 2 == self.peer_opened[uni], f"stream {stream_id} out of order")
        ensure(self.peer_opened[uni] < self.max_peer[uni], "more streams than allowed")
        self.peer_opened[uni] += 1
        # One more for each that starts.
        self.max_peer[uni] += 1
        kind = C_MAX_STREAMS_UNI if uni else C_MAX_STREAMS_BIDI
        self.out += capsule(kind, self.max_peer[uni])
        stream = self.stream(stream_id, own=False)
        self.accepted.append(stream)
        return stream

    def stream_capsule(self, kind: int, stream: Stream, rest: list[int], data: bytes) -> None:
        if kind in (C_MAX_STREAM_DATA, C_STOP_SENDING):
            ensure(stream.sends, f"capsule {kind:#x} for a stream that only the peer sends on")
            if kind == C_MAX_STREAM_DATA:
                stream.max_send = max(stream.max_send, rest[0])
                return
            stream.stopped = rest[0]
            if not stream.end_sent:
                self.reset(stream, rest[0])
            return
        ensure(stream.receives, f"capsule {kind:#x} for a stream that the peer cannot send on")
        ensure(not stream.ended or kind == C_STREAM_DATA_BLOCKED, "a capsule after the end")
        if kind == C_RESET_STREAM:
            ensure(rest[1] == stream.received, "reliable size is not what came")
            stream.ended = True
            stream.reset = rest[0]
        elif kind in (C_STREAM, C_STREAM_FIN):
            stream.received += len(data)
            self.received += len(data)
            ensure(stream.received <= stream.limit, "more data than the stream's limit")
            ensure(self.received <= self.max_receive, "more data than the session's limit")
            stream.data += data
            stream.ended = kind == C_STREAM_FIN


class Connection:
    """An HTTP/2 connection with sessions."""

    def __init__(self, sock: ssl.SSLSocket, client: bool) -> None:
        self.sock = sock
        self.client = client
        config = h2.config.H2Configuration(client_side=client, header_encoding="utf-8")
        self.h2 = h2.connection.H2Connection(config)
        values = dict(WINDOWS)
        if not client:
            values |= {ENABLE_CONNECT_PROTOCOL: 1, WT_ENABLED: 1}
        self.h2.local_settings = h2.settings.Settings(client=client, initial_values=values)
        self.h2.initiate_connection()
        self.sessions: dict[int, Session] = {}
        self.responses: dict[int, dict[str, str]] = {}
        self.ended: set[int] = set()
        self.settings = False
        self.send()

    def peer_limits(self) -> dict[int, int]:
        return {code: self.h2.remote_settings.get(code, 0) for code in WINDOWS}

    def send(self) -> None:
        for stream_id, session in list(self.sessions.items()):
            if stream_id in self.ended:
                continue
            session.flush()
            while session.out:
                room = min(self.h2.local_flow_control_window(stream_id),
                           self.h2.max_outbound_frame_size, len(session.out))
                if room <= 0:
                    break
                self.h2.send_data(stream_id, bytes(session.out[:room]))
                del session.out[:room]
            if (session.close_sent or session.closed) and not session.out:
                self.h2.end_stream(stream_id)
                self.ended.add(stream_id)
        data = self.h2.data_to_send()
        if data:
            self.sock.sendall(data)

    def step(self) -> bool:
        """Sends what there is, and waits for the peer once."""
        self.send()
        data = self.sock.recv(65536)
        if not data:
            return False
        for event in self.h2.receive_data(data):
            self.event(event)
        self.send()
        return True

    def until(self, condition: Callable[[], object], what: str) -> None:
        deadline = time.monotonic() + TIMEOUT
        while not condition():
            ensure(time.monotonic() < deadline, f"no {what} in time")
            ensure(self.step(), f"connection closed before {what}")

    def event(self, event: h2.events.Event) -> None:
        match event:
            case h2.events.RemoteSettingsChanged():
                self.settings = True
            case h2.events.RequestReceived():
                self.request(event.stream_id, dict(event.headers))
            case h2.events.ResponseReceived():
                self.responses[event.stream_id] = dict(event.headers)
            case h2.events.DataReceived():
                self.h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                if event.stream_id in self.sessions:
                    self.sessions[event.stream_id].receive(event.data)
            case h2.events.StreamReset():
                session = self.sessions.pop(event.stream_id, None)
                self.ended.add(event.stream_id)
                ensure(not session or session.closed or session.close_sent,
                       f"session reset with error {event.error_code}")

    def request(self, stream_id: int, headers: dict[str, str]) -> None:
        def refuse(status: str) -> None:
            self.h2.send_headers(stream_id, [(":status", status)], end_stream=True)

        if headers.get(":protocol") != "webtransport":
            return refuse("204")
        origin = f"https://{headers[':authority']}"
        if headers.get("origin", origin) != origin:
            return refuse("403")
        if headers[":path"] != "/":
            return refuse("404")
        limits = with_init(self.peer_limits(), headers)
        fields = [(":status", "200")]
        if f'"{PROTOCOL}"' in headers.get("wt-available-protocols", ""):
            fields.append(("wt-protocol", f'"{PROTOCOL}"'))
        self.h2.send_headers(stream_id, fields)
        self.sessions[stream_id] = Session(False, dict(WINDOWS), limits)


def with_init(limits: dict[int, int], headers: dict[str, str]) -> dict[int, int]:
    """The greater of the settings and the header field (4.3)."""
    names = {"u": MAX_STREAM_DATA_UNI, "bl": MAX_STREAM_DATA_BIDI_LOCAL,
             "br": MAX_STREAM_DATA_BIDI_REMOTE}
    for member in filter(None, headers.get("webtransport-init", "").split(",")):
        key, _, value = member.strip().partition("=")
        if key in names:
            limits[names[key]] = max(limits[names[key]], int(value))
    return limits


# The server.

LAST_CLOSE = {"text": ""}


def serve_session(session: Session) -> None:
    """What the server does with what arrived in a session."""
    if session.closed:
        if not session.reported:
            session.reported = True
            LAST_CLOSE["text"] = f"{session.closed[0]} {session.closed[1]}"
        return
    while session.datagrams:
        session.out += capsule(C_DATAGRAM, session.datagrams.pop(0))
    for stream in session.accepted[:]:
        if stream.id & 2:
            stream.answer = stream.answer or session.open(True)
            if stream.answer is None:
                # No room for one yet.
                continue
        elif not stream.command:
            if not stream.data:
                continue
            stream.command = chr(stream.data.pop(0))
            if stream.command == "e":
                stream.answer = stream
            else:
                run_command(session, stream)
        data = session.read(stream)
        if stream.answer:
            stream.answer.out += data
            stream.answer.end = stream.ended
        if stream.ended:
            session.accepted.remove(stream)


def run_command(session: Session, stream: Stream) -> None:
    match stream.command:
        case "r":
            session.reset(stream, 42)
        case "s":
            session.out += capsule(C_STOP_SENDING, stream.id, 43)
        case "d":
            session.out += capsule(C_DRAIN_SESSION)
        case "c":
            session.close(9, "bye")
        case "l":
            stream.out += LAST_CLOSE["text"].encode()
        case _:
            raise Failure(f"unknown command {stream.command!r}")
    stream.end = True


def serve_connection(sock: socket.socket, context: ssl.SSLContext) -> None:
    try:
        with context.wrap_socket(sock, server_side=True) as tls:
            connection = Connection(tls, client=False)
            while connection.step():
                for session in list(connection.sessions.values()):
                    serve_session(session)
    except (OSError, TimeoutError) as error:
        print(f"connection: {error}", file=sys.stderr)
    except (Failure, h2.exceptions.H2Error):
        traceback.print_exc()
        sock.close()


def server(port: int) -> int:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(CERTIFICATE, KEY)
    context.set_alpn_protocols(["h2"])
    with socket.create_server(("0.0.0.0", port)) as listener:
        print(f"listening on port {port}", file=sys.stderr, flush=True)
        while True:
            sock, _ = listener.accept()
            sock.settimeout(2 * TIMEOUT)
            threading.Thread(
                target=serve_connection, args=(sock, context), daemon=True,
            ).start()


# The client.

class Client:
    def __init__(self, host: str, port: int) -> None:
        self.authority = f"{host}:{port}"
        context = ssl.create_default_context(cafile=CA)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2"])
        sock = socket.create_connection((host, port), timeout=TIMEOUT)
        self.connection = Connection(context.wrap_socket(sock, server_hostname=host), client=True)
        self.connection.until(lambda: self.connection.settings, "settings")
        settings = self.connection.h2.remote_settings
        for code in (ENABLE_CONNECT_PROTOCOL, WT_ENABLED):
            ensure(settings.get(code, 0) == 1, f"setting {code:#x} is not 1")

    def request(self, **fields: str) -> tuple[int, dict[str, str], dict[int, int]]:
        """Asks for a session; the HTTP/2 stream, the response and the
        limits of the server."""
        connection = self.connection
        headers = {
            ":method": "CONNECT", ":protocol": "webtransport", ":scheme": "https",
            ":authority": self.authority, ":path": "/",
            "origin": f"https://{self.authority}",
            "wt-available-protocols": f'"other", "{PROTOCOL}"',
            "webtransport-init": ", ".join(f"{k}={v}" for k, v in INIT.items()),
        }
        headers |= {name.replace("_", "-"): value for name, value in fields.items()}
        if path := fields.get("path"):
            del headers["path"]
            headers[":path"] = path
        limits = connection.peer_limits()
        stream_id = connection.h2.get_next_available_stream_id()
        connection.h2.send_headers(stream_id, list(headers.items()))
        connection.until(lambda: stream_id in connection.responses, "response")
        return stream_id, connection.responses[stream_id], limits

    def session(self) -> Session:
        # Capsules may come with the response, so the session is there
        # before it.
        connection = self.connection
        given = dict(WINDOWS) | {
            MAX_STREAM_DATA_UNI: INIT["u"], MAX_STREAM_DATA_BIDI_LOCAL: INIT["bl"],
            MAX_STREAM_DATA_BIDI_REMOTE: INIT["br"],
        }
        session = Session(True, given, connection.peer_limits())
        connection.sessions[connection.h2.get_next_available_stream_id()] = session
        _, response, _ = self.request()
        ensure(response[":status"] == "200", f"status {response[':status']}")
        ensure(response.get("wt-protocol") == f'"{PROTOCOL}"',
               f"protocol {response.get('wt-protocol')}")
        return session

    def open(self, session: Session, uni: bool, data: bytes) -> Stream:
        opened: list[Stream] = []

        def ready() -> bool:
            stream = session.open(uni)
            if stream:
                opened.append(stream)
            return bool(stream)

        self.connection.until(ready, "room for a stream")
        opened[0].out += data
        opened[0].end = True
        return opened[0]

    def read(self, session: Session, stream: Stream) -> bytes:
        data = bytearray()

        def ended() -> bool:
            data.extend(session.read(stream))
            return stream.ended

        self.connection.until(ended, "end of a stream")
        ensure(stream.reset is None, f"stream reset with {stream.reset}")
        return bytes(data)

    # The checks.

    def echo(self, session: Session) -> None:
        # What is to be skipped comes first.
        session.out += capsule(C_PADDING, b"\0" * 100) + capsule(C_UNKNOWN, b"unknown")
        stream = self.open(session, False, b"e" + b"hello")
        data = self.read(session, stream)
        ensure(data == b"hello", f"read {data!r}")

    def bulk(self, session: Session) -> None:
        texts = [bytes((i * n) % 251 for i in range(1 << 19)) for n in (1, 3, 7)]
        streams = [self.open(session, False, b"e" + text) for text in texts]
        read = [bytearray() for _ in texts]

        def done() -> bool:
            for stream, data in zip(streams, read):
                data.extend(session.read(stream))
            return all(stream.ended for stream in streams)

        self.connection.until(done, "end of three streams")
        ensure([bytes(data) for data in read] == texts, "the data changed")

    def unidirectional(self, session: Session) -> None:
        for number in range(5):
            text = f"stream {number} ".encode() * 2000
            self.open(session, True, text)
            self.connection.until(lambda: session.accepted, "unidirectional stream")
            stream = session.accepted.pop()
            ensure(stream.id & 3 == 3, f"stream {stream.id}")
            ensure(self.read(session, stream) == text, "the data changed")

    def datagrams(self, session: Session) -> None:
        for payload in (b"", b"datagram", b"x" * 1200):
            session.out += capsule(C_DATAGRAM, payload)
            self.connection.until(lambda: session.datagrams, "datagram")
            ensure(session.datagrams.pop() == payload, "another datagram")

    def reset(self, session: Session) -> None:
        stream = self.open(session, False, b"r")
        self.connection.until(lambda: stream.ended, "reset")
        ensure(stream.reset == 42, f"reset with {stream.reset}")

    def stop(self, session: Session) -> None:
        stream = self.open(session, False, b"s")
        stream.end = False
        self.connection.until(lambda: stream.stopped is not None, "stop")
        ensure(stream.stopped == 43, f"stopped with {stream.stopped}")

    def drain(self, session: Session) -> None:
        ensure(not session.draining, "drained before")
        self.read(session, self.open(session, False, b"d"))
        self.connection.until(lambda: session.draining, "WT_DRAIN_SESSION")

    def close(self, session: Session) -> None:
        session.close(7, "done")
        self.connection.send()
        other = self.session()
        deadline = time.monotonic() + TIMEOUT
        while (last := self.read(other, self.open(other, False, b"l"))) != b"7 done":
            ensure(time.monotonic() < deadline, f"the server saw {last!r}")
            time.sleep(0.1)
        self.open(other, False, b"c")
        self.connection.until(lambda: other.closed, "WT_CLOSE_SESSION")
        ensure(other.closed == (9, "bye"), f"closed with {other.closed}")

    def refused(self, _: Session) -> None:
        for fields, expected in (({"path": "/missing"}, "404"),
                                 ({"origin": "https://other.example"}, "403")):
            _, response, _ = self.request(**fields)
            ensure(response[":status"] == expected, f"{response[':status']} for {fields}")


CHECKS = ("echo", "bulk", "unidirectional", "datagrams", "reset", "stop", "drain", "close",
          "refused")


def client(host: str, port: int) -> int:
    peer = Client(host, port)
    session = peer.session()
    print("PASS session")
    for name in CHECKS:
        try:
            getattr(peer, name)(session)
        except (Failure, OSError, h2.exceptions.H2Error) as error:
            print(f"FAIL {name}: {error!r}")
            return 1
        print(f"PASS {name}")
    return 0


def main(argv: list[str]) -> int:
    match argv:
        case ["client", host, port]:
            try:
                return client(host, int(port))
            except (Failure, OSError, h2.exceptions.H2Error) as error:
                print(f"FAIL session: {error!r}")
                return 1
        case ["server", port]:
            return server(int(port))
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
