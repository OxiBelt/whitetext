#!/usr/bin/env python3
"""Peer of the bound UDP proxying scenarios (tests/e2e/binds.py,
draft-ietf-masque-connect-udp-listen-16), written without whitetext and with
only the standard library, over HTTP/1.1:

- `host` runs three things at once, each on a port of its own: a UDP peer
  on `PEER_PORT`, which answers a datagram `X` first with `stranger:X` from
  another port, `STRANGER_PORT`, and then with `seen:<address>:X`, where the
  address is the one that `X` came from; and a UDP proxy with bound tunnels
  on `HTTP_PORT` in cleartext and on `HTTPS_PORT` over TLS;
- `client <proxy> <peer>` opens bound tunnels through the proxy of the URL
  `<proxy>` to that UDP peer, checks what the proxy does, and prints the
  name of each check that passed.

The proxy refuses contexts for loopback and IPv6 peers. While the
uncompressed context is open it opens one for each peer that sends
something.
"""

from __future__ import annotations

import ipaddress
import re
import select
import socket
import socketserver
import ssl
import struct
import sys
import threading
from urllib.parse import unquote, urlsplit

PEER_PORT = 7000
STRANGER_PORT = 7001
HTTP_PORT = 8080
HTTPS_PORT = 8443
PATH = "/.well-known/masque/udp/{}/{}/"
TIMEOUT = 10

DATAGRAM, ASSIGN, ACK, CLOSE = 0x00, 0x11, 0x12, 0x13

Address = tuple[str, int]


# Capsules (RFC 9297) and those of the draft.

def varint(value: int) -> bytes:
    for length, prefix in ((1, 0x00), (2, 0x40), (4, 0x80), (8, 0xC0)):
        if value < 1 << (8 * length - 2):
            encoded = bytearray(value.to_bytes(length, "big"))
            encoded[0] |= prefix
            return bytes(encoded)
    raise ValueError("too large")


def take_varint(data: bytes) -> tuple[int, bytes]:
    """The integer that `data` begins with, and the rest; IndexError when
    `data` ends before."""
    length = 1 << (data[0] >> 6)
    if len(data) < length:
        raise IndexError("truncated")
    value = int.from_bytes(data[:length], "big") & ((1 << (8 * length - 2)) - 1)
    return value, data[length:]


def capsule(kind: int, value: bytes) -> bytes:
    return varint(kind) + varint(len(value)) + value


def write_address(address: Address) -> bytes:
    ip = ipaddress.ip_address(address[0])
    return bytes([ip.version]) + ip.packed + struct.pack("!H", address[1])


def read_address(data: bytes) -> tuple[Address, bytes]:
    """The IP version, address and port that `data` begins with, and the
    rest."""
    length = {4: 4, 6: 16}[data[0]]
    ip, rest = data[1:1 + length], data[1 + length:]
    if len(ip) != length or len(rest) < 2:
        raise ValueError("truncated address")
    return (str(ipaddress.ip_address(ip)), struct.unpack("!H", rest[:2])[0]), rest[2:]


def assign(context: int, peer: Address | None) -> bytes:
    """COMPRESSION_ASSIGN; without a peer, the uncompressed context."""
    value = varint(context) + (bytes([0]) if peer is None else write_address(peer))
    return capsule(ASSIGN, value)


def read_assign(value: bytes) -> tuple[int, Address | None]:
    context, rest = take_varint(value)
    if rest == b"\x00":
        return context, None
    peer, rest = read_address(rest)
    if rest:
        raise ValueError("trailing bytes")
    return context, peer


class Stream:
    """The connection after the head of an HTTP message."""

    def __init__(self, conn: socket.socket) -> None:
        self.conn = conn
        self.data = b""

    def more(self) -> bool:
        data = self.conn.recv(65536)
        self.data += data
        return bool(data)

    def head(self) -> tuple[str, dict[str, str]]:
        """The first line and the fields of an HTTP/1.1 message."""
        while b"\r\n\r\n" not in self.data:
            if not self.more():
                raise EOFError("no message")
        head, _, self.data = self.data.partition(b"\r\n\r\n")
        first, *lines = head.decode("latin-1").split("\r\n")
        fields = {}
        for line in lines:
            name, _, value = line.partition(":")
            fields[name.lower()] = value.strip()
        return first, fields

    def capsules(self) -> list[tuple[int, bytes]]:
        """The capsules that have arrived."""
        result = []
        while True:
            try:
                kind, rest = take_varint(self.data)
                length, rest = take_varint(rest)
            except IndexError:
                return result
            if len(rest) < length:
                return result
            result.append((kind, rest[:length]))
            self.data = rest[length:]


# The UDP peer.

def udp_peer(peer: socket.socket, stranger: socket.socket) -> None:
    while True:
        data, source = peer.recvfrom(65536)
        stranger.sendto(b"stranger:" + data, source)
        peer.sendto(f"seen:{source[0]}:{source[1]}:".encode() + data, source)


# The proxy.

def own_address() -> str:
    """The address of this host in its network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        return probe.getsockname()[0]


class Tunnel:
    """The proxy's end of a bound tunnel."""

    def __init__(self, stream: Stream, udp: socket.socket, target: Address | None) -> None:
        self.stream = stream
        self.udp = udp
        self.target = target
        # The open contexts; the peer is None for the uncompressed one.
        self.contexts: dict[int, Address | None] = {}
        # Those that the client has not acknowledged yet.
        self.offered: dict[int, Address] = {}
        self.next = 1

    def send(self, data: bytes) -> None:
        self.stream.conn.sendall(data)

    def from_client(self, kind: int, value: bytes) -> None:
        if kind == DATAGRAM:
            context, payload = take_varint(value)
            if context == 0:
                if self.target is not None:
                    self.udp.sendto(payload, self.target)
                return
            if context not in self.contexts:
                return
            peer = self.contexts[context]
            if peer is None:
                peer, payload = read_address(payload)
            self.udp.sendto(payload, peer)
        elif kind == ASSIGN:
            context, peer = read_assign(value)
            if context == 0 or context % 2 or context in self.contexts:
                raise ValueError(f"Context ID {context}")
            if peer is not None and (":" in peer[0] or peer[0].startswith("127.")):
                self.send(capsule(CLOSE, varint(context)))
                return
            self.contexts[context] = peer
            self.send(capsule(ACK, varint(context)))
        elif kind == ACK:
            context, rest = take_varint(value)
            if rest or context not in self.offered:
                raise ValueError("ACK of no context")
            self.contexts[context] = self.offered.pop(context)
        elif kind == CLOSE:
            context, rest = take_varint(value)
            if rest:
                raise ValueError("trailing bytes")
            self.contexts.pop(context, None)
            self.offered.pop(context, None)

    def from_peer(self, payload: bytes, peer: Address) -> None:
        for context, own in self.contexts.items():
            if own == peer:
                self.send(capsule(DATAGRAM, varint(context) + payload))
                return
        for context, own in self.contexts.items():
            if own is None:
                value = varint(context) + write_address(peer) + payload
                self.send(capsule(DATAGRAM, value))
                if peer not in self.offered.values():
                    self.offered[self.next] = peer
                    self.send(assign(self.next, peer))
                    self.next += 2
                return
        if peer == self.target:
            self.send(capsule(DATAGRAM, varint(0) + payload))

    def run(self) -> None:
        conn = self.stream.conn
        while True:
            for kind, value in self.stream.capsules():
                self.from_client(kind, value)
            # TLS may hold data that the socket does not show.
            if isinstance(conn, ssl.SSLSocket) and conn.pending():
                self.stream.more()
                continue
            readable, _, _ = select.select([conn, self.udp], [], [])
            if self.udp in readable:
                self.from_peer(*self.udp.recvfrom(65536))
            if conn in readable and not self.stream.more():
                return


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        if self.server.tls is not None:  # type: ignore[attr-defined]
            conn = self.server.tls.wrap_socket(conn, server_side=True)  # type: ignore[attr-defined]
        stream = Stream(conn)
        line, fields = stream.head()
        method, path, _ = line.split(" ")
        match = re.fullmatch(re.escape(PATH).replace(r"\{\}", "([^/]*)"), path)
        if (method != "GET" or match is None or fields.get("upgrade") != "connect-udp"
                or fields.get("connect-udp-bind") != "?1"):
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")
            return
        host, port = (unquote(value) for value in match.groups())
        # A client must send `*` percent-encoded (§2).
        any_target = match.groups() == ("%2A", "%2A")
        target = None if any_target else (socket.gethostbyname(host), int(port))
        address = own_address()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((address, 0))
            conn.sendall((
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                "Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\nConnect-UDP-Bind: ?1\r\n"
                f'Proxy-Public-Address: "{address}:{udp.getsockname()[1]}"\r\n\r\n'
            ).encode())
            Tunnel(stream, udp, target).run()
        conn.close()


class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int, tls: ssl.SSLContext | None) -> None:
        super().__init__(("0.0.0.0", port), ProxyHandler)
        self.tls = tls


def run_host() -> None:
    peer, stranger = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    peer.bind((own_address(), PEER_PORT))
    stranger.bind((own_address(), STRANGER_PORT))
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain("/pki/server.crt", "/pki/server.key")
    tls.set_alpn_protocols(["http/1.1"])
    servers = [Proxy(HTTPS_PORT, tls), Proxy(HTTP_PORT, None)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    udp_peer(peer, stranger)


# The client.

class Client:
    def __init__(self, url: str) -> None:
        self.url = urlsplit(url)

    def request(self, host: str, port: str) -> tuple[Stream, int, dict[str, str]]:
        """Asks for a bound tunnel."""
        name = self.url.hostname
        conn = socket.create_connection((name, self.url.port), TIMEOUT)
        if self.url.scheme == "https":
            tls = ssl.create_default_context(cafile="/pki/ca.crt")
            tls.set_alpn_protocols(["http/1.1"])
            conn = tls.wrap_socket(conn, server_hostname=name)
        conn.sendall((
            f"GET {PATH.format(host, port)} HTTP/1.1\r\nHost: {self.url.netloc}\r\n"
            "Connection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n"
            "Connect-UDP-Bind: ?1\r\n\r\n"
        ).encode())
        stream = Stream(conn)
        line, fields = stream.head()
        return stream, int(line.split(" ")[1]), fields

    def open(self, host: str, port: str) -> tuple[Stream, str]:
        """A bound tunnel and the public address of its proxy."""
        stream, status, fields = self.request(host, port)
        bound = (status, fields.get("upgrade"), fields.get("capsule-protocol"),
                 fields.get("connect-udp-bind"))
        expect(bound, (101, "connect-udp", "?1", "?1"))
        public = re.fullmatch(r'"([0-9.]+:[0-9]+)"', fields.get("proxy-public-address", ""))
        if public is None:
            raise ValueError(f"fields {fields}")
        return stream, public[1]


def expect(found: object, expected: object) -> None:
    if found != expected:
        raise ValueError(f"found {found!r}, expected {expected!r}")


def receive(stream: Stream) -> tuple[int, bytes]:
    """The next capsule."""
    if not hasattr(stream, "queue"):
        stream.queue = []  # type: ignore[attr-defined]
    queue = stream.queue  # type: ignore[attr-defined]
    while not queue:
        queue += stream.capsules()
        if not queue and not stream.more():
            raise EOFError("the tunnel closed")
    return queue.pop(0)


def datagram(context: int, payload: bytes) -> bytes:
    return capsule(DATAGRAM, varint(context) + payload)


def run_client(url: str, peer_name: str) -> None:
    client = Client(url)
    host, _, port = peer_name.rpartition(":")
    peer = (socket.gethostbyname(host), int(port))
    stranger = (peer[0], STRANGER_PORT)

    stream, public = client.open("%2A", "%2A")
    send = stream.conn.sendall
    seen = f"seen:{public}:".encode()
    print("bound")

    # The capsule and the datagram behind it arrive together.
    send(assign(2, peer) + datagram(2, b"one"))
    expect(receive(stream), (ACK, varint(2)))
    # Not what the stranger sent before (§8.1).
    expect(receive(stream), (DATAGRAM, varint(2) + seen + b"one"))
    print("compressed")

    send(assign(4, None))
    expect(receive(stream), (ACK, varint(4)))
    send(datagram(4, write_address(peer) + b"two"))
    expect(
        sorted([receive(stream), receive(stream)]),
        sorted([
            (DATAGRAM, varint(4) + write_address(stranger) + b"stranger:two"),
            (DATAGRAM, varint(2) + seen + b"two"),
        ]),
    )
    print("uncompressed")

    send(capsule(CLOSE, varint(4)) + datagram(2, b"three"))
    expect(receive(stream), (DATAGRAM, varint(2) + seen + b"three"))
    print("closed")

    # A peer that the proxy does not allow, and one of an IP version that it
    # does not have.
    for context, refused in ((6, ("127.0.0.1", 9)), (8, ("2001:db8::1", 9))):
        send(assign(context, refused))
        expect(receive(stream), (CLOSE, varint(context)))
    print("refused")

    # A Context ID that is taken: the proxy must abort the stream (§3).
    send(assign(2, peer))
    try:
        found = receive(stream)
    except (EOFError, OSError):
        print("aborted")
    else:
        raise ValueError(f"found {found!r} after a repeated Context ID")

    stream, public = client.open(host, port)
    stream.conn.sendall(datagram(0, b"four"))
    seen = f"seen:{public}:".encode()
    expect(receive(stream), (DATAGRAM, varint(0) + seen + b"four"))
    print("target")

    _, status, _ = client.request("%2A", port)
    expect(status, 400)
    print("half")


def main() -> int:
    if sys.argv[1:] == ["host"]:
        run_host()
        return 0
    if sys.argv[1:2] == ["client"] and len(sys.argv) == 4:
        try:
            run_client(sys.argv[2], sys.argv[3])
        except (EOFError, OSError, ValueError) as error:
            print(f"{type(error).__name__}: {error}", file=sys.stderr)
            return 1
        return 0
    print("usage: bind_peer.py host | client <proxy> <peer>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
