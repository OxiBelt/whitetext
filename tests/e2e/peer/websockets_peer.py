"""WebSocket peer of the compression scenarios (tests/e2e/wsinterop.py), on
the websockets library, whose permessage-deflate (RFC 7692) uses zlib.

    websockets_peer.py client <offer> <url>
    websockets_peer.py server <port> [tls]

The client offers permessage-deflate with the parameters of `OFFERS`,
asks for the subprotocol `whitetext-e2e`, sends `MESSAGE`, `MEDIUM` and
`LONG`, and expects the greeting `BODY` and then their echoes. It checks
whether the echoes of `MEDIUM` and `LONG` came compressed (RSV1 on their
first frame), as `OFFERS` expects of a server that compresses only within
the window it agreed to, closes normally and prints the greeting and the
agreed extension.

The server speaks plain WebSockets, or TLS with the run's certificate
(/pki), and refuses handshakes without the subprotocol (400). It greets
each connection with `BODY` and echoes its messages until the client
closes. It accepts permessage-deflate with the websockets defaults: a
4 KiB window of its own, and 4 KiB for the client's only if the client
offers `client_max_window_bits`, which the whitetext client does not. It
closes with 1008 (Policy Violation) if a message of `COMPRESSED_FROM`
bytes or more comes uncompressed, or if the client offered no
permessage-deflate.

Either exits with a message on standard error and status 1 on failure.
"""

from __future__ import annotations

import ssl
import sys
from typing import Any

from websockets.exceptions import ConnectionClosed
from websockets.extensions.permessage_deflate import (
    ClientPerMessageDeflateFactory,
    ServerPerMessageDeflateFactory,
)
from websockets.frames import CloseCode, Opcode
from websockets.sync.client import connect
from websockets.sync.server import ServerConnection, serve

BODY = "whitetext-e2e\n"
SUBPROTOCOL = "whitetext-e2e"
# The messages of the client: shorter than the whitetext minimum of 32
# bytes, 1000 bytes (within a 1 KiB window) and about 45 KiB (past a
# 32 KiB window).
MESSAGE = "websockets client\n"
MEDIUM = ("websockets medium message\n" * 39)[:999] + "\n"
LONG = "".join(f"websockets line {line}\n" for line in range(2500))
# The size from which the server expects messages compressed.
COMPRESSED_FROM = 1024
CA = "/pki/ca.crt"
CERTIFICATE = "/pki/server.crt"
KEY = "/pki/server.key"

# The client's offers: the parameters of its ClientPerMessageDeflateFactory
# and whether the echoes of MEDIUM and LONG must come compressed. With
# `server_max_window_bits=10` the whitetext server, whose compressor has a
# 32 KiB window, compresses only messages of at most 1 KiB, and only when
# it starts over for each message (no context takeover); it sends the
# others uncompressed.
OFFERS: dict[str, tuple[dict[str, Any], bool, bool]] = {
    "default": ({}, True, True),
    "window": (
        {
            "server_no_context_takeover": True,
            "client_no_context_takeover": True,
            "server_max_window_bits": 10,
        },
        True, False,
    ),
    "window-takeover": ({"server_max_window_bits": 10}, False, False),
}


def record(extension: Any) -> Any:
    """Make `extension` list in `extension.compressed` whether each
    message it decodes came compressed."""
    extension.compressed = []
    decode = extension.decode

    def recording(frame: Any, *, max_size: int | None = None) -> Any:
        if frame.opcode in (Opcode.TEXT, Opcode.BINARY):
            extension.compressed.append(frame.rsv1)
        return decode(frame, max_size=max_size)

    extension.decode = recording
    return extension


class RecordingClientFactory(ClientPerMessageDeflateFactory):
    def process_response_params(self, params: Any, accepted: Any) -> Any:
        return record(super().process_response_params(params, accepted))


class RecordingServerFactory(ServerPerMessageDeflateFactory):
    def process_request_params(self, params: Any, accepted: Any) -> Any:
        response, extension = super().process_request_params(params, accepted)
        return response, record(extension)


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def client(offer: str, url: str) -> int:
    parameters, medium, long = OFFERS[offer]
    context = None
    if url.startswith("wss:"):
        context = ssl.create_default_context(cafile=CA)
    factory = RecordingClientFactory(**parameters)
    with connect(
        url, ssl=context, extensions=[factory], compression=None,
        subprotocols=[SUBPROTOCOL], open_timeout=10, max_size=2**20,
    ) as socket:
        agreed = socket.response.headers.get("Sec-WebSocket-Extensions", "")
        if not socket.protocol.extensions:
            return fail(f"permessage-deflate declined: {agreed!r}")
        if socket.subprotocol != SUBPROTOCOL:
            return fail(f"subprotocol {socket.subprotocol!r}, expected {SUBPROTOCOL!r}")
        for message in (MESSAGE, MEDIUM, LONG):
            socket.send(message)
        greeting = socket.recv(timeout=10)
        if greeting != BODY:
            return fail(f"greeting {greeting!r}, expected {BODY!r}")
        for message in (MESSAGE, MEDIUM, LONG):
            echo = socket.recv(timeout=10)
            if echo != message:
                return fail(f"echo of {len(echo)} bytes, expected {len(message)}")
        compressed = socket.protocol.extensions[0].compressed
        socket.close()
    # The greeting and the echo of MESSAGE may come either way: under its
    # minimum the whitetext server sends them uncompressed.
    if compressed[2:] != [medium, long]:
        return fail(f"compressed {compressed}, expected {medium} and {long} "
                    f"for the echoes of MEDIUM and LONG with {agreed!r}")
    print(greeting, end="")
    print(agreed)
    return 0


def echo(socket: ServerConnection) -> None:
    extensions = socket.protocol.extensions
    if not extensions:
        socket.close(CloseCode.POLICY_VIOLATION, "permessage-deflate not offered")
        return
    socket.send(BODY)
    # The flags of the messages in order: the library decodes frames ahead
    # of the handler, so the last one may be of a later message.
    flags = iter(extensions[0].compressed)
    try:
        for message in socket:
            compressed = next(flags)
            if len(message) >= COMPRESSED_FROM and not compressed:
                socket.close(
                    CloseCode.POLICY_VIOLATION,
                    f"message of {len(message)} bytes not compressed",
                )
                return
            socket.send(message)
    except ConnectionClosed:
        pass


def server(port: int, tls: bool) -> int:
    context = None
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERTIFICATE, KEY)
        # No TLS session tickets: a websockets client reads them in one
        # thread while it sends its handshake in another, and now and then
        # the connection then hangs until a timeout.
        context.num_tickets = 0
    factory = RecordingServerFactory(
        server_max_window_bits=12, client_max_window_bits=12,
        compress_settings={"memLevel": 5},
    )
    with serve(
        echo, "0.0.0.0", port, ssl=context, extensions=[factory],
        compression=None, subprotocols=[SUBPROTOCOL], max_size=2**20,
    ) as running:
        running.serve_forever()
    return 0


def main(argv: list[str]) -> int:
    match argv:
        case ["client", offer, url] if offer in OFFERS:
            return client(offer, url)
        case ["server", port]:
            return server(int(port), False)
        case ["server", port, "tls"]:
            return server(int(port), True)
    return fail(__doc__.split("\n\n")[1])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
