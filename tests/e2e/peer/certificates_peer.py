"""A client and a server with secondary certificates over HTTP/2
(draft-ietf-httpbis-secondary-server-certs-03), made of pyOpenSSL,
cryptography and hpack and independent of whitetext, for the scenarios of
tests/e2e/connections.py.

    certificates_peer.py client <host> <port>
    certificates_peer.py server <port> <name> <genuine | forged>

`client` sends `GET /` and prints the content, and a line with the names of
each secondary certificate that the server proved to have, if the run's
authority issued it.

`server` has a certificate for each of its names, by the TLS server name
(`certified-<a | b | c>` of gen-pki.sh, by the last letter), and answers
like `whitetext-e2e connections-server` (crates/whitetext-e2e/src/
connections.rs). It proves to have the one of `b` to clients that support
it; with `forged`, in an authenticator that is not for the connection.

It speaks just enough HTTP/2 for one request at a time without content, and
in the server HTTP/1.1, with which the harness waits for it. The exported
authenticators are those of RFC 9261.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import sys
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from hpack import Decoder, Encoder
from OpenSSL import SSL

TIMEOUT = 10
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, SETTINGS, PING, GOAWAY = 0x0, 0x1, 0x4, 0x6, 0x7
END_STREAM = ACK = 0x1
END_HEADERS = 0x4
# The draft has no code points yet; these are whitetext's.
SERVER_CERTIFICATE = 0xF5
SETTINGS_HTTP_SERVER_CERT_AUTH = 0xF5CE
# The setting with which each end says that it supports them.
AGREES = SETTINGS_HTTP_SERVER_CERT_AUTH.to_bytes(2, "big") + (1).to_bytes(4, "big")

CERTIFICATE, CERTIFICATE_VERIFY, FINISHED = 11, 15, 20
# The TLS SignatureScheme of the run's keys.
ECDSA_SECP256R1_SHA256 = 0x0403


# ------------------------------------------- exported authenticators


def sized(length: int, data: bytes) -> bytes:
    """`data` after its length in `length` octets."""
    return len(data).to_bytes(length, "big") + data


def message(kind: int, data: bytes) -> bytes:
    """A handshake message of TLS (RFC 8446 §4)."""
    return bytes([kind]) + sized(3, data)


def keys(connection: SSL.Connection) -> tuple[str, bytes, bytes]:
    """The hash of the connection, and the handshake context and the
    finished key of its server (RFC 9261 §5.1)."""
    name = "sha384" if "SHA384" in (connection.get_cipher_name() or "") else "sha256"
    size = hashlib.new(name).digest_size
    context, key = (
        connection.export_keying_material(
            b"EXPORTER-server authenticator " + label, size, b"")
        for label in (b"handshake context", b"finished key")
    )
    return name, context, key


def signed_content(name: str, transcript: bytes) -> bytes:
    """What `CertificateVerify` signs (RFC 9261 §5.2.2)."""
    digest = hashlib.new(name, transcript).digest()
    return b" " * 64 + b"Exported Authenticator\0" + digest


def authenticate(
    keys: tuple[str, bytes, bytes], certificate: bytes, key: ec.EllipticCurvePrivateKey
) -> bytes:
    """A spontaneous authenticator of `certificate` (RFC 9261 §5.2)."""
    name, context, finished_key = keys
    entry = sized(3, certificate) + sized(2, b"")
    out = message(CERTIFICATE, sized(1, os.urandom(16)) + sized(3, entry))
    signature = key.sign(signed_content(name, context + out), ec.ECDSA(hashes.SHA256()))
    out += message(
        CERTIFICATE_VERIFY,
        ECDSA_SECP256R1_SHA256.to_bytes(2, "big") + sized(2, signature),
    )
    digest = hashlib.new(name, context + out).digest()
    return out + message(FINISHED, hmac.digest(finished_key, digest, name))


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def take(self, size: int) -> bytes:
        if len(self.data) < size:
            raise ValueError("truncated authenticator")
        out, self.data = self.data[:size], self.data[size:]
        return out

    def sized(self, length: int) -> bytes:
        return self.take(int.from_bytes(self.take(length), "big"))

    def message(self, kind: int) -> tuple[bytes, bytes]:
        """The next message, which must be a `kind`, and its content."""
        before = self.data
        if self.take(1)[0] != kind:
            raise ValueError(f"no message {kind}")
        content = self.sized(3)
        return before[: len(before) - len(self.data)], content


def validate(keys: tuple[str, bytes, bytes], authenticator: bytes) -> x509.Certificate:
    """The certificate that `authenticator` proves the server to have;
    raises ValueError or InvalidSignature if it does not."""
    name, context, finished_key = keys
    reader = Reader(authenticator)
    first, content = reader.message(CERTIFICATE)
    second, verify = reader.message(CERTIFICATE_VERIFY)
    _, mac = reader.message(FINISHED)
    if reader.data:
        raise ValueError("more than an authenticator")
    digest = hashlib.new(name, context + first + second).digest()
    if not hmac.compare_digest(mac, hmac.digest(finished_key, digest, name)):
        raise ValueError("wrong Finished")
    fields = Reader(content)
    fields.sized(1)
    certificate = x509.load_der_x509_certificate(Reader(fields.sized(3)).sized(3))
    fields = Reader(verify)
    if int.from_bytes(fields.take(2), "big") != ECDSA_SECP256R1_SHA256:
        raise ValueError("unexpected signature scheme")
    key = certificate.public_key()
    assert isinstance(key, ec.EllipticCurvePublicKey)
    key.verify(fields.sized(2), signed_content(name, context + first),
               ec.ECDSA(hashes.SHA256()))
    return certificate


# -------------------------------------------------------------- HTTP/2


class Http2:
    def __init__(self, connection: SSL.Connection) -> None:
        self.connection = connection
        self.buffer = b""
        self.encoder, self.decoder = Encoder(), Decoder()

    def read(self, size: int) -> bytes:
        while len(self.buffer) < size:
            self.buffer += self.connection.recv(65536)
        out, self.buffer = self.buffer[:size], self.buffer[size:]
        return out

    def frame(self) -> tuple[int, int, int, bytes]:
        """The type, flags, stream and payload of the next frame. Answers
        those that need an answer; ends with the connection."""
        head = self.read(9)
        payload = self.read(int.from_bytes(head[:3], "big"))
        kind, flags, stream = head[3], head[4], int.from_bytes(head[5:], "big")
        if kind in (SETTINGS, PING) and not flags & ACK:
            self.send(kind, ACK, 0, payload if kind == PING else b"")
        if kind == GOAWAY:
            print(f"GOAWAY {payload.hex()}", file=sys.stderr, flush=True)
        if kind == HEADERS and flags != END_HEADERS | flags & END_STREAM:
            # Neither end of these connections pads or splits its fields.
            raise ValueError(f"unexpected flags {flags:#x}")
        return kind, flags, stream, payload

    def send(self, kind: int, flags: int, stream: int, payload: bytes) -> None:
        self.connection.sendall(
            sized(3, payload)[:3] + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
        )


def agrees(settings: bytes) -> bool:
    return any(settings[i : i + 6] == AGREES for i in range(0, len(settings), 6))


def client(host: str, port: int) -> None:
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    context.set_min_proto_version(SSL.TLS1_3_VERSION)
    context.load_verify_locations("/pki/ca.crt")
    context.set_verify(SSL.VERIFY_PEER)
    context.set_alpn_protos([b"h2"])
    stream = socket.create_connection((host, port), TIMEOUT)
    # OpenSSL reads and writes the descriptor itself.
    stream.setblocking(True)
    connection = SSL.Connection(context, stream)
    connection.set_tlsext_host_name(host.encode())
    connection.set_connect_state()
    connection.do_handshake()
    with open("/pki/ca.crt", "rb") as file:
        authority = x509.load_pem_x509_certificate(file.read())

    http = Http2(connection)
    connection.sendall(PREFACE)
    http.send(SETTINGS, 0, 0, AGREES)
    request = [(":method", "GET"), (":scheme", "https"),
               (":authority", f"{host}:{port}"), (":path", "/")]
    http.send(HEADERS, END_HEADERS | END_STREAM, 1, http.encoder.encode(request))
    body, agreed, lines = b"", False, []
    while True:
        kind, flags, _, payload = http.frame()
        if kind == SETTINGS and not flags & ACK:
            agreed = agreed or agrees(payload)
        elif kind == SERVER_CERTIFICATE and agreed:
            certificate = validate(keys(connection), payload)
            certificate.verify_directly_issued_by(authority)
            names = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            lines.append(f"certificate {' '.join(names)}\n")
        elif kind == HEADERS:
            fields = dict(http.decoder.decode(payload))
            if fields[":status"] != "200":
                raise ValueError(f"status {fields[':status']}")
        elif kind == DATA:
            body += payload
        if kind in (HEADERS, DATA) and flags & END_STREAM:
            break
    sys.stdout.write(body.decode() + "".join(lines))
    connection.shutdown()


def load(letter: str) -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    """A certificate of the server in DER, and its key."""
    with open(f"/pki/certified-{letter}.crt", "rb") as file:
        certificate = x509.load_pem_x509_certificate(file.read())
    with open(f"/pki/certified-{letter}.key", "rb") as file:
        key = serialization.load_pem_private_key(file.read(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return certificate.public_bytes(serialization.Encoding.DER), key


def serve_http2(connection: SSL.Connection, answer: str, forged: bool) -> None:
    http = Http2(connection)
    if http.read(len(PREFACE)) != PREFACE:
        raise ValueError("no connection preface")
    http.send(SETTINGS, 0, 0, AGREES)
    proven = False
    while True:
        kind, flags, stream, payload = http.frame()
        if kind == SETTINGS and agrees(payload) and not proven:
            proven = True
            name, context, key = keys(connection)
            if forged:
                context, key = os.urandom(len(context)), os.urandom(len(key))
            http.send(SERVER_CERTIFICATE, 0, 0, authenticate((name, context, key), *load("b")))
        elif kind == HEADERS:
            http.decoder.decode(payload)
            http.send(HEADERS, END_HEADERS, stream, http.encoder.encode([(":status", "200")]))
            http.send(DATA, END_STREAM, stream, answer.format(version="2.0").encode())


def serve(context: SSL.Context, stream: socket.socket, name: str, forged: bool) -> None:
    connection = SSL.Connection(context, stream)
    connection.set_accept_state()
    try:
        connection.do_handshake()
        sni = (connection.get_servername() or b"").decode()
        answer = f"{name} HTTP/{{version}} sni={sni} alt-used=\n"
        if connection.get_alpn_proto_negotiated() == b"h2":
            serve_http2(connection, answer, forged)
        else:
            request = b""
            while b"\r\n\r\n" not in request:
                request += connection.recv(65536)
            body = answer.format(version="1.1")
            connection.sendall(
                f"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len(body)}\r\n"
                f"\r\n{body}".encode()
            )
            connection.shutdown()
    except SSL.ZeroReturnError:
        pass
    except (SSL.Error, OSError, ValueError) as error:
        print(f"connection failed: {error!r}", file=sys.stderr, flush=True)
    finally:
        stream.close()


def server(port: int, name: str, forged: bool) -> None:
    def context(letter: str) -> SSL.Context:
        context = SSL.Context(SSL.TLS_SERVER_METHOD)
        context.set_min_proto_version(SSL.TLS1_3_VERSION)
        context.use_certificate_chain_file(f"/pki/certified-{letter}.crt")
        context.use_privatekey_file(f"/pki/certified-{letter}.key")
        context.set_alpn_select_callback(
            lambda _, offered: b"h2" if b"h2" in offered else b"http/1.1")
        return context

    contexts = {letter: context(letter) for letter in "abc"}

    def select(connection: SSL.Connection) -> None:
        letter = (connection.get_servername() or b"a").decode()[-1]
        connection.set_context(contexts.get(letter, contexts["a"]))

    contexts["a"].set_tlsext_servername_callback(select)
    listener = socket.create_server(("", port))
    while True:
        stream, _ = listener.accept()
        arguments = (contexts["a"], stream, name, forged)
        threading.Thread(target=serve, args=arguments, daemon=True).start()


def main(arguments: list[str]) -> int:
    match arguments:
        case ["client", host, port]:
            client(host, int(port))
        case ["server", port, name, "genuine" | "forged" as proof]:
            server(int(port), name, proof == "forged")
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
