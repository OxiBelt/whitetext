"""A client and a server of the Concealed HTTP authentication scheme (RFC
9729) over HTTP/1.1, made of pyOpenSSL and cryptography and independent of
whitetext, for the scenarios of tests/e2e/identity.py.

    concealed_peer.py client <tls> <host> <port> <algorithm> <key ID>
    concealed_peer.py replay <tls> <host> <port> <algorithm> <key ID>
    concealed_peer.py server <tls> <port>

`client` sends `GET /concealed` with credentials and prints the status, a
newline, the HTTP version, a newline and the body. `replay` does the same
with the credentials that it made for another connection to the server.
`server` answers `GET /concealed` with `hello <key ID>` if the credentials
prove that the client has the key, and everything else with 404.

`<tls>` is the only TLS version of the peer, `1.3` or `1.2`, or
`1.2-no-ems` for TLS 1.2 without the extended master secret (RFC 7627), over
which the scheme must not be used (RFC 9729 §7): this client sends its
credentials all the same, and this server takes them. The keys are those of
the run's PKI (gen-pki.sh).
"""

from __future__ import annotations

import base64
import hmac
import re
import socket
import sys
import threading
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from OpenSSL import SSL

PATH = "/concealed"
LABEL = b"EXPORTER-HTTP-Concealed-Authentication"
# The TLS SignatureScheme of each algorithm.
SCHEMES = {"ed25519": 0x0807, "p256": 0x0403, "rsa-pss": 0x0804}
# `SSL_OP_NO_EXTENDED_MASTER_SECRET`, which pyOpenSSL has no name for.
NO_EXTENDED_MASTER_SECRET = 1
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
TIMEOUT = 10

PublicKey = ed25519.Ed25519PublicKey | ec.EllipticCurvePublicKey | rsa.RSAPublicKey


def varint(number: int) -> bytes:
    """A variable-length integer of QUIC (RFC 9000 §16)."""
    for bits, size in ((6, 1), (14, 2), (30, 4), (62, 8)):
        if number < 1 << bits:
            return (number | (size.bit_length() - 1) << (8 * size - 2)).to_bytes(size, "big")
    raise ValueError(number)


def exporter_context(
    scheme: int, key_id: bytes, public_key: bytes, host: str, port: int, realm: bytes
) -> bytes:
    """The key exporter context of RFC 9729 §3.1."""
    out = scheme.to_bytes(2, "big")
    for field in (key_id, public_key, b"https", host.encode()):
        out += varint(len(field)) + field
    return out + port.to_bytes(2, "big") + varint(len(realm)) + realm


def signed_content(exported: bytes) -> bytes:
    """What the client signs (RFC 9729 §3.3)."""
    return b" " * 64 + b"HTTP Concealed Authentication\0" + exported[:32]


def encode_public_key(key: PublicKey) -> bytes:
    """The encoding of a public key in RFC 9729 §3.1.1."""
    form = serialization.PublicFormat
    if isinstance(key, rsa.RSAPublicKey):
        return key.public_bytes(serialization.Encoding.DER, form.PKCS1)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.public_bytes(serialization.Encoding.X962, form.UncompressedPoint)
    return key.public_bytes(serialization.Encoding.Raw, form.Raw)


def sign(algorithm: str, content: bytes) -> tuple[bytes, bytes]:
    """The public key of `algorithm` and its signature of `content`."""
    with open(f"/pki/concealed-{algorithm}.key.der", "rb") as file:
        key = serialization.load_der_private_key(file.read(), None)
    if isinstance(key, ed25519.Ed25519PrivateKey):
        signature = key.sign(content)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        signature = key.sign(content, ec.ECDSA(hashes.SHA256()))
    else:
        assert isinstance(key, rsa.RSAPrivateKey)
        signature = key.sign(content, PSS, hashes.SHA256())
    return encode_public_key(key.public_key()), signature


def verify(key: PublicKey, signature: bytes, content: bytes) -> bool:
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, content)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, content, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(signature, content, PSS, hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def tls_context(method: int, tls: str) -> SSL.Context:
    context = SSL.Context(method)
    version = SSL.TLS1_3_VERSION if tls == "1.3" else SSL.TLS1_2_VERSION
    context.set_min_proto_version(version)
    context.set_max_proto_version(version)
    if tls == "1.2-no-ems":
        context.set_options(NO_EXTENDED_MASTER_SECRET)
    return context


# ----------------------------------------------------------------- client


def connect(tls: str, host: str, port: int) -> SSL.Connection:
    """A connection to a server with a certificate of the run's authority,
    which has only one; its name is not checked."""
    context = tls_context(SSL.TLS_CLIENT_METHOD, tls)
    context.load_verify_locations("/pki/ca.crt")
    context.set_verify(SSL.VERIFY_PEER)
    context.set_alpn_protos([b"http/1.1"])
    stream = socket.create_connection((host, port), TIMEOUT)
    # OpenSSL reads and writes the descriptor itself.
    stream.setblocking(True)
    connection = SSL.Connection(context, stream)
    connection.set_tlsext_host_name(host.encode())
    connection.set_connect_state()
    connection.do_handshake()
    return connection


def credentials(
    connection: SSL.Connection, host: str, port: int, algorithm: str, key_id: str
) -> str:
    public_key, _ = sign(algorithm, b"")
    scheme = SCHEMES[algorithm]
    context = exporter_context(scheme, key_id.encode(), public_key, host, port, b"")
    exported = connection.export_keying_material(LABEL, 48, context)
    _, signature = sign(algorithm, signed_content(exported))
    return (
        f"Concealed k={encode(key_id.encode())}, a={encode(public_key)}, s={scheme}, "
        f"v={encode(exported[32:])}, p={encode(signature)}"
    )


def client(
    tls: str, host: str, port: int, algorithm: str, key_id: str, replay: bool = False
) -> None:
    connection = connect(tls, host, port)
    signer = connect(tls, host, port) if replay else connection
    authorization = credentials(signer, host, port, algorithm, key_id)
    connection.sendall(
        f"GET {PATH} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        f"Authorization: {authorization}\r\nConnection: close\r\n\r\n".encode()
    )
    response = b""
    try:
        while data := connection.recv(65536):
            response += data
    except (SSL.ZeroReturnError, SSL.SysCallError):
        pass
    head, _, body = response.partition(b"\r\n\r\n")
    version, status, *_ = head.split(b" ")
    text = f"{status.decode()}\n{version.decode().removeprefix('HTTP/')}\n{body.decode()}"
    sys.stdout.write(text)


# ----------------------------------------------------------------- server


def public_keys() -> dict[bytes, tuple[int, PublicKey]]:
    """The keys the server knows, by their ID."""
    keys = {}
    for name, scheme in SCHEMES.items():
        with open(f"/pki/concealed-{name}.pub.der", "rb") as file:
            key = serialization.load_der_public_key(file.read())
        assert isinstance(key, PublicKey)
        keys[f"e2e-{name}".encode()] = (scheme, key)
    return keys


def authenticate(
    head: str, export: Callable[[bytes, int, bytes], bytes],
    keys: dict[bytes, tuple[int, PublicKey]],
) -> str | None:
    """The key ID of the client that sent `head`, if it proves its key."""
    fields = dict(re.findall(r"^([!-9;-~]+):[ \t]*(.*?)[ \t]*\r?$", head, re.MULTILINE))
    fields = {name.lower(): value for name, value in fields.items()}
    scheme, _, rest = fields.get("authorization", "").partition(" ")
    if scheme.lower() != "concealed":
        return None
    params = dict(re.findall(r'(?:^|,)[ \t]*([a-z]+)=("[^"]*"|[^, \t]*)', rest))
    try:
        key_id, public_key, proof = (decode(params[name]) for name in "kap")
        verification, number = decode(params["v"]), int(params["s"])
    except (KeyError, ValueError):
        return None
    if key_id not in keys:
        return None
    known, key = keys[key_id]
    host, _, port = fields["host"].partition(":")
    context = exporter_context(
        number, key_id, public_key, host, int(port or 443), params.get("realm", "")[1:-1].encode()
    )
    exported = export(LABEL, 48, context)
    good = (
        number == known
        and public_key == encode_public_key(key)
        and hmac.compare_digest(verification, exported[32:])
        and verify(key, proof, signed_content(exported))
    )
    return key_id.decode() if good else None


def answer(
    context: SSL.Context, stream: socket.socket, keys: dict[bytes, tuple[int, PublicKey]]
) -> None:
    """Answers the one request of a connection."""
    connection = SSL.Connection(context, stream)
    connection.set_accept_state()
    try:
        connection.do_handshake()
        respond(connection, keys)
        connection.shutdown()
    except (SSL.Error, OSError) as error:
        print(f"connection failed: {error!r}", file=sys.stderr, flush=True)
    finally:
        stream.close()


def respond(connection: SSL.Connection, keys: dict[bytes, tuple[int, PublicKey]]) -> None:
    request = b""
    while b"\r\n\r\n" not in request:
        request += connection.recv(65536)
    head = request.decode("latin-1")
    user = authenticate(head, connection.export_keying_material, keys)
    status, body = "404 Not Found", "not found\n"
    if user is not None and head.startswith(f"GET {PATH} "):
        status, body = "200 OK", f"hello {user}\n"
    connection.sendall(
        f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\n"
        f"Content-Length: {len(body)}\r\n\r\n{body}".encode()
    )


def server(tls: str, port: int) -> None:
    context = tls_context(SSL.TLS_SERVER_METHOD, tls)
    context.use_certificate_chain_file("/pki/server.crt")
    context.use_privatekey_file("/pki/server.key")
    context.set_alpn_select_callback(
        lambda _, offered: b"http/1.1" if b"http/1.1" in offered else SSL.NO_OVERLAPPING_PROTOCOLS
    )
    keys = public_keys()
    listener = socket.create_server(("", port))
    while True:
        stream, _ = listener.accept()
        threading.Thread(target=answer, args=(context, stream, keys), daemon=True).start()


def main(arguments: list[str]) -> int:
    match arguments:
        case ["client" | "replay" as command, tls, host, port, algorithm, key_id]:
            client(tls, host, int(port), algorithm, key_id, command == "replay")
        case ["server", tls, port]:
            server(tls, int(port))
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
