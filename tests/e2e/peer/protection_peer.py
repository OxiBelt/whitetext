"""A client and a server of message signatures (RFC 9421), encrypted content
(RFC 8188) and HOBA (RFC 7486) over HTTP/1.1 with TLS, made of the packages
http-message-signatures, http-ece and cryptography and independent of
whitetext, for the scenarios of tests/e2e/protection.py.

    protection_peer.py client <base> <case>
    protection_peer.py server <port> <host>

The cases, paths, keys and answers are those of `whitetext-e2e
protection-client` and `protection-server`
(crates/whitetext-e2e/src/protection.rs), but the client registers a HOBA key
of its own. The other keys are those of the run's PKI (gen-pki.sh).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import re
import secrets
import ssl
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any

import http_ece
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from http_message_signatures import (
    HTTPMessageSigner,
    HTTPMessageVerifier,
    HTTPSignatureKeyResolver,
    algorithms,
)
from http_message_signatures.exceptions import HTTPMessageSignaturesException

SIGNED_PATH = "/signed"
ENCRYPTED_PATH = "/encrypted"
HOBA_PATH = "/hoba"
WELL_KNOWN = "/.well-known/hoba/"
CLIENT_KEY = "e2e-client"
SERVER_KEY = "e2e-server"
CONTENT_KEY = ("e2e-content", "whitetext-e2e material")
CONTENT = b"a note"
DEVICE = "python"
RECORD_SIZE = 24
TIMEOUT = 10
FORM = "application/x-www-form-urlencoded"
# The components that each side covers and requires.
REQUEST = ("@method", "@target-uri", "content-digest")
RESPONSE = ("@status", '"@method";req', '"@target-uri";req', "content-digest")


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ------------------------------------------------------------- signatures


class Keys(HTTPSignatureKeyResolver):
    """The keys of the run by their identifiers: an Ed25519 key of the
    client and an ECDSA P-256 key of the server."""

    names = {CLIENT_KEY: "ed25519", SERVER_KEY: "p256"}

    def read(self, key_id: str, kind: str) -> bytes:
        with open(f"/pki/concealed-{self.names[key_id]}.{kind}.der", "rb") as file:
            return file.read()

    def resolve_public_key(self, key_id: str) -> Any:
        return serialization.load_der_public_key(self.read(key_id, "pub"))

    def resolve_private_key(self, key_id: str) -> Any:
        # An unknown identifier is for the server to refuse.
        known = key_id if key_id in self.names else CLIENT_KEY
        return serialization.load_der_private_key(self.read(known, "key"), None)


CLIENT = algorithms.ED25519
SERVER = algorithms.ECDSA_P256_SHA256


def sign(message: Any, algorithm: Any, key_id: str, components: tuple[str, ...],
         body: bytes) -> None:
    signer = HTTPMessageSigner(signature_algorithm=algorithm, key_resolver=Keys())
    signer.sign(message, key_id=key_id, covered_component_ids=components, body=body)


def verify(message: Any, algorithm: Any, components: tuple[str, ...], body: bytes) -> str:
    """The identifier of the key that signed `message`."""
    verifier = HTTPMessageVerifier(signature_algorithm=algorithm, key_resolver=Keys())
    (result,) = verifier.verify(message, require_components=components, body=body)
    return str(result.parameters["keyid"])


# ------------------------------------------------------ encrypted content


def content_key(key_id: str) -> bytes:
    if key_id != CONTENT_KEY[0]:
        raise KeyError(key_id)
    return CONTENT_KEY[1].encode()


def encrypt(content: bytes, key_id: str = CONTENT_KEY[0]) -> bytes:
    return http_ece.encrypt(
        content, salt=secrets.token_bytes(16), key=CONTENT_KEY[1].encode(), keyid=key_id,
        rs=RECORD_SIZE, version="aes128gcm",
    )


def decrypt(content: bytes) -> bytes:
    size = content[20]
    key = content_key(content[21:21 + size].decode())
    return http_ece.decrypt(content, key=key, version="aes128gcm")


# ------------------------------------------------------------------- HOBA


def to_be_signed(origin: str, kid: str, challenge: str, nonce: str) -> bytes:
    """HOBA-TBS of RFC 7486 §2, with RSA-SHA256 and without a realm."""
    fields = (nonce, "0", origin, "", kid, challenge)
    return "".join(f"{len(field)}:{field}" for field in fields).encode()


def hoba_challenge(field: str) -> str | None:
    if not field.lower().startswith("hoba "):
        return None
    found = re.search(r'\bchallenge="?([A-Za-z0-9_=+/-]+)', field)
    return found[1] if found else None


class HobaServer:
    """The challenges and keys of a server."""

    def __init__(self, origin: str) -> None:
        self.origin = origin
        self.lock = threading.Lock()
        self.challenges: set[str] = set()
        self.keys: dict[str, tuple[str, rsa.RSAPublicKey]] = {}

    def issue(self) -> str:
        challenge = encode(secrets.token_bytes(32))
        with self.lock:
            self.challenges.add(challenge)
        return challenge

    def register(self, form: bytes) -> int:
        fields = dict(urllib.parse.parse_qsl(form.decode(), strict_parsing=True))
        key = serialization.load_pem_public_key(fields["pub"].encode())
        assert isinstance(key, rsa.RSAPublicKey)
        kid = hashed_kid(key)
        if fields.get("kidtype", "0") != "0" or fields.get("kid", kid) != kid:
            return 400
        with self.lock:
            if kid in self.keys:
                return 409
            self.keys[kid] = (fields.get("did", ""), key)
        return 201

    def authenticate(self, authorization: str) -> str | None:
        """The device whose key signed a challenge, which is used then."""
        found = re.fullmatch(r'HOBA\s+result="([^"]*)"', authorization, re.IGNORECASE)
        if not found or found[1].count(".") != 3:
            return None
        kid, challenge, nonce, signature = found[1].split(".")
        with self.lock:
            if challenge not in self.challenges or kid not in self.keys:
                return None
            self.challenges.remove(challenge)
            device, key = self.keys[kid]
        blob = to_be_signed(self.origin, kid, challenge, nonce)
        try:
            key.verify(decode(signature), blob, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            return None
        return device


def hashed_kid(key: rsa.RSAPublicKey) -> str:
    form = serialization.PublicFormat.SubjectPublicKeyInfo
    return encode(hashlib.sha256(key.public_bytes(serialization.Encoding.DER, form)).digest())


# ----------------------------------------------------------------- client


class Client:
    def __init__(self, base: str) -> None:
        self.base = base
        self.address = base.removeprefix("https://")
        self.context = ssl.create_default_context(cafile="/pki/ca.crt")

    def post(self, path: str, body: bytes, headers: dict[str, str],
             method: str = "POST") -> tuple[Any, bytes]:
        """The response, as http-message-signatures takes it, and its
        content."""
        connection = http.client.HTTPSConnection(
            self.address, timeout=TIMEOUT, context=self.context)
        connection.request(method, path, body or None, headers)
        response = connection.getresponse()
        content = response.read()
        connection.close()
        request = SimpleNamespace(method=method, url=self.base + path, headers=headers)
        headers = {name.lower(): value for name, value in response.getheaders()}
        return SimpleNamespace(
            status_code=response.status, headers=headers, request=request), content

    def run(self, case: str) -> tuple[int, bytes]:
        if case == "hoba":
            return self.hoba()
        headers = {"content-type": "text/plain"}
        if case in ("signed", "changed", "unknown-key"):
            request = SimpleNamespace(
                method="POST", url=self.base + SIGNED_PATH, headers=headers)
            key_id = "nobody" if case == "unknown-key" else CLIENT_KEY
            sign(request, CLIENT, key_id, REQUEST, CONTENT)
            body = b"another" if case == "changed" else CONTENT
            response, content = self.post(SIGNED_PATH, body, headers)
            # The server signs what it refuses too, whose content may be none.
            required = RESPONSE if content else RESPONSE[:-1]
            verify(response, SERVER, required, content)
            return response.status_code, content
        body = CONTENT
        if case != "plain":
            key_id = CONTENT_KEY[0] if case == "encrypted" else "nobody"
            body = encrypt(CONTENT, key_id)
            headers["content-encoding"] = "aes128gcm"
        response, content = self.post(ENCRYPTED_PATH, body, headers)
        # So is every answer encrypted.
        if response.headers.get("content-encoding") != "aes128gcm":
            raise ValueError("the content is not encrypted")
        return response.status_code, decrypt(content)

    def hoba(self) -> tuple[int, bytes]:
        key = rsa.generate_private_key(65537, 2048)
        kid = hashed_kid(key.public_key())

        def answer(challenge: str | None, origin: str = self.base) -> dict[str, str]:
            assert challenge is not None
            nonce = encode(secrets.token_bytes(8))
            blob = to_be_signed(origin, kid, challenge, nonce)
            signature = encode(key.sign(blob, padding.PKCS1v15(), hashes.SHA256()))
            return {"authorization": f'HOBA result="{kid}.{challenge}.{nonce}.{signature}"'}

        def request(path: str, method: str = "GET") -> tuple[Any, bytes]:
            """Answers a challenge once."""
            response, content = self.post(path, b"", {}, method)
            if response.status_code != 401:
                return response, content
            challenge = hoba_challenge(response.headers.get("www-authenticate", ""))
            return self.post(path, b"", answer(challenge), method)

        lines = f"unknown: {request(HOBA_PATH)[0].status_code}\n"
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        form = {"pub": pem.decode(), "kidtype": "0", "kid": kid, "didtype": "0", "did": DEVICE}
        response, _ = self.post(
            WELL_KNOWN + "register", urllib.parse.urlencode(form).encode(),
            {"content-type": FORM})
        lines += f"registered: {response.headers.get('hobareg', 'no')}\n"
        lines += f"known: {request(HOBA_PATH)[0].status_code}\n"
        _, challenge = self.post(WELL_KNOWN + "getchal", b"", {})
        fresh = answer(challenge.decode().strip())
        _, challenge = self.post(WELL_KNOWN + "getchal", b"", {})
        other = answer(challenge.decode().strip(), "https://other.example:443")
        for name, credentials in (
            ("fresh challenge", fresh), ("used challenge", fresh), ("other origin", other),
        ):
            response, _ = self.post(HOBA_PATH, b"", credentials, "GET")
            lines += f"{name}: {response.status_code}\n"
        response, content = request(WELL_KNOWN + "logout", "POST")
        return response.status_code, lines.encode() + content


# ----------------------------------------------------------------- server


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hoba: HobaServer

    def setup(self) -> None:
        # In the thread of the connection.
        self.request.settimeout(TIMEOUT)
        self.request.do_handshake()
        super().setup()

    def answer(self, status: int, content: bytes, headers: dict[str, str]) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("content-length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def signed(self, body: bytes) -> None:
        request = SimpleNamespace(
            method=self.command, url=self.hoba.origin + self.path, headers=dict(self.headers))
        try:
            status, content = 200, b"signed by %s: %s\n" % (
                verify(request, CLIENT, REQUEST, body).encode(), body)
        except (HTTPMessageSignaturesException, KeyError) as error:
            print(f"refused: {error!r}", file=sys.stderr, flush=True)
            status, content = 403, b""
        headers: dict[str, str] = {}
        response = SimpleNamespace(status_code=status, headers=headers, request=request)
        sign(response, SERVER, SERVER_KEY, RESPONSE, content)
        self.answer(status, content, headers)

    def encrypted(self, body: bytes) -> None:
        if self.headers["content-encoding"] != "aes128gcm":
            # Not empty: http-ece writes no record then, which whitetext
            # refuses, since anybody could cut the content off there.
            status, content = 415, b"not encrypted\n"
        else:
            try:
                status, content = 200, b"decrypted: %s\n" % decrypt(body)
            except (http_ece.ECEException, KeyError):
                status, content = 400, b"not for this server\n"
        self.answer(status, encrypt(content), {"content-encoding": "aes128gcm"})

    def authenticated(self) -> None:
        device = self.hoba.authenticate(self.headers.get("authorization", ""))
        if device is None:
            field = f'HOBA challenge="{self.hoba.issue()}", max-age=0'
            self.answer(401, b"", {"www-authenticate": field})
        else:
            self.answer(200, f"hello {device}\n".encode(), {})

    def respond(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if self.path == SIGNED_PATH:
            self.signed(body)
        elif self.path == ENCRYPTED_PATH:
            self.encrypted(body)
        elif self.path in (HOBA_PATH, WELL_KNOWN + "logout"):
            self.authenticated()
        elif self.path == WELL_KNOWN + "getchal" and self.command == "POST":
            self.answer(200, self.hoba.issue().encode() + b"\r\n", {})
        elif self.path == WELL_KNOWN + "register" and self.command == "POST":
            status = self.hoba.register(body)
            self.answer(status, b"", {"hobareg": "regok"} if status == 201 else {})
        else:
            self.answer(404, b"", {})

    do_GET = do_POST = respond


def server(port: int, host: str) -> None:
    Handler.hoba = HobaServer(f"https://{host}:{port}")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain("/pki/server.crt", "/pki/server.key")
    listener = ThreadingHTTPServer(("", port), Handler)
    listener.socket = context.wrap_socket(
        listener.socket, server_side=True, do_handshake_on_connect=False)
    listener.serve_forever()


def main(arguments: list[str]) -> int:
    match arguments:
        case ["client", base, case]:
            status, content = Client(base).run(case)
            sys.stdout.write(f"{status}\n1.1\n{content.decode()}")
        case ["server", port, host]:
            server(int(port), host)
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
