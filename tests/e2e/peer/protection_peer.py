"""A client and a server of message signatures (RFC 9421), encrypted content
(RFC 8188), HOBA (RFC 7486) and Web Bot Auth
(draft-ietf-webbotauth-httpsig-protocol-01) over HTTP/1.1 with TLS, made of the
packages http-message-signatures, http-ece and cryptography and independent of
whitetext, for the scenarios of tests/e2e/protection.py.

    protection_peer.py client <base> <case>
    protection_peer.py server <port> <host>

The cases, paths, keys and answers are those of `whitetext-e2e
protection-client` and `protection-server`
(crates/whitetext-e2e/src/protection.rs and bots.rs), but the client registers a HOBA key
of its own. The other keys are those of the run's PKI (gen-pki.sh).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import json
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
import http_sf
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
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
BOTS_PATH = "/bots"
DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
DIRECTORY_TYPE = "application/http-message-signatures-directory+json"
# The servers whose directories have the key of the agent: that of whitetext
# fetches this one's, and this one fetches that of whitetext.
PYTHON_HOST = "protection-peer"
OWN_HOST = "protection-http1-tls"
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


# ---------------------------------------------------------- Web Bot Auth


def public_jwk(key: Any) -> dict[str, str]:
    """The required members of an Ed25519 key, in the order of RFC 7638."""
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"crv": "Ed25519", "kty": "OKP", "x": encode(raw)}


def thumbprint(jwk: dict[str, str]) -> str:
    required = {name: jwk[name] for name in ("crv", "kty", "x")}
    return encode(hashlib.sha256(json.dumps(required, separators=(",", ":")).encode()).digest())


class OneKey(HTTPSignatureKeyResolver):
    """A key pair, or its public half, by its thumbprint."""

    def __init__(self, public: Any, private: Any = None) -> None:
        self.public, self.private = public, private
        self.keyid = thumbprint(public_jwk(public))

    def resolve_public_key(self, key_id: str) -> Any:
        return self.public if key_id == self.keyid else None

    def resolve_private_key(self, key_id: str) -> Any:
        return self.private


def in_a_minute() -> datetime.datetime:
    return datetime.datetime.now() + datetime.timedelta(minutes=1)


def agent_key(new: bool = False) -> OneKey:
    """The key of the agent, or one that no URL provides."""
    if new:
        private = ed25519.Ed25519PrivateKey.generate()
    else:
        private = Keys().resolve_private_key(CLIENT_KEY)
    return OneKey(private.public_key(), private)


def component(name: str, parameters: dict[str, Any]) -> str:
    """The identifier of a component, whose parameters are Strings."""
    return f'"{name}"' + "".join(f';{key}="{value}"' for key, value in parameters.items())


def sign_as_agent(url: str, agent: str, key: OneKey, asked: str | None = None) -> dict[str, str]:
    """The fields with which the agent at the URL `agent` signs a GET of
    `url`, as the `Accept-Signature` field `asked` wants."""
    label, nonce = "agent", secrets.token_hex(16)
    components = ["@method", "@authority", "@path"]
    if asked is not None:
        fields = http_sf.parse(asked.encode(), tltype="dictionary")
        ((label, (wanted, parameters)),) = fields.items()
        if parameters["tag"] != "web-bot-auth":
            raise ValueError(asked)
        nonce = parameters.get("nonce", nonce)
        components += [component(*id) for id in wanted if id[0] not in components]
    own = component("signature-agent", {"key": label})
    if own not in components:
        components.append(own)
    headers = {"signature-agent": f'{label}="{agent}"'}
    HTTPMessageSigner(signature_algorithm=CLIENT, key_resolver=key).sign(
        SimpleNamespace(method="GET", url=url, headers=headers), key_id=key.keyid,
        expires=in_a_minute(), nonce=nonce, label=label, tag="web-bot-auth", include_alg=False,
        covered_component_ids=components)
    return headers


def provided_keys(url: str, response: Any, content: bytes) -> list[OneKey]:
    """The keys of the directory at `url`, each of which has signed it."""
    if response.status_code != 200 or response.headers["content-type"] != DIRECTORY_TYPE:
        raise ValueError(f"{url}: no directory")
    keys = []
    for jwk in json.loads(content)["keys"]:
        key = OneKey(ed25519.Ed25519PublicKey.from_public_bytes(decode(jwk["x"])))
        if jwk["kid"] != key.keyid:
            raise ValueError(f"{url}: {jwk['kid']} is not {key.keyid}")
        keys.append(key)
    for key in keys:
        verifier = HTTPMessageVerifier(signature_algorithm=CLIENT, key_resolver=key)
        results = verifier.verify(
            response, expect_tag="http-message-signatures-directory", body=content,
            require_components=('"@authority";req', "content-digest"))
        if [result.parameters["keyid"] for result in results] != [key.keyid]:
            raise ValueError(f"{url}: no proof")
    return keys


class BotServer:
    """Knows agents by the URLs that provide their keys."""

    def __init__(self, origin: str) -> None:
        self.origin = origin
        self.lock = threading.Lock()
        self.nonces: set[str] = set()

    def directory(self) -> tuple[bytes, dict[str, str]]:
        """The key of the agent, with the proof that it is of this server."""
        key = agent_key()
        jwk = public_jwk(key.public) | {"kid": key.keyid, "use": "sig"}
        content = json.dumps({"keys": [jwk]}).encode()
        headers = {"content-type": DIRECTORY_TYPE, "cache-control": "max-age=60"}
        request = SimpleNamespace(method="GET", url=self.origin + DIRECTORY_PATH, headers={})
        HTTPMessageSigner(signature_algorithm=CLIENT, key_resolver=key).sign(
            SimpleNamespace(status_code=200, headers=headers, request=request),
            key_id=key.keyid, expires=in_a_minute(), label="proof", include_alg=False,
            tag="http-message-signatures-directory",
            covered_component_ids=('"@authority";req',), body=content)
        return content, headers

    def ask(self) -> str:
        return ('asked=("@authority" "@path" "signature-agent";key="asked");created;expires'
                f';nonce="{secrets.token_hex(16)}";tag="web-bot-auth"')

    def check(self, request: Any) -> tuple[int, str]:
        """The status for `request`, and the URL of its agent."""
        fields = {name.lower(): value for name, value in request.headers.items()}
        try:
            signatures = http_sf.parse(fields["signature-input"].encode(), tltype="dictionary")
            ((label, (_, parameters)),) = signatures.items()
            agents = http_sf.parse(fields["signature-agent"].encode(), tltype="dictionary")
            url = agents[label][0]
            if not url.startswith("https://") or parameters["tag"] != "web-bot-auth":
                raise ValueError(url)
            base, _, path = url.removeprefix("https://").partition("/")
            response, content = Client(f"https://{base}").post(f"/{path}", b"", {}, "GET")
            for key in provided_keys(url, response, content):
                if key.keyid == parameters["keyid"]:
                    break
            else:
                raise ValueError(f"{url} does not provide the key")
            verifier = HTTPMessageVerifier(signature_algorithm=CLIENT, key_resolver=key)
            verifier.verify(
                request, expect_tag="web-bot-auth",
                require_components=("@authority", component("signature-agent", {"key": label})))
        except (HTTPMessageSignaturesException, KeyError, ValueError) as error:
            print(f"refused: {error!r}", file=sys.stderr, flush=True)
            return 403, ""
        with self.lock:
            if parameters["nonce"] in self.nonces:
                return 429, ""
            self.nonces.add(parameters["nonce"])
        return 200, url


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
        if case.startswith("bot"):
            return self.bot(case)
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

    def bot(self, case: str) -> tuple[int, bytes]:
        if case == "bot-directory":
            response, content = self.post(DIRECTORY_PATH, b"", {}, "GET")
            keys = provided_keys(self.base + DIRECTORY_PATH, response, content)
            return response.status_code, f"{len(keys)} with a proof\n".encode()
        name, _, port = self.address.partition(":")
        host = OWN_HOST if name == PYTHON_HOST else PYTHON_HOST
        agent = f"https://{host}:{port}{DIRECTORY_PATH}"
        key = agent_key(new=case == "bot-other-key")
        asked = None
        if case == "bot-asked":
            response, _ = self.post(BOTS_PATH, b"", {}, "GET")
            if response.status_code != 403:
                raise ValueError(f"{response.status_code} without a signature")
            asked = response.headers["accept-signature"]
        signed = self.base + ("/other" if case == "bot-changed" else BOTS_PATH)
        headers = sign_as_agent(signed, agent, key, asked)
        response, content = self.post(BOTS_PATH, b"", headers, "GET")
        if case == "bot-repeated" and response.status_code == 200:
            response, content = self.post(BOTS_PATH, b"", headers, "GET")
        return response.status_code, content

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
    bots: BotServer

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

    def of_bot(self) -> None:
        status, url = self.bots.check(SimpleNamespace(
            method=self.command, url=self.bots.origin + self.path, headers=dict(self.headers)))
        if status == 200:
            self.answer(status, f"from {url}\n".encode(), {})
        else:
            self.answer(status, b"", {"accept-signature": self.bots.ask()})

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
        elif self.path == BOTS_PATH:
            self.of_bot()
        elif self.path == DIRECTORY_PATH:
            self.answer(200, *self.bots.directory())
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
    Handler.bots = BotServer(f"https://{host}:{port}")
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
