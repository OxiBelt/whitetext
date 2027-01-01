"""Message protection scenarios of the Docker end-to-end matrix: message
signatures (RFC 9421), encrypted content (RFC 8188), HOBA authentication
(RFC 7486) and Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01), each
as client and as server.

- `whitetext -> whitetext`, over HTTP/1.1 and HTTP/2 with TLS;
- `whitetext -> python` and `python -> whitetext`: `peer/protection_peer.py`,
  an independent client and server on the packages http-message-signatures,
  http-ece and cryptography, over HTTP/1.1 with TLS;
- `python -> python` checks the peer itself;
- `curl -> whitetext`: what a client gets that knows none of them.

The cases of the clients (`CASES`) are requests that a server accepts and
ones that it must refuse: signed with a key that it does not know or for
other content, encrypted with a key that it does not know or not encrypted.
The HOBA case registers a key, uses it with a challenge of a response and one
that it asked for, and logs out.

The Web Bot Auth cases (`bot` and the like) are requests of an agent whose URL
is a server of the other implementation: the server that gets the request
fetches the keys from there. They are signed, signed once the server asks for
it, signed with a key that the URL does not provide or for another path, and
sent twice. `bot-directory` checks the proof with which a server publishes the
keys.

The peers are the same on every suite, so the scenarios run in the jobs of
one suite (`SUITE`). The certificates and keys are those of the run's PKI
(`gen-pki.sh`).

`e2e.py run` calls `run()` after the client identity scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

SUITE = "nginx"
# The image of the Python client and server.
DOCKERFILE = "protection.Dockerfile"
IMAGE = "whitetext-e2e-peer:protection"
SCRIPT = "/opt/whitetext-e2e/protection_peer.py"
# The protocols with TLS, and the one of the Python peer.
PROTOCOLS = ("http1-tls", "h2")
PYTHON_PROTOCOL = "http1-tls"
PORT = 8095
PYTHON_HOST = "protection-peer"
# The names of the servers here that `e2e.ALIASES` does not make.
NAMES = (PYTHON_HOST,)
READY_TIMEOUT = 60

# What the HOBA case prints of its requests before the last one.
HOBA_LINES = (
    "unknown: 401\nregistered: regok\nknown: 200\n"
    "fresh challenge: 200\nused challenge: 401\nother origin: 401\n"
)
# The cases of the clients: the status and the content of the response, where
# "{client}" is the name of the client. A server says why it could not read
# content if it likes: `None`.
CASES: dict[str, tuple[int, str | None]] = {
    "signed": (200, "signed by e2e-client: a note\n"),
    "unknown-key": (403, ""),
    "changed": (400, None),
    "encrypted": (200, "decrypted: a note\n"),
    "unknown-content-key": (400, None),
    "plain": (415, None),
    "hoba": (200, HOBA_LINES + "hello {client}\n"),
    "bot": (200, "from {agent}\n"),
    "bot-asked": (200, "from {agent}\n"),
    "bot-other-key": (403, ""),
    "bot-changed": (403, ""),
    "bot-repeated": (429, ""),
    "bot-directory": (200, "1 with a proof\n"),
}
DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
# The Python server checks the content together with the signature.
PYTHON_SERVER = {"changed": 403}


@dataclass(frozen=True)
class CurlCase:
    name: str
    path: str
    status: int
    # The start of a field of the response.
    field: str
    value: str
    arguments: tuple[str, ...] = ()


CURL_CASES = (
    CurlCase("no signature", "/signed", 403, "accept-signature", 'sig1=("@method" "@target-uri"'),
    CurlCase("signed response", "/signed", 403, "signature-input", "sig1=("),
    CurlCase("plain content", "/encrypted", 415, "accept-encoding", "aes128gcm",
             ("--data", "a note")),
    CurlCase("encrypted response", "/encrypted", 200, "content-encoding", "aes128gcm"),
    CurlCase("no HOBA credentials", "/hoba", 401, "www-authenticate", "HOBA challenge="),
    CurlCase("fresh HOBA challenge", "/.well-known/hoba/getchal", 200, "cache-control",
             "no-store", ("--request", "POST")),
    CurlCase("HOBA registration without a key", "/.well-known/hoba/register", 400,
             "content-length", "0", ("--data", "kid=abc")),
    CurlCase("HOBA logout without credentials", "/.well-known/hoba/logout", 401,
             "www-authenticate", "HOBA challenge=", ("--request", "POST")),
    CurlCase("no agent", "/bots", 403, "accept-signature",
             'bot=("@authority" "signature-agent";key="bot");created;expires;nonce="'),
    CurlCase("keys of an agent", DIRECTORY_PATH, 200, "content-type",
             "application/http-message-signatures-directory+json"),
    CurlCase("head of the keys", DIRECTORY_PATH, 200, "signature-input",
             'key0=("@authority";req "content-digest")', ("--head",)),
)


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "curl", "whitetext" or "python".
    client: str
    host: str
    status: int
    # The content, or `None` for any.
    body: str | None
    # The case of the client.
    case: str = ""
    curl: CurlCase | None = None


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`, in the order `run()` runs
    them."""
    result = []
    for protocol in PROTOCOLS:
        if protocol not in protocols:
            continue
        own = f"protection-{protocol}"
        pairs = [("whitetext", "whitetext", own)]
        if protocol == PYTHON_PROTOCOL:
            pairs += [
                ("whitetext", "python", PYTHON_HOST),
                ("python", "whitetext", own),
                ("python", "python", PYTHON_HOST),
            ]
        for client, server, host in pairs:
            agent = f"protection-{PYTHON_PROTOCOL}" if server == "python" else PYTHON_HOST
            names = {"client": client, "agent": f"https://{agent}:{PORT}{DIRECTORY_PATH}"}
            for case, (status, body) in CASES.items():
                if server == "python":
                    status = PYTHON_SERVER.get(case, status)
                result.append(Scenario(
                    f"{client} -> {server} ({protocol}, {case})", protocol, client, host,
                    status, body and body.format(**names), case,
                ))
        for curl in CURL_CASES:
            result.append(Scenario(
                f"curl -> whitetext ({protocol}, {curl.name})", protocol, "curl", own,
                curl.status, None, curl=curl,
            ))
    return result


def server_commands(protocols: list[str], table: dict[str, Any]) -> dict[str, list[str]]:
    """The arguments of each server's container by its host; the Python
    server's begin with `python`."""
    result = {}
    for protocol in PROTOCOLS:
        if protocol in protocols:
            host = f"protection-{protocol}"
            result[host] = ["protection-server", table[protocol].capability, str(PORT), host]
    if PYTHON_PROTOCOL in protocols:
        result[PYTHON_HOST] = ["python", SCRIPT, "server", str(PORT), PYTHON_HOST]
    return result


def client_command(scenario: Scenario, capability: str) -> list[str]:
    """The arguments of a client's container, after its image, or for curl
    after its protocol's."""
    base = f"https://{scenario.host}:{PORT}"
    if scenario.curl is not None:
        return [
            *scenario.curl.arguments, "--output", "/dev/null",
            "--write-out", f"%{{http_code}}\n%{{http_version}}\n%header{{{scenario.curl.field}}}",
            base + scenario.curl.path,
        ]
    if scenario.client == "python":
        return ["python", SCRIPT, "client", base, scenario.case]
    return ["protection-client", capability, base, scenario.case]


def check(scenario: Scenario, version: str, status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    parts = output.split("\n", 2)
    if len(parts) != 3:
        return f"unexpected output {output!r}"
    code, negotiated, rest = parts
    if negotiated != version:
        return f"HTTP/{negotiated}, expected HTTP/{version}"
    if code != str(scenario.status):
        return f"{code} {rest!r}, expected {scenario.status}"
    if scenario.curl is not None and not rest.startswith(scenario.curl.value):
        return f"{scenario.curl.field}: {rest!r}, expected {scenario.curl.value!r}"
    if scenario.body is not None and rest != scenario.body:
        return f"{rest!r}, expected {scenario.body!r}"
    return None


def start_servers(
    current: Any, image: str, commands: dict[str, list[str]],
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Start every server and wait until each answers; raises RuntimeError
    when one does not."""
    for host, command in commands.items():
        current.start_server(IMAGE if command[0] == "python" else image, host, *command)
    deadline = time.monotonic() + READY_TIMEOUT
    for host in commands:
        while True:
            status, _, errors = current.curl_with(
                "http1-tls", "--output", "/dev/null", f"https://{host}:{PORT}/"
            )
            if status == 0:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"{host} did not answer within {READY_TIMEOUT} s: {errors.strip()}"
                )
            sleep(1)


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the message protection scenarios if `suite` is `SUITE`; return the
    failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    if suite != SUITE:
        return 0
    own = scenarios(list(ports))
    needed = {protocols[name].capability for name in PROTOCOLS}
    if needed - capabilities:
        for scenario in own:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(needed - capabilities))} yet")
        return 0
    try:
        start_servers(current, image, server_commands(list(ports), protocols))
    except RuntimeError as error:
        log(f"FAIL message protection: {error}")
        return 1
    failures = 0
    for scenario in own:
        spec = protocols[scenario.protocol]
        command = client_command(scenario, spec.capability)
        if scenario.client == "curl":
            result = current.curl_with(scenario.protocol, *command)
        else:
            result = current.client(
                IMAGE if scenario.client == "python" else image, *command
            )
        failure = check(scenario, spec.version, *result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
