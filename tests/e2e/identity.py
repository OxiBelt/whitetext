"""Client identity scenarios of the Docker end-to-end matrix: the
`Client-Cert` field (RFC 9440) and the `Concealed` authentication scheme
(RFC 9729), which take the identity of a client from its TLS connection.

**Client certificates.** curl asks a TLS terminating reverse proxy for the
certificate that the server behind it got, with and without a certificate,
and with fields that forge one (`Client-Cert`, `Client-Cert-Chain` and
`Client_Cert`) or name it in `Connection`:

- `curl -> nginx -> whitetext`: nginx writes `Client-Cert`
  (`peer/nginx-identity.conf`) and `server::AcceptClientCert` reads it;
- `curl -> whitetext -> nginx`: `server::ForwardClientCert` writes it and
  nginx shows it as it came;
- `curl -> whitetext -> whitetext`: both, over HTTP/1.1 and h2c.

The answer must have the certificate of the connection or none, with its
chain in the last case, and the response `Vary: *` (RFC 9440 §2.4).

**Concealed authentication.** A client asks for a path that a server shows
only to those who prove a key that it knows, and to others as 404:

- `whitetext -> whitetext`, directly and through a whitetext frontend that
  passes the keying material on (`Concealed-Auth-Export`), with a key of
  each algorithm, the key of another ID and an unknown ID; and curl, which
  has no credentials;
- `python -> whitetext` and `whitetext -> python`: `peer/concealed_peer.py`,
  an independent client and server on pyOpenSSL, over HTTP/1.1 with TLS 1.3,
  TLS 1.2 and TLS 1.2 without the extended master secret, over which
  whitetext neither takes nor sends credentials (RFC 9729 §7). A proof that
  the Python client made for another connection is refused;
- `python -> python` checks the peer itself.

The peers are the same on every suite, so the scenarios run in the jobs of
one suite (`SUITE`), over the protocols with TLS. The certificates and keys
are those of the run's PKI (`gen-pki.sh`).

`e2e.py run` calls `run()` after the authentication scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

SUITE = "nginx"
# The image of the Python client and server.
DOCKERFILE = "identity.Dockerfile"
IMAGE = "whitetext-e2e-peer:identity"
SCRIPT = "/opt/whitetext-e2e/concealed_peer.py"
# The protocols with TLS, and the one of the Python peer.
PROTOCOLS = ("http1-tls", "h2")
PYTHON_PROTOCOL = "http1-tls"
# The port of every server that the harness starts, and those of the
# suite's server: the reverse proxy and the server that shows `Client-Cert`.
PORT = 8094
NGINX_PROXY_PORT = 8446
NGINX_BACKEND_PORT = 8085
# The paths and answers of the servers
# (crates/whitetext-e2e/src/identity.rs, peer/concealed_peer.py).
CERT_PATH = "/client-cert"
CONCEALED_PATH = "/concealed"
NO_CERT = "no certificate\n"
NOT_FOUND = "not found\n"
# The algorithms: a client's key has the ID `e2e-<name>`.
ALGORITHMS = ("ed25519", "p256", "rsa-pss")
# The TLS versions of the Python peer.
TLS = {"1.3": "TLS 1.3", "1.2": "TLS 1.2", "1.2-no-ems": "TLS 1.2 without EMS"}
WITHOUT_EMS = "1.2-no-ems"
READY_TIMEOUT = 60

# The host of the whitetext server behind the frontends.
BACKEND = "identity-backend"

# The requests about certificates: whether curl has one, and its fields.
FORGED = ("Client-Cert: :MAA=:", "Client-Cert-Chain: :MAA=:", "Client_Cert: :MAA=:")
CERT_CASES: dict[str, tuple[bool, tuple[str, ...]]] = {
    "certificate": (True, ()),
    "no certificate": (False, ()),
    "certificate, forged": (True, FORGED),
    "no certificate, forged": (False, FORGED),
    "certificate, in Connection": (True, ('Connection: client-cert, "x, client-cert"',)),
}
# HTTP/2 has no `Connection` field.
HTTP1_CASES = ("certificate, in Connection",)
CERT_ROUTES = ("nginx -> whitetext", "whitetext -> nginx", "whitetext -> whitetext")


def python_host(tls: str) -> str:
    """The host of the Python server that speaks only `tls`."""
    return "concealed-peer-" + tls.replace(".", "-")


# The names of the servers here that `e2e.ALIASES` does not make.
NAMES = tuple(python_host(tls) for tls in TLS)


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "curl", "whitetext" or "python".
    client: str
    # The host and port of the server.
    host: str
    path: str
    # The answer; "{certificate}" stands for curl's certificate in base64.
    status: int
    body: str
    port: int = PORT
    # The arguments of the client: for curl before the URL, for the others
    # (command, TLS version, algorithm, key ID).
    arguments: tuple[str, ...] = ()
    # The expected `Vary`, for curl.
    vary: str = ""


def cert_scenarios(protocol: str) -> list[Scenario]:
    result = []
    for route in CERT_ROUTES:
        host, port = {
            "nginx -> whitetext": ("server", NGINX_PROXY_PORT),
            "whitetext -> nginx": (f"frontend-nginx-{protocol}", PORT),
            "whitetext -> whitetext": (f"frontend-{protocol}", PORT),
        }[route]
        # The certificate and the length of its chain. curl sends the run's
        # authority too, which whitetext passes on (`chain`) and nginx not.
        chain = 1 if route == "whitetext -> whitetext" else 0
        shown, absent = f"{{certificate}} {chain}\n", NO_CERT
        if route == "whitetext -> nginx":
            shown, absent = ":{certificate}:\n", "\n"
        for case, (certificate, fields) in CERT_CASES.items():
            if case in HTTP1_CASES and protocol != "http1-tls":
                continue
            arguments: list[str] = []
            if certificate:
                arguments += ["--cert", "/pki/client.crt", "--key", "/pki/client.key"]
            for field in fields:
                arguments += ["--header", field]
            result.append(Scenario(
                f"curl -> {route} ({protocol}, {case})", protocol, "curl", host, CERT_PATH,
                200, shown if certificate else absent, port, tuple(arguments), "*",
            ))
    return result


def concealed(
    protocol: str, client: str, server: str, host: str, algorithm: str, *,
    label: str = "", tls: str = "1.3", key_id: str | None = None,
    known: bool = True, command: str = "client",
) -> Scenario:
    key_id = key_id or f"e2e-{algorithm}"
    label = label or f"concealed {algorithm}"
    return Scenario(
        f"{client} -> {server} ({protocol}, {label})", protocol, client, host,
        CONCEALED_PATH, 200 if known else 404,
        f"hello {key_id}\n" if known else NOT_FOUND,
        arguments=(command, tls, algorithm, key_id),
    )


def concealed_scenarios(protocol: str) -> list[Scenario]:
    own, frontend = f"identity-{protocol}", f"frontend-{protocol}"
    result = [Scenario(
        f"curl -> whitetext ({protocol}, no concealed credentials)", protocol, "curl", own,
        CONCEALED_PATH, 404, NOT_FOUND,
    )]
    for server, host in (("whitetext", own), ("whitetext -> whitetext", frontend)):
        for algorithm in ALGORITHMS:
            result.append(concealed(protocol, "whitetext", server, host, algorithm))
        result.append(concealed(
            protocol, "whitetext", server, host, "p256", key_id="e2e-ed25519",
            known=False, label="concealed, key of another ID",
        ))
        result.append(concealed(
            protocol, "whitetext", server, host, "ed25519", key_id="nobody",
            known=False, label="concealed, unknown ID",
        ))
    if protocol != PYTHON_PROTOCOL:
        return result
    for tls, version in TLS.items():
        peer = python_host(tls)
        result.append(concealed(
            protocol, "python", "python", peer, "ed25519", tls=tls,
            label=f"concealed ed25519, {version}",
        ))
        for algorithm in ALGORITHMS:
            label = f"concealed {algorithm}, {version}"
            for client, server, host in (
                ("python", "whitetext", own),
                ("python", "whitetext -> whitetext", frontend),
                ("whitetext", "python", peer),
            ):
                result.append(concealed(
                    protocol, client, server, host, algorithm, tls=tls,
                    known=tls != WITHOUT_EMS, label=label,
                ))
    for server, host in (
        ("python", python_host("1.3")), ("whitetext", own),
        ("whitetext -> whitetext", frontend),
    ):
        result.append(concealed(
            protocol, "python", server, host, "ed25519", command="replay", known=False,
            label="concealed, proof of another connection",
        ))
    return result


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`, in the order `run()` runs
    them."""
    result = []
    for protocol in PROTOCOLS:
        if protocol in protocols:
            result += cert_scenarios(protocol) + concealed_scenarios(protocol)
    return result


def check(
    scenario: Scenario, version: str, certificate: str, status: int, output: str,
    errors: str,
) -> str | None:
    """Check a client's result; the failure, or None. `certificate` is
    curl's certificate in base64."""
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    vary = ""
    if scenario.client == "curl":
        parts = output.rsplit("\n", 3)
        if len(parts) == 4:
            body, code, negotiated, vary = parts
    else:
        parts = output.split("\n", 2)
        if len(parts) == 3:
            code, negotiated, body = parts
    if len(parts) != (4 if scenario.client == "curl" else 3):
        return f"unexpected output {output!r}"
    if negotiated != version:
        return f"HTTP/{negotiated}, expected HTTP/{version}"
    expected = scenario.body.replace("{certificate}", certificate)
    if (code, body) != (str(scenario.status), expected):
        return f"{code} {body!r}, expected {scenario.status} {expected!r}"
    if vary != scenario.vary:
        return f"Vary: {vary!r}, expected {scenario.vary!r}"
    return None


def pem_to_base64(pem: str) -> str:
    """The base64 text of the first block of `pem`, on one line."""
    lines = pem.split("-----END", 1)[0].splitlines()
    return "".join(line.strip() for line in lines if not line.startswith("-----"))


def server_commands(protocols: list[str], table: dict[str, Any]) -> dict[str, list[str]]:
    """The arguments of each server's container by its host, with those
    that others need first; the Python servers' begin with `python`."""
    port = str(PORT)
    result = {BACKEND: ["identity-server", "h2c", port]}
    for protocol in PROTOCOLS:
        if protocol not in protocols:
            continue
        capability = table[protocol].capability
        result[f"identity-{protocol}"] = ["identity-server", capability, port]
        inner = "h2c" if protocol == "h2" else "http/1.1"
        result[f"frontend-{protocol}"] = [
            "identity-frontend", capability, port, inner, f"{BACKEND}:{PORT}",
        ]
        result[f"frontend-nginx-{protocol}"] = [
            "identity-frontend", capability, port, "http/1.1",
            f"server:{NGINX_BACKEND_PORT}",
        ]
    if PYTHON_PROTOCOL in protocols:
        for tls in TLS:
            result[python_host(tls)] = ["python", SCRIPT, "server", tls, port]
    return result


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
        scheme = "http" if host == BACKEND else "https"
        while True:
            status, _, errors = current.curl_with(
                "http1-tls", "--output", "/dev/null", f"{scheme}://{host}:{PORT}/"
            )
            if status == 0:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"{host} did not answer within {READY_TIMEOUT} s: {errors.strip()}"
                )
            sleep(1)


def client_command(scenario: Scenario, capability: str) -> list[str]:
    """The arguments of a client's container, after its image, or for curl
    after its protocol's."""
    url = f"https://{scenario.host}:{scenario.port}{scenario.path}"
    if scenario.client == "curl":
        return [
            *scenario.arguments,
            "--write-out", "\n%{http_code}\n%{http_version}\n%header{vary}", url,
        ]
    command, tls, algorithm, key_id = scenario.arguments
    if scenario.client == "whitetext":
        return ["concealed-client", capability, url, algorithm, key_id]
    return [
        "python", SCRIPT, command, tls, scenario.host, str(scenario.port), algorithm, key_id,
    ]


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    curl_image: str,
    log: Callable[[str], None],
) -> int:
    """Run the client identity scenarios if `suite` is `SUITE`; return the
    failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table, `image` the `whitetext-e2e` image and `curl_image` curl's.
    """
    if suite != SUITE:
        return 0
    own = scenarios(list(ports))
    needed = {protocols[name].capability for name in (*PROTOCOLS, "h2c", "http1")}
    if needed - capabilities:
        for scenario in own:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(needed - capabilities))} yet")
        return 0
    status, pem, errors = current.client(curl_image, "--silent", "file:///pki/client.crt")
    if status != 0:
        log(f"FAIL client identity: no client certificate: {errors.strip()}")
        return 1
    certificate = pem_to_base64(pem)
    try:
        start_servers(current, image, server_commands(list(ports), protocols))
    except RuntimeError as error:
        log(f"FAIL client identity: {error}")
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
        failure = check(scenario, spec.version, certificate, *result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
