"""Connection scenarios of the Docker end-to-end matrix: alternative
services (RFC 7838), and HTTP/2 connections that origins share (RFC 9113
§9.1.1) within the origins that a server lists (RFC 8336), also by secondary
certificates of the server (draft-ietf-httpbis-secondary-server-certs-03).

Every server answers with a line that tells which server it is, the HTTP
version, the TLS server name of the connection and the `Alt-Used` field. A
client sends one request after the other, and the lines tell which
connection each of them took: one that was opened for another origin has
the server name of that origin.

**Alternative services.** The origin advertises another server, and later
requests must reach that one with the server name of the origin and
`Alt-Used`; they stay at the origin when the client does not use
alternatives, when the alternative does not take connections, and when it
answers 421:

- `whitetext -> whitetext`, over HTTP/1.1 and h2;
- `whitetext -> nginx` (`peer/nginx-connections.conf`), the same;
- `whitetext -> node`, an `ALTSVC` frame of Node.js
  (`peer/connections_peer.mjs`), over h2;
- `curl -> whitetext` over HTTP/1.1 and `curl -> nginx`: the reference
  client with `--alt-svc`. It takes the field but not the frame, which
  whitetext sends over h2;
- `node -> whitetext`: Node.js shows the frame.

**Shared connections**, over h2: a client asks for origins that are names of
one container, with and without `ORIGIN` frames, and for one that a server
lists but that has no address; and servers that answer 421 to requests for
another host than the server name, as nginx does if it asks for client
certificates. Node.js, which has the frame of nghttp2, is the independent
server and client of it.

**Secondary certificates**, over h2: servers with a certificate for each of
three names prove on every connection that they have the one of the second
name (`-b`). A client that supports it then uses the connection for the second
name but not for the third, and one that does not has a connection for each.
whitetext meets `peer/certificates_peer.py`, an independent client and server
that makes and checks the exported authenticators (RFC 9261) with pyOpenSSL,
in both directions. An authenticator that is not for the connection makes the
client end it.

The peers are the same on every suite, so the scenarios run in the jobs of
one suite (`SUITE`), over the protocols with TLS.

`e2e.py run` calls `run()` after the client identity scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

SUITE = "nginx"
# The image of the Node.js client and server.
DOCKERFILE = "connections.Dockerfile"
IMAGE = "whitetext-e2e-peer:connections"
SCRIPT = "/opt/whitetext-e2e/connections_peer.mjs"
# The image of the Python client and server.
CERTIFICATES_DOCKERFILE = "certificates.Dockerfile"
CERTIFICATES_IMAGE = "whitetext-e2e-peer:certificates"
CERTIFICATES_SCRIPT = "/opt/whitetext-e2e/certificates_peer.py"
PROTOCOLS = ("http1-tls", "h2")
VERSIONS = {"http1-tls": "HTTP/1.1", "h2": "HTTP/2.0"}
# The port of the whitetext and Node.js servers, and those of nginx.
PORT = 8094
NGINX_ORIGIN_PORT = 8449
NGINX_SERVICE_PORT = 8450
NGINX_STRICT_PORT = 8451
# Nothing listens there.
CLOSED_PORT = 9
READY_TIMEOUT = 60
# A line of the output that may be anything: a client may still use the
# origin while it connects to the alternative.
ANY = "*"


@dataclass(frozen=True)
class Server:
    host: str
    # "whitetext", "node", "nginx" or "python".
    program: str
    port: int = PORT
    # The arguments after the port; see crates/whitetext-e2e/src/connections.rs,
    # peer/connections_peer.mjs and peer/certificates_peer.py.
    arguments: tuple[str, ...] = ()
    protocol: str = "h2"
    # The other names of its container.
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "curl", "whitetext", "node" or "python".
    client: str
    urls: tuple[str, ...]
    # The lines of the output.
    expected: tuple[str, ...]
    # The settings of the whitetext client.
    coalescing: str = "off"
    alternatives: bool = False
    # What the client's error says, if it has to fail.
    error: str = ""


def name(kind: str) -> str:
    return f"connections-{kind}"


def listed(kind: str) -> tuple[str, ...]:
    """The arguments of a server that lists two of its names (the second one
    has no address) and not `-c`."""
    return tuple(f"https://{name(kind)}-{other}:{PORT}" for other in ("b", "unresolved"))


def servers(protocol: str) -> list[Server]:
    def alternative(kind: str, to: str, port: int = PORT) -> Server:
        return Server(
            name(f"{kind}-{protocol}"), "whitetext", protocol=protocol,
            arguments=(kind, "any", f"{name(f'{to}-{protocol}')}:{port}"),
        )

    result = [
        alternative("origin", "service"),
        Server(name(f"service-{protocol}"), "whitetext", protocol=protocol,
               arguments=("service", "any", "-")),
        alternative("broken", "broken", CLOSED_PORT),
        alternative("misled", "refusing"),
        Server(name(f"refusing-{protocol}"), "whitetext", protocol=protocol,
               arguments=("refusing", "none", "-")),
    ]
    if protocol != "h2":
        return result

    def named(kind: str, program: str, *arguments: str, others: str = "b") -> Server:
        return Server(
            f"{name(kind)}-a", program, arguments=arguments,
            aliases=tuple(f"{name(kind)}-{other}" for other in others),
        )

    return result + [
        named("plain", "whitetext", "plain", "any", "-"),
        named("strict", "whitetext", "strict", "strict", "-"),
        named("alone", "whitetext", "alone", "any", "-", "-"),
        named("listed", "whitetext", "listed", "any", "-", *listed("listed"), others="bc"),
        named("node", "node", "node", f"{name('service-h2')}:{PORT}", *listed("node"),
              others="bc"),
    ]


def certified_servers() -> list[Server]:
    """The servers with a certificate for each name, which `gen-pki.sh` makes:
    they do not use the one of the other servers."""
    def certified(kind: str, program: str, *arguments: str) -> Server:
        return Server(
            f"{name(kind)}-a", program, arguments=(kind, *arguments),
            aliases=(f"{name(kind)}-b", f"{name(kind)}-c"),
        )

    return [
        certified("certified", "whitetext", "certified", "-"),
        certified("python", "python", "genuine"),
        certified("forged", "python", "forged"),
    ]


# nginx serves both protocols.
NGINX = Server(name("nginx-a"), "nginx", NGINX_ORIGIN_PORT, aliases=(name("nginx-b"),))
# The names of the servers, for the certificate of the run.
NAMES = tuple(
    host for server in (*(s for p in PROTOCOLS for s in servers(p)), NGINX)
    for host in (server.host, *server.aliases)
) + (name("listed-unresolved"), name("node-unresolved"))


def url(host: str, port: int = PORT) -> str:
    return f"https://{host}:{port}/"


def alternative_scenarios(protocol: str) -> list[Scenario]:
    version = VERSIONS[protocol]

    def line(server: str, host: str, used: str = "") -> str:
        return f"{server} {version} sni={host} alt-used={used}"

    def moves(client: str, server: str) -> Scenario:
        if server == "nginx":
            host, port, first, second = NGINX.host, NGINX_ORIGIN_PORT, "nginx-origin", "nginx"
            used = f"{host}:{NGINX_SERVICE_PORT}"
        elif server == "node":
            host, port, first, second = name("node-a"), PORT, "node", "service"
            used = f"{name('service-h2')}:{PORT}"
        else:
            host, port, first, second = name(f"origin-{protocol}"), PORT, "origin", "service"
            used = f"{name(f'service-{protocol}')}:{PORT}"
        return Scenario(
            f"{client} -> {server} ({protocol}, alternative service)", protocol, client,
            (url(host, port),) * 3, (line(first, host), ANY, line(second, host, used)),
            alternatives=True,
        )

    def stays(kind: str, label: str, alternatives: bool = True) -> Scenario:
        host = name(f"{kind}-{protocol}")
        return Scenario(
            f"whitetext -> whitetext ({protocol}, {label})", protocol, "whitetext",
            (url(host),) * 3, (line(kind, host),) * 3, alternatives=alternatives,
        )

    result = [
        moves("whitetext", "whitetext"), moves("whitetext", "nginx"), moves("curl", "nginx"),
        stays("origin", "alternatives not used", alternatives=False),
        stays("broken", "alternative without a server"),
        stays("misled", "alternative that answers 421"),
    ]
    if protocol == "h2":
        result.append(moves("whitetext", "node"))
    else:
        result.append(moves("curl", "whitetext"))
    return result


def sharing_scenarios() -> list[Scenario]:
    def scenario(
        server: str, kind: str, label: str, coalescing: str,
        requests: tuple[tuple[str, str], ...], port: int = PORT, answer: str = "",
    ) -> Scenario:
        """Each request has the host it is for and the one whose connection
        it must take."""
        return Scenario(
            f"whitetext -> {server} (h2, {label})", "h2", "whitetext",
            tuple(url(f"{name(kind)}-{host}", port) for host, _ in requests),
            tuple(f"{answer or kind} HTTP/2.0 sni={name(kind)}-{own} alt-used="
                  for _, own in requests),
            coalescing=coalescing,
        )

    shared, own = (("a", "a"), ("b", "a"), ("a", "a")), (("a", "a"), ("b", "b"), ("a", "a"))
    result = []
    for server, kind, port, answer in (
        ("whitetext", "plain", PORT, ""), ("nginx", "nginx", NGINX_SERVICE_PORT, ""),
    ):
        result += [
            scenario(server, kind, "shared connection", "address", shared, port, answer),
            scenario(server, kind, "connections not shared", "off", own, port, answer),
        ]
    for server, kind, port, answer in (
        ("whitetext", "strict", PORT, ""),
        ("nginx", "nginx", NGINX_STRICT_PORT, "nginx-strict"),
    ):
        result.append(scenario(
            server, kind, "421 on a shared connection", "address", own + (("b", "b"),), port,
            answer,
        ))
    result.append(scenario(
        "whitetext", "alone", "origin that is not listed", "address", own,
    ))
    for server, kind in (("whitetext", "listed"), ("node", "node")):
        result += [
            scenario(server, kind, "listed origins", "address",
                     (("a", "a"), ("b", "a"), ("c", "c"))),
            scenario(server, kind, "listed origin without an address", "origins",
                     (("a", "a"), ("unresolved", "a"), ("c", "c"))),
        ]
    return result


def node_scenarios() -> list[Scenario]:
    """What Node.js reads from the frames of whitetext and its own."""
    result = []
    for server, kind, altsvc in (("whitetext", "listed", ""), ("node", "node", "service-h2")):
        host = f"{name(kind)}-a"
        origins = sorted((f"https://{host}:{PORT}", *listed(kind)))
        lines = [f"{kind} HTTP/2.0 sni={host} alt-used="]
        lines += [f"origin {origin}" for origin in origins]
        if altsvc:
            lines.append(f'altsvc h2="{name(altsvc)}:{PORT}"; ma=60 on stream 1')
        result.append(Scenario(
            f"node -> {server} (h2, listed origins)", "h2", "node", (url(host),), tuple(lines),
        ))
    host = name("origin-h2")
    result.append(Scenario(
        "node -> whitetext (h2, alternative service)", "h2", "node", (url(host),),
        (f"origin HTTP/2.0 sni={host} alt-used=",
         f"origin https://{host}:{PORT}",
         f'altsvc h2="{name("service-h2")}:{PORT}" on stream 1'),
    ))
    return result


def certificate_scenarios() -> list[Scenario]:
    result = []
    for server, kind in (("whitetext", "certified"), ("python", "python")):
        for label, coalescing, connections in (
            ("secondary certificate", "certified", "aaca"),
            ("secondary certificate not used", "address", "abca"),
        ):
            result.append(Scenario(
                f"whitetext -> {server} (h2, {label})", "h2", "whitetext",
                tuple(url(f"{name(kind)}-{host}") for host in "abca"),
                tuple(f"{kind} HTTP/2.0 sni={name(kind)}-{own} alt-used="
                      for own in connections),
                coalescing=coalescing,
            ))
        names = " ".join(f"{name(k)}-b" for k in ("certified", "python", "forged"))
        result.append(Scenario(
            f"python -> {server} (h2, secondary certificate)", "h2", "python",
            (url(f"{name(kind)}-a"),),
            (f"{kind} HTTP/2.0 sni={name(kind)}-a alt-used=", f"certificate {names}"),
        ))
    result.append(Scenario(
        "whitetext -> python (h2, forged secondary certificate)", "h2", "whitetext",
        (url(f"{name('forged')}-a"),), (), coalescing="certified",
        error="invalid authenticator",
    ))
    return result


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`, in the order `run()` runs
    them."""
    result = []
    for protocol in PROTOCOLS:
        if protocol in protocols:
            result += alternative_scenarios(protocol)
    if "h2" in protocols:
        result += sharing_scenarios() + node_scenarios() + certificate_scenarios()
    return result


def check(scenario: Scenario, status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    if scenario.error:
        if status != 0 and scenario.error in errors:
            return None
        return f"exited with {status}: {errors.strip()}, expected {scenario.error!r}"
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    lines = output.splitlines()
    if len(lines) != len(scenario.expected):
        return f"{lines}, expected {list(scenario.expected)}"
    for line, expected in zip(lines, scenario.expected):
        if expected not in (ANY, line):
            return f"{line!r}, expected {expected!r}"
    return None


def server_command(server: Server, table: dict[str, Any]) -> list[str]:
    """The arguments of a server's container after its image."""
    if server.program == "nginx":
        return []
    if server.program == "node":
        return ["node", SCRIPT, "server", str(server.port), *server.arguments]
    if server.program == "python":
        return ["python", CERTIFICATES_SCRIPT, "server", str(server.port), *server.arguments]
    capability = table[server.protocol].capability
    return ["connections-server", capability, str(server.port), *server.arguments]


def start_servers(
    current: Any, images: dict[str, str], own: list[Server], table: dict[str, Any],
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Start every server and wait until each answers; raises RuntimeError
    when one does not."""
    for server in own:
        options = [o for alias in server.aliases for o in ("--network-alias", alias)]
        current.start_server(
            images[server.program], server.host, *server_command(server, table),
            options=tuple(options),
        )
    deadline = time.monotonic() + READY_TIMEOUT
    for server in own:
        while True:
            status, _, errors = current.curl_with(
                "http1-tls", "--output", "/dev/null", url(server.host, server.port)
            )
            if status == 0:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"{server.host} did not answer within {READY_TIMEOUT} s: {errors.strip()}"
                )
            sleep(1)


# A curl process for each URL: one alone would send every request on its
# first connection. They keep what servers advertise in a file.
CURL_SCRIPT = """
flag=$1; shift
for url in "$@"; do
    curl --silent --show-error --fail --max-time 10 --cacert /pki/ca.crt \\
        "$flag" --alt-svc /tmp/alt-svc "$url" || exit
done
"""


def client_command(scenario: Scenario, spec: Any) -> list[str]:
    """The arguments of a client's container after its image."""
    if scenario.client == "curl":
        return ["sh", "-c", CURL_SCRIPT, "sh", *spec.curl_flags, *scenario.urls]
    if scenario.client == "node":
        return ["node", SCRIPT, "client", *scenario.urls]
    if scenario.client == "python":
        host, port = scenario.urls[0].removeprefix("https://").rstrip("/").split(":")
        return ["python", CERTIFICATES_SCRIPT, "client", host, port]
    return [
        "connections-client", spec.capability, scenario.coalescing,
        "on" if scenario.alternatives else "off", *scenario.urls,
    ]


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    nginx_image: str,
    curl_image: str,
    log: Callable[[str], None],
) -> int:
    """Run the connection scenarios if `suite` is `SUITE`; return the
    failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table, `image` the `whitetext-e2e` image, `nginx_image` the suite's and
    `curl_image` curl's.
    """
    if suite != SUITE:
        return 0
    images = {
        "whitetext": image, "nginx": nginx_image, "node": IMAGE, "curl": curl_image,
        "python": CERTIFICATES_IMAGE,
    }
    own = scenarios(list(ports))
    needed = {protocols[protocol].capability for protocol in PROTOCOLS}
    if needed - capabilities:
        for scenario in own:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(needed - capabilities))} yet")
        return 0
    try:
        started = [s for p in PROTOCOLS if p in ports for s in servers(p)]
        if "h2" in ports:
            started += certified_servers()
        start_servers(current, images, [*started, NGINX], protocols)
    except RuntimeError as error:
        log(f"FAIL connections: {error}")
        return 1
    failures = 0
    for scenario in own:
        command = client_command(scenario, protocols[scenario.protocol])
        result = current.client(images[scenario.client], *command)
        failure = check(scenario, *result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures

