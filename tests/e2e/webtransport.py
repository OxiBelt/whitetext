"""WebTransport scenarios of the Docker end-to-end matrix: sessions over
HTTP/2 and TLS (draft-ietf-webtrans-http2-16) between whitetext and an
implementation of its own.

No server or client among the other peers speaks WebTransport over HTTP/2.
Its peer is the WebTransport image (`peer/webtransport.Dockerfile`,
`peer/webtransport_peer.py`): a client and a server with the capsules,
stream states and flow control of the draft on the Python h2 library. They
are the same on every suite, so they run in the jobs of one suite
(`SUITE`), once per architecture, over `h2`:

- `python -> python`: a baseline of the image and the script;
- `python -> whitetext`: the client against `whitetext-e2e
  webtransport-server` (`webtransport::Accept`);
- `whitetext -> python`: `whitetext-e2e webtransport-client`
  (`Client::webtransport_with`) against the server;
- `whitetext -> whitetext`: the same client against `webtransport-server`.

Both clients make the same checks (`CHECKS`), with windows of a few
kilobytes at both ends, which must grow while the data is on its way:

- `session`: the server chooses the application protocol;
- `echo`, and `bulk`: three streams at a time of 512 KiB each way;
- `unidirectional`: more streams than are allowed at first, each answered
  by one of the server's;
- `datagrams`; `reset`, `stop` and `drain`, which the server sends;
- `close`: each end sees the code and the message of the other;
- `refused`: 404 for another path and 403 for a page of another origin.

`e2e.py run` calls `run()` after the delta encoding scenarios.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Any, Callable

from wsinterop import wait

# The suite whose jobs run the scenarios.
SUITE = "nginx"
DOCKERFILE = "webtransport.Dockerfile"
IMAGE = "whitetext-e2e-peer:webtransport"
SCRIPT = "/opt/whitetext-e2e/webtransport_peer.py"
PORT = 8096
PROTOCOL = "h2"
# The hosts of the servers.
HOSTS = {"python": "webtransport-python-h2", "whitetext": "webtransport-h2"}
# What the clients check, in this order.
CHECKS = (
    "session", "echo", "bulk", "unidirectional", "datagrams", "reset", "stop", "drain",
    "close", "refused",
)


@dataclass(frozen=True)
class Scenario:
    client: str
    server: str

    @property
    def name(self) -> str:
        return f"{self.client} -> {self.server} ({PROTOCOL}, webtransport)"


def scenarios(suite: str, protocols: list[str]) -> list[Scenario]:
    """The scenarios of the suite's `protocols`."""
    if suite != SUITE or PROTOCOL not in protocols:
        return []
    return [Scenario(client, server) for client in HOSTS for server in HOSTS]


def check(status: int, output: str, errors: str) -> str | None:
    """Check a client's result; the failure, or None."""
    lines = output.splitlines()
    failed = [line for line in lines if not line.startswith("PASS ")]
    if failed:
        return "; ".join(failed)
    if status != 0:
        return f"the client exited with {status}: {errors.strip()}"
    if lines != [f"PASS {name}" for name in CHECKS]:
        return f"not all checks ran: {output!r}"
    return None


def run(
    current: Any, suite: str, ports: dict[str, int], capabilities: set[str],
    protocols: dict[str, Any], image: str, log: Callable[[str], None],
) -> int:
    """Run the scenarios if `suite` is `SUITE`; return the failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    planned = scenarios(suite, list(ports))
    if not planned:
        return 0
    spec = protocols[PROTOCOL]
    if spec.capability not in capabilities:
        for scenario in planned:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{spec.description} yet")
        return 0
    try:
        current.start_server(IMAGE, HOSTS["python"], "python", SCRIPT, "server", str(PORT))
        current.start_server(
            image, HOSTS["whitetext"], "webtransport-server", spec.capability, str(PORT),
        )
        for host in HOSTS.values():
            wait(current, PROTOCOL, f"https://{host}:{PORT}/")
    except (subprocess.CalledProcessError, RuntimeError) as error:
        for scenario in planned:
            log(f"FAIL {scenario.name}: {error}")
        return len(planned)
    failures = 0
    for scenario in planned:
        host = HOSTS[scenario.server]
        if scenario.client == "python":
            result = current.client(IMAGE, "python", SCRIPT, "client", host, str(PORT))
        else:
            result = current.client(
                image, "webtransport-client", spec.capability, f"https://{host}:{PORT}",
            )
        failure = check(*result)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
