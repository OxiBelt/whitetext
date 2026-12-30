"""Peer of the delta encoding scenarios (tests/e2e/deltas.py): a client and
a server of RFC 3229 whose deltas come from other implementations: `vcdiff`
(RFC 3284) from xdelta3, and `diffe` from GNU diff and ed. For `gdiff`
this script has its own code, written from the specification.

    delta_peer.py client <protocol> <base>
    delta_peer.py server <port> [tls]

Both servers of the scenarios, this one and `whitetext-e2e delta-server`
(crates/whitetext-e2e/src/deltas.rs), have the same resources, `/delta/text`
and `/delta/data`, in three versions with the entity tags "v1" to "v3", and
answer with the version after the one that `If-None-Match` names. The client
uses curl, checks each coding and prints a `PASS` or `FAIL` line for it.
"""

from __future__ import annotations

import gzip
import ssl
import struct
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CA = "/pki/ca.crt"
CERTIFICATE = "/pki/server.crt"
KEY = "/pki/server.key"

KINDS = ("text", "data")
VERSIONS = 3
CODINGS = ("vcdiff", "gdiff", "diffe")
# The flags of curl by protocol, in the harness's names.
CURL_FLAGS = {
    "http1": ("--http1.1",),
    "h2c": ("--http2-prior-knowledge",),
    "http1-tls": ("--http1.1",),
    "h2": ("--http2",),
}


def text(version: int) -> bytes:
    """`text` of deltas.rs."""
    lines = []
    for line in range(300):
        if 20 <= line < 25 and version >= 2:
            continue
        if line == 100:
            lines.append(f"version {version}")
        elif line == 250 and version == 3:
            lines.append(".")
            lines += [f"new line {new} of version {version}" for new in range(50)]
        else:
            lines.append(f"line {line} of the text")
    return "".join(line + "\n" for line in lines).encode()


def data(version: int) -> bytes:
    """`data` of deltas.rs."""
    state = 3229
    content = bytearray()
    for _ in range(16384):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        content.append(state >> 16 & 0xFF)
    if version >= 2:
        content[5000:5000] = bytes(300)
    if version == 3:
        content = content[8192:] + content[:8192]
    return bytes(content)


def content(kind: str, version: int) -> bytes:
    return text(version) if kind == "text" else data(version)


def tool(*command: str, stdin: bytes = b"", ok: tuple[int, ...] = (0,)) -> bytes:
    """Run a command and return its output."""
    done = subprocess.run(command, input=stdin, capture_output=True, timeout=20)
    if done.returncode not in ok:
        error = done.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"{command[0]} exited with {done.returncode}: {error}")
    return done.stdout


# `gdiff` (W3C NOTE-gdiff-19970901): a magic number and version, then
# commands that end with 0. 1 to 246 are followed by as many bytes of data,
# 247 and 248 by a length and data, 249 to 255 by an offset and a length.
GDIFF_MAGIC = b"\xd1\xff\xd1\xff\x04"
GDIFF_DATA = {247: ">H", 248: ">i"}
GDIFF_COPY = {
    249: ">HB", 250: ">HH", 251: ">Hi", 252: ">iB", 253: ">iH", 254: ">ii", 255: ">qi",
}


def gdiff_apply(base: bytes, delta: bytes) -> bytes:
    if not delta.startswith(GDIFF_MAGIC):
        raise ValueError("no gdiff header")
    at = len(GDIFF_MAGIC)
    result = bytearray()

    def read(form: str) -> tuple[int, ...]:
        nonlocal at
        values = struct.unpack_from(form, delta, at)
        at += struct.calcsize(form)
        return values

    while (command := read("B")[0]) != 0:
        if command in GDIFF_COPY:
            offset, length = read(GDIFF_COPY[command])
            if offset < 0 or length < 0 or offset + length > len(base):
                raise ValueError(f"copy of {length} bytes at {offset}")
            result += base[offset:offset + length]
        else:
            length = read(GDIFF_DATA[command])[0] if command in GDIFF_DATA else command
            if length < 0 or at + length > len(delta):
                raise ValueError(f"data of {length} bytes")
            result += delta[at:at + length]
            at += length
    if at != len(delta):
        raise ValueError("data after the end")
    return bytes(result)


def gdiff_encode(base: bytes, target: bytes) -> bytes:
    """A delta with every match of 16 bytes or more that the first
    occurrence in the base gives, and commands of the widest forms."""
    index: dict[bytes, int] = {}
    for offset in range(len(base) - 15):
        index.setdefault(base[offset:offset + 16], offset)
    delta = bytearray(GDIFF_MAGIC)
    new = bytearray()

    def flush() -> None:
        if new:
            delta.extend(struct.pack(">Bi", 248, len(new)) + new)
            new.clear()

    at = 0
    while at < len(target):
        offset = index.get(target[at:at + 16])
        if offset is None:
            new.append(target[at])
            at += 1
            continue
        length = 16
        while (at + length < len(target) and offset + length < len(base)
               and target[at + length] == base[offset + length]):
            length += 1
        flush()
        delta.extend(struct.pack(">Bqi", 255, offset, length))
        at += length
    flush()
    return bytes(delta) + b"\0"


def apply(coding: str, base: bytes, delta: bytes) -> bytes:
    """Apply a delta with the other implementation of the coding."""
    if coding == "gdiff":
        return gdiff_apply(base, delta)
    with tempfile.TemporaryDirectory() as directory:
        old, new = Path(directory, "old"), Path(directory, "new")
        old.write_bytes(base)
        if coding == "vcdiff":
            return tool("xdelta3", "-d", "-c", "-s", str(old), stdin=delta)
        # A script of `diff -e` changes the lines, but does not write them.
        tool("ed", "-s", str(old), stdin=delta + b"w " + bytes(new) + b"\n")
        return new.read_bytes()


def encode(coding: str, base: bytes, target: bytes) -> bytes | None:
    """Make a delta with the other implementation; None if the coding has
    none for the content."""
    if coding == "gdiff":
        return gdiff_encode(base, target)
    if coding == "diffe" and not (base.endswith(b"\n") and target.endswith(b"\n")):
        return None
    with tempfile.TemporaryDirectory() as directory:
        old, new = Path(directory, "old"), Path(directory, "new")
        old.write_bytes(base)
        new.write_bytes(target)
        if coding == "vcdiff":
            # No application header, checksum or secondary compression, which
            # RFC 3284 does not have or leaves open.
            return tool("xdelta3", "-e", "-c", "-A", "-n", "-S", "none",
                        "-s", str(old), str(new))
        # diff exits with 1 when the files differ.
        return tool("diff", "--text", "-e", str(old), str(new), ok=(0, 1))


def accepted(field: str) -> list[str]:
    """The names in `A-IM`, in order; the scenarios send no weights."""
    return [entry.split(";")[0].strip().lower() for entry in field.split(",") if entry.strip()]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def do_GET(self) -> None:
        kind = self.path.removeprefix("/delta/")
        if kind not in KINDS:
            self.answer(404, {}, b"")
            return
        known = self.headers.get("If-None-Match", "")
        tags = {f'"v{version}"': version for version in range(1, VERSIONS + 1)}
        base = tags.get(known, 0)
        version = min(base + 1, VERSIONS)
        fields = {"ETag": f'"v{version}"', "Cache-Control": "no-cache"}
        if base == VERSIONS:
            self.answer(304, fields, b"")
            return
        target = content(kind, version)
        fields["Content-Type"] = "text/plain" if kind == "text" else "application/octet-stream"
        names = accepted(self.headers.get("A-IM", ""))
        coding = next((name for name in names if name in CODINGS), None)
        delta = encode(coding, content(kind, base), target) if base and coding else None
        if coding is None or delta is None:
            self.answer(200, fields, target)
            return
        used = [coding]
        packed = gzip.compress(delta)
        if "gzip" in names[names.index(coding):] and len(packed) < len(delta):
            used.append("gzip")
            delta = packed
        fields |= {
            "IM": ", ".join(used), "Delta-Base": known, "Cache-Control": "no-store, im, no-cache",
        }
        self.answer(226, fields, delta)

    def answer(self, status: int, fields: dict[str, str], body: bytes) -> None:
        self.send_response(status, "IM Used" if status == 226 else None)
        for name, value in fields.items():
            self.send_header(name, value)
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def server(port: int, tls: bool) -> int:
    listener = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERTIFICATE, KEY)
        listener.socket = context.wrap_socket(listener.socket, server_side=True)
    listener.serve_forever()
    return 0


def get(protocol: str, url: str, fields: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    """Send a request with curl; the status, fields and content."""
    with tempfile.TemporaryDirectory() as directory:
        head, body = Path(directory, "head"), Path(directory, "body")
        body.touch()
        headers = [f"--header={name}: {value}" for name, value in fields.items()]
        tool("curl", "--silent", "--show-error", "--max-time", "10", "--cacert", CA,
             *CURL_FLAGS[protocol], *headers, "--dump-header", str(head),
             "--output", str(body), url)
        status, *lines = head.read_text("latin-1").splitlines()
        answer: dict[str, str] = {}
        for name, _, value in (line.partition(":") for line in lines if line):
            # Lines with the same name are one list.
            name, value = name.lower(), value.strip()
            answer[name] = f"{answer[name]}, {value}" if name in answer else value
        return int(status.split()[1]), answer, body.read_bytes()


def expect(what: str, value: object, expected: object) -> None:
    if value != expected:
        raise ValueError(f"{what} {value!r}, expected {expected!r}")


def whole(protocol: str, url: str, kind: str, base: int, manipulations: str) -> None:
    """The version after `base` comes as a 200."""
    fields = {"A-IM": manipulations} if manipulations else {}
    if base:
        fields["If-None-Match"] = f'"v{base}"'
    status, headers, body = get(protocol, url, fields)
    expect("status", status, 200)
    expect("ETag", headers.get("etag"), f'"v{base + 1}"')
    expect("IM", headers.get("im"), None)
    if body != content(kind, base + 1):
        raise ValueError(f"{len(body)} other bytes for version {base + 1}")


def delta(protocol: str, url: str, kind: str, base: int, coding: str, compress: bool) -> None:
    """The version after `base` comes as a delta that gives it."""
    manipulations = f"{coding}, gzip" if compress else coding
    status, headers, body = get(
        protocol, url, {"If-None-Match": f'"v{base}"', "A-IM": manipulations},
    )
    expect("status", status, 226)
    expect("ETag", headers.get("etag"), f'"v{base + 1}"')
    expect("Delta-Base", headers.get("delta-base"), f'"v{base}"')
    expect("IM", headers.get("im"), manipulations)
    directives = [d.strip() for d in headers.get("cache-control", "").split(",")]
    expect("Cache-Control", directives, ["no-store", "im", "no-cache"])
    if compress:
        body = gzip.decompress(body)
    old, new = content(kind, base), content(kind, base + 1)
    if apply(coding, old, body) != new:
        raise ValueError(f"the delta of {len(body)} bytes gives other content")
    if len(body) * 3 > len(new):
        raise ValueError(f"delta of {len(body)} bytes for {len(new)}")


def client(protocol: str, base: str) -> int:
    failed = 0
    checks = [(coding, kind) for coding in CODINGS for kind in KINDS]
    for coding, kind in [*checks, ("gzip", "text"), ("other", "text")]:
        url = f"{base}/delta/{kind}"
        try:
            whole(protocol, url, kind, 0, coding)
            for version in range(1, VERSIONS):
                if coding == "other":
                    # No delta coding of the server, or none at all.
                    whole(protocol, url, kind, version, "example-delta" if version == 1 else "")
                elif (coding, kind) == ("diffe", "data"):
                    # `ed` works on lines, and the content has none.
                    whole(protocol, url, kind, version, coding)
                elif coding != "gzip":
                    delta(protocol, url, kind, version, coding, False)
            if coding == "gzip":
                for name in CODINGS:
                    delta(protocol, url, kind, VERSIONS - 1, name, True)
            status, _, _ = get(
                protocol, url, {"If-None-Match": f'"v{VERSIONS}"', "A-IM": "vcdiff"},
            )
            expect("status of the current version", status, 304)
        except (ValueError, OSError, EOFError, struct.error, subprocess.SubprocessError) as error:
            print(f"FAIL {coding} {kind}: {error}")
            failed += 1
        else:
            print(f"PASS {coding} {kind}")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    match argv:
        case ["client", protocol, base] if protocol in CURL_FLAGS:
            return client(protocol, base)
        case ["server", port]:
            return server(int(port), False)
        case ["server", port, "tls"]:
            return server(int(port), True)
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
