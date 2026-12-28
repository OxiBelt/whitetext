# Python peer of the WebSocket compression scenarios (tests/e2e/wsinterop.py):
# websockets_peer.py, a client and an echo server on the websockets
# library, whose permessage-deflate (RFC 7692) uses zlib. The package is
# pinned with its hashes in websockets-requirements.txt and installed from
# wheels only.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY websockets-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/websockets-requirements.txt
COPY websockets_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
