# Python peer of the WebSocket compression scenarios (tests/e2e/wsinterop.py):
# websockets_peer.py, a client and an echo server on the websockets
# library, whose permessage-deflate (RFC 7692) uses zlib. The package is
# pinned with its hashes in websockets-requirements.txt and installed from
# wheels only.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
COPY websockets-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/websockets-requirements.txt
COPY websockets_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
