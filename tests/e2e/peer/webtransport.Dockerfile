# Python peer of the WebTransport scenarios (tests/e2e/webtransport.py):
# webtransport_peer.py, a client and a server of its own for WebTransport
# over HTTP/2 on the h2 library. The packages are pinned with their hashes
# in webtransport-requirements.txt and installed from wheels only.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY webtransport-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/webtransport-requirements.txt
COPY webtransport_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
