# Python peer of the secondary certificate scenarios (tests/e2e/
# connections.py): the HTTP/2 client and server of certificates_peer.py. The
# packages are pinned with their hashes in certificates-requirements.txt and
# installed from wheels only.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY certificates-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/certificates-requirements.txt
COPY certificates_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
