# Python peer of the client identity scenarios (tests/e2e/identity.py): the
# Concealed authentication client and server of concealed_peer.py. The
# packages are pinned with their hashes in identity-requirements.txt and
# installed from wheels only.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
COPY identity-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/identity-requirements.txt
COPY concealed_peer.py /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
