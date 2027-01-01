# Python peer of the groupware scenarios (tests/e2e/groupware.py): the
# CalDAV and CardDAV client script groupware_client.py, with the caldav
# library, and Radicale, a CalDAV and CardDAV server (radicale.conf). The
# packages are pinned with their hashes in groupware-requirements.txt and
# installed from wheels only.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
COPY groupware-requirements.txt /opt/whitetext-e2e/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: -r /opt/whitetext-e2e/groupware-requirements.txt
COPY groupware_client.py radicale.conf radicale.htpasswd /opt/whitetext-e2e/
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
WORKDIR /tmp
