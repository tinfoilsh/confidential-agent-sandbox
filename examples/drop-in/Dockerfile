ARG BUNKER=ghcr.io/tinfoilsh/confidential-agent-sandbox/bunker
FROM ${BUNKER} AS bunker

FROM docker.io/library/python:3.12-slim
# The CLI pins sshd's attested host key and logs in as sandbox.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd -m -s /bin/bash sandbox \
    # Every login through the Perimeter comes from 127.0.0.1, so failed ones must not block it.
    && echo 'PerSourcePenaltyExemptList 127.0.0.1' > /etc/ssh/sshd_config.d/bunker.conf
COPY --from=bunker /tinfoil /tinfoil
ENTRYPOINT ["/tinfoil/tini", "--", "/tinfoil/bunker", "--"]
# The image's own command. This one only keeps the Bunker running for shells.
CMD ["sleep", "infinity"]
