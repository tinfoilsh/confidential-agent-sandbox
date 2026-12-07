ARG BUNKER=ghcr.io/tinfoilsh/confidential-agent-sandbox/bunker
FROM ${BUNKER} AS bunker

FROM docker.io/library/python:3.12-slim
# The CLI pins sshd's attested host key, logs in as sandbox and makes owner calls with sudo and curl.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server sudo curl \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd -m -s /bin/bash sandbox \
    && echo 'sandbox ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/sandbox \
    # Every login through the Perimeter comes from 127.0.0.1, so failed ones must not block it.
    && echo 'PerSourcePenaltyExemptList 127.0.0.1' > /etc/ssh/sshd_config.d/bunker.conf \
    && ln -s /tinfoil/bunker /usr/local/bin/workspace-unlock
COPY --from=bunker /tinfoil /tinfoil
ENTRYPOINT ["/tinfoil/tini", "--", "/tinfoil/bunker", "--"]
# The image's own command. This one only keeps the Bunker running for shells.
CMD ["sleep", "infinity"]
