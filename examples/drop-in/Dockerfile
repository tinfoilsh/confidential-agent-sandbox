ARG BUNKER=ghcr.io/tinfoilsh/confidential-agent-sandbox/bunker
FROM ${BUNKER} AS bunker

FROM docker.io/library/python:3.12-slim
# systemd runs the Bunker's services and the image's own; the CLI pins sshd's attested host key
# and logs in as sandbox.
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv openssh-server ca-certificates nftables iproute2 \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd -m -s /bin/bash sandbox \
    # Every login through the Perimeter comes from 127.0.0.1, so failed ones must not block it.
    && echo 'PerSourcePenaltyExemptList 127.0.0.1' > /etc/ssh/sshd_config.d/bunker.conf
COPY --from=bunker / /
ENTRYPOINT ["/entrypoint"]
