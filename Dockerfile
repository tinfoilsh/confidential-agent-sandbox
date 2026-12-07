# syntax=docker/dockerfile:1.6
#
# Confidential Ubuntu: a measured, CVM-admin interactive workspace.
# The base is digest-pinned for attestation.
#
# cvm_admin supplies the privileges for the inner daemon, not a host socket.
ARG BASE_IMAGE=docker.io/library/ubuntu:24.04@sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254

FROM golang:1.26-alpine@sha256:9ce231b28998b32e116927c61aa5c406183061d4f3f2d61b292c88e7f6bdf7ca AS build
ARG SING_BOX_VERSION=1.14.3
ARG SING_BOX_SHA256=e2bdf179c15a3652955dc44867e33ca0965c9c9b91b34267dcc5a5d639a5feee
RUN wget -qO /tmp/sing-box.tar.gz "https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-amd64.tar.gz" \
    && echo "${SING_BOX_SHA256}  /tmp/sing-box.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/sing-box.tar.gz -C /tmp \
    && install -D "/tmp/sing-box-${SING_BOX_VERSION}-linux-amd64/sing-box" /tinfoil/sing-box \
    && install -D -m 0644 "/tmp/sing-box-${SING_BOX_VERSION}-linux-amd64/LICENSE" /tinfoil/licenses/sing-box/LICENSE
COPY go.mod go.sum *.go /src/
WORKDIR /src
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o /tinfoil/bunker .

# Copied into another image, this makes it a Bunker; see examples/drop-in.
FROM scratch AS bunker
COPY --from=build /tinfoil /tinfoil
ADD --chmod=0755 --checksum=sha256:c5b0666b4cb676901f90dfcb37106783c5fe2077b04590973b885950611b30ee \
    https://github.com/krallin/tini/releases/download/v0.19.0/tini-static-amd64 /tinfoil/tini

FROM ${BASE_IMAGE}
ENV container=docker LANG=en_US.UTF-8
ARG DOCKER_VERSION=29.6.2
ARG DOCKER_SHA256=d6204aea92238e2453d5445c885b9d2e5eb8f82915568ec50edf9dbe12a3ac74
ARG BUILDX_VERSION=0.37.1
ARG BUILDX_SHA256=9447199cdb435f25880548343c128a4b6650e8891ee598905d8d29d39a8e359b

RUN yes | DEBIAN_FRONTEND=noninteractive unminimize \
    && rm -f /etc/dpkg/dpkg.cfg.d/docker-apt-speedup \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates p11-kit \
      pciutils \
      curl \
      git \
      less \
      vim-tiny \
      python3 \
      python3-venv \
      python3-pip \
      rsync htop tmux openssh-server iproute2 procps nftables \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd \
      sudo man-db manpages bash-completion locales dnsutils iputils-ping \
      cron logrotate util-linux \
    && locale-gen en_US.UTF-8 \
    && usermod -l sandbox -d /home/sandbox -m ubuntu && groupmod -n sandbox ubuntu \
    && groupadd -f docker \
    && usermod -aG adm,systemd-journal,docker -s /bin/bash sandbox \
    && passwd -l sandbox \
    && mkdir /workspace \
    && rm -f /usr/sbin/policy-rc.d \
    # Must stay a real directory: nix refuses a store reached through a symlink.
    && mkdir /nix \
    # Nothing here can move to a flag: nix builds through a hook that re-reads only this file.
    && mkdir -p /etc/nix \
    && printf '%s\n' \
      'experimental-features = nix-command flakes local-overlay-store read-only-local-store' \
      'store = local-overlay://?root=/&lower-store=local%3Froot%3D%2Ftinfoil%2Fmodels%2Fnix%26read-only%3Dtrue&upper-layer=/nix/store.upper&check-mount=false' \
      'flake-registry = /nix/var/nix/profiles/default/etc/nix/registry.json' \
      'build-users-group =' \
      'sandbox = false' \
      'substituters = https://cache.nixos.org' \
      > /etc/nix/nix.conf \
    && printf '%s\n' \
      '. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh' \
      '# Keep Ubuntu shell defaults; skip the toolchain interactive hooks.' \
      '_SANDBOX_SHELL_INITIALIZED=1' \
      '. /nix/var/nix/profiles/default/etc/profile.d/50-sandbox.sh' \
      '[ "$(id -u)" = 0 ] || export NIX_CONFIG="store = daemon"' \
      > /etc/profile.d/nix.sh \
    # perimeter shell supplies its own shell startup and identity prompt.
    && printf '%s\n' '[ -n "${MONITOR_CLIENT_PROFILE:-}" ] || . /etc/profile.d/nix.sh' >> /etc/bash.bashrc \
    && rm -f /etc/ssh/ssh_host_* \
    # PAM displays our static /etc/motd instead of Ubuntu's generated welcome.
    && rm -f /etc/update-motd.d/* /run/motd.dynamic /etc/legal \
    && echo 'session optional pam_motd.so noupdate' >> /etc/pam.d/runuser-l \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL --retry 3 "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz" -o /tmp/docker.tgz \
    && echo "${DOCKER_SHA256}  /tmp/docker.tgz" | sha256sum -c - \
    && tar -xzf /tmp/docker.tgz --strip-components=1 -C /usr/local/bin \
    && rm /tmp/docker.tgz \
    && mkdir -p /usr/local/lib/docker/cli-plugins \
    && curl -fsSL --retry 3 "https://github.com/docker/buildx/releases/download/v${BUILDX_VERSION}/buildx-v${BUILDX_VERSION}.linux-amd64" -o /usr/local/lib/docker/cli-plugins/docker-buildx \
    && echo "${BUILDX_SHA256}  /usr/local/lib/docker/cli-plugins/docker-buildx" | sha256sum -c - \
    && chmod 0755 /usr/local/lib/docker/cli-plugins/docker-buildx

COPY --chmod=0755 entrypoint.sh /entrypoint
COPY rootfs/ /
COPY --from=build /tinfoil/bunker /usr/local/libexec/workspace-attestation
COPY --from=build /tinfoil/sing-box /usr/local/bin/sing-box
COPY --from=build /tinfoil/licenses /usr/local/share/licenses
ARG SANDBOX_VERSION=dev
RUN sed -i "s/<VERSION>/${SANDBOX_VERSION}/" /etc/motd /etc/motd.perimeterless \
    && chmod 0440 /etc/sudoers.d/90-sandbox \
    && chmod 0755 /etc/ca-certificates/update.d/java-fresh \
    && mkdir /etc/ssl/certs/java && /etc/ca-certificates/update.d/java-fresh \
    # tinfoil-models.service fills these as sandbox, without sudo.
    && chown -R sandbox:sandbox /etc/opencode /etc/crush /etc/qwen-code /usr/local/share/tinfoil \
    && chmod 0755 /usr/local/bin/perimeter /usr/local/libexec/seed-agent-skills /usr/local/libexec/seed-agent-config \
    # The service binary also answers as these helpers, by name.
    && ln -s ../libexec/workspace-attestation /usr/local/bin/workspace-unlock \
    && ln -s workspace-attestation /usr/local/libexec/workspace-keys \
    && for script in /entrypoint /healthcheck.sh /usr/local/libexec/seed-agent-skills /etc/profile.d/zz-perimeter.sh /etc/profile.d/zz-nix-profile.sh; do \
         bash -n "$script" || exit 1; \
       done \
    && /usr/local/bin/perimeter run --help > /dev/null \
    && /usr/local/bin/perimeter mcp serve --help > /dev/null \
    && /usr/local/bin/perimeter catalog --help > /dev/null \
    && /usr/local/bin/perimeter policy propose --help > /dev/null \
    && /usr/local/bin/perimeter network --help > /dev/null

RUN systemctl disable ssh.socket \
    && systemctl enable ssh.service docker.service cron.service perimeter-network.service perimeter-reverse.service perimeter-route.service workspace-attestation.service tinfoil-models.timer \
    # The units resolve once the entrypoint links the pack's profile, so systemctl cannot enable them here.
    && ln -s /nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.service \
         /nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.socket /etc/systemd/system/ \
    && mkdir -p /etc/systemd/system/sockets.target.wants \
    && ln -s /etc/systemd/system/nix-daemon.socket /etc/systemd/system/sockets.target.wants/ \
    && systemctl mask systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket \
         systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
         systemd-resolved.service systemd-timesyncd.service console-getty.service \
    && systemctl set-default multi-user.target \
    && rm -f /etc/machine-id /var/lib/dbus/machine-id \
    && touch /etc/machine-id \
    && ln -s /etc/machine-id /var/lib/dbus/machine-id

EXPOSE 22
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/entrypoint"]
