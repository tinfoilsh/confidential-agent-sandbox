#!/bin/bash
# Install this boot's attested SSH key, unlock the disk, mount its state, and start systemd.
set -euo pipefail

disk=/mnt/disk
credentials=/run/workspace
local_mode=false
[[ ${1:-} != --local ]] || local_mode=true

umask 022
install -d -m 0711 "$credentials"
if "$local_mode"; then
    # dev/sandbox mounts its agent identity; local Podman has no attested CVM keys.
    ssh-keygen -q -t ed25519 -N '' -f "$credentials/host_key"
    install -m 0644 /run/perimeter/id.pub "$credentials/authorized_keys"
else
    # OpenSSH reads the PKCS#8 key the CVM attests, so sshd and reverse SSH prove the same key.
    install -m 0600 /run/tinfoil/keys/host-ssh/private_key.pem "$credentials/host_key"
    # Login authority comes only from the measured key, including on an existing disk.
    /usr/local/libexec/workspace-keys
fi
# Public launch configuration lets the owner reach this boot before unlocking it.
reverse=
unlock_config=/etc/ssh/sshd-unlock.conf
if [[ ${NO_MONITOR:-} == 1 ]]; then
    sed 's/ListenAddress 127.0.0.1/ListenAddress 0.0.0.0/' "$unlock_config" > "$credentials/sshd-unlock.conf"
    unlock_config=$credentials/sshd-unlock.conf
elif ! "$local_mode"; then
    (
        child=
        trap '[[ -z "$child" ]] || kill "$child" 2>/dev/null; exit 0' TERM INT
        while true; do
            /usr/bin/ssh -NT -F /etc/ssh/perimeter-reverse.conf perimeter &
            child=$!
            wait "$child" || true
            sleep 2 &
            child=$!
            wait "$child" || true
        done
    ) &
    reverse=$!
fi
bootstrap_ssh=
attestation=
trap 'kill ${reverse:+"$reverse"} ${bootstrap_ssh:+"$bootstrap_ssh"} ${attestation:+"$attestation"} 2>/dev/null; wait || true' EXIT
if ! "$local_mode" && [[ -S /run/tinfoil/volumes/workspace/control.sock ]]; then
    install -d -m 0755 /run/sshd
    /usr/sbin/sshd -D -e -f "$unlock_config" &
    bootstrap_ssh=$!
    /usr/local/libexec/workspace-attestation &
    attestation=$!
    while [[ -S /run/tinfoil/volumes/workspace/control.sock ]]; do
        kill -0 "$bootstrap_ssh" "$attestation"
        sleep 0.2
    done
    kill "$bootstrap_ssh"
    wait "$bootstrap_ssh" || true
    bootstrap_ssh=
fi
if ! "$local_mode"; then
    # A locked volume is a read-only placeholder; the worker mounts writable ext4.
    findmnt -rn -M "$disk" -t ext4 -O rw >/dev/null || { echo "workspace is not unlocked" >&2; exit 1; }
fi
# The image's own setup on the unlocked disk, before its services start.
prepare=/usr/local/libexec/workspace-prepare
[[ ! -x $prepare ]] || "$prepare"
if "$local_mode" || [[ ${NO_MONITOR:-} == 1 ]]; then
    # The image installs units in /etc, which takes precedence over /run masks.
    # A bind mount masks this boot without changing the persistent overlay.
    mount --bind /dev/null /etc/systemd/system/perimeter-reverse.service
    mount --bind /dev/null /etc/systemd/system/perimeter-route.service
fi
if [[ ${NO_MONITOR:-} == 1 ]]; then
    mount --bind /dev/null /etc/systemd/system/perimeter-network.service
else
    # Keep DNS inside the Perimeter's TUN, including while its SSH connection is down.
    printf 'nameserver 100.127.255.2\noptions timeout:1 attempts:2\n' > /etc/resolv.conf
fi
# Leave device management with the CVM, while its cgroup submount stays writable.
mount -o remount,bind,ro /sys
if [[ -n $reverse || -n $attestation ]]; then kill ${reverse:+"$reverse"} ${attestation:+"$attestation"}; fi
wait || true
trap - EXIT
exec /sbin/init
