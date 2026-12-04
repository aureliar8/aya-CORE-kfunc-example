#!/usr/bin/env bash
# Run the test as root in vimto VMs, like epte's test-epte-loading-with-kernels.
set -euo pipefail
cd "$(dirname "$0")"
docker run --rm --privileged -v "$PWD/loader:/spike:ro" -v epte-spike-go:/go \
    -e KERNELS="${KERNELS:-6.6 6.12 6.18}" golang:1.26 bash -euc '
    apt-get -qq update >/dev/null && apt-get -qq install -y qemu-system-x86 >/dev/null
    command -v vimto >/dev/null || CGO_ENABLED=0 go install lmb.io/vimto@latest
    cd /spike
    for k in $KERNELS; do
        echo "== ci-kernels:$k"
        vimto -kernel "ghcr.io/cilium/ci-kernels:$k" -memory=1G -sudo exec -- \
            env PRIVILEGED=true ./loader.test -test.v
    done'
