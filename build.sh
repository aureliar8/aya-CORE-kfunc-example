#!/usr/bin/env bash
# Needs nightly with rust-src, bpf-linker >= 0.12, clang and Go.
set -euo pipefail
cd "$(dirname "$0")"
(cd ebpf && cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core \
    --config 'build.rustflags=["-C", "debuginfo=2", "-C", "link-arg=--btf"]')
cp ebpf/target/bpfel-unknown-none/release/skb-spike loader/skb_spike.o
(cd loader && CGO_ENABLED=0 go test -c -o loader.test .)
