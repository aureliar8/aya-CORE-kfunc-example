# kfunc + CO-RE from an Aya/Rust TC program

Minimal example: a Rust classifier (aya-ebpf, built like epte) turns the UAPI
`__sk_buff` into the kernel's `struct sk_buff` with the `bpf_cast_to_kern_ctx`
kfunc and reads the `ip_summed` bitfield. cilium/ebpf loads it (like epte's agent).

## How it works

rustc cannot emit CO-RE relocations (`preserve_access_index`) or kfunc externs
(`__ksym`), so the kernel-struct access is a few lines of C:

1. `ebpf/shim/skb.c` declares only the fields it reads, marked
   `preserve_access_index`, and the kfunc in a `.ksyms` section.
2. `ebpf/build.rs` compiles it to LLVM bitcode; bpf-linker links it into the
   Rust object, keeping the BTF and CO-RE relocations.
3. `ebpf/src/main.rs` calls it as `extern "C"` and passes the TC context.
4. At load, cilium/ebpf resolves the kfunc's BTF id and patches the field offsets
   from `/sys/kernel/btf/vmlinux`.

`bpf_cast_to_kern_ctx` returns a trusted pointer, so fields are read with plain
loads. `ip_summed` is a 2-bit bitfield, so it is read with libbpf's
`BPF_CORE_READ_BITFIELD` algorithm, where the shifts are relocated too.

## Requirements

- bpf-linker ≥ 0.12. Older versions drop the kfunc's BTF, so loading fails with
  `unsatisfied program reference` (fixed by aya-rs/bpf-linker 3b3ae92).
- Linux ≥ 6.2 for the kfunc (≥ 6.6 for the TCX attach used by the test).
- A GPL-compatible license string.
- CAP_PERFMON or CAP_SYS_ADMIN to read through the kernel pointer.

## Run

```sh
./build.sh                          # BPF object + Go test binary
KERNELS="6.6 6.12 6.18" ./run-vm.sh # vimto VMs on cilium ci-kernels
```

The test attaches to `lo` egress, sends a UDP packet with `SO_MARK`, and checks the
program's `bpf_printk` output in `/sys/kernel/tracing/trace`. It passes on 6.6.157,
6.12.111 and 6.18.53 with `ip_summed=3 mark=0x1234` (3 is `CHECKSUM_PARTIAL`).
