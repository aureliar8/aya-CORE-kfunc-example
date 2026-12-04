/* Kernel struct access for the Rust program: rustc emits neither CO-RE
 * relocations nor __ksym externs, so these few lines live in C. */
typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;

/* Only the fields we read; the loader patches offsets from kernel BTF. */
struct sk_buff {
    __u8 ip_summed:2;
    __u32 mark;
} __attribute__((preserve_access_index));

extern void *bpf_cast_to_kern_ctx(void *ctx) __attribute__((section(".ksyms")));

/* libbpf's BPF_CORE_READ_BITFIELD: byte offset, load size and shifts are all
 * relocated (0 = byte offset, 1 = byte size, 4 = left shift, 5 = right shift). */
#define FIELD(s, f, kind) __builtin_preserve_field_info((s)->f, kind)
#define READ_BITFIELD(s, f) ({                                   \
    const void *p = (const void *)(s) + FIELD(s, f, 0);          \
    __u64 v = 0;                                                 \
    asm volatile("" : "=r"(p) : "0"(p));                         \
    switch (FIELD(s, f, 1)) {                                    \
    case 1: v = *(const __u8 *)p; break;                         \
    case 2: v = *(const unsigned short *)p; break;               \
    case 4: v = *(const __u32 *)p; break;                        \
    case 8: v = *(const __u64 *)p; break;                        \
    }                                                            \
    (v << FIELD(s, f, 4)) >> FIELD(s, f, 5);                     \
})

struct skb_info { __u32 ip_summed, mark; };

void read_kernel_skb(void *ctx, struct skb_info *out)
{
    /* Trusted pointer to the real struct sk_buff: plain loads, no probe_read. */
    struct sk_buff *skb = bpf_cast_to_kern_ctx(ctx);
    out->ip_summed = READ_BITFIELD(skb, ip_summed);
    out->mark = skb->mark;
}
