#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK, bpf_printk, macros::classifier, programs::TcContext, EbpfContext,
};

/// Same layout as `struct skb_info` in shim/skb.c.
#[repr(C)]
struct SkbInfo {
    ip_summed: u32,
    mark: u32,
}

extern "C" {
    fn read_kernel_skb(ctx: *mut core::ffi::c_void, out: *mut SkbInfo);
}

#[classifier]
pub fn read_skb(ctx: TcContext) -> i32 {
    // Only log packets the test marked (via the UAPI __sk_buff view).
    if unsafe { (*ctx.skb.skb).mark } != 0 {
        let mut info = SkbInfo {
            ip_summed: 0,
            mark: 0,
        };
        unsafe {
            read_kernel_skb(ctx.as_ptr(), &mut info);
            // Shows up in /sys/kernel/tracing/trace_pipe.
            bpf_printk!(c"ip_summed=%u mark=0x%x", info.ip_summed, info.mark,1,1);
        }
    }
    TC_ACT_OK
}

// kfunc calls require a GPL-compatible license.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
