//! MuseOS kernel core: everything that runs *after* ExitBootServices.
//!
//! Once firmware boot services are gone we own the machine:
//!   * our own GDT (+ TSS with an IST stack for double faults)
//!   * our own IDT: CPU exceptions, timer IRQ0, PS/2 keyboard IRQ1
//!   * 8259 PIC remapped to vectors 32/40, PIT at 100 Hz
//!   * PS/2 keyboard scancode translation into a lock-free ring buffer
//!   * COM1 serial logging (the kernel's debug console)
//!   * a physical frame allocator (bitmap over the UEFI memory map)
//!   * a free-list heap allocator backing `alloc` (Vec/String/Box)
//!
//! No external crates. Interrupt entry stubs are written in global_asm
//! because stable Rust has no x86-interrupt ABI; the stubs save all GPRs
//! and XMM registers, then call a Rust dispatcher.

use core::alloc::{GlobalAlloc, Layout};
#[allow(unused_imports)]
use core::fmt::Write as _;
use core::arch::global_asm;

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Port I/O
// ---------------------------------------------------------------------------

#[inline]
pub unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
}

#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
    v
}

#[inline]
pub unsafe fn outw(port: u16, val: u16) {
    core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack));
}

#[inline]
pub fn io_wait() {
    unsafe { outb(0x80, 0) }
}

#[inline]
pub fn cli() {
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) }
}

#[inline]
pub fn sti() {
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) }
}

#[inline]
pub fn hlt() {
    unsafe { core::arch::asm!("hlt", options(nomem, nostack)) }
}

// ---------------------------------------------------------------------------
// COM1 serial console (0x3F8) — kernel debug log
// ---------------------------------------------------------------------------

const COM1: u16 = 0x3F8;

pub fn serial_init() {
    unsafe {
        outb(COM1 + 1, 0x00); // disable serial interrupts
        outb(COM1 + 3, 0x80); // DLAB on
        outb(COM1, 0x01); // divisor 1 => 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1, DLAB off
        outb(COM1 + 2, 0xC7); // FIFO enable + clear, 14-byte threshold
        outb(COM1 + 4, 0x0B); // DTR + RTS + OUT2
    }
}

pub fn serial_write_byte(b: u8) {
    unsafe {
        // Wait for transmit holding register empty (bounded, never hang).
        let mut spins = 0u32;
        while inb(COM1 + 5) & 0x20 == 0 {
            spins += 1;
            if spins > 1_000_000 {
                return;
            }
            core::hint::spin_loop();
        }
        outb(COM1, b);
    }
}

pub fn serial_write_str(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            serial_write_byte(b'\r');
        }
        serial_write_byte(b);
    }
}

pub struct Serial;

impl core::fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        serial_write_str(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!($crate::kernel::Serial, $($arg)*);
    }};
}

// ---------------------------------------------------------------------------
// Boot information gathered before ExitBootServices
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct MemRegion {
    pub ty: u32,
    pub phys: u64,
    pub pages: u64,
}

pub const MAX_REGIONS: usize = 160;

pub struct BootInfo {
    pub regions: [MemRegion; MAX_REGIONS],
    pub region_count: usize,
    pub total_usable_bytes: u64,
    pub total_bytes: u64,
    pub rsdp: u64,
}

static mut BOOT_INFO: BootInfo = BootInfo {
    regions: [MemRegion { ty: 0, phys: 0, pages: 0 }; MAX_REGIONS],
    region_count: 0,
    total_usable_bytes: 0,
    total_bytes: 0,
    rsdp: 0,
};

pub fn boot_info() -> &'static BootInfo {
    unsafe { &*ptr::addr_of!(BOOT_INFO) }
}

/// UEFI memory type 7 = EfiConventionalMemory (free RAM).
pub const MEM_CONVENTIONAL: u32 = 7;

// ---------------------------------------------------------------------------
// Physical frame allocator: bitmap, 4 KiB frames, covers up to 4 GiB.
// All frames start "used"; only conventional-memory frames are freed.
// Firmware runtime / ACPI / MMIO / our own image are never conventional,
// so they can never be handed out.
// ---------------------------------------------------------------------------

pub const FRAME_SIZE: u64 = 4096;
const MAX_FRAMES: usize = 1_048_576; // 4 GiB
static mut FRAME_BITMAP: [u64; MAX_FRAMES / 64] = [u64::MAX; MAX_FRAMES / 64];
static FREE_FRAMES: AtomicUsize = AtomicUsize::new(0);
static TOTAL_FRAMES: AtomicUsize = AtomicUsize::new(0);

fn frame_set_used(frame: usize, used: bool) {
    unsafe {
        let word = &mut (*ptr::addr_of_mut!(FRAME_BITMAP))[frame / 64];
        if used {
            *word |= 1u64 << (frame % 64);
        } else {
            *word &= !(1u64 << (frame % 64));
        }
    }
}

fn frame_is_used(frame: usize) -> bool {
    unsafe { (*ptr::addr_of!(FRAME_BITMAP))[frame / 64] >> (frame % 64) & 1 == 1 }
}

fn init_frame_allocator(info: &BootInfo) {
    let mut free = 0usize;
    let mut total = 0usize;
    for r in &info.regions[..info.region_count] {
        if r.ty != MEM_CONVENTIONAL {
            continue;
        }
        // Only whole frames fully inside the region.
        let start = (r.phys + FRAME_SIZE - 1) / FRAME_SIZE;
        let end = (r.phys + r.pages * FRAME_SIZE) / FRAME_SIZE;
        let mut f = start;
        while f < end && (f as usize) < MAX_FRAMES {
            if frame_is_used(f as usize) {
                frame_set_used(f as usize, false);
                free += 1;
            }
            total += 1;
            f += 1;
        }
    }
    FREE_FRAMES.store(free, Ordering::SeqCst);
    TOTAL_FRAMES.store(total, Ordering::SeqCst);
}

pub fn free_frames() -> usize {
    FREE_FRAMES.load(Ordering::SeqCst)
}

pub fn total_frames() -> usize {
    TOTAL_FRAMES.load(Ordering::SeqCst)
}

/// Allocate `n` contiguous frames; returns physical (= virtual, identity
/// mapped) base address. First-fit scan.
pub fn alloc_frames(n: usize) -> Option<u64> {
    if n == 0 {
        return None;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for f in 0..MAX_FRAMES {
        if frame_is_used(f) {
            run_len = 0;
            run_start = f + 1;
        } else {
            if run_len == 0 {
                run_start = f;
            }
            run_len += 1;
            if run_len >= n {
                for i in run_start..run_start + n {
                    frame_set_used(i, true);
                }
                FREE_FRAMES.fetch_sub(n, Ordering::SeqCst);
                return Some(run_start as u64 * FRAME_SIZE);
            }
        }
    }
    None
}

#[allow(dead_code)]
pub fn free_frames_at(addr: u64, n: usize) {
    let start = (addr / FRAME_SIZE) as usize;
    for i in start..start + n {
        if i < MAX_FRAMES && frame_is_used(i) {
            frame_set_used(i, false);
            FREE_FRAMES.fetch_add(1, Ordering::SeqCst);
        }
    }
}

// ---------------------------------------------------------------------------
// Kernel heap: first-fit free-list allocator over frames from the frame
// allocator, implementing GlobalAlloc so `alloc` (Vec/String/Box) works.
// ---------------------------------------------------------------------------

const HEAP_FRAMES: usize = 512; // 2 MiB
static mut HEAP_BASE: usize = 0;
static mut HEAP_SIZE: usize = 0;
static HEAP_LOCK: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct BlockHeader {
    size: usize, // total block size including header, multiple of 16
    free: bool,
    _pad: [usize; 2],
}
// 32-byte header: back-offset for dealloc lives at ptr-8, inside the
// header padding, never overwriting the free flag.
const HEADER_SIZE: usize = 32;

fn heap_lock() {
    while HEAP_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}
fn heap_unlock() {
    HEAP_LOCK.store(false, Ordering::Release);
}

fn init_heap() -> bool {
    match alloc_frames(HEAP_FRAMES) {
        Some(base) => unsafe {
            *ptr::addr_of_mut!(HEAP_BASE) = base as usize;
            *ptr::addr_of_mut!(HEAP_SIZE) = HEAP_FRAMES * FRAME_SIZE as usize;
            let hdr = base as *mut BlockHeader;
            (*hdr).size = HEAP_FRAMES * FRAME_SIZE as usize;
            (*hdr).free = true;
            true
        },
        None => false,
    }
}

pub fn heap_stats() -> (usize, usize) {
    // (used, total) in bytes; scans block list.
    heap_lock();
    let (base, size) = unsafe {
        (
            *ptr::addr_of!(HEAP_BASE),
            *ptr::addr_of!(HEAP_SIZE),
        )
    };
    let mut used = 0usize;
    if base != 0 {
        let mut off = 0usize;
        while off + HEADER_SIZE <= size {
            let hdr = unsafe { &*((base + off) as *const BlockHeader) };
            if hdr.size == 0 || hdr.size % 16 != 0 {
                break;
            }
            if !hdr.free {
                used += hdr.size;
            }
            off += hdr.size;
        }
    }
    heap_unlock();
    (used, size)
}

struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let need = (layout.size() + HEADER_SIZE + align + 15) & !15;
        heap_lock();
        let base = *ptr::addr_of!(HEAP_BASE);
        let size = *ptr::addr_of!(HEAP_SIZE);
        if base == 0 {
            heap_unlock();
            return ptr::null_mut();
        }
        let mut off = 0usize;
        while off + HEADER_SIZE <= size {
            let hdr = &mut *((base + off) as *mut BlockHeader);
            if hdr.size == 0 {
                break;
            }
            if hdr.free && hdr.size >= need {
                // Split if the remainder can hold another block.
                if hdr.size >= need + HEADER_SIZE + 16 {
                    let rest = &mut *((base + off + need) as *mut BlockHeader);
                    rest.size = hdr.size - need;
                    rest.free = true;
                    hdr.size = need;
                }
                hdr.free = false;
                let raw = base + off + HEADER_SIZE;
                let aligned = (raw + align - 1) & !(align - 1);
                // Store distance back to block start just before the pointer.
                *((aligned - 8) as *mut usize) = aligned - (base + off);
                heap_unlock();
                return aligned as *mut u8;
            }
            off += hdr.size;
        }
        heap_unlock();
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, p: *mut u8, _layout: Layout) {
        if p.is_null() {
            return;
        }
        heap_lock();
        let base = *ptr::addr_of!(HEAP_BASE);
        let size = *ptr::addr_of!(HEAP_SIZE);
        let back = *((p as usize - 8) as *const usize);
        let block_start = p as usize - back;
        if block_start >= base && block_start < base + size {
            let hdr = &mut *(block_start as *mut BlockHeader);
            hdr.free = true;
            // Coalesce with following free blocks.
            loop {
                let next_off = (block_start - base) + hdr.size;
                if next_off + HEADER_SIZE > size {
                    break;
                }
                let next = &*((base + next_off) as *const BlockHeader);
                if next.free && next.size != 0 {
                    hdr.size += next.size;
                } else {
                    break;
                }
            }
        }
        heap_unlock();
    }
}

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator;

// ---------------------------------------------------------------------------
// GDT + TSS (IST1 stack for double fault)
// ---------------------------------------------------------------------------

#[repr(align(16))]
#[allow(dead_code)]
struct Stack([u8; 16384]);
static mut DF_STACK: Stack = Stack([0; 16384]);
static mut KERNEL_STACK: Stack = Stack([0; 16384]);

static mut GDT: [u64; 7] = [0; 7];
static mut TSS: [u8; 104] = [0; 104];

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

extern "C" {
    fn muse_load_gdt(ptr: *const DescriptorTablePointer);
    fn muse_load_idt(ptr: *const DescriptorTablePointer);
}

global_asm!(
    r#"
    .global muse_load_gdt
    muse_load_gdt:
        lgdt [rcx]
        push 0x08
        lea rax, [rip + .Lmuse_cs_flush]
        push rax
        retfq
    .Lmuse_cs_flush:
        mov ax, 0x10
        mov ds, ax
        mov es, ax
        mov fs, ax
        mov gs, ax
        mov ss, ax
        mov ax, 0x18
        ltr ax
        ret

    .global muse_load_idt
    muse_load_idt:
        lidt [rcx]
        ret
    "#
);

fn gdt_entry(base: u32, limit: u32, access: u8, flags: u8) -> u64 {
    let mut e: u64 = 0;
    e |= (limit as u64) & 0xFFFF;
    e |= ((base as u64) & 0xFFFFFF) << 16;
    e |= (access as u64) << 40;
    e |= (((limit as u64) >> 16) & 0xF) << 48;
    e |= (flags as u64 & 0xF) << 52;
    e |= (((base as u64) >> 24) & 0xFF) << 56;
    e
}

fn init_gdt() {
    unsafe {
        // TSS: rsp0 at offset 4, IST1 at offset 36.
        let tss = ptr::addr_of_mut!(TSS);
        let rsp0 = ptr::addr_of!(KERNEL_STACK) as u64 + 16384;
        let ist1 = ptr::addr_of!(DF_STACK) as u64 + 16384;
        ptr::write_unaligned((*tss).as_mut_ptr().add(4) as *mut u64, rsp0);
        ptr::write_unaligned((*tss).as_mut_ptr().add(36) as *mut u64, ist1);

        let gdt = &mut *ptr::addr_of_mut!(GDT);
        gdt[0] = 0; // null
        gdt[1] = gdt_entry(0, 0xFFFFF, 0x9A, 0xA); // kernel code, 64-bit (L=1,G=1)
        gdt[2] = gdt_entry(0, 0xFFFFF, 0x92, 0xC); // kernel data
        // TSS descriptor spans two entries.
        let tss_base = tss as u64;
        let tss_limit = (core::mem::size_of::<[u8; 104]>() - 1) as u32;
        gdt[3] = gdt_entry(tss_base as u32, tss_limit, 0x89, 0x0);
        gdt[4] = tss_base >> 32;

        let ptr_desc = DescriptorTablePointer {
            limit: (core::mem::size_of_val(&*ptr::addr_of!(GDT)) - 1) as u16,
            base: ptr::addr_of!(GDT) as u64,
        };
        muse_load_gdt(&ptr_desc);
    }
}

// ---------------------------------------------------------------------------
// IDT + interrupt stubs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
#[repr(C)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        IdtEntry {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }
    fn new(handler: u64, ist: u8) -> Self {
        IdtEntry {
            offset_low: handler as u16,
            selector: 0x08,
            ist,
            type_attr: 0x8E, // present, ring 0, interrupt gate
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::missing(); 256];

/// Register frame built by the asm stubs (see global_asm below).
#[repr(C)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

macro_rules! stub_addrs {
    ($($name:ident),*) => {
        extern "C" { $(fn $name();)* }
    };
}
stub_addrs!(
    muse_isr0, muse_isr1, muse_isr2, muse_isr3, muse_isr4, muse_isr5, muse_isr6,
    muse_isr7, muse_isr8, muse_isr10, muse_isr11, muse_isr12, muse_isr13,
    muse_isr14, muse_isr16, muse_isr17, muse_isr18, muse_isr19, muse_isr20,
    muse_isr21, muse_isr32, muse_isr33, muse_isr34, muse_isr35, muse_isr36,
    muse_isr37, muse_isr38, muse_isr39, muse_isr40, muse_isr41, muse_isr42,
    muse_isr43, muse_isr44, muse_isr45, muse_isr46, muse_isr47
);

// Stubs normalise the stack to [vector, error_code] (pushing a dummy 0
// error code where the CPU doesn't), save all GPRs + XMM0-15, then call
// the Rust dispatcher with rcx = pointer to InterruptFrame (Microsoft
// x64 calling convention, as used by the UEFI target).
global_asm!(
    r#"
    .macro ISR_NOERR num
    .global muse_isr\num
    muse_isr\num:
        push 0
        push \num
        jmp muse_isr_common
    .endm
    .macro ISR_ERR num
    .global muse_isr\num
    muse_isr\num:
        push \num
        jmp muse_isr_common
    .endm

    ISR_NOERR 0
    ISR_NOERR 1
    ISR_NOERR 2
    ISR_NOERR 3
    ISR_NOERR 4
    ISR_NOERR 5
    ISR_NOERR 6
    ISR_NOERR 7
    ISR_ERR   8
    ISR_ERR   10
    ISR_ERR   11
    ISR_ERR   12
    ISR_ERR   13
    ISR_ERR   14
    ISR_NOERR 16
    ISR_ERR   17
    ISR_NOERR 18
    ISR_NOERR 19
    ISR_NOERR 20
    ISR_ERR   21
    ISR_NOERR 32
    ISR_NOERR 33
    ISR_NOERR 34
    ISR_NOERR 35
    ISR_NOERR 36
    ISR_NOERR 37
    ISR_NOERR 38
    ISR_NOERR 39
    ISR_NOERR 40
    ISR_NOERR 41
    ISR_NOERR 42
    ISR_NOERR 43
    ISR_NOERR 44
    ISR_NOERR 45
    ISR_NOERR 46
    ISR_NOERR 47

    muse_isr_common:
        push rax
        push rcx
        push rdx
        push rbx
        push rbp
        push rsi
        push rdi
        push r8
        push r9
        push r10
        push r11
        push r12
        push r13
        push r14
        push r15
        sub rsp, 256
        movups [rsp + 0], xmm0
        movups [rsp + 16], xmm1
        movups [rsp + 32], xmm2
        movups [rsp + 48], xmm3
        movups [rsp + 64], xmm4
        movups [rsp + 80], xmm5
        movups [rsp + 96], xmm6
        movups [rsp + 112], xmm7
        movups [rsp + 128], xmm8
        movups [rsp + 144], xmm9
        movups [rsp + 160], xmm10
        movups [rsp + 176], xmm11
        movups [rsp + 192], xmm12
        movups [rsp + 208], xmm13
        movups [rsp + 224], xmm14
        movups [rsp + 240], xmm15
        lea rcx, [rsp + 256]
        mov rbp, rsp
        and rsp, -16
        sub rsp, 32
        call muse_interrupt_dispatch
        mov rsp, rbp
        movups xmm0, [rsp + 0]
        movups xmm1, [rsp + 16]
        movups xmm2, [rsp + 32]
        movups xmm3, [rsp + 48]
        movups xmm4, [rsp + 64]
        movups xmm5, [rsp + 80]
        movups xmm6, [rsp + 96]
        movups xmm7, [rsp + 112]
        movups xmm8, [rsp + 128]
        movups xmm9, [rsp + 144]
        movups xmm10, [rsp + 160]
        movups xmm11, [rsp + 176]
        movups xmm12, [rsp + 192]
        movups xmm13, [rsp + 208]
        movups xmm14, [rsp + 224]
        movups xmm15, [rsp + 240]
        add rsp, 256
        pop r15
        pop r14
        pop r13
        pop r12
        pop r11
        pop r10
        pop r9
        pop r8
        pop rdi
        pop rsi
        pop rbp
        pop rbx
        pop rdx
        pop rcx
        pop rax
        add rsp, 16
        iretq
    "#
);

fn init_idt() {
    unsafe {
        let idt = &mut *ptr::addr_of_mut!(IDT);
        let set = |idt: &mut [IdtEntry; 256], vec: usize, f: unsafe extern "C" fn(), ist: u8| {
            idt[vec] = IdtEntry::new(f as usize as u64, ist);
        };
        set(idt, 0, muse_isr0, 0);
        set(idt, 1, muse_isr1, 0);
        set(idt, 2, muse_isr2, 0);
        set(idt, 3, muse_isr3, 0);
        set(idt, 4, muse_isr4, 0);
        set(idt, 5, muse_isr5, 0);
        set(idt, 6, muse_isr6, 0);
        set(idt, 7, muse_isr7, 0);
        set(idt, 8, muse_isr8, 1); // double fault on IST1
        set(idt, 10, muse_isr10, 0);
        set(idt, 11, muse_isr11, 0);
        set(idt, 12, muse_isr12, 0);
        set(idt, 13, muse_isr13, 0);
        set(idt, 14, muse_isr14, 0);
        set(idt, 16, muse_isr16, 0);
        set(idt, 17, muse_isr17, 0);
        set(idt, 18, muse_isr18, 0);
        set(idt, 19, muse_isr19, 0);
        set(idt, 20, muse_isr20, 0);
        set(idt, 21, muse_isr21, 0);
        let irqs: [unsafe extern "C" fn(); 16] = [
            muse_isr32, muse_isr33, muse_isr34, muse_isr35, muse_isr36, muse_isr37,
            muse_isr38, muse_isr39, muse_isr40, muse_isr41, muse_isr42, muse_isr43,
            muse_isr44, muse_isr45, muse_isr46, muse_isr47,
        ];
        for (i, f) in irqs.iter().enumerate() {
            set(idt, 32 + i, *f, 0);
        }
        let ptr_desc = DescriptorTablePointer {
            limit: (core::mem::size_of_val(&*ptr::addr_of!(IDT)) - 1) as u16,
            base: ptr::addr_of!(IDT) as u64,
        };
        muse_load_idt(&ptr_desc);
    }
}

// ---------------------------------------------------------------------------
// PIC (8259) + PIT timer
// ---------------------------------------------------------------------------

const PIC1_CMD: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;

pub const TIMER_HZ: u64 = 100;
static TICKS: AtomicU64 = AtomicU64::new(0);

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

pub fn uptime_secs() -> u64 {
    ticks() / TIMER_HZ
}

fn pic_remap() {
    unsafe {
        let mask1 = inb(PIC1_DATA);
        let mask2 = inb(PIC2_DATA);
        let _ = (mask1, mask2);
        outb(PIC1_CMD, 0x11); io_wait(); // ICW1: init + ICW4
        outb(PIC2_CMD, 0x11); io_wait();
        outb(PIC1_DATA, 32); io_wait(); // ICW2: master vectors 32..39
        outb(PIC2_DATA, 40); io_wait(); // ICW2: slave vectors 40..47
        outb(PIC1_DATA, 0x04); io_wait(); // ICW3: slave on IRQ2
        outb(PIC2_DATA, 0x02); io_wait(); // ICW3: cascade identity
        outb(PIC1_DATA, 0x01); io_wait(); // ICW4: 8086 mode
        outb(PIC2_DATA, 0x01); io_wait();
        // Unmask only IRQ0 (timer), IRQ1 (keyboard), IRQ2 (cascade).
        outb(PIC1_DATA, 0b1111_1000);
        outb(PIC2_DATA, 0b1111_1111);
    }
}

fn pic_eoi(irq: u8) {
    unsafe {
        if irq >= 8 {
            outb(PIC2_CMD, 0x20);
        }
        outb(PIC1_CMD, 0x20);
    }
}

fn pit_init(hz: u32) {
    let divisor = (1193182 / hz).min(65535) as u16;
    unsafe {
        outb(0x43, 0x36); // channel 0, lobyte/hibyte, mode 3 (square wave)
        outb(0x40, (divisor & 0xFF) as u8);
        outb(0x40, (divisor >> 8) as u8);
    }
}

// ---------------------------------------------------------------------------
// PS/2 keyboard (IRQ1, scancode set 1)
// ---------------------------------------------------------------------------

const KEY_RING_SIZE: usize = 256;
static mut KEY_RING: [u8; KEY_RING_SIZE] = [0; KEY_RING_SIZE];
static KEY_HEAD: AtomicUsize = AtomicUsize::new(0); // written by IRQ
static KEY_TAIL: AtomicUsize = AtomicUsize::new(0); // read by shell
static SHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);

fn key_push(b: u8) {
    let head = KEY_HEAD.load(Ordering::Relaxed);
    let next = (head + 1) % KEY_RING_SIZE;
    if next != KEY_TAIL.load(Ordering::Acquire) {
        unsafe {
            (*ptr::addr_of_mut!(KEY_RING))[head] = b;
        }
        KEY_HEAD.store(next, Ordering::Release);
    }
}

/// Pop one translated key byte (ASCII, '\n', or 0x08 backspace).
pub fn read_key() -> Option<u8> {
    let tail = KEY_TAIL.load(Ordering::Relaxed);
    if tail == KEY_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let b = unsafe { (*ptr::addr_of!(KEY_RING))[tail] };
    KEY_TAIL.store((tail + 1) % KEY_RING_SIZE, Ordering::Release);
    Some(b)
}

const SCAN_LOWER: [u8; 128] = [
    0, 27, 49, 50, 51, 52, 53, 54, 55, 56, 57, 48, 45, 61, 8, 9,
    113, 119, 101, 114, 116, 121, 117, 105, 111, 112, 91, 93, 10, 0, 97, 115,
    100, 102, 103, 104, 106, 107, 108, 59, 39, 96, 0, 92, 122, 120, 99, 118,
    98, 110, 109, 44, 46, 47, 0, 42, 0, 32, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 55, 56, 57, 45, 52, 53, 54, 43, 49,
    50, 51, 48, 46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const SCAN_UPPER: [u8; 128] = [
    0, 27, 33, 64, 35, 36, 37, 94, 38, 42, 40, 41, 95, 43, 8, 9,
    81, 87, 69, 82, 84, 89, 85, 73, 79, 80, 123, 125, 10, 0, 65, 83,
    68, 70, 71, 72, 74, 75, 76, 58, 34, 126, 0, 124, 90, 88, 67, 86,
    66, 78, 77, 60, 62, 63, 0, 42, 0, 32, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 55, 56, 57, 45, 52, 53, 54, 43, 49,
    50, 51, 48, 46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

fn ps2_wait_write() {
    let mut spins = 0;
    while unsafe { inb(0x64) } & 0x02 != 0 {
        spins += 1;
        if spins > 100_000 {
            break;
        }
    }
}
fn ps2_wait_read() -> bool {
    let mut spins = 0;
    while unsafe { inb(0x64) } & 0x01 == 0 {
        spins += 1;
        if spins > 100_000 {
            return false;
        }
    }
    true
}

fn ps2_init() {
    unsafe {
        // Drain any pending output.
        for _ in 0..32 {
            if inb(0x64) & 0x01 == 0 {
                break;
            }
            let _ = inb(0x60);
        }
        // Enable first PS/2 port.
        ps2_wait_write();
        outb(0x64, 0xAE);
        // Read controller config, enable IRQ1, enable keyboard clock,
        // ensure scancode translation (set 1) is on (bit 6).
        ps2_wait_write();
        outb(0x64, 0x20);
        if ps2_wait_read() {
            let mut cfg = inb(0x60);
            cfg |= 0x01; // IRQ1 enable
            cfg |= 0x40; // translation to set 1
            cfg &= !0x10; // keyboard clock enable
            ps2_wait_write();
            outb(0x64, 0x60);
            ps2_wait_write();
            outb(0x60, cfg);
        }
        // Enable keyboard scanning.
        ps2_wait_write();
        outb(0x60, 0xF4);
        // Consume ACK if present.
        if ps2_wait_read() {
            let _ = inb(0x60);
        }
    }
}

fn handle_keyboard_irq() {
    let sc = unsafe { inb(0x60) };
    match sc {
        0x2A | 0x36 => SHIFT_DOWN.store(true, Ordering::Relaxed),
        0xAA | 0xB6 => SHIFT_DOWN.store(false, Ordering::Relaxed),
        0x3A => {
            let v = CAPS_LOCK.load(Ordering::Relaxed);
            CAPS_LOCK.store(!v, Ordering::Relaxed);
        }
        _ => {
            if sc & 0x80 != 0 {
                return; // key release
            }
            let idx = (sc & 0x7F) as usize;
            let shift = SHIFT_DOWN.load(Ordering::Relaxed);
            let mut b = if shift { SCAN_UPPER[idx] } else { SCAN_LOWER[idx] };
            if CAPS_LOCK.load(Ordering::Relaxed) && b.is_ascii_alphabetic() {
                b = if b.is_ascii_lowercase() {
                    b.to_ascii_uppercase()
                } else {
                    b.to_ascii_lowercase()
                };
            }
            if b != 0 {
                key_push(b);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Interrupt dispatch
// ---------------------------------------------------------------------------

static BP_HIT: AtomicBool = AtomicBool::new(false);
pub fn take_breakpoint_hit() -> bool {
    BP_HIT.swap(false, Ordering::SeqCst)
}

fn exception_name(v: u64) -> &'static str {
    match v {
        0 => "divide error #DE",
        1 => "debug #DB",
        2 => "NMI",
        3 => "breakpoint #BP",
        4 => "overflow #OF",
        5 => "bound range #BR",
        6 => "invalid opcode #UD",
        7 => "device not available #NM",
        8 => "double fault #DF",
        10 => "invalid TSS #TS",
        11 => "segment not present #NP",
        12 => "stack fault #SS",
        13 => "general protection #GP",
        14 => "page fault #PF",
        16 => "x87 floating point #MF",
        17 => "alignment check #AC",
        18 => "machine check #MC",
        19 => "SIMD floating point #XM",
        20 => "virtualization #VE",
        21 => "control protection #CP",
        _ => "unknown exception",
    }
}

#[no_mangle]
pub extern "C" fn muse_interrupt_dispatch(frame: *mut InterruptFrame) {
    let f = unsafe { &*frame };
    match f.vector {
        32 => {
            TICKS.fetch_add(1, Ordering::Relaxed);
            pic_eoi(0);
        }
        33 => {
            handle_keyboard_irq();
            pic_eoi(1);
        }
        34..=47 => {
            pic_eoi((f.vector - 32) as u8);
        }
        3 => {
            // Breakpoint: log and return to the interrupted code.
            crate::klog!(
                "[kernel] breakpoint #BP at rip={:#x} (recovered)",
                f.rip
            );
            BP_HIT.store(true, Ordering::SeqCst);
        }
        v => {
            // Fatal exception: dump to serial + framebuffer, halt.
            cli();
            let cr2: u64;
            unsafe {
                core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
            }
            crate::klog!("[kernel] FATAL exception {} ({})", v, exception_name(v));
            crate::klog!(
                "[kernel] error={:#x} rip={:#x} cs={:#x} rflags={:#x}",
                f.error_code, f.rip, f.cs, f.rflags
            );
            crate::klog!(
                "[kernel] rsp={:#x} ss={:#x} cr2={:#x}",
                f.rsp, f.ss, cr2
            );
            crate::klog!(
                "[kernel] rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x}",
                f.rax, f.rbx, f.rcx, f.rdx
            );
            crate::fatal_screen(v, exception_name(v), f.error_code, f.rip, cr2);
            loop {
                hlt();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RTC clock, reboot, shutdown (post-ExitBootServices hardware access)
// ---------------------------------------------------------------------------

fn rtc_read(reg: u8) -> u8 {
    unsafe {
        outb(0x70, reg);
        inb(0x71)
    }
}

fn bcd(v: u8) -> u32 {
    ((v >> 4) as u32) * 10 + (v & 0xF) as u32
}

/// (year, month, day, hour, minute, second) from CMOS RTC, UTC as set by QEMU.
pub fn rtc_time() -> (u32, u32, u32, u32, u32, u32) {
    // Wait out update-in-progress.
    let mut spins = 0;
    while rtc_read(0x0A) & 0x80 != 0 {
        spins += 1;
        if spins > 1_000_000 {
            break;
        }
    }
    let sec = rtc_read(0x00);
    let min = rtc_read(0x02);
    let hour = rtc_read(0x04);
    let day = rtc_read(0x07);
    let month = rtc_read(0x08);
    let year = rtc_read(0x09);
    let status_b = rtc_read(0x0B);
    if status_b & 0x04 != 0 {
        // Binary mode.
        (
            2000 + year as u32,
            month as u32,
            day as u32,
            hour as u32 & 0x7F,
            min as u32,
            sec as u32,
        )
    } else {
        (
            2000 + bcd(year),
            bcd(month),
            bcd(day),
            bcd(hour & 0x7F),
            bcd(min),
            bcd(sec),
        )
    }
}

pub fn reboot() -> ! {
    cli();
    crate::klog!("[kernel] reboot via keyboard controller");
    unsafe {
        // Pulse CPU reset line through the PS/2 controller.
        let mut spins = 0;
        while inb(0x64) & 0x02 != 0 && spins < 100_000 {
            spins += 1;
        }
        outb(0x64, 0xFE);
    }
    loop {
        hlt();
    }
}

pub fn shutdown() -> ! {
    cli();
    crate::klog!("[kernel] shutdown via ACPI/QEMU power port");
    unsafe {
        // QEMU (q35/i440fx ACPI PM) and Bochs shutdown ports.
        outw(0x604, 0x2000);
        outw(0xB004, 0x2000);
        outw(0x4004, 0x3400);
    }
    loop {
        hlt();
    }
}

// ---------------------------------------------------------------------------
// Kernel initialisation (called after ExitBootServices, interrupts off)
// ---------------------------------------------------------------------------

pub fn init(info: BootInfo) {
    unsafe {
        *ptr::addr_of_mut!(BOOT_INFO) = info;
    }
    let info = boot_info();
    crate::klog!(
        "[kernel] memory map: {} regions, usable {} MiB, total {} MiB, RSDP {:#x}",
        info.region_count,
        info.total_usable_bytes / (1024 * 1024),
        info.total_bytes / (1024 * 1024),
        info.rsdp
    );

    init_gdt();
    crate::klog!("[kernel] GDT loaded (code=0x08 data=0x10 TSS=0x18, IST1 for #DF)");

    init_idt();
    crate::klog!("[kernel] IDT loaded (exceptions + IRQ 32..47)");

    init_frame_allocator(info);
    crate::klog!(
        "[kernel] frame allocator: {} free / {} usable frames (4 KiB)",
        free_frames(),
        total_frames()
    );

    if init_heap() {
        crate::klog!(
            "[kernel] heap: {} KiB free-list allocator, alloc enabled",
            HEAP_FRAMES * 4
        );
    } else {
        crate::klog!("[kernel] WARNING: heap allocation failed");
    }

    pic_remap();
    pit_init(TIMER_HZ as u32);
    crate::klog!("[kernel] PIC remapped to 32/40, PIT timer {} Hz (IRQ0)", TIMER_HZ);

    ps2_init();
    crate::klog!("[kernel] PS/2 keyboard ready (IRQ1, scancode set 1)");

    sti();
    crate::klog!("[kernel] interrupts enabled (sti) - kernel is live");
}
