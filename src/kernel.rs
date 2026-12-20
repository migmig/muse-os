//! MuseOS kernel core: everything that runs *after* ExitBootServices.
//!
//! Once firmware boot services are gone we own the machine:
//!   * our own GDT (+ TSS with an IST stack for double faults)
//!   * our own IDT: CPU exceptions, timer IRQ0, PS/2 keyboard IRQ1
//!   * 8259 PIC remapped to vectors 32/40, PIT at 100 Hz
//!   * PS/2 keyboard scancode translation into a lock-free ring buffer
//!   * COM1 serial logging (the kernel's debug console)
//!   * a physical frame allocator (bitmap over the UEFI memory map)
//!   * a free-list heap allocator backing `alloc` (Vec/String/Box),
//!     with sealed block headers (corruption / double free => panic)
//!   * our own page tables: W^X kernel image, NX data, null page unmapped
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

#[inline]
pub fn irq_save() -> u64 {
    let rflags: u64;
    unsafe {
        core::arch::asm!("pushfq", "pop {}", "cli", out(reg) rflags, options(nomem));
    }
    rflags
}

#[inline]
pub fn irq_restore(rflags: u64) {
    if rflags & (1 << 9) != 0 {
        sti();
    }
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

static SERIAL_LOCK: AtomicBool = AtomicBool::new(false);

/// Serialise klog across tasks. Held with IF=0 so the holder cannot be
/// preempted; bounded spin so a panic/fatal path that interrupts a holder
/// still gets its message out instead of deadlocking.
pub fn serial_lock() -> bool {
    let mut spins = 0u32;
    while SERIAL_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        spins += 1;
        if spins > 2_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

pub fn serial_unlock(acquired: bool) {
    if acquired {
        SERIAL_LOCK.store(false, Ordering::Release);
    }
}

#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _flags = $crate::kernel::irq_save();
        let _acquired = $crate::kernel::serial_lock();
        let _ = writeln!($crate::kernel::Serial, $($arg)*);
        $crate::kernel::serial_unlock(_acquired);
        $crate::kernel::irq_restore(_flags);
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
    /// End of the highest RAM-like region in the firmware memory map
    /// (computed over *all* descriptors, not just the stored ones).
    pub max_phys_end: u64,
    /// Linear framebuffer range (0/0 when there is no GOP framebuffer).
    pub fb_base: u64,
    pub fb_size: u64,
}

static mut BOOT_INFO: BootInfo = BootInfo {
    regions: [MemRegion { ty: 0, phys: 0, pages: 0 }; MAX_REGIONS],
    region_count: 0,
    total_usable_bytes: 0,
    total_bytes: 0,
    rsdp: 0,
    max_phys_end: 0,
    fb_base: 0,
    fb_size: 0,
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
//
// A second bitmap records which frames are *managed* (were conventional
// memory at boot). Freeing is only allowed for managed frames that are
// currently allocated, so reserved memory can never enter the pool and a
// double free is rejected. Frame 0 is never managed: address 0 stays a
// null pointer and its page is unmapped (see paging below).
// ---------------------------------------------------------------------------

pub const FRAME_SIZE: u64 = 4096;
const MIN_FREE_FRAME: u64 = (1024 * 1024) / FRAME_SIZE; // exclude < 1 MiB (IVT/EBDA/legacy)
const MAX_FRAMES: usize = 1_048_576; // 4 GiB
static mut FRAME_BITMAP: [u64; MAX_FRAMES / 64] = [u64::MAX; MAX_FRAMES / 64];
static mut FRAME_MANAGED: [u64; MAX_FRAMES / 64] = [0; MAX_FRAMES / 64];
static FRAME_LOCK: AtomicBool = AtomicBool::new(false);
static FREE_FRAMES: AtomicUsize = AtomicUsize::new(0);
static TOTAL_FRAMES: AtomicUsize = AtomicUsize::new(0);

fn frame_lock() -> u64 {
    let flags = irq_save();
    while FRAME_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    flags
}

fn frame_unlock(flags: u64) {
    FRAME_LOCK.store(false, Ordering::Release);
    irq_restore(flags);
}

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

fn frame_is_managed(frame: usize) -> bool {
    unsafe { (*ptr::addr_of!(FRAME_MANAGED))[frame / 64] >> (frame % 64) & 1 == 1 }
}

fn frame_set_managed(frame: usize) {
    unsafe {
        (*ptr::addr_of_mut!(FRAME_MANAGED))[frame / 64] |= 1u64 << (frame % 64);
    }
}

fn init_frame_allocator(info: &BootInfo) {
    let mut free = 0usize;
    let mut total = 0usize;
    for r in &info.regions[..info.region_count] {
        if r.ty != MEM_CONVENTIONAL {
            continue;
        }
        // Only whole frames fully inside the region.
        // A descriptor whose range overflows is malformed: skip it.
        let region_end = match r.pages.checked_mul(FRAME_SIZE).and_then(|b| r.phys.checked_add(b)) {
            Some(e) => e,
            None => continue,
        };
        // Never manage frames below 1 MiB (null page, IVT, EBDA, legacy areas).
        let start = (r.phys.saturating_add(FRAME_SIZE - 1) / FRAME_SIZE).max(MIN_FREE_FRAME);
        let end = region_end / FRAME_SIZE;
        let mut f = start;
        while f < end && (f as usize) < MAX_FRAMES {
            if !frame_is_managed(f as usize) {
                frame_set_managed(f as usize);
                frame_set_used(f as usize, false);
                free += 1;
                total += 1;
            }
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
    let flags = frame_lock();
    let mut run_start = MIN_FREE_FRAME as usize;
    let mut run_len = 0usize;
    for f in (MIN_FREE_FRAME as usize)..MAX_FRAMES {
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
                frame_unlock(flags);
                return Some(run_start as u64 * FRAME_SIZE);
            }
        }
    }
    frame_unlock(flags);
    None
}

/// Return `n` frames starting at `addr` to the pool.
///
/// All-or-nothing: the request is rejected (returns `false`, nothing is
/// changed) unless `addr` is frame-aligned and every frame in the range is
/// a managed frame that is currently allocated. Reserved memory (firmware,
/// ACPI, MMIO, the kernel image) and already-free frames therefore can
/// never be released.
#[allow(dead_code)]
#[must_use]
pub fn free_frames_at(addr: u64, n: usize) -> bool {
    if n == 0 || addr % FRAME_SIZE != 0 {
        return false;
    }
    let first = addr / FRAME_SIZE;
    if first >= MAX_FRAMES as u64 {
        return false;
    }
    let start = first as usize;
    let end = match start.checked_add(n) {
        Some(e) if e <= MAX_FRAMES => e,
        _ => return false,
    };
    let flags = frame_lock();
    for i in start..end {
        if !frame_is_managed(i) || !frame_is_used(i) {
            frame_unlock(flags);
            return false;
        }
    }
    for i in start..end {
        frame_set_used(i, false);
    }
    FREE_FRAMES.fetch_add(n, Ordering::SeqCst);
    frame_unlock(flags);
    true
}

// ---------------------------------------------------------------------------
// Kernel heap: first-fit free-list allocator over frames from the frame
// allocator, implementing GlobalAlloc so `alloc` (Vec/String/Box) works.
// ---------------------------------------------------------------------------

const HEAP_FRAMES: usize = 512; // 2 MiB
static mut HEAP_BASE: usize = 0;
static mut HEAP_SIZE: usize = 0;
static HEAP_LOCK: AtomicBool = AtomicBool::new(false);

/// Block header, 32 bytes, stored in front of every block.
///
/// `check` seals the header: it mixes the size, the free flag, the header's
/// own address and a magic constant. Every walk over the block list
/// verifies it, so a header damaged by a buffer overflow (or a forged one)
/// is detected before the allocator acts on it. `back` is the slot at
/// `ptr - 8` for 16-byte-aligned allocations (distance from the returned
/// pointer back to the block start).
#[repr(C)]
struct BlockHeader {
    size: usize, // total block size including header, multiple of 16
    free: usize, // 0 = allocated, 1 = free
    check: usize,
    back: usize,
}
const HEADER_SIZE: usize = 32;
const MIN_BLOCK: usize = HEADER_SIZE + 16;
const HEAP_MAGIC: usize = 0x4D55_5345_4845_4150; // "MUSEHEAP"

fn heap_lock() -> u64 {
    let flags = irq_save();
    while HEAP_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    flags
}
fn heap_unlock(flags: u64) {
    HEAP_LOCK.store(false, Ordering::Release);
    irq_restore(flags);
}

fn header_seal(addr: usize, size: usize, free: usize) -> usize {
    size ^ free.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ addr.rotate_left(17) ^ HEAP_MAGIC
}

/// Write a block header (size + free flag) with a fresh seal.
unsafe fn header_write(addr: usize, size: usize, free: bool) {
    let hdr = &mut *(addr as *mut BlockHeader);
    hdr.size = size;
    hdr.free = free as usize;
    hdr.check = header_seal(addr, size, free as usize);
    hdr.back = 0;
}

/// Heap metadata is damaged or a bad pointer was freed: stop the kernel
/// rather than keep allocating from a corrupted heap.
fn heap_corrupt(what: &str, addr: usize) -> ! {
    cli();
    HEAP_LOCK.store(false, Ordering::Release);
    panic!("heap corruption: {} at {:#x}", what, addr);
}

/// Validate the header at heap offset `off` and return (size, free).
/// Panics on any inconsistency.
unsafe fn header_check(base: usize, heap_size: usize, off: usize) -> (usize, bool) {
    let addr = base + off;
    let hdr = &*(addr as *const BlockHeader);
    let (size, free) = (hdr.size, hdr.free);
    if size < MIN_BLOCK || size % 16 != 0 || size > heap_size - off {
        heap_corrupt("bad block size", addr);
    }
    if free > 1 || hdr.check != header_seal(addr, size, free) {
        heap_corrupt("bad block header", addr);
    }
    (size, free == 1)
}

fn init_heap() -> bool {
    match alloc_frames(HEAP_FRAMES) {
        Some(base) => unsafe {
            let size = HEAP_FRAMES * FRAME_SIZE as usize;
            header_write(base as usize, size, true);
            *ptr::addr_of_mut!(HEAP_BASE) = base as usize;
            *ptr::addr_of_mut!(HEAP_SIZE) = size;
            true
        },
        None => false,
    }
}

pub fn heap_stats() -> (usize, usize) {
    // (used, total) in bytes; scans (and validates) the block list.
    let flags = heap_lock();
    let (base, size) = unsafe {
        (
            *ptr::addr_of!(HEAP_BASE),
            *ptr::addr_of!(HEAP_SIZE),
        )
    };
    let mut used = 0usize;
    if base != 0 {
        let mut off = 0usize;
        while off < size {
            let (bsize, free) = unsafe { header_check(base, size, off) };
            if !free {
                used += bsize;
            }
            off += bsize;
        }
    }
    heap_unlock(flags);
    (used, size)
}

struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let flags = heap_lock();
        let base = *ptr::addr_of!(HEAP_BASE);
        let size = *ptr::addr_of!(HEAP_SIZE);
        if base == 0 {
            heap_unlock(flags);
            return ptr::null_mut();
        }
        let mut off = 0usize;
        while off < size {
            let (bsize, free) = header_check(base, size, off);
            if free {
                let raw = base + off + HEADER_SIZE;
                let aligned = match raw.checked_add(align - 1).map(|v| v & !(align - 1)) {
                    Some(a) => a,
                    None => {
                        heap_unlock(flags);
                        return ptr::null_mut();
                    }
                };
                let pad = aligned - raw;
                let need = match layout
                    .size()
                    .checked_add(HEADER_SIZE + 15)
                    .and_then(|v| v.checked_add(pad))
                {
                    Some(v) => v & !15,
                    None => {
                        heap_unlock(flags);
                        return ptr::null_mut();
                    }
                };
                if bsize >= need {
                    // Split if the remainder can hold another block.
                    if bsize - need >= MIN_BLOCK {
                        header_write(base + off + need, bsize - need, true);
                        header_write(base + off, need, false);
                    } else {
                        header_write(base + off, bsize, false);
                    }
                    let back = aligned - (base + off);
                    // Record back-offset in header and just before the returned pointer.
                    (*((base + off) as *mut BlockHeader)).back = back;
                    *((aligned - 8) as *mut usize) = back;
                    heap_unlock(flags);
                    return aligned as *mut u8;
                }
            }
            off += bsize;
        }
        heap_unlock(flags);
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, p: *mut u8, _layout: Layout) {
        if p.is_null() {
            return;
        }
        let addr = p as usize;
        let flags = heap_lock();
        let base = *ptr::addr_of!(HEAP_BASE);
        let size = *ptr::addr_of!(HEAP_SIZE);
        // Check the pointer itself before reading anything through it.
        if base == 0 || addr < base + HEADER_SIZE || addr >= base + size || addr % 16 != 0 {
            heap_corrupt("free of pointer outside heap", addr);
        }
        let back = *((addr - 8) as *const usize);
        if back < HEADER_SIZE || back % 16 != 0 || back > addr - base {
            heap_corrupt("bad back-offset on free", addr);
        }
        let mut off = addr - back - base;
        let (mut bsize, free) = header_check(base, size, off);
        if free {
            heap_corrupt("double free", addr);
        }
        if back >= bsize {
            heap_corrupt("freed pointer not inside its block", addr);
        }
        if (*((base + off) as *const BlockHeader)).back != back {
            heap_corrupt("mismatched back-offset in header", addr);
        }
        // Walk from heap start to find the previous block (also validates chain).
        let mut prev_off: Option<usize> = None;
        let mut cur = 0usize;
        while cur < off {
            let (csize, _) = header_check(base, size, cur);
            if cur + csize > off {
                heap_corrupt("freed block misaligned with heap walk", addr);
            }
            prev_off = Some(cur);
            cur += csize;
        }
        // Coalesce with following free blocks.
        while off + bsize < size {
            let (nsize, nfree) = header_check(base, size, off + bsize);
            if !nfree {
                break;
            }
            // Invalidate the absorbed header so stale pointers into it are
            // caught instead of being treated as a live block.
            (*((base + off + bsize) as *mut BlockHeader)).check = 0;
            bsize += nsize;
        }
        // Coalesce with previous free block (prevents A -> B permanent fragmentation).
        if let Some(poff) = prev_off {
            let (psize, pfree) = header_check(base, size, poff);
            if pfree {
                (*((base + off) as *mut BlockHeader)).check = 0;
                off = poff;
                bsize += psize;
            }
        }
        header_write(base + off, bsize, true);
        heap_unlock(flags);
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
        cld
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

fn pic_read_isr(pic_cmd: u16) -> u8 {
    unsafe {
        outb(pic_cmd, 0x0B); // OCW3: read In-Service Register
        inb(pic_cmd)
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
static EXT_PREFIX: AtomicBool = AtomicBool::new(false);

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
    if sc == 0xE0 {
        EXT_PREFIX.store(true, Ordering::Relaxed);
        return;
    }
    if EXT_PREFIX.swap(false, Ordering::Relaxed) {
        // Ignore extended scancodes (arrow keys, fake shift E0 2A/E0 AA, etc.)
        // except extended numpad Enter (E0 1C) and '/' (E0 35).
        match sc {
            0x1C => key_push(b'\n'),
            0x35 => key_push(b'/'),
            _ => {}
        }
        return;
    }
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
static FATAL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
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
            sched_tick(); // account + wake + preempt (IF=0 in IRQ)
        }
        33 => {
            handle_keyboard_irq();
            pic_eoi(1);
        }
        39 => {
            // IRQ7: ignore spurious interrupt (do not send EOI).
            if pic_read_isr(PIC1_CMD) & (1 << 7) != 0 {
                pic_eoi(7);
            }
        }
        47 => {
            // IRQ15: if spurious on slave PIC, send EOI to master only.
            if pic_read_isr(PIC2_CMD) & (1 << 7) != 0 {
                pic_eoi(15);
            } else {
                unsafe { outb(PIC1_CMD, 0x20) };
            }
        }
        34..=38 | 40..=46 => {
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
            if FATAL_IN_PROGRESS.swap(true, Ordering::SeqCst) {
                loop {
                    hlt();
                }
            }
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
// Paging: our own 4-level page tables with W^X.
//
// Everything stays identity mapped, but with real permissions:
//   * all RAM / MMIO / framebuffer : read-write, no-execute (2 MiB pages)
//   * kernel image, per PE section : .text = R-X, .rdata = R--, .data = RW-
//   * page 0                       : not mapped, so null dereferences fault
// plus EFER.NXE, CR0.WP (ring 0 honours read-only pages) and, where the CPU
// has them, CR4.SMEP / SMAP / UMIP.
//
// Firmware runtime-services code becomes non-executable too; we never call
// runtime services after ExitBootServices.
// ---------------------------------------------------------------------------

const PTE_P: u64 = 1;
const PTE_W: u64 = 1 << 1;
const PTE_PS: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;
const PTE_ADDR: u64 = 0x000F_FFFF_FFFF_F000;
const PAGE_2M: u64 = 2 * 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

/// What memory protection is active (reported by the `info` command).
#[derive(Clone, Copy)]
pub struct Protection {
    pub own_tables: bool,
    pub nx: bool,
    pub wp: bool,
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
}

static mut PROTECTION: Protection = Protection {
    own_tables: false,
    nx: false,
    wp: false,
    smep: false,
    smap: false,
    umip: false,
};

pub fn protection() -> Protection {
    unsafe { *ptr::addr_of!(PROTECTION) }
}

extern "C" {
    /// Provided by the linker: first byte of the loaded PE image.
    static __ImageBase: u8;
}

const MAX_IMAGE_SECTIONS: usize = 16;

#[derive(Clone, Copy)]
struct ImageSection {
    start: u64,
    end: u64, // exclusive, page aligned
    write: bool,
    exec: bool,
}

struct ImageLayout {
    base: u64,
    end: u64, // exclusive, page aligned
    sections: [ImageSection; MAX_IMAGE_SECTIONS],
    count: usize,
}

/// Read our own PE headers (the firmware loader keeps them in memory at the
/// image base) to learn where each section is and what access it needs.
/// Returns None if anything looks off; the caller then keeps the firmware
/// page tables rather than guess.
fn image_layout() -> Option<ImageLayout> {
    unsafe {
        let base = ptr::addr_of!(__ImageBase) as u64;
        if base % FRAME_SIZE != 0 {
            return None;
        }
        let rd16 = |off: u64| ptr::read_unaligned((base + off) as *const u16);
        let rd32 = |off: u64| ptr::read_unaligned((base + off) as *const u32);
        if rd16(0) != 0x5A4D {
            return None; // "MZ"
        }
        let pe = rd32(0x3C) as u64;
        if pe > 0x800 || rd32(pe) != 0x0000_4550 {
            return None; // "PE\0\0"
        }
        let nsections = rd16(pe + 6) as usize;
        let opt_size = rd16(pe + 20) as u64;
        let opt = pe + 24;
        if rd16(opt) != 0x20B || opt_size < 64 {
            return None; // not PE32+
        }
        let section_align = rd32(opt + 32) as u64;
        let image_size = rd32(opt + 56) as u64;
        let table = opt + opt_size;
        if nsections == 0
            || nsections > MAX_IMAGE_SECTIONS
            || section_align % FRAME_SIZE != 0
            || image_size == 0
            || image_size % FRAME_SIZE != 0
            || table + nsections as u64 * 40 > FRAME_SIZE.min(image_size)
        {
            return None;
        }
        let mut layout = ImageLayout {
            base,
            end: base + image_size,
            sections: [ImageSection { start: 0, end: 0, write: false, exec: false };
                MAX_IMAGE_SECTIONS],
            count: 0,
        };
        for i in 0..nsections as u64 {
            let sh = table + i * 40;
            let vsize = (rd32(sh + 8) as u64).max(rd32(sh + 16) as u64);
            let vaddr = rd32(sh + 12) as u64;
            let chars = rd32(sh + 36);
            if vsize == 0 {
                continue;
            }
            let end = (vaddr + vsize + FRAME_SIZE - 1) & !(FRAME_SIZE - 1);
            if vaddr % FRAME_SIZE != 0 || vaddr < FRAME_SIZE || end > image_size {
                return None;
            }
            layout.sections[layout.count] = ImageSection {
                start: base + vaddr,
                end: base + end,
                write: chars & 0x8000_0000 != 0, // IMAGE_SCN_MEM_WRITE
                exec: chars & 0x2000_0000 != 0,  // IMAGE_SCN_MEM_EXECUTE
            };
            layout.count += 1;
        }
        Some(layout)
    }
}

fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid_count(leaf, sub);
    (r.eax, r.ebx, r.ecx, r.edx)
}

fn new_page_table() -> Option<*mut u64> {
    let p = alloc_frames(1)? as *mut u64;
    unsafe { ptr::write_bytes(p, 0, 512) };
    Some(p)
}

/// Table a non-leaf entry points to, created on demand. None if the entry
/// is a huge page or we are out of frames.
unsafe fn child_table(entry: *mut u64) -> Option<*mut u64> {
    let e = *entry;
    if e & PTE_P == 0 {
        let t = new_page_table()?;
        // Non-leaf entries stay permissive; leaves decide the access.
        *entry = t as u64 | PTE_P | PTE_W;
        Some(t)
    } else if e & PTE_PS != 0 {
        None
    } else {
        Some((e & PTE_ADDR) as *mut u64)
    }
}

unsafe fn pd_entry(pml4: *mut u64, addr: u64) -> Option<*mut u64> {
    let pdpt = child_table(pml4.add(((addr >> 39) & 511) as usize))?;
    let pd = child_table(pdpt.add(((addr >> 30) & 511) as usize))?;
    Some(pd.add(((addr >> 21) & 511) as usize))
}

/// Identity-map [start, end) with 2 MiB pages. Already-present entries are
/// left alone.
unsafe fn map_2m_range(pml4: *mut u64, start: u64, end: u64, flags: u64) -> Option<()> {
    let mut a = start & !(PAGE_2M - 1);
    while a < end {
        let e = pd_entry(pml4, a)?;
        if *e & PTE_P == 0 {
            *e = a | flags | PTE_PS;
        }
        a += PAGE_2M;
    }
    Some(())
}

/// Set the 4 KiB mapping of `addr` (identity, with `flags`), or unmap it
/// when `flags` is None. Splits a covering 2 MiB page if necessary.
unsafe fn set_4k(pml4: *mut u64, addr: u64, flags: Option<u64>) -> Option<()> {
    let pde = pd_entry(pml4, addr)?;
    let e = *pde;
    let pt = if e & PTE_P != 0 && e & PTE_PS != 0 {
        let t = new_page_table()?;
        let big = e & PTE_ADDR & !(PAGE_2M - 1);
        let inherited = e & (PTE_P | PTE_W | PTE_NX);
        for i in 0..512u64 {
            *t.add(i as usize) = (big + i * FRAME_SIZE) | inherited;
        }
        *pde = t as u64 | PTE_P | PTE_W;
        t
    } else {
        child_table(pde)?
    };
    *pt.add(((addr >> 12) & 511) as usize) = match flags {
        Some(f) => (addr & PTE_ADDR) | f,
        None => 0,
    };
    Some(())
}

unsafe fn build_page_tables(info: &BootInfo, image: &ImageLayout, nx: u64) -> Option<u64> {
    let pml4 = new_page_table()?;

    // Physical address width, to keep reserved address bits clear.
    let phys_bits = if cpuid(0x8000_0000, 0).0 >= 0x8000_0008 {
        (cpuid(0x8000_0008, 0).0 & 0xFF).clamp(32, 52)
    } else {
        36
    };
    let phys_limit = 1u64 << phys_bits;

    // 1) All RAM plus the low 4 GiB (legacy/PCI MMIO): RW, never executable.
    let data = PTE_P | PTE_W | nx;
    let ram_end = info.max_phys_end.max(image.end).max(4 * GIB).min(phys_limit);
    map_2m_range(pml4, 0, ram_end, data)?;

    // 2) Framebuffer, wherever the firmware put it.
    if info.fb_base != 0 && info.fb_size != 0 {
        let fb_end = info.fb_base.checked_add(info.fb_size)?;
        if fb_end > phys_limit {
            return None;
        }
        map_2m_range(pml4, info.fb_base, fb_end, data)?;
    }

    // 3) Kernel image: read-only + NX by default (headers, gaps), then each
    //    section with exactly the access its PE characteristics ask for.
    let mut a = image.base;
    while a < image.end {
        set_4k(pml4, a, Some(PTE_P | nx))?;
        a += FRAME_SIZE;
    }
    for sec in &image.sections[..image.count] {
        let mut flags = PTE_P;
        if sec.write {
            flags |= PTE_W;
        }
        if !sec.exec {
            flags |= nx;
        }
        let mut a = sec.start;
        while a < sec.end {
            set_4k(pml4, a, Some(flags))?;
            a += FRAME_SIZE;
        }
    }

    // 4) Null page: not present.
    set_4k(pml4, 0, None)?;

    Some(pml4 as u64)
}

fn init_paging(info: &BootInfo) {
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        if cr4 & (1 << 12) != 0 {
            crate::klog!("[kernel] WARNING: 5-level paging active, keeping firmware page tables");
            return;
        }
        let image = match image_layout() {
            Some(l) => l,
            None => {
                crate::klog!("[kernel] WARNING: cannot parse own PE image, keeping firmware page tables");
                return;
            }
        };
        for sec in &image.sections[..image.count] {
            if sec.write && sec.exec {
                crate::klog!(
                    "[kernel] WARNING: image section at {:#x} is writable AND executable",
                    sec.start
                );
            }
        }

        let has_nx =
            cpuid(0x8000_0000, 0).0 >= 0x8000_0001 && cpuid(0x8000_0001, 0).3 & (1 << 20) != 0;
        let nx = if has_nx { PTE_NX } else { 0 };

        let pml4 = match build_page_tables(info, &image, nx) {
            Some(p) => p,
            None => {
                crate::klog!("[kernel] WARNING: page table build failed, keeping firmware page tables");
                return;
            }
        };

        // NXE must be on before a table with NX bits is loaded.
        if has_nx {
            let (lo, hi): (u32, u32);
            core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") lo, out("edx") hi,
                options(nomem, nostack));
            core::arch::asm!("wrmsr", in("ecx") 0xC000_0080u32, in("eax") lo | (1 << 11),
                in("edx") hi, options(nomem, nostack));
        }
        // CR0.WP: read-only pages are read-only for ring 0 as well.
        let mut cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        cr0 |= 1 << 16;
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));

        core::arch::asm!("mov cr3, {}", in(reg) pml4, options(nostack));

        // SMEP / SMAP / UMIP where available (no user pages exist yet, so
        // these only take effect once user mode is added).
        let (mut smep, mut smap, mut umip) = (false, false, false);
        if cpuid(0, 0).0 >= 7 {
            let (_, ebx, ecx, _) = cpuid(7, 0);
            smep = ebx & (1 << 7) != 0;
            smap = ebx & (1 << 20) != 0;
            umip = ecx & (1 << 2) != 0;
        }
        if smep {
            cr4 |= 1 << 20;
        }
        if smap {
            cr4 |= 1 << 21;
        }
        if umip {
            cr4 |= 1 << 11;
        }
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));

        *ptr::addr_of_mut!(PROTECTION) = Protection {
            own_tables: true,
            nx: has_nx,
            wp: true,
            smep,
            smap,
            umip,
        };
        crate::klog!(
            "[kernel] paging: own page tables at {:#x}, image {:#x}..{:#x} ({} sections), W^X, null page unmapped",
            pml4, image.base, image.end, image.count
        );
        crate::klog!(
            "[kernel] protection: NX={} WP=true SMEP={} SMAP={} UMIP={}",
            has_nx, smep, smap, umip
        );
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

fn rtc_wait_ready() {
    let mut spins = 0;
    while rtc_read(0x0A) & 0x80 != 0 {
        spins += 1;
        if spins > 1_000_000 {
            break;
        }
    }
}

fn rtc_read_raw() -> (u8, u8, u8, u8, u8, u8) {
    (
        rtc_read(0x00),
        rtc_read(0x02),
        rtc_read(0x04),
        rtc_read(0x07),
        rtc_read(0x08),
        rtc_read(0x09),
    )
}

/// (year, month, day, hour, minute, second) from CMOS RTC, UTC as set by QEMU.
pub fn rtc_time() -> (u32, u32, u32, u32, u32, u32) {
    let mut first = (0u8, 0u8, 0u8, 0u8, 0u8, 0u8);
    for _ in 0..16 {
        rtc_wait_ready();
        first = rtc_read_raw();
        rtc_wait_ready();
        let second = rtc_read_raw();
        if first == second {
            break;
        }
    }
    let (sec, min, hour, day, month, year) = first;
    let status_b = rtc_read(0x0B);
    let is_binary = status_b & 0x04 != 0;
    let is_24h = status_b & 0x02 != 0;
    let is_pm = hour & 0x80 != 0;
    let mut h = if is_binary {
        (hour & 0x7F) as u32
    } else {
        bcd(hour & 0x7F)
    };
    if !is_24h {
        if is_pm && h < 12 {
            h += 12;
        } else if !is_pm && h == 12 {
            h = 0;
        }
    }
    if is_binary {
        (
            2000 + year as u32,
            month as u32,
            day as u32,
            h,
            min as u32,
            sec as u32,
        )
    } else {
        (
            2000 + bcd(year),
            bcd(month),
            bcd(day),
            h,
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
// Preemptive kernel-thread scheduler (single CPU, round-robin)
//
// The boot/shell context becomes task 0, an idle task hlt's when nothing
// else is ready, and spawned tasks each get their own 32 KiB kernel stack
// from the frame allocator. The PIT timer IRQ (100 Hz) accounts ticks to
// the running task, wakes sleepers, and preempts after a 5-tick quantum:
// a busy-loop task that never yields still loses the CPU.
//
// Context switch saves only callee-saved registers + rflags + rsp; the
// caller-saved set is the compiler's problem, exactly like a function
// call. A task preempted inside the timer IRQ resumes inside that IRQ
// handler and iretq's back to where it was interrupted, so the saved
// rflags (IF=0 in IRQ context, restored by popfq) keep interrupt state
// consistent without any special casing.
//
// All scheduler state is touched only with interrupts disabled (cli, or
// IRQ context), which is the lock on a single CPU. Serial/framebuffer
// output from tasks is serialised by the console locks in main.rs / the
// klog lock below, both held with IF=0 so the holder cannot be preempted.
// ---------------------------------------------------------------------------

pub const MAX_TASKS: usize = 16;
const TASK_STACK_FRAMES: usize = 8; // 32 KiB per task
const QUANTUM_TICKS: u64 = 5; // 50 ms at 100 Hz
const STACK_MAGIC: u64 = 0x4D55_5345_5354_414B; // "MUSESTAK"

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Sleeping,
    Finished,
}

impl TaskState {
    pub fn name(self) -> &'static str {
        match self {
            TaskState::Ready => "ready",
            TaskState::Running => "running",
            TaskState::Sleeping => "sleeping",
            TaskState::Finished => "finished",
        }
    }
}

#[derive(Clone, Copy)]
struct Task {
    id: usize,
    name: &'static str,
    state: TaskState,
    rsp: u64,
    stack_base: u64, // 0 = boot stack (shell), never freed
    wake_tick: u64,
    ticks_run: u64,
    switches: u64,
    progress: u64, // demo counter, bumped via task_progress_inc()
}


/// Snapshot row for the `ps` command (copied out under cli).
#[derive(Clone, Copy)]
pub struct TaskInfo {
    pub id: usize,
    pub name: &'static str,
    pub state: TaskState,
    pub ticks_run: u64,
    pub switches: u64,
    pub progress: u64,
    pub stack_kib: u64,
}

static mut TASKS: [Option<Task>; MAX_TASKS] = [None; MAX_TASKS];
static mut CURRENT: usize = 0;
static mut SCHED_STARTED: bool = false;
static mut QUANTUM_LEFT: u64 = QUANTUM_TICKS;
static TOTAL_SWITCHES: AtomicU64 = AtomicU64::new(0);

pub fn total_switches() -> u64 {
    TOTAL_SWITCHES.load(Ordering::Relaxed)
}

extern "C" {
    fn muse_context_switch(old_rsp: *mut u64, new_rsp: u64);
    fn muse_task_trampoline();
}

global_asm!(
    r#"
    .global muse_context_switch
    // Microsoft x64 ABI callee-saved set: rbx, rbp, rdi, rsi, r12-r15
    // and xmm6-xmm15. All of them must survive a context switch, or the
    // resumed task sees another task's registers.
    muse_context_switch:
        pushfq
        push rbx
        push rbp
        push rdi
        push rsi
        push r12
        push r13
        push r14
        push r15
        sub rsp, 160
        movups [rsp + 0], xmm6
        movups [rsp + 16], xmm7
        movups [rsp + 32], xmm8
        movups [rsp + 48], xmm9
        movups [rsp + 64], xmm10
        movups [rsp + 80], xmm11
        movups [rsp + 96], xmm12
        movups [rsp + 112], xmm13
        movups [rsp + 128], xmm14
        movups [rsp + 144], xmm15
        mov [rcx], rsp
        mov rsp, rdx
        movups xmm6, [rsp + 0]
        movups xmm7, [rsp + 16]
        movups xmm8, [rsp + 32]
        movups xmm9, [rsp + 48]
        movups xmm10, [rsp + 64]
        movups xmm11, [rsp + 80]
        movups xmm12, [rsp + 96]
        movups xmm13, [rsp + 112]
        movups xmm14, [rsp + 128]
        movups xmm15, [rsp + 144]
        add rsp, 160
        pop r15
        pop r14
        pop r13
        pop r12
        pop rsi
        pop rdi
        pop rbp
        pop rbx
        popfq
        ret

    // First run of a spawned task: rbx = entry fn, rbp = arg (planted in
    // the initial stack frame by spawn()). IF comes from the planted
    // rflags, so the task starts with interrupts on.
    .global muse_task_trampoline
    muse_task_trampoline:
        mov rcx, rbp
        call rbx
        call muse_task_exit
        cli
    .Lmuse_task_dead:
        hlt
        jmp .Lmuse_task_dead
    "#
);

/// Called (via the trampoline) when a task entry function returns.
#[no_mangle]
pub extern "C" fn muse_task_exit() -> ! {
    cli();
    let cur = unsafe { *ptr::addr_of!(CURRENT) };
    let name = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            Some(t) => {
                t.state = TaskState::Finished;
                t.name
            }
            None => "?",
        }
    };
    crate::klog!("[sched] task {} ({}) finished", cur, name);
    // Switch away and never come back; the stack is reaped by another task.
    schedule_locked();
    loop {
        hlt();
    }
}

fn idle_entry(_arg: u64) {
    loop {
        reap_finished();
        // Sleep until the next interrupt (timer tick wakes sleepers,
        // keyboard IRQ makes the shell runnable in spirit; the timer
        // will preempt us within one quantum regardless).
        sti();
        hlt();
        yield_now();
    }
}

/// Register the current (boot/shell) context as task 0 and spawn idle.
/// Called once from kernel::init, interrupts still off.
fn init_scheduler() {
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        tasks[0] = Some(Task {
            id: 0,
            name: "shell",
            state: TaskState::Running,
            rsp: 0,
            stack_base: 0,
            wake_tick: 0,
            ticks_run: 0,
            switches: 0,
            progress: 0,
        });
        *ptr::addr_of_mut!(CURRENT) = 0;
    }
    match spawn("idle", idle_entry, 0) {
        Some(id) => crate::klog!(
            "[sched] scheduler ready: round-robin, quantum {} ticks, shell=task0 idle=task{}",
            QUANTUM_TICKS, id
        ),
        None => crate::klog!("[sched] WARNING: idle task spawn failed"),
    }
    unsafe {
        *ptr::addr_of_mut!(SCHED_STARTED) = true;
    }
}

/// Spawn a kernel thread. Returns its task id, or None if the table is
/// full / stack allocation failed. Safe to call from task context.
pub fn spawn(name: &'static str, entry: fn(u64), arg: u64) -> Option<usize> {
    reap_finished();
    let stack_base = alloc_frames(TASK_STACK_FRAMES)?;
    let stack_top = stack_base + (TASK_STACK_FRAMES as u64) * FRAME_SIZE;
    // Plant the initial context frame (see muse_context_switch pops):
    //   [rsp] xmm6-15 area (160 B), r15, r14, r13, r12, rsi, rdi,
    //         rbp=arg, rbx=entry, rflags, ret=trampoline
    let frame = (stack_top - 160 - 10 * 8) as *mut u64;
    unsafe {
        for i in 0..20 {
            *frame.add(i) = 0; // xmm6-xmm15
        }
        *frame.add(20) = 0; // r15
        *frame.add(21) = 0; // r14
        *frame.add(22) = 0; // r13
        *frame.add(23) = 0; // r12
        *frame.add(24) = 0; // rsi
        *frame.add(25) = 0; // rdi
        *frame.add(26) = arg; // rbp
        *frame.add(27) = entry as usize as u64; // rbx
        *frame.add(28) = 0x202; // rflags: IF=1, reserved bit 1
        *frame.add(29) = muse_task_trampoline as *const () as usize as u64;
        // Stack canary at the very bottom, checked on reap/ps.
        *(stack_base as *mut u64) = STACK_MAGIC;
    }
    let flags = irq_save();
    let mut slot = None;
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        for i in 1..MAX_TASKS {
            let free = match &tasks[i] {
                None => true,
                Some(t) => t.state == TaskState::Finished && t.stack_base == 0,
            };
            if free {
                tasks[i] = Some(Task {
                    id: i,
                    name,
                    state: TaskState::Ready,
                    rsp: frame as u64,
                    stack_base,
                    wake_tick: 0,
                    ticks_run: 0,
                    switches: 0,
                    progress: 0,
                });
                slot = Some(i);
                break;
            }
        }
    }
    irq_restore(flags);
    match slot {
        Some(id) => {
            crate::klog!("[sched] spawned task {} ({}) stack {:#x}", id, name, stack_base);
            Some(id)
        }
        None => {
            let _ = free_frames_at(stack_base, TASK_STACK_FRAMES);
            None
        }
    }
}

/// Pick the next Ready task round-robin after `cur`. Caller holds cli.
/// Idle (task 1) is chosen only when nothing else is ready.
fn pick_next(cur: usize) -> Option<usize> {
    let tasks = unsafe { &*ptr::addr_of!(TASKS) };
    let mut idle = None;
    for step in 1..=MAX_TASKS {
        let i = (cur + step) % MAX_TASKS;
        if let Some(t) = &tasks[i] {
            if t.state == TaskState::Ready {
                if i == 1 {
                    idle = Some(i);
                } else {
                    return Some(i);
                }
            }
        }
    }
    idle
}

/// Core switch. Caller must have interrupts disabled. Returns (in the
/// resumed task) with interrupts still disabled; callers that entered
/// from task context re-enable with sti, the IRQ path must not.
fn schedule_locked() {
    unsafe {
        if !*ptr::addr_of!(SCHED_STARTED) {
            return;
        }
        let cur = *ptr::addr_of!(CURRENT);
        let next = match pick_next(cur) {
            Some(n) if n != cur => n,
            _ => return, // nobody else ready: keep running
        };
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        if let Some(t) = &mut tasks[cur] {
            if t.state == TaskState::Running {
                t.state = TaskState::Ready;
            }
        }
        let new_rsp = match &mut tasks[next] {
            Some(t) => {
                t.state = TaskState::Running;
                t.switches += 1;
                t.rsp
            }
            None => return,
        };
        *ptr::addr_of_mut!(CURRENT) = next;
        *ptr::addr_of_mut!(QUANTUM_LEFT) = QUANTUM_TICKS;
        TOTAL_SWITCHES.fetch_add(1, Ordering::Relaxed);
        let old_rsp_ptr = match &mut tasks[cur] {
            Some(t) => &mut t.rsp as *mut u64,
            None => return,
        };
        muse_context_switch(old_rsp_ptr, new_rsp);
        // Resumed here when this task is scheduled again. CURRENT and
        // task states have moved on; nothing cached above may be used.
    }
}

/// Voluntarily give up the CPU.
pub fn yield_now() {
    cli();
    schedule_locked();
    sti();
}

/// Sleep for at least `n` timer ticks (10 ms each).
pub fn sleep_ticks(n: u64) {
    if n == 0 {
        yield_now();
        return;
    }
    cli();
    let cur = unsafe { *ptr::addr_of!(CURRENT) };
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            t.state = TaskState::Sleeping;
            t.wake_tick = ticks() + n;
        }
    }
    schedule_locked();
    sti();
}

pub fn sleep_ms(ms: u64) {
    sleep_ticks((ms + 9) / 10);
}

/// Kill a Ready/Sleeping task. Shell and idle cannot be killed, and a
/// task cannot kill itself this way (return from entry instead).
pub fn kill(id: usize) -> bool {
    if id <= 1 || id >= MAX_TASKS {
        return false;
    }
    let flags = irq_save();
    let mut name = None;
    unsafe {
        if *ptr::addr_of!(CURRENT) != id {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[id] {
                if t.state == TaskState::Ready || t.state == TaskState::Sleeping {
                    t.state = TaskState::Finished;
                    name = Some(t.name);
                }
            }
        }
    }
    irq_restore(flags);
    match name {
        Some(n) => {
            crate::klog!("[sched] killed task {} ({})", id, n);
            reap_finished();
            true
        }
        None => false,
    }
}

/// Free stacks of finished tasks (never the current one: we may be
/// standing on it). The slot stays visible in `ps` until reused.
pub fn reap_finished() {
    let flags = irq_save();
    let cur = unsafe { *ptr::addr_of!(CURRENT) };
    let mut to_free = [(0u64, ""); MAX_TASKS];
    let mut n = 0;
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        for i in 0..MAX_TASKS {
            if i == cur {
                continue;
            }
            if let Some(t) = &mut tasks[i] {
                if t.state == TaskState::Finished && t.stack_base != 0 {
                    let canary_ok =
                        *(t.stack_base as *const u64) == STACK_MAGIC;
                    if !canary_ok {
                        crate::klog!(
                            "[sched] WARNING: task {} ({}) stack canary smashed",
                            i, t.name
                        );
                    }
                    to_free[n] = (t.stack_base, t.name);
                    n += 1;
                    t.stack_base = 0;
                    t.rsp = 0;
                }
            }
        }
    }
    irq_restore(flags);
    for (base, _name) in to_free[..n].iter() {
        let _ = free_frames_at(*base, TASK_STACK_FRAMES);
    }
}

#[allow(dead_code)]
pub fn current_task_id() -> usize {
    unsafe { *ptr::addr_of!(CURRENT) }
}

/// Bump the running task's progress counter (demo tasks).
pub fn task_progress_inc() {
    let flags = irq_save();
    unsafe {
        let cur = *ptr::addr_of!(CURRENT);
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            t.progress = t.progress.wrapping_add(1);
        }
    }
    irq_restore(flags);
}

/// Copy the task table out for `ps`.
pub fn task_snapshot(out: &mut [Option<TaskInfo>; MAX_TASKS]) -> usize {
    reap_finished();
    let flags = irq_save();
    let mut count = 0;
    unsafe {
        let tasks = &*ptr::addr_of!(TASKS);
        for i in 0..MAX_TASKS {
            out[i] = tasks[i].as_ref().map(|t| TaskInfo {
                id: t.id,
                name: t.name,
                state: t.state,
                ticks_run: t.ticks_run,
                switches: t.switches,
                progress: t.progress,
                stack_kib: if t.stack_base != 0 {
                    TASK_STACK_FRAMES as u64 * 4
                } else {
                    0
                },
            });
            if out[i].is_some() {
                count += 1;
            }
        }
    }
    irq_restore(flags);
    count
}

/// Timer IRQ hook: account, wake sleepers, preempt on quantum expiry.
/// Called from the IRQ dispatcher with IF=0, after EOI.
fn sched_tick() {
    unsafe {
        if !*ptr::addr_of!(SCHED_STARTED) {
            return;
        }
        let now = ticks();
        let cur = *ptr::addr_of!(CURRENT);
        {
            let tasks = &mut *ptr::addr_of_mut!(TASKS);
            if let Some(t) = &mut tasks[cur] {
                t.ticks_run += 1;
            }
            for t in tasks.iter_mut().flatten() {
                if t.state == TaskState::Sleeping && now >= t.wake_tick {
                    t.state = TaskState::Ready;
                }
            }
        }
        let q = ptr::addr_of_mut!(QUANTUM_LEFT);
        *q = (*q).saturating_sub(1);
        if *q == 0 {
            *q = QUANTUM_TICKS;
            // Preempt only if somebody else can actually run.
            if pick_next(cur).map_or(false, |n| n != cur) {
                schedule_locked();
            }
        }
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

    init_paging(info);

    pic_remap();
    pit_init(TIMER_HZ as u32);
    crate::klog!("[kernel] PIC remapped to 32/40, PIT timer {} Hz (IRQ0)", TIMER_HZ);

    ps2_init();
    crate::klog!("[kernel] PS/2 keyboard ready (IRQ1, scancode set 1)");

    init_scheduler();

    sti();
    crate::klog!("[kernel] interrupts enabled (sti) - kernel is live");
}
