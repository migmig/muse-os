//! MuseOS kernel core: everything that runs *after* ExitBootServices.
//!
//! Once firmware boot services are gone we own the machine:
//!   * our own GDT (+ TSS with an IST stack for double faults)
//!   * our own IDT: CPU exceptions, PS/2 keyboard/mouse IRQs,
//!     Local APIC timer + reschedule/TLB IPIs
//!   * ACPI MADT enumeration, Local APIC + IOAPIC (PIC/PIT kept as
//!     the single-CPU fallback when no MADT/LAPIC is present)
//!   * SMP: APs booted via INIT-SIPI-SIPI, one global run queue
//!     under a spinlock, per-CPU GDT/TSS/idle task/timer
//!   * PS/2 keyboard scancode translation into a lock-free ring buffer
//!   * COM1 serial logging (the kernel's debug console)
//!   * a physical frame allocator (bitmap over the UEFI memory map)
//!   * a free-list heap allocator backing `alloc` (Vec/String/Box),
//!     with sealed block headers (corruption / double free => panic)
//!   * our own page tables: higher-half kernel image (0.18.0) with
//!     a direct map of physical memory, W^X, NX data, null page
//!     unmapped, identity mappings removed after the transition
//!   * priority scheduling (0.18.0): nice-weighted virtual runtime
//!     for SCHED_OTHER, strict SCHED_FIFO/RR real-time classes,
//!     CPU affinity masks
//!   * page cache + demand paging (0.19.0): VMAs, fault-driven
//!     exec/mmap/brk/stack, COW fork, MAP_SHARED writeback
//!   * signals + job control (0.20.0): handler delivery with
//!     siginfo/ucontext frames, stop/continue, process groups
//!     and sessions
//!   * tty/pty + termios (0.21.0): line discipline (canonical
//!     editing, echo, ISIG, OPOST/ONLCR, raw mode, VMIN/VTIME),
//!     console as tty0, /dev/ptmx + /dev/pts/N pairs, controlling
//!     tty per session, SIGTTIN/SIGTTOU gates, SIGHUP hangups
//!   * USB HID (0.22.0, usb.rs): xHCI polling driver + HID boot
//!     keyboard/mouse feeding the same tty0/mouse paths as PS/2
//!
//! No external crates. Interrupt entry stubs are written in global_asm
//! because stable Rust has no x86-interrupt ABI; the stubs save all GPRs
//! and XMM registers, then call a Rust dispatcher.

use core::alloc::{GlobalAlloc, Layout};
#[allow(unused_imports)]
use core::fmt::Write as _;
use core::arch::global_asm;

use core::ptr;
use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};

// ---------------------------------------------------------------------------
// Address layout (0.18.0: higher-half kernel + direct map)
//
//   0x0000_0080_0000_0000  user window (32 MiB, PML4[1], ring 3)
//   0xffff_8000_0000_0000  direct map: phys + PHYS_OFFSET for all
//                          RAM/MMIO/framebuffer (PML4[256..]), RW+NX
//                          supervisor, 2 MiB pages; the kernel image
//                          range is mirrored read-only there so the
//                          direct map is not a writable alias of .text
//   0xffff_ffff_8000_0000  kernel image (PML4[511]), per-section
//                          W^X permissions like the PE headers ask
//
// The UEFI loader phase and the first kernel steps still run at the
// firmware load address (identity). prepare_transition() builds
// page tables that map identity + direct map + image alias at
// once, loads CR3, applies the PE base relocations a second time
// (shifting every absolute pointer in the image by the alias
// delta), then jumps to the high alias on a fresh kernel stack
// and never returns. kernel_init_high() then drops the identity
// half (PML4[0] = 0); the only identity mappings ever recreated
// are the AP trampoline pages during SMP bring-up.
//
// Everything that owns a physical address (frame allocator, page
// table entries, virtio descriptors, LAPIC/IOAPIC/ACPI/framebuffer
// bases) keeps it physical and converts through phys_to_virt()
// before dereferencing. Before the transition (and in the
// firmware-tables fallback, where the transition never happens)
// the offset is inactive and phys_to_virt is the identity, which
// keeps the loader-phase and fallback paths working unchanged.
// ---------------------------------------------------------------------------

/// Direct-map offset: kernel VA = phys + PHYS_OFFSET.
pub const PHYS_OFFSET: u64 = 0xffff_8000_0000_0000;
/// Virtual base the kernel image is aliased to (image phys base
/// maps here; sections keep their offsets).
pub const KERNEL_IMAGE_BASE: u64 = 0xffff_ffff_8000_0000;

static PHYS_OFFSET_ACTIVE: AtomicBool = AtomicBool::new(false);
/// End (exclusive, physical) of the direct map; 0 before paging.
static DIRECT_MAP_END: AtomicU64 = AtomicU64::new(0);
/// PE relocations applied during the higher-half transition.
static TRANSITION_RELOCS: AtomicUsize = AtomicUsize::new(0);

/// True once the kernel executes from the high image alias with
/// the direct map active (false in the firmware-tables fallback).
pub fn higher_half() -> bool {
    PHYS_OFFSET_ACTIVE.load(Ordering::Relaxed)
}

/// Convert a physical address to the kernel VA that dereferences
/// it (direct map once active, identity before that).
#[inline]
pub fn phys_to_virt(phys: u64) -> u64 {
    if higher_half() {
        phys.wrapping_add(PHYS_OFFSET)
    } else {
        phys
    }
}

/// Inverse of phys_to_virt for direct-map VAs (heap, task stacks,
/// page-table pages). Image-alias and user VAs pass through
/// unchanged; callers only feed it direct-map addresses.
#[inline]
pub fn virt_to_phys(virt: u64) -> u64 {
    if higher_half() && virt >= PHYS_OFFSET && virt < KERNEL_IMAGE_BASE {
        virt - PHYS_OFFSET
    } else {
        virt
    }
}

/// (higher_half, image base VA, direct-map physical end,
/// relocations applied) for the `info` command.
pub fn address_layout() -> (bool, u64, u64, usize) {
    (
        higher_half(),
        ptr::addr_of!(__ImageBase) as u64,
        DIRECT_MAP_END.load(Ordering::Relaxed),
        TRANSITION_RELOCS.load(Ordering::Relaxed),
    )
}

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
pub unsafe fn inw(port: u16) -> u16 {
    let v: u16;
    core::arch::asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack));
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
// Spinlocks + per-CPU state (SMP, 0.13.0)
//
// Locking rules for the whole kernel:
//   * Every spinlock is taken with interrupts disabled on the local
//     CPU (irq_save), so an IRQ handler on the same CPU can never
//     deadlock against a task-context holder. IRQ handlers may take
//     the scheduler lock; holders must therefore never wait (sleep,
//     IPI-ack, device poll) while holding it.
//   * Lock order (never invert): SCHED -> PIPE; SCHED -> HEAP/FRAME
//     (reap collects under SCHED, frees after dropping it where the
//     code can); CONSOLE/HEAP/FRAME/SERIAL/DISK/NET are leaf locks
//     taken without SCHED held, except that klog (SERIAL) may be
//     called with almost anything held, so SERIAL is innermost and
//     its spin is bounded.
//   * A task runs on at most one CPU at a time (state Running is
//     only left via the scheduler's prev-task finalisation, after
//     the context switch away has completed), which is what makes
//     per-task fields (fds, brk, page tables) safe to touch from
//     the owning task without the scheduler lock.
// ---------------------------------------------------------------------------

pub struct SpinLock(AtomicBool);

impl SpinLock {
    pub const fn new() -> Self {
        SpinLock(AtomicBool::new(false))
    }
    /// Take the lock with local interrupts off; returns saved rflags.
    pub fn lock(&self) -> u64 {
        let flags = irq_save();
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        flags
    }
    pub fn unlock(&self, flags: u64) {
        self.0.store(false, Ordering::Release);
        irq_restore(flags);
    }
}

/// Maximum CPUs we bring up (MADT may list more; extras stay parked
/// in firmware state and are reported in the boot log).
pub const MAX_CPUS: usize = 16;

// Interrupt vectors above the legacy IRQ range (32..47).
pub const VEC_APIC_TIMER: u64 = 48;
pub const VEC_RESCHED_IPI: u64 = 49;
pub const VEC_TLB_IPI: u64 = 50;
pub const VEC_HALT_IPI: u64 = 253;
pub const VEC_APIC_ERROR: u64 = 254;
pub const VEC_APIC_SPURIOUS: u64 = 255;

/// Per-CPU state. The first two fields are an ABI with the syscall
/// entry stubs: each CPU's LSTAR points at its own stub clone, which
/// stores the user RSP into `syscall_user_rsp` and loads the current
/// task's kernel stack from `syscall_kstack` (maintained by the
/// scheduler on every switch on that CPU). The struct is padded to
/// exactly 256 bytes so stub N can address slot N as
/// MUSE_PERCPU + N*256.
#[repr(C)]
pub struct PerCpu {
    pub syscall_kstack: UnsafeCell<u64>,   // offset 0 (asm ABI)
    pub syscall_user_rsp: UnsafeCell<u64>, // offset 8 (asm ABI)
    pub apic_id: AtomicU32,
    pub online: AtomicBool,
    pub current: AtomicUsize, // task id running on this CPU
    pub idle_task: AtomicUsize,
    pub ticks: AtomicU64, // APIC/PIT timer interrupts on this CPU
    pub switches: AtomicU64,
    pub resched_ipis: AtomicU64,
    pub tlb_ipis: AtomicU64,
    /// Scheduler quantum left (owner CPU only).
    pub quantum_left: UnsafeCell<u64>,
    /// Task this CPU just switched away from, and the state it must
    /// be finalised into by the incoming task (owner CPU only).
    /// usize::MAX = none.
    pub prev_task: UnsafeCell<usize>,
    pub prev_state: UnsafeCell<u8>, // TaskState discriminant
    /// TLB shootdown mailbox: address to invlpg (u64::MAX = reload CR3).
    pub tlb_addr: AtomicU64,
    /// TSC at the last vruntime charge on this CPU (owner only).
    pub last_tsc: UnsafeCell<u64>,
    _pad: [u8; 144], // fields end at offset 112 (with alignment)
}

// SAFETY: fields are atomics, except the UnsafeCells which are only
// touched by the owning CPU (syscall stub, scheduler) or, for
// syscall_kstack, written by the scheduler on the owning CPU before
// the task that will syscall runs there.
unsafe impl Sync for PerCpu {}

impl PerCpu {
    const fn new() -> Self {
        PerCpu {
            syscall_kstack: UnsafeCell::new(0),
            syscall_user_rsp: UnsafeCell::new(0),
            apic_id: AtomicU32::new(u32::MAX),
            online: AtomicBool::new(false),
            current: AtomicUsize::new(0),
            idle_task: AtomicUsize::new(usize::MAX),
            ticks: AtomicU64::new(0),
            switches: AtomicU64::new(0),
            resched_ipis: AtomicU64::new(0),
            tlb_ipis: AtomicU64::new(0),
            quantum_left: UnsafeCell::new(5),
            prev_task: UnsafeCell::new(usize::MAX),
            prev_state: UnsafeCell::new(0),
            tlb_addr: AtomicU64::new(0),
            last_tsc: UnsafeCell::new(0),
            _pad: [0; 144],
        }
    }
}

const _: () = assert!(core::mem::size_of::<PerCpu>() == 256);

#[no_mangle]
static MUSE_PERCPU: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];

pub fn percpu(cpu: usize) -> &'static PerCpu {
    &MUSE_PERCPU[cpu.min(MAX_CPUS - 1)]
}

/// xAPIC id -> CPU index (-1 = unknown). Filled from the MADT before
/// any AP starts; read by cpu_id() on every CPU.
static APIC_ID_TO_CPU: [AtomicU32; 256] = [const { AtomicU32::new(u32::MAX) }; 256];

/// True once the Local APIC timer/IPIs are the interrupt source
/// (false = legacy PIC+PIT single-CPU fallback).
static APIC_MODE: AtomicBool = AtomicBool::new(false);
/// True once keyboard/mouse are routed through the IOAPIC (EOI via
/// LAPIC instead of PIC for vectors 33/44).
static IOAPIC_MODE: AtomicBool = AtomicBool::new(false);
/// Local APIC MMIO base (physical; dereferenced via the direct
/// map), 0 when absent.
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0);
/// CPUs listed in the MADT (capped at MAX_CPUS for bring-up).
static CPU_COUNT: AtomicUsize = AtomicUsize::new(1);

pub fn ioapic_mode() -> bool {
    IOAPIC_MODE.load(Ordering::Relaxed)
}

pub fn apic_mode() -> bool {
    APIC_MODE.load(Ordering::Relaxed)
}

pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Relaxed)
}

/// Bitmask of CPUs currently online (affinity masks are clipped
/// to this; a task's stored mask may be u64::MAX = anywhere).
pub fn online_mask() -> u64 {
    let mut m = 0u64;
    for (i, c) in MUSE_PERCPU.iter().enumerate() {
        if i < 64 && c.online.load(Ordering::Relaxed) {
            m |= 1u64 << i;
        }
    }
    if m == 0 {
        1
    } else {
        m
    }
}

pub fn online_cpus() -> usize {
    MUSE_PERCPU
        .iter()
        .filter(|c| c.online.load(Ordering::Relaxed))
        .count()
}

/// Index of the CPU executing this code. Before APIC bring-up (and
/// in PIC fallback mode) this is always the BSP, index 0. Afterwards
/// it is derived from the Local APIC ID register, so it is correct
/// in IRQ, syscall and task context alike without needing GS.
pub fn cpu_id() -> usize {
    if !APIC_MODE.load(Ordering::Relaxed) {
        return 0;
    }
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return 0;
    }
    let id = unsafe { ptr::read_volatile(phys_to_virt(base + 0x20) as *const u32) } >> 24;
    let cpu = APIC_ID_TO_CPU[(id & 0xFF) as usize].load(Ordering::Relaxed);
    if cpu == u32::MAX {
        0
    } else {
        (cpu as usize).min(MAX_CPUS - 1)
    }
}

// ---------------------------------------------------------------------------
// COM1 serial console (0x3F8) — kernel debug log
// ---------------------------------------------------------------------------

const COM1: u16 = 0x3F8;

/// True when a real UART answered the scratch-register probe.
/// Most real PCs/laptops have no COM1: reads float to 0xFF (the
/// THR-empty bit reads set, writes vanish) or to 0x00, in which
/// case the per-byte THR wait would burn its full spin bound for
/// every log byte and boot would crawl. When absent, serial
/// writes are no-ops and the boot log ring below is the record.
static SERIAL_PRESENT: AtomicBool = AtomicBool::new(false);

pub fn serial_present() -> bool {
    SERIAL_PRESENT.load(Ordering::Relaxed)
}

pub fn serial_init() {
    unsafe {
        // Scratch-register probe (16550 COM1+7 is read/write).
        outb(COM1 + 7, 0xA5);
        let a = inb(COM1 + 7);
        outb(COM1 + 7, 0x5A);
        let b = inb(COM1 + 7);
        if a != 0xA5 || b != 0x5A {
            SERIAL_PRESENT.store(false, Ordering::Relaxed);
            return;
        }
        SERIAL_PRESENT.store(true, Ordering::Relaxed);
        outb(COM1 + 1, 0x00); // disable serial interrupts
        outb(COM1 + 3, 0x80); // DLAB on
        outb(COM1, 0x01); // divisor 1 => 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1, DLAB off
        outb(COM1 + 2, 0xC7); // FIFO enable + clear, 14-byte threshold
        outb(COM1 + 4, 0x0B); // DTR + RTS + OUT2
    }
}

// Boot log ring (0.25.0): every byte that goes to the serial
// console is also kept in a 32 KiB ring so a real-hardware boot
// without a serial port can still be inspected — the shell
// `dmesg` command prints it and the panic screen shows its tail.
const BOOT_LOG_SIZE: usize = 32 * 1024;
static mut BOOT_LOG: [u8; BOOT_LOG_SIZE] = [0; BOOT_LOG_SIZE];
static BOOT_LOG_HEAD: AtomicUsize = AtomicUsize::new(0);

fn boot_log_push(b: u8) {
    let head = BOOT_LOG_HEAD.fetch_add(1, Ordering::Relaxed);
    unsafe {
        (*ptr::addr_of_mut!(BOOT_LOG))[head % BOOT_LOG_SIZE] = b;
    }
}

/// Copy the most recent boot-log bytes into `out`, oldest first.
pub fn boot_log_snapshot(out: &mut [u8]) -> usize {
    let head = BOOT_LOG_HEAD.load(Ordering::Relaxed);
    let n = head.min(BOOT_LOG_SIZE).min(out.len());
    let start = head - n;
    for i in 0..n {
        out[i] = unsafe { (*ptr::addr_of!(BOOT_LOG))[(start + i) % BOOT_LOG_SIZE] };
    }
    n
}

pub fn serial_write_byte(b: u8) {
    boot_log_push(b);
    if !SERIAL_PRESENT.load(Ordering::Relaxed) {
        return;
    }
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

/// Real firmware memory maps can carry several hundred
/// descriptors (reserved/MMIO/runtime fragments); 160 dropped
/// conventional regions on such machines (0.25.0: 512).
pub const MAX_REGIONS: usize = 512;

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

/// Allocate `n` contiguous frames; returns the *physical* base
/// address (convert with phys_to_virt before dereferencing; DMA
/// descriptors and page-table entries take the physical form).
/// First-fit scan.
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
// Frame reference counts (0.19.0, page cache / COW).
//
// User leaf frames and page-cache frames are reference counted:
// every PTE that maps the frame and every cache entry that holds
// it owns one reference, and the frame returns to the pool when
// the count reaches zero. A count of 0 means "legacy unique
// ownership" (page-table frames, kernel stacks, DMA buffers,
// FrameBuf): those are freed directly with free_frames_at and
// never pass through here. alloc_frame_ref creates a frame with
// count 1; frame_ref_dec on a count-0 frame frees it directly,
// so free_user_frames can take a mixed list (tables + leaves).
// ---------------------------------------------------------------------------

static mut FRAME_REF: [u16; MAX_FRAMES] = [0; MAX_FRAMES];

fn frame_ref_inc(phys: u64) {
    let idx = (phys / FRAME_SIZE) as usize;
    if idx >= MAX_FRAMES {
        return;
    }
    let flags = frame_lock();
    unsafe {
        let r = &mut (*ptr::addr_of_mut!(FRAME_REF))[idx];
        *r = r.saturating_add(1);
    }
    frame_unlock(flags);
}

/// Drop one reference; frees the frame when the last one goes.
/// A legacy frame (count 0) is freed directly.
fn frame_ref_dec(phys: u64) {
    let idx = (phys / FRAME_SIZE) as usize;
    if idx >= MAX_FRAMES {
        return;
    }
    let flags = frame_lock();
    let last = unsafe {
        let r = &mut (*ptr::addr_of_mut!(FRAME_REF))[idx];
        if *r > 1 {
            *r -= 1;
            false
        } else {
            *r = 0;
            true
        }
    };
    frame_unlock(flags);
    if last {
        let _ = free_frames_at(phys, 1);
    }
}

fn frame_ref_count(phys: u64) -> u16 {
    let idx = (phys / FRAME_SIZE) as usize;
    if idx >= MAX_FRAMES {
        return 0;
    }
    let flags = frame_lock();
    let n = unsafe { (*ptr::addr_of!(FRAME_REF))[idx] };
    frame_unlock(flags);
    n
}

/// Allocate one zeroed frame with reference count 1 (the caller
/// owns that reference: a PTE, a cache entry, or a transient
/// copy source that must frame_ref_dec when done).
fn alloc_frame_ref() -> Option<u64> {
    let f = alloc_frames(1)?;
    unsafe {
        ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, FRAME_SIZE as usize);
        let flags = frame_lock();
        (*ptr::addr_of_mut!(FRAME_REF))[(f / FRAME_SIZE) as usize] = 1;
        frame_unlock(flags);
    }
    Some(f)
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
        Some(phys) => unsafe {
            // The heap lives in the direct map; every allocation
            // the kernel hands out is a high VA.
            let base = phys_to_virt(phys);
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
/// Per-CPU double-fault IST stacks and GDT/TSS. A TSS cannot be
/// shared between CPUs (busy bit, per-CPU RSP0/IST1), so each CPU
/// loads its own copy; the descriptor layout is identical, so
/// selectors (and the syscall STAR setup) are the same everywhere.
static mut DF_STACKS: [Stack; MAX_CPUS] = [const { Stack([0; 16384]) }; MAX_CPUS];
/// Boot/shell kernel stack. 64 KiB since 0.24.0: synchronous USB
/// enumeration (hub recursion, descriptor parsing) runs on it
/// before the scheduler exists, and 16 KiB overflowed into
/// adjacent statics.
const KERNEL_STACK_SIZE: usize = 65536;
#[repr(align(16))]
#[allow(dead_code)]
struct KernelStack([u8; KERNEL_STACK_SIZE]);
static mut KERNEL_STACK: KernelStack = KernelStack([0; KERNEL_STACK_SIZE]);

static mut GDTS: [[u64; 7]; MAX_CPUS] = [[0; 7]; MAX_CPUS];
static mut TSSS: [[u8; 104]; MAX_CPUS] = [[0; 104]; MAX_CPUS];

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
        mov ax, 0x28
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

fn init_gdt(cpu: usize) {
    unsafe {
        // TSS: rsp0 at offset 4, IST1 at offset 36. RSP0 starts as
        // the boot stack on the BSP / the idle stack on APs; the
        // scheduler rewrites it on every switch on this CPU.
        let tss = ptr::addr_of_mut!(TSSS[cpu]);
        let rsp0 = ptr::addr_of!(KERNEL_STACK) as u64 + KERNEL_STACK_SIZE as u64;
        let ist1 = ptr::addr_of!(DF_STACKS[cpu]) as u64 + 16384;
        ptr::write_unaligned((*tss).as_mut_ptr().add(4) as *mut u64, rsp0);
        ptr::write_unaligned((*tss).as_mut_ptr().add(36) as *mut u64, ist1);

        // Layout is dictated by syscall/sysret (STAR MSR): syscall loads
        // CS=0x08, SS=0x10; sysret loads SS=0x18|3, CS=0x20|3. So the
        // user data descriptor must sit right before user code.
        let gdt = &mut *ptr::addr_of_mut!(GDTS[cpu]);
        gdt[0] = 0; // null
        gdt[1] = gdt_entry(0, 0xFFFFF, 0x9A, 0xA); // 0x08 kernel code, 64-bit
        gdt[2] = gdt_entry(0, 0xFFFFF, 0x92, 0xC); // 0x10 kernel data
        gdt[3] = gdt_entry(0, 0xFFFFF, 0xF2, 0xC); // 0x18 user data (DPL 3)
        gdt[4] = gdt_entry(0, 0xFFFFF, 0xFA, 0xA); // 0x20 user code (DPL 3, 64-bit)
        // TSS descriptor spans two entries (selector 0x28).
        let tss_base = tss as u64;
        let tss_limit = (core::mem::size_of::<[u8; 104]>() - 1) as u32;
        gdt[5] = gdt_entry(tss_base as u32, tss_limit, 0x89, 0x0);
        gdt[6] = tss_base >> 32;

        let ptr_desc = DescriptorTablePointer {
            limit: (core::mem::size_of_val(&*ptr::addr_of!(GDTS[cpu])) - 1) as u16,
            base: ptr::addr_of!(GDTS[cpu]) as u64,
        };
        muse_load_gdt(&ptr_desc);
    }
}

/// Point TSS.RSP0 at the incoming task's kernel stack. The CPU loads
/// RSP0 on any ring 3 -> ring 0 transition (interrupt, exception), so
/// it must follow the current task on every context switch.
fn set_tss_rsp0(cpu: usize, top: u64) {
    unsafe {
        let tss = ptr::addr_of_mut!(TSSS[cpu]);
        ptr::write_unaligned((*tss).as_mut_ptr().add(4) as *mut u64, top);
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
    muse_isr43, muse_isr44, muse_isr45, muse_isr46, muse_isr47,
    muse_isr48, muse_isr49, muse_isr50, muse_isr253, muse_isr254, muse_isr255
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
    ISR_NOERR 48
    ISR_NOERR 49
    ISR_NOERR 50
    ISR_NOERR 253
    ISR_NOERR 254
    ISR_NOERR 255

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
        // Local APIC timer + IPIs (SMP). The IDT itself is shared by
        // all CPUs; only GDT/TSS are per-CPU.
        set(idt, VEC_APIC_TIMER as usize, muse_isr48, 0);
        set(idt, VEC_RESCHED_IPI as usize, muse_isr49, 0);
        set(idt, VEC_TLB_IPI as usize, muse_isr50, 0);
        set(idt, VEC_HALT_IPI as usize, muse_isr253, 0);
        set(idt, VEC_APIC_ERROR as usize, muse_isr254, 0);
        set(idt, VEC_APIC_SPURIOUS as usize, muse_isr255, 0);
    }
    load_idt();
}

/// Load the shared IDT on this CPU (BSP builds it in init_idt, APs
/// just load it).
fn load_idt() {
    unsafe {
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
// ACPI MADT + Local APIC / IOAPIC + SMP bring-up (0.13.0)
//
// Boot path: RSDP (from the UEFI config table) -> XSDT/RSDT -> MADT
// ("APIC") gives the CPU list (xAPIC ids), the Local APIC MMIO base,
// IOAPIC(s) and interrupt source overrides. Nothing is hard-coded:
// with no MADT or no LAPIC the kernel stays on the legacy PIC+PIT
// single-CPU path above.
//
// Interrupt model in APIC mode:
//   * Local APIC timer (periodic, calibrated against the PIT) at
//     VEC_APIC_TIMER on every CPU drives accounting/preemption;
//     only the BSP advances the global tick / wakes sleepers.
//   * Keyboard (IRQ1) and mouse (IRQ12) are routed through the
//     IOAPIC to the BSP at the same vectors as before (33/44);
//     the 8259 PICs are masked off completely.
//   * Reschedule IPI: sent to idle CPUs when work becomes ready.
//   * TLB shootdown IPI: invlpg (or CR3 reload) + ack counter.
//   * Halt IPI: panic/fatal path parks the other CPUs.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct MadtCpu {
    apic_id: u32,
    enabled: bool,
}

#[derive(Clone, Copy)]
struct MadtIoApic {
    addr: u64,
    gsi_base: u32,
}

#[derive(Clone, Copy)]
struct MadtOverride {
    irq: u8,
    gsi: u32,
    flags: u16, // polarity bits 0-1, trigger bits 2-3
}

struct MadtInfo {
    lapic_base: u64,
    cpus: [MadtCpu; MAX_CPUS],
    cpu_total: usize, // listed in MADT (may exceed MAX_CPUS)
    ioapics: [MadtIoApic; 4],
    ioapic_count: usize,
    overrides: [MadtOverride; 16],
    override_count: usize,
}

static mut MADT: Option<MadtInfo> = None;

fn madt() -> Option<&'static MadtInfo> {
    unsafe { (*ptr::addr_of!(MADT)).as_ref() }
}

/// Bounded byte read from an ACPI table (physical address, read
/// through the direct map). Tables live in firmware ACPI memory
/// below 4 GiB on every platform we target; anything outside the
/// mapped range is rejected.
fn acpi_read(addr: u64, len: usize) -> Option<&'static [u8]> {
    let end = addr.checked_add(len as u64)?;
    // Tables usually sit below 4 GiB, but some firmware places
    // ACPI reclaim memory above it; the direct map covers all
    // RAM, so accept anything inside it (0.25.0).
    let limit = (4 * GIB).max(DIRECT_MAP_END.load(Ordering::Relaxed));
    if addr == 0 || end > limit {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(phys_to_virt(addr) as *const u8, len) })
}

fn acpi_checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
}

fn rd_u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn rd_u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Parse RSDP -> XSDT/RSDT -> MADT. Returns false (and logs why) if
/// anything is missing or malformed; the caller then stays on the
/// PIC+PIT fallback. All lengths are bounded before use.
fn acpi_parse_madt(rsdp_addr: u64) -> bool {
    let rsdp = match acpi_read(rsdp_addr, 36) {
        Some(r) => r,
        None => {
            crate::klog!("[acpi] no RSDP; staying on PIC+PIT single CPU");
            return false;
        }
    };
    if &rsdp[0..8] != b"RSD PTR " {
        crate::klog!("[acpi] RSDP signature mismatch; staying on PIC+PIT");
        return false;
    }
    let revision = rsdp[15];
    if !acpi_checksum_ok(&rsdp[0..20]) {
        crate::klog!("[acpi] RSDP checksum bad; staying on PIC+PIT");
        return false;
    }
    // Prefer XSDT (ACPI 2.0+, 64-bit entries), fall back to RSDT.
    let (sdt_addr, entry_size) = if revision >= 2 {
        let len = rd_u32le(rsdp, 20) as usize;
        if len < 36 || !acpi_read(rsdp_addr, len).map_or(false, acpi_checksum_ok) {
            crate::klog!("[acpi] RSDP extended checksum bad; staying on PIC+PIT");
            return false;
        }
        (rd_u64le(rsdp, 24), 8usize)
    } else {
        (rd_u32le(rsdp, 16) as u64, 4usize)
    };
    let sdt_head = match acpi_read(sdt_addr, 36) {
        Some(h) => h,
        None => return false,
    };
    let sig_ok = if entry_size == 8 {
        &sdt_head[0..4] == b"XSDT"
    } else {
        &sdt_head[0..4] == b"RSDT"
    };
    let sdt_len = rd_u32le(sdt_head, 4) as usize;
    if !sig_ok || sdt_len < 36 || sdt_len > 64 * 1024 {
        crate::klog!("[acpi] SDT header invalid; staying on PIC+PIT");
        return false;
    }
    let sdt = match acpi_read(sdt_addr, sdt_len) {
        Some(s) if acpi_checksum_ok(s) => s,
        _ => {
            crate::klog!("[acpi] SDT checksum bad; staying on PIC+PIT");
            return false;
        }
    };
    let entries = (sdt_len - 36) / entry_size;
    let mut madt_addr = 0u64;
    for i in 0..entries {
        let at = if entry_size == 8 {
            rd_u64le(sdt, 36 + i * 8)
        } else {
            rd_u32le(sdt, 36 + i * 4) as u64
        };
        if let Some(h) = acpi_read(at, 36) {
            if &h[0..4] == b"APIC" {
                madt_addr = at;
                break;
            }
        }
    }
    if madt_addr == 0 {
        crate::klog!("[acpi] no MADT (APIC table); staying on PIC+PIT");
        return false;
    }
    let head = acpi_read(madt_addr, 44).unwrap();
    let madt_len = rd_u32le(head, 4) as usize;
    if madt_len < 44 || madt_len > 256 * 1024 {
        crate::klog!("[acpi] MADT length invalid; staying on PIC+PIT");
        return false;
    }
    let table = match acpi_read(madt_addr, madt_len) {
        Some(t) if acpi_checksum_ok(t) => t,
        _ => {
            crate::klog!("[acpi] MADT checksum bad; staying on PIC+PIT");
            return false;
        }
    };
    let mut info = MadtInfo {
        lapic_base: rd_u32le(table, 36) as u64,
        cpus: [MadtCpu { apic_id: u32::MAX, enabled: false }; MAX_CPUS],
        cpu_total: 0,
        ioapics: [MadtIoApic { addr: 0, gsi_base: 0 }; 4],
        ioapic_count: 0,
        overrides: [MadtOverride { irq: 0, gsi: 0, flags: 0 }; 16],
        override_count: 0,
    };
    let mut off = 44usize;
    while off + 2 <= madt_len {
        let ty = table[off];
        let len = table[off + 1] as usize;
        if len < 2 || off + len > madt_len {
            break; // malformed entry: stop, keep what we have
        }
        let e = &table[off..off + len];
        match ty {
            0 if len >= 8 => {
                // Processor Local APIC: uid, apic_id, flags.
                let flags = rd_u32le(e, 4);
                let enabled = flags & 1 != 0 || flags & 2 != 0; // enabled or online-capable
                if info.cpu_total < MAX_CPUS {
                    info.cpus[info.cpu_total] = MadtCpu {
                        apic_id: e[3] as u32,
                        enabled,
                    };
                }
                info.cpu_total += 1;
            }
            1 if len >= 12 => {
                // IOAPIC: id, reserved, address, GSI base.
                if info.ioapic_count < info.ioapics.len() {
                    let n = info.ioapic_count;
                    info.ioapics[n] = MadtIoApic {
                        addr: rd_u32le(e, 4) as u64,
                        gsi_base: rd_u32le(e, 8),
                    };
                    info.ioapic_count += 1;
                }
            }
            2 if len >= 10 => {
                // Interrupt Source Override: bus, irq, gsi, flags.
                if info.override_count < info.overrides.len() {
                    let n = info.override_count;
                    info.overrides[n] = MadtOverride {
                        irq: e[3],
                        gsi: rd_u32le(e, 4),
                        flags: u16::from_le_bytes(e[8..10].try_into().unwrap()),
                    };
                    info.override_count += 1;
                }
            }
            5 if len >= 12 => {
                // Local APIC Address Override (64-bit).
                info.lapic_base = rd_u64le(e, 4);
            }
            9 if len >= 16 => {
                // Processor Local x2APIC (0.25.0): firmware on
                // some machines lists only type-9 entries. IDs
                // below 256 are reachable through xAPIC MMIO
                // after switching the LAPIC out of x2APIC mode
                // (lapic_enable), so record them like type 0.
                let apic_id = rd_u32le(e, 4);
                let flags = rd_u32le(e, 8);
                let enabled = (flags & 1 != 0 || flags & 2 != 0) && apic_id < 256;
                if info.cpu_total < MAX_CPUS {
                    info.cpus[info.cpu_total] = MadtCpu { apic_id, enabled };
                }
                info.cpu_total += 1;
            }
            _ => {}
        }
        off += len;
    }
    let usable = info
        .cpus
        .iter()
        .take(info.cpu_total.min(MAX_CPUS))
        .filter(|c| c.enabled && c.apic_id != u32::MAX)
        .count();
    crate::klog!(
        "[acpi] MADT: {} CPUs listed ({} usable, cap {}), LAPIC {:#x}, {} IOAPIC(s), {} overrides",
        info.cpu_total,
        usable,
        MAX_CPUS,
        info.lapic_base,
        info.ioapic_count,
        info.override_count
    );
    if usable == 0 || info.lapic_base == 0 {
        return false;
    }
    // Assign CPU indices: BSP (the CPU running this code, identified
    // by its LAPIC id once MMIO is readable) becomes index 0, the
    // rest follow MADT order. The LAPIC base stays physical.
    LAPIC_BASE.store(info.lapic_base, Ordering::Relaxed);
    let bsp_id = lapic_id_raw();
    let mut order: [usize; MAX_CPUS] = [usize::MAX; MAX_CPUS];
    let mut n = 0usize;
    for pass in 0..2 {
        for i in 0..info.cpu_total.min(MAX_CPUS) {
            let c = info.cpus[i];
            if !c.enabled || c.apic_id == u32::MAX {
                continue;
            }
            if (pass == 0) != (c.apic_id == bsp_id) {
                continue;
            }
            if order[..n].contains(&i) {
                continue;
            }
            order[n] = i;
            n += 1;
        }
    }
    // Rewrite the CPU list in index order.
    let mut sorted = [MadtCpu { apic_id: u32::MAX, enabled: false }; MAX_CPUS];
    for (idx, &src) in order[..n].iter().enumerate() {
        sorted[idx] = info.cpus[src];
        percpu(idx).apic_id.store(sorted[idx].apic_id, Ordering::Relaxed);
        if sorted[idx].apic_id < 256 {
            APIC_ID_TO_CPU[sorted[idx].apic_id as usize]
                .store(idx as u32, Ordering::Relaxed);
        }
    }
    info.cpus = sorted;
    CPU_COUNT.store(n.max(1), Ordering::Relaxed);
    percpu(0).online.store(true, Ordering::Relaxed);
    unsafe {
        *ptr::addr_of_mut!(MADT) = Some(info);
    }
    true
}

// --- Local APIC ------------------------------------------------------------

fn lapic_read(off: u64) -> u32 {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    unsafe { ptr::read_volatile(phys_to_virt(base + off) as *const u32) }
}

fn lapic_write(off: u64, val: u32) {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    unsafe { ptr::write_volatile(phys_to_virt(base + off) as *mut u32, val) }
}

fn lapic_id_raw() -> u32 {
    lapic_read(0x20) >> 24
}

fn lapic_eoi() {
    lapic_write(0xB0, 0);
}

/// Enable this CPU's Local APIC: MSR enable bit, spurious vector,
/// task priority 0, LVT entries masked except timer (set later).
fn lapic_enable() {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    let msr = rdmsr(0x1B); // IA32_APIC_BASE
    if msr & (1 << 10) != 0 {
        // Firmware left the LAPIC in x2APIC mode (0.25.0). The
        // SDM transition back to xAPIC goes through the disabled
        // state: clear EN+EXTD together, then re-enable at the
        // MMIO base. Clearing EXTD alone faults.
        wrmsr(0x1B, msr & !((1 << 11) | (1 << 10)));
    }
    // Keep the BSP bit, set base + global enable (bit 11). x2APIC
    // mode (bit 10) stays off: we use MMIO.
    wrmsr(0x1B, (msr & (1 << 8)) | (base & !0xFFF) | (1 << 11));
    lapic_write(0xF0, 0x100 | VEC_APIC_SPURIOUS as u32); // SVR: enable + spurious vec
    lapic_write(0x80, 0); // TPR: accept all priorities
    lapic_write(0x320, 1 << 16); // LVT timer: masked for now
    // LINT0: on the BSP keep ExtINT (virtual wire) so legacy PIC
    // IRQs still arrive during calibration and in the no-IOAPIC
    // fallback; once the IOAPIC owns IRQ1/12 the PICs are masked
    // and ExtINT simply never fires. APs mask it.
    if cpu_id() == 0 {
        lapic_write(0x350, 0x700); // LVT LINT0: ExtINT, unmasked
    } else {
        lapic_write(0x350, 1 << 16); // LVT LINT0: masked
    }
    lapic_write(0x360, 1 << 16); // LVT LINT1: masked
    lapic_write(0x370, (1 << 16) | VEC_APIC_ERROR as u32); // LVT error: masked
    lapic_write(0x280, 0); // ESR: clear (write first, then read)
    let _ = lapic_read(0x280);
}

/// APIC timer initial count for a 100 Hz periodic tick, calibrated
/// on the BSP against the PIT before the PIC is masked off. APs use
/// the same value (uniform timer frequency on QEMU/real SMP parts
/// of one machine; documented assumption).
static APIC_TIMER_INIT: AtomicU32 = AtomicU32::new(0);

/// Calibrate the APIC timer against PIT ticks. Called on the BSP
/// with the PIC/PIT still delivering IRQ0; enables interrupts for
/// ~100 ms. The scheduler is not started yet, so the tick handler
/// only counts.
fn lapic_timer_calibrate() {
    lapic_enable();
    lapic_write(0x3E0, 0b1011); // divide config: divide by 16
    lapic_write(0x320, 1 << 16); // LVT timer masked, one-shot
    lapic_write(0x380, 0xFFFF_FFFF); // initial count
    let start = ticks();
    let tsc_start = rdtsc();
    sti();
    // Bound by TSC (~500 ms at the 1 GHz guess, less on fast
    // parts) so a PIT that never delivers IRQ0 on real
    // hardware cannot stall boot for billions of spins.
    let calib_deadline = deadline_ms(500);
    while ticks() < start + 10 {
        if deadline_passed(calib_deadline) {
            break; // PIT not delivering; fall through with estimate
        }
        core::hint::spin_loop();
    }
    cli();
    let tsc_elapsed = rdtsc().wrapping_sub(tsc_start);
    if ticks() >= start + 10 && tsc_elapsed > 0 {
        TSC_PER_TICK.store((tsc_elapsed / 10).max(1), Ordering::Relaxed);
    }
    if ticks() < start + 10 {
        crate::klog!("[apic] WARNING: PIT ticks stalled during calibration");
    }
    let elapsed = 0xFFFF_FFFFu32.wrapping_sub(lapic_read(0x390));
    // 10 PIT ticks = 100 ms; one 100 Hz period is a tenth of that.
    let init = (elapsed / 10).max(1);
    APIC_TIMER_INIT.store(init, Ordering::Relaxed);
    crate::klog!(
        "[apic] timer calibrated: {} counts/10ms (divide 16, vs PIT)",
        init
    );
}

/// Start the periodic 100 Hz APIC timer on this CPU.
fn lapic_timer_start() {
    let init = APIC_TIMER_INIT.load(Ordering::Relaxed);
    lapic_write(0x3E0, 0b1011); // divide by 16
    lapic_write(0x320, (1 << 17) | VEC_APIC_TIMER as u32); // periodic + vector
    lapic_write(0x380, init);
}

/// Send an IPI. `dest_apic_id` None = all but self (shorthand).
fn lapic_send_ipi(dest_apic_id: Option<u32>, vector: u64, delivery: u32) {
    // Wait for any previous IPI to finish (delivery status bit).
    let mut spins = 0u32;
    while lapic_read(0x300) & (1 << 12) != 0 {
        spins += 1;
        if spins > 1_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    let (dest, shorthand) = match dest_apic_id {
        Some(id) => (id << 24, 0u32),
        None => (0, 0b11 << 18), // all excluding self
    };
    lapic_write(0x310, dest);
    // vector | delivery mode | physical dest | assert | edge.
    lapic_write(0x300, shorthand | (1 << 14) | (delivery << 8) | vector as u32);
}

/// Wake idle CPUs so newly-ready work runs without waiting for
/// their next timer tick. Called after spawn / sleeper wake.
pub fn kick_idle_cpus() {
    if !apic_mode() {
        return;
    }
    let me = cpu_id();
    for cpu in 0..cpu_count() {
        if cpu == me {
            continue;
        }
        let pc = percpu(cpu);
        if !pc.online.load(Ordering::Relaxed) {
            continue;
        }
        if pc.current.load(Ordering::Relaxed) == pc.idle_task.load(Ordering::Relaxed) {
            lapic_send_ipi(
                Some(pc.apic_id.load(Ordering::Relaxed)),
                VEC_RESCHED_IPI,
                0,
            );
        }
    }
}

/// TLB shootdown: ask every other online CPU to invlpg `addr`
/// (u64::MAX = reload CR3) and wait (bounded) for acks. Must not be
/// called with the scheduler lock held: a target spinning on that
/// lock with IF=0 could not take the IPI. In practice our CR3
/// reload on every migration already flushes stale user entries;
/// this keeps the kernel-half mappings (trampoline page) and
/// mprotect honest on all cores.
static TLB_ACKS: AtomicU64 = AtomicU64::new(0);

pub fn tlb_shootdown(addr: u64) {
    // Local invalidation first.
    unsafe {
        if addr == u64::MAX {
            let cr3: u64;
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
            core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
        } else {
            core::arch::asm!("invlpg [{}]", in(reg) addr, options(nostack));
        }
    }
    if !apic_mode() {
        return;
    }
    let me = cpu_id();
    let mut targets = 0u64;
    for cpu in 0..cpu_count() {
        if cpu == me || !percpu(cpu).online.load(Ordering::Relaxed) {
            continue;
        }
        percpu(cpu).tlb_addr.store(addr, Ordering::SeqCst);
        targets += 1;
    }
    if targets == 0 {
        return;
    }
    TLB_ACKS.store(0, Ordering::SeqCst);
    lapic_send_ipi(None, VEC_TLB_IPI, 0);
    // Bounded wait: a wedged CPU must not hang the caller forever.
    let mut spins = 0u64;
    while TLB_ACKS.load(Ordering::SeqCst) < targets {
        spins += 1;
        if spins > 50_000_000 {
            crate::klog!(
                "[smp] WARNING: TLB shootdown ack timeout ({}/{})",
                TLB_ACKS.load(Ordering::SeqCst),
                targets
            );
            break;
        }
        core::hint::spin_loop();
    }
}

/// Park every other CPU (panic / fatal exception path).
pub fn halt_other_cpus() {
    if apic_mode() && online_cpus() > 1 {
        lapic_send_ipi(None, VEC_HALT_IPI, 0);
    }
}

// --- IOAPIC ----------------------------------------------------------------

fn ioapic_read(addr: u64, reg: u32) -> u32 {
    unsafe {
        ptr::write_volatile(phys_to_virt(addr) as *mut u32, reg);
        ptr::read_volatile(phys_to_virt(addr + 0x10) as *const u32)
    }
}

fn ioapic_write(addr: u64, reg: u32, val: u32) {
    unsafe {
        ptr::write_volatile(phys_to_virt(addr) as *mut u32, reg);
        ptr::write_volatile(phys_to_virt(addr + 0x10) as *mut u32, val);
    }
}

/// Route one legacy IRQ through the IOAPIC to the BSP. Applies the
/// MADT source override (GSI + polarity/trigger) when present.
fn ioapic_route(info: &MadtInfo, irq: u8, vector: u64) -> bool {
    let (mut gsi, mut flags) = (irq as u32, 0u16);
    for o in &info.overrides[..info.override_count] {
        if o.irq == irq {
            gsi = o.gsi;
            flags = o.flags;
            break;
        }
    }
    for io in &info.ioapics[..info.ioapic_count] {
        let max_redir = ((ioapic_read(io.addr, 1) >> 16) & 0xFF) as u32;
        if gsi < io.gsi_base || gsi > io.gsi_base + max_redir {
            continue;
        }
        let pin = gsi - io.gsi_base;
        let polarity_low = (flags & 0b11) == 0b11;
        let level = ((flags >> 2) & 0b11) == 0b11;
        let mut low = vector as u32; // fixed delivery, physical dest
        if polarity_low {
            low |= 1 << 13;
        }
        if level {
            low |= 1 << 15;
        }
        let dest = percpu(0).apic_id.load(Ordering::Relaxed) << 24;
        // Mask while programming, then unmask.
        ioapic_write(io.addr, 0x10 + pin * 2, low | (1 << 16));
        ioapic_write(io.addr, 0x10 + pin * 2 + 1, dest);
        ioapic_write(io.addr, 0x10 + pin * 2, low);
        crate::klog!(
            "[ioapic] IRQ{} -> GSI{} pin{} vector{} dest apic{} ({}{})",
            irq,
            gsi,
            pin,
            vector,
            percpu(0).apic_id.load(Ordering::Relaxed),
            if polarity_low { "low" } else { "high" },
            if level { "/level" } else { "/edge" }
        );
        return true;
    }
    false
}

/// Mask every IOAPIC pin, route keyboard+mouse to the BSP, then
/// mask the legacy PICs off. Returns false when no IOAPIC exists
/// (keyboard/mouse then stay on the PIC; APIC timer/IPIs still run).
fn ioapic_init(info: &MadtInfo) -> bool {
    if info.ioapic_count == 0 {
        crate::klog!("[ioapic] none in MADT; keyboard/mouse stay on PIC");
        return false;
    }
    for io in &info.ioapics[..info.ioapic_count] {
        let max_redir = ((ioapic_read(io.addr, 1) >> 16) & 0xFF) as u32;
        for pin in 0..=max_redir {
            ioapic_write(io.addr, 0x10 + pin * 2, 1 << 16); // masked
        }
    }
    let kbd = ioapic_route(info, 1, 33);
    let mouse = ioapic_route(info, 12, 44);
    if kbd && mouse {
        // Legacy PICs fully masked: IOAPIC is the only IRQ source.
        unsafe {
            outb(PIC1_DATA, 0xFF);
            outb(PIC2_DATA, 0xFF);
        }
        IOAPIC_MODE.store(true, Ordering::Relaxed);
        crate::klog!("[ioapic] keyboard/mouse routed; PIC masked off");
        true
    } else {
        crate::klog!("[ioapic] routing failed (kbd={} mouse={}); PIC kept", kbd, mouse);
        false
    }
}

// --- AP trampoline + bring-up ----------------------------------------------
//
// SIPI starts an AP in real mode at a 4 KiB page below 1 MiB. We use
// 0x8000 for code and 0x9000 for the data block the BSP fills per
// AP. These two identity pages are mapped only for bring-up and
// unmapped afterwards (the higher-half kernel has no other
// identity mappings); the BSP writes them through the direct map:
//   +0x00 cr3        +0x08 stack_top   +0x10 entry (ap_entry)
//   +0x18 cpu index  +0x20 cr4 (u32)   +0x24 cr0 (u32)
//   +0x28 efer lo    +0x2C efer hi
// The trampoline is position-dependent by design. LLVM's
// integrated assembler rejects label-difference expressions, so
// the absolute addresses inside it are placeholders that the BSP
// patches after copying it to 0x8000 (patch sites are labelled).

extern "C" {
    static muse_ap_trampoline_start: u8;
    static muse_ap_trampoline_end: u8;
    static muse_ap_patch_lgdt16: u8;
    static muse_ap_patch_far16: u8;
    static muse_ap_patch_lgdt32: u8;
    static muse_ap_patch_far32: u8;
    static muse_ap_pmode: u8;
    static muse_ap_lmode: u8;
    static muse_ap_gdt: u8;
    static muse_ap_gdt_ptr: u8;
}

global_asm!(
    r#"
    .section .text
    .global muse_ap_trampoline_start
    .global muse_ap_trampoline_end
    .global muse_ap_patch_lgdt16
    .global muse_ap_patch_far16
    .global muse_ap_patch_lgdt32
    .global muse_ap_patch_far32
    .global muse_ap_pmode
    .global muse_ap_lmode
    .global muse_ap_gdt
    .global muse_ap_gdt_ptr
    muse_ap_trampoline_start:
        .code16
        cli
        xor ax, ax
        mov ds, ax
        mov es, ax
        mov ss, ax
        mov sp, 0x7C00
    muse_ap_patch_lgdt16:
        mov bx, 0x1111
        lgdt [bx]
        mov eax, cr0
        or al, 1
        mov cr0, eax
    muse_ap_patch_far16:
        .byte 0xEA
        .word 0x2222
        .word 0x08
    muse_ap_pmode:
        .code32
        mov ax, 0x10
        mov ds, ax
        mov es, ax
        mov ss, ax
        mov fs, ax
        mov gs, ax
        mov eax, [0x9020]
        mov cr4, eax
        mov eax, [0x9000]
        mov cr3, eax
        mov ecx, 0xC0000080
        mov eax, [0x9028]
        mov edx, [0x902C]
        wrmsr
        mov eax, [0x9024]
        mov cr0, eax
    muse_ap_patch_lgdt32:
        mov ebx, 0x33333333
        lgdt [ebx]
    muse_ap_patch_far32:
        .byte 0xEA
        .long 0x44444444
        .word 0x18
    muse_ap_lmode:
        .code64
        mov ax, 0x20
        mov ds, ax
        mov es, ax
        mov ss, ax
        mov fs, ax
        mov gs, ax
        mov rax, 0x9000
        mov rsp, [rax + 8]
        mov rcx, [rax + 0x18]
        mov rax, [rax + 0x10]
        xor ebp, ebp
        call rax
        cli
    muse_ap_dead:
        hlt
        jmp muse_ap_dead
    muse_ap_gdt:
        // Accessed bits pre-set: the trampoline page is RX during
        // bring-up, so the CPU must not need to write descriptors.
        .quad 0x0000000000000000
        .quad 0x00CF9B000000FFFF
        .quad 0x00CF93000000FFFF
        .quad 0x00AF9B000000FFFF
        .quad 0x00CF93000000FFFF
    muse_ap_gdt_ptr:
        .word 39
        .long 0x55555555
    muse_ap_trampoline_end:
        .code64
    "#
);

const TRAMPOLINE_ADDR: u64 = 0x8000;
const TRAMPOLINE_DATA: u64 = 0x9000;

fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | lo as u64
}

/// Busy-wait roughly `cycles` TSC cycles (AP bring-up delays; the
/// exact duration does not matter, QEMU/real APs tolerate generous
/// INIT/SIPI spacing).
fn delay_cycles(cycles: u64) {
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}

/// Wall-clock deadline helpers (0.25.0). Driver timeouts used
/// to be spin counts: on a fast real CPU 200M spins can pass in
/// well under a second (too short for a spinning disk or a
/// link-training port), while under TCG the same count takes
/// far longer. TSC is calibrated against the PIT at boot
/// (TSC_PER_TICK per 10 ms; the pre-calibration default is a
/// 1 GHz guess, only used for early-boot waits where being
/// generous matters more than being exact).
pub fn deadline_ms(ms: u64) -> u64 {
    let per_tick = TSC_PER_TICK.load(Ordering::Relaxed).max(1);
    rdtsc().wrapping_add(per_tick.saturating_mul(ms.div_ceil(10)))
}

pub fn deadline_passed(deadline: u64) -> bool {
    // Signed difference handles TSC wraparound for any sane span.
    (rdtsc().wrapping_sub(deadline) as i64) >= 0
}

/// Start every AP in the MADT list. Called on the BSP after the
/// scheduler (with per-CPU idle tasks) exists, interrupts off.
/// Each AP runs ap_entry() and parks in its idle task.
fn start_aps() {
    let info = match madt() {
        Some(i) => i,
        None => return,
    };
    if cpu_count() <= 1 {
        crate::klog!("[smp] single CPU (MADT lists 1 usable); no APs to start");
        return;
    }
    if kernel_cr3() == 0 {
        crate::klog!("[smp] WARNING: no own page tables; APs not started");
        return;
    }
    // Copy the trampoline to low memory and make its page RX for
    // bring-up (the data page stays RW+NX). Restored afterwards.
    let (start, end) = (
        ptr::addr_of!(muse_ap_trampoline_start) as u64,
        ptr::addr_of!(muse_ap_trampoline_end) as u64,
    );
    let len = (end - start) as usize;
    if len > 4096 {
        crate::klog!("[smp] WARNING: trampoline {} bytes > page; APs not started", len);
        return;
    }
    unsafe {
        // Written through the direct map; executed by the AP at
        // its identity address (mapped explicitly below, since
        // the identity half is otherwise gone).
        ptr::copy_nonoverlapping(
            start as *const u8,
            phys_to_virt(TRAMPOLINE_ADDR) as *mut u8,
            len,
        );
        // Patch the placeholder absolute addresses (see above).
        // Patch sites are addressed by identity offset but written
        // through the direct map.
        let off = |sym: *const u8| (sym as u64) - start;
        let base = phys_to_virt(TRAMPOLINE_ADDR);
        let gdt_ptr = (TRAMPOLINE_ADDR + off(ptr::addr_of!(muse_ap_gdt_ptr))) as u32;
        let pmode = (TRAMPOLINE_ADDR + off(ptr::addr_of!(muse_ap_pmode))) as u16;
        let lmode = (TRAMPOLINE_ADDR + off(ptr::addr_of!(muse_ap_lmode))) as u32;
        let gdt = (TRAMPOLINE_ADDR + off(ptr::addr_of!(muse_ap_gdt))) as u32;
        // mov bx, imm16 / far16 target word
        *((base + off(ptr::addr_of!(muse_ap_patch_lgdt16)) + 1) as *mut u16) =
            gdt_ptr as u16;
        *((base + off(ptr::addr_of!(muse_ap_patch_far16)) + 1) as *mut u16) = pmode;
        // mov ebx, imm32 / far32 target dword / GDT base in ptr
        *((base + off(ptr::addr_of!(muse_ap_patch_lgdt32)) + 1) as *mut u32) = gdt_ptr;
        *((base + off(ptr::addr_of!(muse_ap_patch_far32)) + 1) as *mut u32) = lmode;
        *((base + off(ptr::addr_of!(muse_ap_gdt_ptr)) + 2) as *mut u32) = gdt;
        // Zero the data page.
        ptr::write_bytes(phys_to_virt(TRAMPOLINE_DATA) as *mut u8, 0, 4096);
    }
    let pml4 = phys_to_virt(kernel_cr3()) as *mut u64;
    unsafe {
        // The only identity mappings in the higher-half kernel:
        // trampoline code RX, its data page RW+NX, both dropped
        // again once every AP is online.
        let _ = set_4k(pml4, TRAMPOLINE_ADDR, Some((TRAMPOLINE_ADDR, PTE_P)));
        let _ = set_4k(
            pml4,
            TRAMPOLINE_DATA,
            Some((TRAMPOLINE_DATA, PTE_P | PTE_W | PTE_NX)),
        );
        core::arch::asm!("invlpg [{}]", in(reg) TRAMPOLINE_ADDR, options(nostack));
        core::arch::asm!("invlpg [{}]", in(reg) TRAMPOLINE_DATA, options(nostack));
    }
    // BSP control-register state the APs must match (PAE/SMEP/SMAP,
    // WP, NXE/SCE in EFER).
    let (cr0, cr4): (u64, u64);
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    }
    let efer = rdmsr(0xC000_0080);
    for cpu in 1..cpu_count() {
        let apic_id = info.cpus[cpu].apic_id;
        let idle = percpu(cpu).idle_task.load(Ordering::Relaxed);
        if idle == usize::MAX {
            crate::klog!("[smp] cpu{} has no idle task; skipped", cpu);
            continue;
        }
        let stack_top = task_kstack_top(idle);
        unsafe {
            // Data block written via the direct map; the AP reads
            // it at its identity address in the trampoline. The
            // stack top and entry are high VAs (direct-map stack,
            // image-alias code), valid once the AP loads CR3.
            let d = phys_to_virt(TRAMPOLINE_DATA) as *mut u64;
            *d.add(0) = kernel_cr3();
            *d.add(1) = stack_top;
            *d.add(2) = ap_entry as *const () as usize as u64;
            *d.add(3) = cpu as u64;
            *(phys_to_virt(TRAMPOLINE_DATA) as *mut u32).add(8) = cr4 as u32;
            *(phys_to_virt(TRAMPOLINE_DATA) as *mut u32).add(9) = cr0 as u32;
            *(phys_to_virt(TRAMPOLINE_DATA) as *mut u32).add(10) = efer as u32;
            *(phys_to_virt(TRAMPOLINE_DATA) as *mut u32).add(11) = (efer >> 32) as u32;
        }
        // INIT, then up to two SIPIs, waiting for the online flag.
        lapic_send_ipi(Some(apic_id), 0, 0b101); // INIT
        delay_cycles(30_000_000);
        for attempt in 0..2 {
            if percpu(cpu).online.load(Ordering::Relaxed) {
                break;
            }
            lapic_send_ipi(Some(apic_id), TRAMPOLINE_ADDR >> 12, 0b110); // SIPI
            let _ = attempt;
            delay_cycles(3_000_000);
        }
        let mut spins = 0u64;
        while !percpu(cpu).online.load(Ordering::Relaxed) {
            spins += 1;
            if spins > 300_000_000 {
                crate::klog!(
                    "[smp] WARNING: cpu{} (apic {}) did not come online",
                    cpu,
                    apic_id
                );
                break;
            }
            core::hint::spin_loop();
        }
    }
    // Bring-up done: unmap the trampoline pages everywhere, so
    // no identity mapping remains.
    unsafe {
        let _ = set_4k(pml4, TRAMPOLINE_ADDR, None);
        let _ = set_4k(pml4, TRAMPOLINE_DATA, None);
    }
    tlb_shootdown(TRAMPOLINE_ADDR);
    tlb_shootdown(TRAMPOLINE_DATA);
    crate::klog!(
        "[smp] {} of {} CPUs online",
        online_cpus(),
        cpu_count()
    );
}

/// AP entry point (called from the trampoline, interrupts off,
/// kernel CR3 loaded, running on this CPU's idle-task stack).
extern "C" fn ap_entry(cpu: u64) -> ! {
    let cpu = cpu as usize;
    init_gdt(cpu);
    load_idt();
    lapic_enable();
    lapic_timer_start();
    init_syscall_cpu(cpu);
    wrmsr(0xC000_0100, 0); // FS base: no TLS until a task sets it
    wrmsr(0xC000_0101, 0); // GS base
    wrmsr(0xC000_0102, 0); // KERNEL_GS_BASE (unused; see syscall stubs)
    // Adopt this CPU's idle task as current.
    let idle = percpu(cpu).idle_task.load(Ordering::Relaxed);
    {
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[idle] {
                t.state = TaskState::Running;
                t.cpu = cpu as i32;
            }
        }
        percpu(cpu).current.store(idle, Ordering::Relaxed);
        let kstack = task_kstack_top_locked(idle);
        set_tss_rsp0(cpu, kstack);
        unsafe {
            *percpu(cpu).syscall_kstack.get() = kstack;
        }
        SCHED_LOCK.unlock(flags);
    }
    percpu(cpu).online.store(true, Ordering::SeqCst);
    crate::klog!(
        "[smp] cpu{} online (apic {}, idle task {})",
        cpu,
        percpu(cpu).apic_id.load(Ordering::Relaxed),
        idle
    );
    sti();
    idle_loop()
}


// ---------------------------------------------------------------------------
// PS/2 keyboard (IRQ1, scancode set 1). Translated bytes feed
// the tty0 line discipline directly (0.21.0); there is no
// separate key ring any more.
// ---------------------------------------------------------------------------

static SHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);
static EXT_PREFIX: AtomicBool = AtomicBool::new(false);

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

// ---------------------------------------------------------------------------
// PS/2 mouse (IRQ12, aux port). Packets are assembled in IRQ context and
// queued as relative-motion events; the shell task drains the queue and
// does all drawing (no framebuffer work in the interrupt handler).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct MouseEvent {
    pub dx: i32,      // +right
    pub dy: i32,      // +down (already inverted from PS/2 convention)
    pub buttons: u8,  // bit0 left, bit1 right, bit2 middle
    pub wheel: i32,   // IntelliMouse wheel delta, 0 on plain mice
}

const MOUSE_RING_SIZE: usize = 64;
static mut MOUSE_RING: [MouseEvent; MOUSE_RING_SIZE] = [MouseEvent {
    dx: 0,
    dy: 0,
    buttons: 0,
    wheel: 0,
}; MOUSE_RING_SIZE];
static MOUSE_HEAD: AtomicUsize = AtomicUsize::new(0); // written by IRQ
static MOUSE_TAIL: AtomicUsize = AtomicUsize::new(0); // read by shell
static MOUSE_PRESENT: AtomicBool = AtomicBool::new(false);
static MOUSE_WHEEL: AtomicBool = AtomicBool::new(false);
static MOUSE_PACKETS: AtomicU64 = AtomicU64::new(0);
static MOUSE_BUTTONS: AtomicU8 = AtomicU8::new(0);
static MOUSE_WHEEL_TOTAL: AtomicI64 = AtomicI64::new(0);
// Packet assembly state, IRQ context only.
static mut MOUSE_PACKET: [u8; 4] = [0; 4];
static mut MOUSE_PACKET_LEN: usize = 0;

fn mouse_push(ev: MouseEvent) {
    let head = MOUSE_HEAD.load(Ordering::Relaxed);
    let next = (head + 1) % MOUSE_RING_SIZE;
    if next != MOUSE_TAIL.load(Ordering::Acquire) {
        unsafe {
            (*ptr::addr_of_mut!(MOUSE_RING))[head] = ev;
        }
        MOUSE_HEAD.store(next, Ordering::Release);
    }
    // Full ring: drop the event. The shell coalesces motion anyway and
    // the next packet carries fresh button state.
}

/// Queue a mouse event from another input driver (USB HID
/// mouse, 0.22.0), updating the shared counters the `mouse`
/// command reports. Same ring the PS/2 IRQ feeds.
pub fn mouse_push_external(ev: MouseEvent) {
    MOUSE_PACKETS.fetch_add(1, Ordering::Relaxed);
    MOUSE_BUTTONS.store(ev.buttons, Ordering::Relaxed);
    if ev.wheel != 0 {
        MOUSE_WHEEL_TOTAL.fetch_add(ev.wheel as i64, Ordering::Relaxed);
    }
    mouse_push(ev);
}

/// Pop one queued mouse event (relative motion + button snapshot).
pub fn mouse_poll() -> Option<MouseEvent> {
    let tail = MOUSE_TAIL.load(Ordering::Relaxed);
    if tail == MOUSE_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let ev = unsafe { (*ptr::addr_of!(MOUSE_RING))[tail] };
    MOUSE_TAIL.store((tail + 1) % MOUSE_RING_SIZE, Ordering::Release);
    Some(ev)
}

/// (present, wheel-capable, packets seen, buttons now, wheel total)
pub fn mouse_state() -> (bool, bool, u64, u8, i64) {
    (
        MOUSE_PRESENT.load(Ordering::Relaxed),
        MOUSE_WHEEL.load(Ordering::Relaxed),
        MOUSE_PACKETS.load(Ordering::Relaxed),
        MOUSE_BUTTONS.load(Ordering::Relaxed),
        MOUSE_WHEEL_TOTAL.load(Ordering::Relaxed),
    )
}

/// Send one byte to the mouse (via the 0xD4 aux prefix) and wait for
/// its ACK (0xFA). Bounded waits: a missing mouse must not hang boot.
fn mouse_cmd(cmd: u8) -> bool {
    unsafe {
        ps2_wait_write();
        outb(0x64, 0xD4);
        ps2_wait_write();
        outb(0x60, cmd);
        // The reply byte may take a while on real hardware; spin with
        // a generous bound, draining anything that is not the ACK.
        for _ in 0..100_000 {
            if inb(0x64) & 0x01 != 0 {
                let b = inb(0x60);
                if b == 0xFA {
                    return true;
                }
                if b == 0xFE {
                    return false; // resend request: treat as failure
                }
                // Stray byte (e.g. leftover movement): keep waiting.
            }
        }
        false
    }
}

/// Like mouse_cmd but the byte after the ACK is a data reply.
fn mouse_cmd_read(cmd: u8) -> Option<u8> {
    if !mouse_cmd(cmd) {
        return None;
    }
    unsafe {
        for _ in 0..100_000 {
            if inb(0x64) & 0x01 != 0 {
                return Some(inb(0x60));
            }
        }
        None
    }
}

fn ps2_mouse_init() {
    unsafe {
        // Enable the aux (mouse) port.
        ps2_wait_write();
        outb(0x64, 0xA8);
        // Controller config: IRQ12 on (bit1), aux clock on (bit5 = 0),
        // keep keyboard IRQ1 + translation as ps2_init left them.
        ps2_wait_write();
        outb(0x64, 0x20);
        if ps2_wait_read() {
            let mut cfg = inb(0x60);
            cfg |= 0x02; // IRQ12 enable
            cfg &= !0x20; // aux clock enable
            ps2_wait_write();
            outb(0x64, 0x60);
            ps2_wait_write();
            outb(0x60, cfg);
        }
        // Drain anything the aux port queued up.
        for _ in 0..32 {
            if inb(0x64) & 0x01 == 0 {
                break;
            }
            let _ = inb(0x60);
        }
    }
    // Set defaults, then try the IntelliMouse wheel handshake
    // (sample rates 200/100/80 make wheel mice report device id 3).
    if !mouse_cmd(0xF6) {
        crate::klog!("[kernel] PS/2 mouse: no ACK to set-defaults, mouse disabled");
        return;
    }
    let mut wheel = false;
    let rates_ok = [200u8, 100, 80]
        .iter()
        .all(|&r| mouse_cmd(0xF3) && mouse_cmd(r));
    if rates_ok {
        if let Some(id) = mouse_cmd_read(0xF2) {
            wheel = id == 3 || id == 4;
        }
    }
    if !mouse_cmd(0xF4) {
        crate::klog!("[kernel] PS/2 mouse: no ACK to enable-reporting, mouse disabled");
        return;
    }
    MOUSE_WHEEL.store(wheel, Ordering::Relaxed);
    MOUSE_PRESENT.store(true, Ordering::Relaxed);
    // Unmask IRQ12 on the slave PIC (cascade IRQ2 already unmasked).
    unsafe {
        let mask = inb(PIC2_DATA);
        outb(PIC2_DATA, mask & !(1 << 4));
    }
    crate::klog!(
        "[kernel] PS/2 mouse ready (IRQ12, {}-byte packets{})",
        if wheel { 4 } else { 3 },
        if wheel { ", IntelliMouse wheel" } else { "" }
    );
}

fn handle_mouse_irq() {
    let status = unsafe { inb(0x64) };
    if status & 0x01 == 0 {
        return; // no output byte (spurious)
    }
    if status & 0x20 == 0 {
        return; // keyboard byte, not ours; IRQ1 will take it
    }
    let byte = unsafe { inb(0x60) };
    let want = if MOUSE_WHEEL.load(Ordering::Relaxed) { 4 } else { 3 };
    unsafe {
        let len = *ptr::addr_of!(MOUSE_PACKET_LEN);
        if len == 0 && byte & 0x08 == 0 {
            return; // sync bit clear: mid-packet garbage, resync
        }
        (*ptr::addr_of_mut!(MOUSE_PACKET))[len] = byte;
        let len = len + 1;
        if len < want {
            *ptr::addr_of_mut!(MOUSE_PACKET_LEN) = len;
            return;
        }
        *ptr::addr_of_mut!(MOUSE_PACKET_LEN) = 0;
        let p = *ptr::addr_of!(MOUSE_PACKET);
        let buttons = p[0] & 0x07;
        // Sign-extend 9-bit deltas; overflow bits mean "clamped" on
        // real mice, the delta is still the best information we have.
        let mut dx = p[1] as i32;
        if p[0] & 0x10 != 0 {
            dx -= 256;
        }
        let mut dy = p[2] as i32;
        if p[0] & 0x20 != 0 {
            dy -= 256;
        }
        let wheel = if want == 4 {
            // Low nibble is a signed 4-bit wheel delta.
            let w = (p[3] & 0x0F) as i32;
            if w & 0x08 != 0 { w - 16 } else { w }
        } else {
            0
        };
        MOUSE_PACKETS.fetch_add(1, Ordering::Relaxed);
        MOUSE_BUTTONS.store(buttons, Ordering::Relaxed);
        if wheel != 0 {
            MOUSE_WHEEL_TOTAL.fetch_add(wheel as i64, Ordering::Relaxed);
        }
        mouse_push(MouseEvent {
            dx,
            dy: -dy, // PS/2 +y is up; screen +y is down
            buttons,
            wheel,
        });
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
        // except extended numpad Enter (E0 1C), '/' (E0 35) and
        // right Ctrl (E0 1D / E0 9D) for job control.
        match sc {
            0x1C => tty_input(0, b"\n"),
            0x35 => tty_input(0, b"/"),
            0x1D => CTRL_DOWN.store(true, Ordering::Relaxed),
            0x9D => CTRL_DOWN.store(false, Ordering::Relaxed),
            _ => {}
        }
        return;
    }
    match sc {
        0x1D => {
            CTRL_DOWN.store(true, Ordering::Relaxed);
            return;
        }
        0x9D => {
            CTRL_DOWN.store(false, Ordering::Relaxed);
            return;
        }
        _ => {}
    }
    if CTRL_DOWN.load(Ordering::Relaxed) && sc & 0x80 == 0 {
        // Ctrl+key produces the control byte; the tty0 line
        // discipline decides what it means (ISIG characters
        // signal the foreground group, ^D is EOF, ^U kills the
        // line, raw mode delivers the byte itself). 0.21.0.
        let idx = (sc & 0x7F) as usize;
        let base = SCAN_UPPER[idx];
        let b = match base {
            b'A'..=b'Z' => base - b'A' + 1,
            b'[' => 27,
            0x5c => 28,
            b']' => 29,
            b'^' => 30,
            b'_' => 31,
            b' ' => 0,
            b'?' => 0x7f,
            _ => 0xff,
        };
        if b != 0xff {
            tty_input(0, &[b]);
            return;
        }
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
                tty_input(0, &[b]);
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

/// Signal checkpoint on interrupt return to ring 3 (0.20.0).
/// Runs on the interrupted task's kernel stack even if the tick
/// preempted it meanwhile: the dispatch invocation resumes with
/// that task current again, so delivery targets the right frame.
fn sig_checkpoint_irq(f: &mut InterruptFrame) {
    if current_proc().is_none() {
        return;
    }
    let mut regs = SigRegs {
        rax: f.rax,
        rbx: f.rbx,
        rcx: f.rcx,
        rdx: f.rdx,
        rsi: f.rsi,
        rdi: f.rdi,
        rbp: f.rbp,
        r8: f.r8,
        r9: f.r9,
        r10: f.r10,
        r11: f.r11,
        r12: f.r12,
        r13: f.r13,
        r14: f.r14,
        r15: f.r15,
        rip: f.rip,
        rsp: f.rsp,
        rflags: f.rflags,
    };
    sig_checkpoint(&mut regs);
    f.rax = regs.rax;
    f.rbx = regs.rbx;
    f.rcx = regs.rcx;
    f.rdx = regs.rdx;
    f.rsi = regs.rsi;
    f.rdi = regs.rdi;
    f.rbp = regs.rbp;
    f.r8 = regs.r8;
    f.r9 = regs.r9;
    f.r10 = regs.r10;
    f.r11 = regs.r11;
    f.r12 = regs.r12;
    f.r13 = regs.r13;
    f.r14 = regs.r14;
    f.r15 = regs.r15;
    f.rip = regs.rip;
    f.rsp = regs.rsp;
    f.rflags = regs.rflags;
}

#[no_mangle]
pub extern "C" fn muse_interrupt_dispatch(frame: *mut InterruptFrame) {
    let f = unsafe { &mut *frame };
    match f.vector {
        32 => {
            // PIT IRQ0: the tick in PIC fallback mode; in APIC mode
            // it only runs during APIC timer calibration (scheduler
            // not started yet) and is masked afterwards.
            TICKS.fetch_add(1, Ordering::Relaxed);
            pic_eoi(0);
            let from_user = f.cs & 3 == 3;
            sched_tick(true, from_user);
            if from_user {
                sig_checkpoint_irq(f);
            }
        }
        48 => {
            // Local APIC timer (100 Hz, every CPU). EOI first so a
            // preemption below cannot delay it.
            lapic_eoi();
            let cpu = cpu_id();
            percpu(cpu).ticks.fetch_add(1, Ordering::Relaxed);
            if cpu == 0 {
                TICKS.fetch_add(1, Ordering::Relaxed);
            }
            let from_user = f.cs & 3 == 3;
            sched_tick(cpu == 0, from_user);
            if from_user {
                sig_checkpoint_irq(f);
            }
        }
        49 => {
            // Reschedule IPI: work appeared; switch if something
            // better than the current (usually idle) task is ready.
            lapic_eoi();
            let cpu = cpu_id();
            percpu(cpu).resched_ipis.fetch_add(1, Ordering::Relaxed);
            if SCHED_STARTED.load(Ordering::Relaxed) {
                let cur = percpu(cpu).current.load(Ordering::Relaxed);
                let flags = SCHED_LOCK.lock();
                let better = pick_next(cur, cpu).map_or(false, |n| n != cur);
                SCHED_LOCK.unlock(flags);
                if better {
                    schedule_locked();
                }
            }
        }
        50 => {
            // TLB shootdown IPI: invalidate the mailbox address
            // (u64::MAX = full CR3 reload), then ack.
            let cpu = cpu_id();
            let addr = percpu(cpu).tlb_addr.load(Ordering::SeqCst);
            if addr == u64::MAX {
                let cr3: u64;
                unsafe {
                    core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
                    core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
                }
            } else {
                unsafe {
                    core::arch::asm!("invlpg [{}]", in(reg) addr, options(nostack));
                }
            }
            percpu(cpu).tlb_ipis.fetch_add(1, Ordering::Relaxed);
            TLB_ACKS.fetch_add(1, Ordering::SeqCst);
            lapic_eoi();
        }
        253 => {
            // Halt IPI (panic/fatal/reboot on another CPU).
            cli();
            loop {
                hlt();
            }
        }
        254 => {
            // Local APIC error.
            let esr = lapic_read(0x280);
            lapic_write(0x280, 0);
            crate::klog!("[apic] cpu{} error ESR={:#x}", cpu_id(), esr);
            lapic_eoi();
        }
        255 => {
            // APIC spurious interrupt: no EOI, by definition.
        }
        33 => {
            handle_keyboard_irq();
            if ioapic_mode() {
                lapic_eoi();
            } else {
                pic_eoi(1);
            }
            if f.cs & 3 == 3 {
                sig_checkpoint_irq(f);
            }
        }
        44 => {
            // IRQ12: PS/2 mouse.
            handle_mouse_irq();
            if ioapic_mode() {
                lapic_eoi();
            } else {
                pic_eoi(12);
            }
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
        34..=38 | 40..=43 | 45..=46 => {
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
        14 if f.cs & 3 == 3 => {
            // Page fault in ring 3: demand paging / COW first
            // (0.19.0); only an unresolvable fault kills.
            let cr2: u64;
            unsafe {
                core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
            }
            let access = if f.error_code & 0x10 != 0 {
                Access::Exec
            } else if f.error_code & 0x2 != 0 {
                Access::Write
            } else {
                Access::Read
            };
            match resolve_user_fault(cr2, access, f.rsp) {
                FaultResult::Handled => {}
                FaultResult::Kill(code, why) => {
                    handle_user_fault_code(f, code, why);
                }
            }
        }
        v if f.cs & 3 == 3 && v != 2 && v != 8 => {
            // Exception in ring 3: kill only the user task.
            handle_user_fault(f);
        }
        v => {
            // Fatal exception: dump to serial + framebuffer, halt.
            cli();
            if FATAL_IN_PROGRESS.swap(true, Ordering::SeqCst) {
                loop {
                    hlt();
                }
            }
            halt_other_cpus();
            let cr2: u64;
            unsafe {
                core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
            }
            crate::klog!(
                "[kernel] FATAL exception {} ({}) on cpu{}",
                v,
                exception_name(v),
                cpu_id()
            );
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
// ---------------------------------------------------------------------------
// Paging: our own 4-level page tables, higher-half kernel (0.18.0).
//
// Three views of memory coexist in the tables built here:
//   * identity (PML4[0])     : all RAM/MMIO/framebuffer RW+NX, the
//                              image per-section — only so the
//                              transition code can keep executing
//                              at the firmware load address until
//                              it jumps; dropped right after.
//   * direct map (PML4[256..]): phys + PHYS_OFFSET, RW+NX 2 MiB
//                              pages, except the image range which
//                              is mirrored with section permissions
//                              forced NX (no writable alias of .text,
//                              no executable alias either), and
//                              physical page 0, which stays unmapped.
//   * image alias (PML4[511]): KERNEL_IMAGE_BASE + section offsets,
//                              per PE section: .text = R-X,
//                              .rdata = R--, .data = RW-.
// plus EFER.NXE, CR0.WP (ring 0 honours read-only pages) and, where
// the CPU has them, CR4.SMEP / SMAP / UMIP. W^X holds in every
// view: no page is ever writable and executable at once. The one
// deliberate exception window is the transition itself, where the
// identity .rdata is writable (still NX) so the PE relocations can
// be re-applied in place; the identity half is removed before
// interrupts are enabled.
//
// Firmware runtime services are never called after
// ExitBootServices, so their pages need no mapping at all once the
// identity half is gone.
// ---------------------------------------------------------------------------

const PTE_P: u64 = 1;
const PTE_W: u64 = 1 << 1;
const PTE_U: u64 = 1 << 2; // user-accessible (ring 3)
const PTE_PCD: u64 = 1 << 4; // cache disable (MMIO)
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

/// Physical address of the kernel PML4 (0 when firmware tables are in
/// use, in which case user mode is unavailable).
static mut KERNEL_CR3: u64 = 0;

pub fn kernel_cr3() -> u64 {
    unsafe { *ptr::addr_of!(KERNEL_CR3) }
}

extern "C" {
    /// Provided by the linker: first byte of the loaded PE image.
    static __ImageBase: u8;
}

const MAX_IMAGE_SECTIONS: usize = 16;

#[derive(Clone, Copy)]
struct ImageSection {
    start: u64, // physical (== load VA before the transition)
    end: u64,   // exclusive, page aligned
    write: bool,
    exec: bool,
}

struct ImageLayout {
    base: u64, // physical load base
    end: u64,  // exclusive, page aligned
    sections: [ImageSection; MAX_IMAGE_SECTIONS],
    count: usize,
    /// Base-relocation directory (RVA + size inside the image),
    /// re-applied with the alias delta during the transition.
    reloc_rva: u64,
    reloc_size: u64,
}

/// Read our own PE headers (the firmware loader keeps them in memory at the
/// image base) to learn where each section is and what access it needs.
/// Returns None if anything looks off; the caller then keeps the firmware
/// page tables rather than guess. Only called before the transition,
/// while the image still sits at its identity load address.
fn image_layout() -> Option<ImageLayout> {
    unsafe {
        let base = ptr::addr_of!(__ImageBase) as u64;
        if base % FRAME_SIZE != 0 || base >= PHYS_OFFSET {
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
            || image_size > 64 * 1024 * 1024
            || table + nsections as u64 * 40 > FRAME_SIZE.min(image_size)
        {
            return None;
        }
        // Data directory 5 = base relocations. Without it the
        // image cannot be re-based onto the high alias (absolute
        // pointers would keep pointing at the load address), so
        // its absence aborts the transition, not just the log.
        let ndirs = if opt_size >= 112 { rd32(opt + 108) } else { 0 };
        if ndirs <= 5 || opt_size < 112 + 6 * 8 {
            return None;
        }
        let reloc_rva = rd32(opt + 112 + 5 * 8) as u64;
        let reloc_size = rd32(opt + 112 + 5 * 8 + 4) as u64;
        if reloc_rva == 0
            || reloc_size == 0
            || reloc_rva + reloc_size > image_size
        {
            return None;
        }
        let mut layout = ImageLayout {
            base,
            end: base + image_size,
            sections: [ImageSection { start: 0, end: 0, write: false, exec: false };
                MAX_IMAGE_SECTIONS],
            count: 0,
            reloc_rva,
            reloc_size,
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

/// Allocate a zeroed page-table page; returns its kernel VA
/// (identity before the transition, direct map after). The
/// physical form for entries/CR3 is virt_to_phys of the result.
fn new_page_table() -> Option<*mut u64> {
    let phys = alloc_frames(1)?;
    let p = phys_to_virt(phys) as *mut u64;
    unsafe { ptr::write_bytes(p, 0, 512) };
    Some(p)
}

/// Table a non-leaf entry points to, created on demand (returned
/// as a kernel VA). None if the entry is a huge page or we are
/// out of frames.
unsafe fn child_table(entry: *mut u64) -> Option<*mut u64> {
    let e = *entry;
    if e & PTE_P == 0 {
        let t = new_page_table()?;
        // Non-leaf entries stay permissive; leaves decide the access.
        *entry = virt_to_phys(t as u64) | PTE_P | PTE_W;
        Some(t)
    } else if e & PTE_PS != 0 {
        None
    } else {
        Some(phys_to_virt(e & PTE_ADDR) as *mut u64)
    }
}

unsafe fn pd_entry(pml4: *mut u64, va: u64) -> Option<*mut u64> {
    let pdpt = child_table(pml4.add(((va >> 39) & 511) as usize))?;
    let pd = child_table(pdpt.add(((va >> 30) & 511) as usize))?;
    Some(pd.add(((va >> 21) & 511) as usize))
}

/// Map [phys_start, phys_end) at `va_start` with 2 MiB pages
/// (va_start and phys_start must share their 2 MiB offset).
/// Already-present entries are left alone.
unsafe fn map_2m_range(
    pml4: *mut u64,
    va_start: u64,
    phys_start: u64,
    phys_end: u64,
    flags: u64,
) -> Option<()> {
    let mut phys = phys_start & !(PAGE_2M - 1);
    let mut va = va_start & !(PAGE_2M - 1);
    while phys < phys_end {
        let e = pd_entry(pml4, va)?;
        if *e & PTE_P == 0 {
            *e = phys | flags | PTE_PS;
        }
        phys += PAGE_2M;
        va += PAGE_2M;
    }
    Some(())
}

/// Map a device MMIO range at its direct-map VA
/// (phys + PHYS_OFFSET), sparsely, with 2 MiB RW+NX+PCD pages.
/// The boot-time direct map only covers RAM + low 4 GiB +
/// framebuffer, but firmware may place a 64-bit PCI BAR far
/// above that (QEMU puts xHCI at 768 GiB); this extends the
/// direct map over just the device range (0.22.0). Already
/// mapped pages are left alone. Returns false when there is no
/// kernel page table (firmware fallback) or frames run out.
/// Callers run on the kernel CR3; user spaces created later
/// copy the new kernel-half entries, existing ones do not see
/// the mapping and do not need to (supervisor-only either way).
pub fn map_mmio(phys: u64, len: u64) -> bool {
    let cr3 = kernel_cr3();
    if cr3 == 0 || len == 0 {
        return false;
    }
    let end = match phys.checked_add(len) {
        Some(e) => e,
        None => return false,
    };
    let pml4 = phys_to_virt(cr3) as *mut u64;
    let flags = PTE_P | PTE_W | PTE_PCD | PTE_NX;
    let ok = unsafe { map_2m_range(pml4, PHYS_OFFSET + phys, phys, end, flags).is_some() };
    if ok {
        // Other CPUs may hold paging-structure caches for the
        // previously-absent entries.
        tlb_shootdown(u64::MAX);
    }
    ok
}

/// Set the 4 KiB mapping of `va` to `phys` with `flags`, or unmap
/// it when `mapping` is None. Splits a covering 2 MiB page if
/// necessary (the split preserves the huge page's phys base and
/// P/W/NX bits for the other 511 entries).
unsafe fn set_4k(
    pml4: *mut u64,
    va: u64,
    mapping: Option<(u64, u64)>, // (phys, flags)
) -> Option<()> {
    let pde = pd_entry(pml4, va)?;
    let e = *pde;
    let pt = if e & PTE_P != 0 && e & PTE_PS != 0 {
        let t = new_page_table()?;
        let big = e & PTE_ADDR & !(PAGE_2M - 1);
        let inherited = e & (PTE_P | PTE_W | PTE_NX);
        for i in 0..512u64 {
            *t.add(i as usize) = (big + i * FRAME_SIZE) | inherited;
        }
        *pde = virt_to_phys(t as u64) | PTE_P | PTE_W;
        t
    } else {
        child_table(pde)?
    };
    *pt.add(((va >> 12) & 511) as usize) = match mapping {
        Some((phys, flags)) => (phys & PTE_ADDR) | flags,
        None => 0,
    };
    Some(())
}

/// Build the kernel page tables (identity + direct map + image
/// alias, see the section header). Returns the PML4 physical
/// address. Runs before the transition, so page-table pages are
/// still reached at their identity address.
unsafe fn build_page_tables(info: &BootInfo, image: &ImageLayout, nx: u64) -> Option<u64> {
    let pml4 = new_page_table()?;

    // Physical address width, to keep reserved address bits clear.
    let phys_bits = if cpuid(0x8000_0000, 0).0 >= 0x8000_0008 {
        (cpuid(0x8000_0008, 0).0 & 0xFF).clamp(32, 52)
    } else {
        36
    };
    let phys_limit = 1u64 << phys_bits;

    // Coverage: all RAM plus the low 4 GiB (legacy/PCI MMIO,
    // LAPIC/IOAPIC, ACPI), plus the framebuffer wherever the
    // firmware put it.
    let data = PTE_P | PTE_W | nx;
    let ram_end = info.max_phys_end.max(image.end).max(4 * GIB).min(phys_limit);
    let fb_end = if info.fb_base != 0 && info.fb_size != 0 {
        let end = info.fb_base.checked_add(info.fb_size)?;
        if end > phys_limit {
            return None;
        }
        end
    } else {
        0
    };
    let direct_end = ram_end.max(fb_end);
    DIRECT_MAP_END.store(direct_end, Ordering::Relaxed);

    // 1) Identity view (transition only; dropped afterwards).
    map_2m_range(pml4, 0, 0, ram_end, data)?;
    if fb_end > ram_end {
        map_2m_range(pml4, info.fb_base, info.fb_base, fb_end, data)?;
    }

    // 2) Direct map: phys + PHYS_OFFSET, RW+NX, except physical
    //    page 0 (unmapped) and the image range (section
    //    permissions, forced NX: no writable/executable alias).
    map_2m_range(pml4, PHYS_OFFSET, 0, direct_end, data)?;
    // Framebuffer must not be cacheable WB (0.25.0): on real
    // hardware the GOP aperture is device memory; WB mappings
    // can lose or reorder pixel writes where MTRRs do not cover
    // it. Split the fb range to 4 KiB PCD pages in both views.
    // (map_2m_range leaves present entries alone, so overwrite
    // explicitly with set_4k.)
    if fb_end > 0 {
        let mut phys = info.fb_base & !(FRAME_SIZE - 1);
        while phys < fb_end {
            set_4k(pml4, PHYS_OFFSET + phys, Some((phys, data | PTE_PCD)))?;
            set_4k(pml4, phys, Some((phys, data | PTE_PCD)))?;
            phys += FRAME_SIZE;
        }
    }
    set_4k(pml4, PHYS_OFFSET, None)?;
    {
        let mut phys = image.base;
        while phys < image.end {
            set_4k(pml4, PHYS_OFFSET + phys, Some((phys, PTE_P | nx)))?;
            phys += FRAME_SIZE;
        }
        for sec in &image.sections[..image.count] {
            let mut flags = PTE_P | nx;
            if sec.write {
                flags |= PTE_W;
            }
            let mut phys = sec.start;
            while phys < sec.end {
                set_4k(pml4, PHYS_OFFSET + phys, Some((phys, flags)))?;
                phys += FRAME_SIZE;
            }
        }
    }

    // 3) Image alias at KERNEL_IMAGE_BASE with exact section
    //    permissions (headers/gaps read-only + NX), and the
    //    identity image the same way — except identity .rdata is
    //    writable (NX) for the relocation pass, as documented.
    for alias in [KERNEL_IMAGE_BASE, image.base] {
        let mut phys = image.base;
        while phys < image.end {
            let va = alias + (phys - image.base);
            set_4k(pml4, va, Some((phys, PTE_P | nx)))?;
            phys += FRAME_SIZE;
        }
        for sec in &image.sections[..image.count] {
            let mut flags = PTE_P;
            if sec.write {
                flags |= PTE_W;
            }
            if !sec.exec {
                flags |= nx;
            }
            if alias == image.base && !sec.write && !sec.exec {
                flags |= PTE_W; // .rdata: relocation window (NX kept)
            }
            let mut phys = sec.start;
            while phys < sec.end {
                let va = alias + (phys - image.base);
                set_4k(pml4, va, Some((phys, flags)))?;
                phys += FRAME_SIZE;
            }
        }
    }

    // 4) Identity null page: not present, so null dereferences
    //    fault in both views.
    set_4k(pml4, 0, None)?;

    Some(virt_to_phys(pml4 as u64))
}

/// Re-apply the PE base relocations with the alias delta: every
/// DIR64 location in the image gets `delta` added, shifting all
/// absolute pointers (statics, vtables, jump tables) from the
/// load address to the high alias. The firmware already applied
/// them once for the load address; this is the same pass with a
/// different delta. Runs with interrupts off on the identity
/// mapping (.rdata writable for this window); the caller jumps to
/// the high alias immediately after, without touching any
/// absolute pointer in between. Returns the number applied, or
/// None if the directory is malformed (checked before any write
/// of each block; a malformed later block leaves earlier ones
/// applied, which is why image_layout validates the directory
/// bounds up front and this stays defensive per entry).
unsafe fn apply_relocations(image: &ImageLayout, delta: u64) -> Option<usize> {
    let mut applied = 0usize;
    let mut off = image.reloc_rva;
    let end = image.reloc_rva + image.reloc_size;
    while off + 8 <= end {
        let page_rva =
            ptr::read_unaligned((image.base + off) as *const u32) as u64;
        let block_size =
            ptr::read_unaligned((image.base + off + 4) as *const u32) as u64;
        if block_size < 8 || off + block_size > end {
            return None;
        }
        let count = (block_size - 8) / 2;
        for i in 0..count {
            let entry = ptr::read_unaligned(
                (image.base + off + 8 + i * 2) as *const u16,
            );
            let ty = entry >> 12;
            let loc_rva = page_rva + (entry & 0xFFF) as u64;
            match ty {
                0 => {} // ABSOLUTE: padding
                10 => {
                    // DIR64: 64-bit absolute address.
                    if loc_rva + 8 > image.end - image.base {
                        return None;
                    }
                    let loc = (image.base + loc_rva) as *mut u64;
                    *loc = (*loc).wrapping_add(delta);
                    applied += 1;
                }
                _ => return None, // unknown relocation type
            }
        }
        off += block_size;
    }
    Some(applied)
}

/// What prepare_transition hands to the jump: everything the
/// transition in kernel::init needs, computed while logging and
/// allocation-free checks are still safe.
struct Transition {
    image: ImageLayout,
    /// Alias delta: high VA = load VA + delta.
    delta: u64,
}

/// Build the kernel page tables and load CR3 (identity view still
/// present, so execution continues at the load address). Returns
/// None to stay on firmware tables (identity kernel, no user
/// mode) — the pre-0.18 fallback, kept for malformed images.
fn prepare_transition(info: &BootInfo) -> Option<Transition> {
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        if cr4 & (1 << 12) != 0 {
            crate::klog!("[kernel] WARNING: 5-level paging active, keeping firmware page tables");
            return None;
        }
        let image = match image_layout() {
            Some(l) => l,
            None => {
                crate::klog!("[kernel] WARNING: cannot parse own PE image/relocations, keeping firmware page tables");
                return None;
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
                return None;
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
        *ptr::addr_of_mut!(KERNEL_CR3) = pml4;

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
            "[kernel] paging: own page tables at phys {:#x}, image phys {:#x}..{:#x} ({} sections), direct map {:#x} (+{:#x} phys), image alias {:#x}, W^X, null page unmapped",
            pml4,
            image.base,
            image.end,
            image.count,
            PHYS_OFFSET,
            DIRECT_MAP_END.load(Ordering::Relaxed),
            KERNEL_IMAGE_BASE
        );
        crate::klog!(
            "[kernel] protection: NX={} WP=true SMEP={} SMAP={} UMIP={}",
            has_nx, smep, smap, umip
        );
        Some(Transition {
            delta: KERNEL_IMAGE_BASE.wrapping_sub(image.base),
            image,
        })
    }
}

/// Drop the identity half after the transition (PML4[0] = 0) and
/// flush the TLB. Called from kernel_init_high once GDT/IDT point
/// at high addresses; from here on the only low mappings ever
/// created are the AP trampoline pages during SMP bring-up.
fn drop_identity_mapping() {
    let cr3 = kernel_cr3();
    if cr3 == 0 {
        return;
    }
    unsafe {
        let pml4 = phys_to_virt(cr3) as *mut u64;
        *pml4 = 0;
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
    }
    crate::klog!(
        "[kernel] higher-half: identity mapping dropped, image at {:#x}, direct map {:#x}, {} relocations applied",
        ptr::addr_of!(__ImageBase) as u64,
        PHYS_OFFSET,
        TRANSITION_RELOCS.load(Ordering::Relaxed)
    );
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
    halt_other_cpus();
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
    halt_other_cpus();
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
// Preemptive priority scheduler (SMP, one global run queue)
//
// The boot/shell context becomes task 0; every CPU has a pinned idle
// task that hlt's when nothing else is ready; spawned tasks each get
// their own 32 KiB kernel stack (in the direct map). Each CPU's
// APIC timer (100 Hz; PIT on the BSP in fallback mode) accounts
// ticks and virtual runtime to its running task and preempts by
// priority (see the priority header below): a busy-loop task that
// never yields still loses the CPU. Only the BSP advances the
// global tick and wakes sleepers, then kicks idle CPUs with a
// reschedule IPI.
//
// One global run queue under SCHED_LOCK was chosen over per-CPU
// queues: with <=16 CPUs and <=32 tasks the lock is never the
// bottleneck, migration/load balancing come for free, and there is
// exactly one place where task state transitions happen. The cost
// is cache-line contention on the task table, irrelevant here.
//
// Context switch saves only callee-saved registers + rflags + rsp.
// The scheduler lock is NOT held across the switch: the outgoing
// task stays Running (unpickable) until the incoming task, running
// with IF=0 on the same CPU, finalises it into its next state
// (Ready/Sleeping/Finished). That closes the window where another
// CPU could resume a task whose stack is still being switched away
// from. First-run tasks finalise via the trampoline before sti.
// ---------------------------------------------------------------------------

pub const MAX_TASKS: usize = 32; // shell + per-CPU idles + netd + user tasks
const TASK_STACK_FRAMES: usize = 8; // 32 KiB per task
const QUANTUM_TICKS: u64 = 5; // 50 ms at 100 Hz

// Priority scheduling (0.18.0).
//
// SCHED_OTHER tasks carry a nice value (-20..19) and a virtual
// runtime: each tick on a CPU charges vruntime by
// (1<<20)/weight(nice), so a task's vruntime advances inversely
// to its share. pick_next chooses the Ready task with the
// smallest vruntime, and the tick preempts when a Ready task is
// meaningfully behind the running one — together that gives
// nice-weighted proportional sharing (the CFS idea, without
// per-CPU runqueues or load balancing: one global queue, tasks
// migrate freely subject to affinity). Starvation is impossible
// by construction: a starved task's vruntime falls ever further
// behind, so it is picked next. Sleepers keep only a bounded
// credit on wake (clamped near the current minimum vruntime),
// so sleeping does not bank unbounded priority.
//
// SCHED_FIFO / SCHED_RR tasks (rt_prio 1..99) strictly outrank
// SCHED_OTHER and each other by rt_prio. FIFO runs until it
// blocks, yields, or a higher-priority RT task becomes Ready;
// RR additionally rotates among equal priorities every quantum.
// There is no priority inheritance and no RT throttling: a
// runaway FIFO task can starve everything below it, exactly as
// on Linux without RT_RUNTIME. Idle tasks run only when nothing
// else is Ready on their CPU.
pub const SCHED_OTHER: u8 = 0;
pub const SCHED_FIFO: u8 = 1;
pub const SCHED_RR: u8 = 2;

/// CFS weight per nice value, index = nice + 20 (Linux table:
/// each step is ~1.25x, nice 0 = 1024).
const NICE_WEIGHTS: [u64; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916,
    9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277,
    1024, 820, 655, 526, 423, 335, 272, 215, 172, 137,
    110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
];

/// Virtual-runtime charge for one tick at this nice value
/// (nice 0 -> 1024, nice -5 -> 336, nice +5 -> 3130).
fn vruntime_delta(nice: i32) -> u64 {
    let w = NICE_WEIGHTS[(nice.clamp(-20, 19) + 20) as usize];
    ((1u64 << 20) / w).max(1)
}

/// Monotonic floor of vruntime across runnable SCHED_OTHER
/// tasks; new tasks start here and woken sleepers are clamped
/// near it, so neither can monopolise or be starved by history.
static MIN_VRUNTIME: AtomicU64 = AtomicU64::new(0);

/// TSC cycles per 10 ms tick, calibrated against the PIT at
/// boot (default is a 1 GHz guess until then; the scheduler
/// starts after calibration).
static TSC_PER_TICK: AtomicU64 = AtomicU64::new(10_000_000);

/// Charge the current task's vruntime for the actual time it
/// ran on this CPU since the last charge (TSC-based, caller
/// holds SCHED_LOCK). Tick-granularity charging would bill a
/// full 10 ms to a task that only woke to poll a pipe, letting
/// its vruntime run far ahead of the floor and starving it
/// later against a low-nice hog; actual-runtime charging is
/// what CFS does and keeps wake latency bounded.
fn charge_current(cpu: usize, cur: usize) {
    let pc = percpu(cpu);
    let now = rdtsc();
    let last = unsafe { *pc.last_tsc.get() };
    unsafe {
        *pc.last_tsc.get() = now;
    }
    if last == 0 {
        return;
    }
    let per_tick = TSC_PER_TICK.load(Ordering::Relaxed).max(1);
    let elapsed = now.wrapping_sub(last).min(per_tick * 5);
    if elapsed == 0 {
        return;
    }
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            if t.policy == SCHED_OTHER && !t.is_idle {
                let charge = (vruntime_delta(t.nice) as u128 * elapsed as u128
                    / per_tick as u128) as u64;
                t.vruntime = t.vruntime.saturating_add(charge);
            }
        }
    }
}

/// Bound a waking task's sleeper credit (caller holds SCHED_LOCK).
fn wake_clamp(t: &mut Task) {
    let floor = MIN_VRUNTIME
        .load(Ordering::Relaxed)
        .saturating_sub(4 * vruntime_delta(0));
    if t.vruntime < floor {
        t.vruntime = floor;
    }
}
const STACK_MAGIC: u64 = 0x4D55_5345_5354_414B; // "MUSESTAK"

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Sleeping,
    Finished,
    /// Stopped by SIGSTOP/SIGTSTP/... (job control, 0.20.0):
    /// never picked until SIGCONT (or SIGKILL) arrives.
    Stopped,
}

impl TaskState {
    fn to_u8(self) -> u8 {
        match self {
            TaskState::Ready => 0,
            TaskState::Running => 1,
            TaskState::Sleeping => 2,
            TaskState::Finished => 3,
            TaskState::Stopped => 4,
        }
    }
    fn from_u8(v: u8) -> TaskState {
        match v {
            1 => TaskState::Running,
            2 => TaskState::Sleeping,
            3 => TaskState::Finished,
            4 => TaskState::Stopped,
            _ => TaskState::Ready,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            TaskState::Ready => "ready",
            TaskState::Running => "running",
            TaskState::Sleeping => "sleeping",
            TaskState::Finished => "finished",
            TaskState::Stopped => "stopped",
        }
    }
}

/// Everything needed to run (and later reap) a ring-3 process.
/// Owned frames are tracked dynamically: ELF segments + page tables +
/// stack + however many heap (brk) / mmap pages it grows into.
pub struct UserSpace {
    pub cr3: u64,
    pub frames: alloc::vec::Vec<u64>,
    pub entry: u64,
    pub rsp: u64,
    pub brk_base: u64, // 0 = no heap (embedded asm blobs)
    pub brk_cur: u64,
    pub brk_max: u64,
    pub mmap_next: u64,
    /// Parent task id for fork children (0 = kernel-spawned).
    parent: usize,
    /// Inherited fd table (fork); None = fresh stdio.
    fds: Option<[Option<OpenFd>; MAX_FDS]>,
    /// Register state to resume with (fork child); None = enter at
    /// entry/rsp like a freshly loaded program.
    fork_regs: Option<UserRegs>,
    /// FS base (TLS) the task starts with; fork inherits, exec
    /// resets to 0 and musl sets it via arch_prctl.
    fs_base: u64,
    /// True for self-relocating static PIEs (musl): syscalls use
    /// Linux x86_64 numbers/semantics instead of the Muse ABI.
    linux_abi: bool,
    /// Thread spawn (clone CLONE_THREAD): share this existing
    /// process instead of creating a new one from the fields
    /// above (cr3/frames/brk/fds then come from the shared data).
    shared: Option<alloc::sync::Arc<ProcShared>>,
    /// clone CLONE_PARENT_SETTID / CLONE_CHILD_SETTID target:
    /// the new tid is written here (in the shared address space)
    /// under SCHED_LOCK before the task becomes Ready, so the
    /// child can never observe a stale tid.
    settid_ptr: u64,
    /// clone CLONE_CHILD_CLEARTID target for the new task
    /// (0 = none). Also set by set_tid_address.
    clear_tid: u64,
    /// Blocked-signal mask the task starts with (clone/fork
    /// inherit the creator's; fresh exec starts empty).
    sigmask: u64,
    /// Initial cwd for a fresh process (fork inherits the
    /// parent's; kernel spawns start at "/"). Ignored for
    /// thread spawns, which share the process (and its cwd).
    cwd: alloc::string::String,
    /// VMA list describing the address space (0.19.0 demand
    /// paging). Fork clones the parent's; exec replaces it.
    vmas: alloc::vec::Vec<Vma>,
    /// Process group / session for a fresh process (0.20.0):
    /// fork inherits the parent's; 0 = own pid (kernel spawn).
    pgid: usize,
    sid: usize,
    /// Signal dispositions inherited by fork (0.20.0); fresh
    /// spawns start all-default. Ignored for thread spawns.
    sig_actions: SigActions,
    /// Controlling tty id (0.21.0): 0 = console, 1.. = pts,
    /// -1 = none. Fork inherits; kernel spawns start on the
    /// console; setsid clears it. Ignored for thread spawns.
    ctty: i16,
}

/// Saved ring-3 register state a fork child resumes with.
/// Field order is an ABI with muse_enter_user_regs (offsets in asm).
#[derive(Clone, Copy)]
#[repr(C)]
struct UserRegs {
    rax: u64, // 0
    rbx: u64, // 8
    rcx: u64, // 16 = return RIP
    rdx: u64, // 24
    rsi: u64, // 32
    rdi: u64, // 40
    rbp: u64, // 48
    r8: u64,  // 56
    r9: u64,  // 64
    r10: u64, // 72
    r11: u64, // 80 = RFLAGS (syscall clobbers r11 with it)
    r12: u64, // 88
    r13: u64, // 96
    r14: u64, // 104
    r15: u64, // 112
    rsp: u64, // 120
    rflags: u64, // 128
}

/// One open file descriptor. 0/1/2 start as stdin/stdout/stderr
/// for ring-3 tasks; open() fills the lowest free slot.
/// Pipe ends carry a pipe-table id; the pipe's reader/writer counts
/// are the refcounts, adjusted only when an fd slot is created
/// (pipe/dup/fork) or destroyed (close/dup2-overwrite/exit/reap).
/// Temporary clones made to run an operation are borrowed and must
/// never adjust the counts.
#[derive(Clone)]
enum OpenFd {
    /// A tty endpoint (0.21.0): id 0 is the console (tty0),
    /// 1..=8 are pty slaves; `master` is the ptmx side of a
    /// pty. Refcounted in the tty table like pipes (console
    /// fds are not counted: tty0 never hangs up). Direction
    /// bits come from the open access mode; stdio starts as
    /// read-only stdin / write-only stdout+stderr on tty0.
    Tty {
        id: u8,
        master: bool,
        readable: bool,
        writable: bool,
        nonblock: bool,
    },
    File {
        handle: crate::storage::FileHandle,
        offset: u64,
    },
    PipeRead(u32),
    PipeWrite(u32),
    /// /dev/null and /dev/zero (Linux layer only).
    DevNull,
    DevZero,
    /// Network socket (net.rs table id). Refcounted like pipes:
    /// dup/fork add a reference, close/exit remove one.
    Socket(u32),
    /// Virtual read-only file: 0 = /etc/resolv.conf, 1 = /etc/hosts,
    /// 2 = /proc/vmstat (page-cache / fault counters, 0.19.0).
    /// Content is generated from the live network configuration,
    /// which is what makes musl getaddrinfo() work unmodified.
    Virtual { kind: u8, offset: u64 },
}

const MAX_FDS: usize = 16;

fn empty_fds() -> [Option<OpenFd>; MAX_FDS] {
    [const { None }; MAX_FDS]
}

fn stdio_fds() -> [Option<OpenFd>; MAX_FDS] {
    let tty = |readable: bool, writable: bool| {
        Some(OpenFd::Tty {
            id: 0,
            master: false,
            readable,
            writable,
            nonblock: false,
        })
    };
    let mut fds = empty_fds();
    fds[0] = tty(true, false);
    fds[1] = tty(false, true);
    fds[2] = tty(false, true);
    fds
}

// ---------------------------------------------------------------------------
// Processes and threads (0.14.0).
//
// A process is the shared state every thread of a thread group
// sees: address space (CR3 + owned frames), brk/mmap bookkeeping
// and the fd table. Each Task (thread) holds an Arc<ProcShared>;
// clone(CLONE_THREAD) shares it, fork copies it, execve replaces
// its contents after killing the other threads. The leader task's
// id is the tgid (getpid); every task id is a tid (gettid).
//
// Locking: ProcShared::with takes the per-process spinlock (local
// IRQs off). Lock order: FUTEX -> SCHED -> PROC -> PIPE, and
// PROC is never held across a context switch, a sleep, or a disk /
// network operation (handles are cloned out, the op runs unlocked,
// offsets are written back as deltas). mmap reserves its VA range
// under the lock and maps pages outside it.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupState {
    Running,
    /// exit_group / fatal fault: every thread must terminate
    /// with this code at its next checkpoint.
    Exiting(i64),
    /// execve in progress: other threads must terminate (without
    /// setting the process exit code) before the image is swapped.
    ExecKill,
}

/// One signal disposition (rt_sigaction state, 0.20.0).
#[derive(Clone, Copy)]
struct SigAct {
    handler: u64,  // 0 = SIG_DFL, 1 = SIG_IGN, else user VA
    flags: u64,    // SA_* bits as passed by musl
    restorer: u64, // SA_RESTORER trampoline (musl __restore_rt)
    mask: u64,     // extra signals blocked inside the handler
}

/// Heap-boxed dispositions: [SigAct; 64] is 2 KiB and must not
/// ride kernel stacks by value (UserSpace/ProcData move around).
type SigActions = alloc::boxed::Box<[SigAct]>;

fn sig_actions_default() -> SigActions {
    alloc::vec![SIG_ACT_DFL; 64].into_boxed_slice()
}

const SIG_ACT_DFL: SigAct = SigAct {
    handler: 0,
    flags: 0,
    restorer: 0,
    mask: 0,
};

struct ProcData {
    /// Leader task id (= getpid for every thread).
    tgid: usize,
    cr3: u64,
    frames: alloc::vec::Vec<u64>,
    brk_base: u64,
    brk_cur: u64,
    brk_max: u64,
    mmap_next: u64,
    fds: [Option<OpenFd>; MAX_FDS],
    /// Canonical absolute current working directory ("/" at
    /// spawn). Shared by every thread (CLONE_FS), inherited by
    /// fork, preserved across execve (0.16.0).
    cwd: alloc::string::String,
    linux_abi: bool,
    /// Parent process tgid (0 = kernel-spawned / orphaned).
    parent: usize,
    /// Threads not yet terminated (leader included).
    live_threads: usize,
    group: GroupState,
    /// Tid driving an execve (exempt from the ExecKill checkpoint).
    exec_owner: usize,
    /// VMA list (0.19.0): every user region, demand-paged.
    vmas: alloc::vec::Vec<Vma>,
    /// Process group id / session id (0.20.0 job control).
    pgid: usize,
    sid: usize,
    /// Controlling tty (0.21.0): 0 = console, 1.. = pts,
    /// -1 = none (after setsid, until TIOCSCTTY / slave open).
    ctty: i16,
    /// Signal dispositions, shared by every thread (0.20.0).
    /// Index = signal - 1. handler 0 = SIG_DFL, 1 = SIG_IGN.
    sig_actions: SigActions,
    /// Process-directed pending signals (bit sig-1).
    sig_pending: u64,
    /// Sender pid / si_code per pending signal (boxed: 64 each).
    sig_senders: alloc::boxed::Box<[i32]>,
    sig_codes: alloc::boxed::Box<[i32]>,
    /// True while the whole thread group is stopped.
    stopped: bool,
    /// Signal that terminated the process (0 = normal exit);
    /// wait4 reports it as WIFSIGNALED.
    term_signal: u8,
    /// alarm()/setitimer(ITIMER_REAL) deadline in ticks
    /// (0 = disarmed) and repeat interval in ticks.
    alarm_deadline: u64,
    alarm_interval: u64,
}

struct ProcShared {
    lock: SpinLock,
    data: UnsafeCell<ProcData>,
}

// SAFETY: all access goes through the spinlock in `with`.
unsafe impl Sync for ProcShared {}

impl ProcShared {
    fn new(data: ProcData) -> alloc::sync::Arc<ProcShared> {
        alloc::sync::Arc::new(ProcShared {
            lock: SpinLock::new(),
            data: UnsafeCell::new(data),
        })
    }
    fn with<R>(&self, f: impl FnOnce(&mut ProcData) -> R) -> R {
        let flags = self.lock.lock();
        let out = f(unsafe { &mut *self.data.get() });
        self.lock.unlock(flags);
        out
    }
}

/// The current task's process, if it is a ring-3 task.
fn current_proc() -> Option<alloc::sync::Arc<ProcShared>> {
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    let out = unsafe {
        match &(*ptr::addr_of!(TASKS))[cur] {
            Some(t) => t.proc.clone(),
            None => None,
        }
    };
    SCHED_LOCK.unlock(flags);
    out
}

/// tgid of the current task (its own id for kernel tasks).
fn current_tgid() -> usize {
    current_task_field(|t| t.tgid).unwrap_or(0)
}

/// Group-exit checkpoint: if another thread called exit_group (or
/// faulted, or is exec'ing), this thread terminates now. Called
/// at syscall entry, after futex/sleep wakeups, and from the
/// timer tick when the interrupted context was ring 3 — so a
/// busy-looping thread dies within one tick, a blocked thread on
/// wakeup, and a thread inside a syscall at its next syscall.
/// A thread deep in a long kernel operation (disk/network poll
/// loops sleep, so they hit the sleep checkpoint) is never killed
/// while holding a kernel lock.
fn group_exit_checkpoint() {
    let proc = match current_proc() {
        Some(p) => p,
        None => return,
    };
    let (group, exec_owner) = proc.with(|d| (d.group, d.exec_owner));
    match group {
        GroupState::Running => {}
        GroupState::Exiting(code) => {
            thread_terminate(code, "group exit", false);
        }
        GroupState::ExecKill => {
            if current_task_id() != exec_owner {
                thread_terminate(0, "exec kill", false);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pipes. Fixed table, 4 KiB ring buffer each. readers/writers are the
// refcounts of open PipeRead/PipeWrite fd slots across all tasks:
// read blocks while empty and writers > 0, returns 0 (EOF) when the
// last writer closes; write blocks while full and readers > 0, and
// fails with EPIPE when the last reader closes. All table access
// is under PIPE_LOCK (lock order SCHED -> PIPE).
// ---------------------------------------------------------------------------

const MAX_PIPES: usize = 16;
const PIPE_CAP: usize = 4096;

struct Pipe {
    buf: [u8; PIPE_CAP],
    head: usize, // next byte to read
    len: usize,  // bytes buffered
    readers: u32,
    writers: u32,
}

static mut PIPES: [Option<Pipe>; MAX_PIPES] = [const { None }; MAX_PIPES];
static PIPE_LOCK: SpinLock = SpinLock::new();

/// Allocate a pipe with one reader and one writer.
fn pipe_alloc() -> Option<u32> {
    let flags = PIPE_LOCK.lock();
    let pipes = unsafe { &mut *ptr::addr_of_mut!(PIPES) };
    for (i, slot) in pipes.iter_mut().enumerate() {
        if slot.is_none() {
            *slot = Some(Pipe {
                buf: [0; PIPE_CAP],
                head: 0,
                len: 0,
                readers: 1,
                writers: 1,
            });
            PIPE_LOCK.unlock(flags);
            return Some(i as u32);
        }
    }
    PIPE_LOCK.unlock(flags);
    None
}

/// A new fd slot now references this pipe end (dup/fork).
/// Socket fds share the same refcount discipline.
fn pipe_ref(fd: &OpenFd) {
    if matches!(fd, OpenFd::Tty { .. }) {
        tty_ref(fd);
        return;
    }
    if let OpenFd::Socket(id) = fd {
        crate::net::sock_ref(*id);
        return;
    }
    let (id, is_read) = match fd {
        OpenFd::PipeRead(id) => (*id, true),
        OpenFd::PipeWrite(id) => (*id, false),
        _ => return,
    };
    let flags = PIPE_LOCK.lock();
    unsafe {
        if let Some(p) = &mut (*ptr::addr_of_mut!(PIPES))[id as usize] {
            if is_read {
                p.readers += 1;
            } else {
                p.writers += 1;
            }
        }
    }
    PIPE_LOCK.unlock(flags);
}

/// An fd slot referencing this pipe end was destroyed. The pipe is
/// freed when both counts reach zero.
fn pipe_unref(fd: &OpenFd) {
    if matches!(fd, OpenFd::Tty { .. }) {
        tty_unref(fd);
        return;
    }
    if let OpenFd::Socket(id) = fd {
        crate::net::sock_unref(*id);
        return;
    }
    let (id, is_read) = match fd {
        OpenFd::PipeRead(id) => (*id, true),
        OpenFd::PipeWrite(id) => (*id, false),
        _ => return,
    };
    let flags = PIPE_LOCK.lock();
    unsafe {
        let pipes = &mut *ptr::addr_of_mut!(PIPES);
        let mut dead = false;
        if let Some(p) = &mut pipes[id as usize] {
            if is_read {
                p.readers = p.readers.saturating_sub(1);
            } else {
                p.writers = p.writers.saturating_sub(1);
            }
            dead = p.readers == 0 && p.writers == 0;
        }
        if dead {
            pipes[id as usize] = None;
        }
    }
    PIPE_LOCK.unlock(flags);
}

/// Close every fd in a table being torn down (exit/reap).
fn release_fds(fds: &mut [Option<OpenFd>; MAX_FDS]) {
    for fd in fds.iter_mut() {
        if let Some(f) = fd.take() {
            pipe_unref(&f);
        }
    }
}

// ---------------------------------------------------------------------------
// TTY core, line discipline, pty pairs (0.21.0).
//
// One table of ttys: id 0 is the console (PS/2 keyboard in,
// framebuffer terminal out), ids 1..=8 are pty slaves whose
// master side is a /dev/ptmx fd. Every tty has a termios, a
// winsize, a foreground process group, an owning session (the
// session that has it as controlling tty, 0 = none/kernel), a
// canonical edit buffer, a cooked/raw input queue and — for
// ptys — an output queue the master reads.
//
// Input bytes (keyboard IRQ, pty master write, TIOCSTI) run
// through the line discipline: ICRNL/INLCR/IGNCR mapping, ISIG
// characters (INTR/QUIT/SUSP -> signal to the foreground
// group, line flushed unless NOFLSH), canonical editing
// (ERASE/KILL/WERASE/EOF/EOL), echo (ECHO/ECHOE/ECHOK/ECHONL,
// control chars as ^X when ECHOCTL), IXON start/stop output
// flow control. Output bytes (slave/console write, echo) run
// through OPOST/ONLCR/OCRNL.
//
// Locking: TTY_LOCK is a leaf-ish IRQ-off spinlock. It is taken
// under SCHED/PROC in reap_finished's backstop fd release
// (SCHED -> PROC -> TTY), so tty code must never take SCHED or
// PROC while holding it: signal delivery and console echo are
// collected under the lock and performed after dropping it.
// Master-close hangup SIGHUP is deferred to a timer-tick sweep
// for the same reason (fd release can run under SCHED_LOCK).
// Blocking reads/writes poll at 10 ms granularity like pipes.
// ---------------------------------------------------------------------------

const MAX_TTYS: usize = 9; // 0 = console, 1..=8 = pts
const TTY_IN_CAP: usize = 4096;
const TTY_OUT_CAP: usize = 4096;
const TTY_LINE_CAP: usize = 512;
const TTY_MAX_LINES: usize = 64;

const ERR_EIO: i64 = -5;
const ERR_ENXIO: i64 = -6;
const ERR_ENOTTY: i64 = -25;

// termios flag bits (Linux asm-generic values, as musl sees them)
#[allow(dead_code)]
const I_IGNBRK: u32 = 0o000001;
#[allow(dead_code)]
const I_BRKINT: u32 = 0o000002;
#[allow(dead_code)]
const I_IGNPAR: u32 = 0o000004;
#[allow(dead_code)]
const I_PARMRK: u32 = 0o000010;
#[allow(dead_code)]
const I_INPCK: u32 = 0o000020;
const I_ISTRIP: u32 = 0o000040;
const I_INLCR: u32 = 0o000100;
const I_IGNCR: u32 = 0o000200;
const I_ICRNL: u32 = 0o000400;
const I_IXON: u32 = 0o002000;
const I_IXANY: u32 = 0o004000;
#[allow(dead_code)]
const I_IXOFF: u32 = 0o010000;
#[allow(dead_code)]
const I_IUTF8: u32 = 0o040000;

const O_OPOST: u32 = 0o000001;
const O_ONLCR: u32 = 0o000004;
const O_OCRNL: u32 = 0o000010;
#[allow(dead_code)]
const O_ONOCR: u32 = 0o000020;
#[allow(dead_code)]
const O_ONLRET: u32 = 0o000040;

const L_ISIG: u32 = 0o000001;
const L_ICANON: u32 = 0o000002;
const L_ECHO: u32 = 0o000010;
const L_ECHOE: u32 = 0o000020;
const L_ECHOK: u32 = 0o000040;
const L_ECHONL: u32 = 0o000100;
const L_NOFLSH: u32 = 0o000200;
const L_TOSTOP: u32 = 0o000400;
const L_IEXTEN: u32 = 0o100000;
const L_ECHOCTL: u32 = 0o001000;
const L_ECHOKE: u32 = 0o004000;

// c_cc indices (kernel termios carries 19)
const CC_VINTR: usize = 0;
const CC_VQUIT: usize = 1;
const CC_VERASE: usize = 2;
const CC_VKILL: usize = 3;
const CC_VEOF: usize = 4;
const CC_VTIME: usize = 5;
const CC_VMIN: usize = 6;
const CC_VSTART: usize = 8;
const CC_VSTOP: usize = 9;
const CC_VSUSP: usize = 10;
const CC_VEOL: usize = 11;
const CC_VREPRINT: usize = 12;
const CC_VDISCARD: usize = 13;
const CC_VWERASE: usize = 14;
const CC_VLNEXT: usize = 15;
const CC_VEOL2: usize = 16;

/// Kernel struct termios (TCGETS/TCSETS): 4 flag words, line
/// discipline byte, 19 control chars = 36 bytes. musl's
/// tcgetattr/tcsetattr pass this layout through unchanged.
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 19],
}

impl Termios {
    const fn default_tty() -> Termios {
        let mut cc = [0u8; 19];
        cc[CC_VINTR] = 3; // ^C
        cc[CC_VQUIT] = 28; // ^\
        cc[CC_VERASE] = 127; // DEL (keyboard 0x08 also erases)
        cc[CC_VKILL] = 21; // ^U
        cc[CC_VEOF] = 4; // ^D
        cc[CC_VTIME] = 0;
        cc[CC_VMIN] = 1;
        cc[CC_VSTART] = 17; // ^Q
        cc[CC_VSTOP] = 19; // ^S
        cc[CC_VSUSP] = 26; // ^Z
        cc[CC_VREPRINT] = 18; // ^R
        cc[CC_VDISCARD] = 15; // ^O
        cc[CC_VWERASE] = 23; // ^W
        cc[CC_VLNEXT] = 22; // ^V
        Termios {
            iflag: I_ICRNL | I_IXON,
            oflag: O_OPOST | O_ONLCR,
            // B38400 | CS8 | CREAD | HUPCL
            cflag: 0o010017 | 0o000060 | 0o000200 | 0o002000,
            lflag: L_ISIG | L_ICANON | L_ECHO | L_ECHOE | L_ECHOK | L_IEXTEN | L_ECHOCTL
                | L_ECHOKE,
            line: 0,
            cc,
        }
    }
    fn canonical(&self) -> bool {
        self.lflag & L_ICANON != 0
    }
    fn to_bytes(&self) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[0..4].copy_from_slice(&self.iflag.to_le_bytes());
        b[4..8].copy_from_slice(&self.oflag.to_le_bytes());
        b[8..12].copy_from_slice(&self.cflag.to_le_bytes());
        b[12..16].copy_from_slice(&self.lflag.to_le_bytes());
        b[16] = self.line;
        b[17..36].copy_from_slice(&self.cc);
        b
    }
    fn from_bytes(b: &[u8; 36]) -> Termios {
        let mut cc = [0u8; 19];
        cc.copy_from_slice(&b[17..36]);
        Termios {
            iflag: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            oflag: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            cflag: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            lflag: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            line: b[16],
            cc,
        }
    }
}

struct Tty {
    /// pts slot in use (console is always in use).
    allocated: bool,
    /// Slave locked until unlockpt (TIOCSPTLCK 0).
    locked: bool,
    termios: Termios,
    rows: u16,
    cols: u16,
    /// Foreground process group (0 = none / kernel shell).
    fg_pgid: usize,
    /// Session that has this as controlling tty (0 = none).
    session: usize,
    master_refs: u32,
    slave_refs: u32,
    /// Cooked lines / raw bytes waiting for slave reads.
    in_q: [u8; TTY_IN_CAP],
    in_len: usize,
    /// Lengths of complete canonical lines at the head of
    /// in_q (0 = EOF marker). Unused in raw mode.
    line_lens: [u16; TTY_MAX_LINES],
    line_head: usize,
    line_count: usize,
    /// Canonical edit buffer (not yet a complete line).
    edit: [u8; TTY_LINE_CAP],
    edit_len: usize,
    /// Slave output waiting for master reads (pty only).
    out_q: [u8; TTY_OUT_CAP],
    out_len: usize,
    /// IXON output stopped (^S) until ^Q / IXANY input.
    out_stopped: bool,
    /// VLNEXT: next input byte is literal.
    lnext: bool,
    /// Master closed while slave open: deliver SIGHUP to the
    /// foreground group from the timer sweep (fd release may
    /// run under SCHED_LOCK, where signalling would deadlock).
    hup_pending: bool,
}

impl Tty {
    const fn new() -> Tty {
        Tty {
            allocated: false,
            locked: false,
            termios: Termios::default_tty(),
            rows: 24,
            cols: 80,
            fg_pgid: 0,
            session: 0,
            master_refs: 0,
            slave_refs: 0,
            in_q: [0; TTY_IN_CAP],
            in_len: 0,
            line_lens: [0; TTY_MAX_LINES],
            line_head: 0,
            line_count: 0,
            edit: [0; TTY_LINE_CAP],
            edit_len: 0,
            out_q: [0; TTY_OUT_CAP],
            out_len: 0,
            out_stopped: false,
            lnext: false,
            hup_pending: false,
        }
    }
    fn reset(&mut self) {
        let rows = self.rows;
        let cols = self.cols;
        *self = Tty::new();
        self.rows = rows;
        self.cols = cols;
    }
    fn push_line_len(&mut self, len: u16) {
        if self.line_count < TTY_MAX_LINES {
            let idx = (self.line_head + self.line_count) % TTY_MAX_LINES;
            self.line_lens[idx] = len;
            self.line_count += 1;
        }
    }
    fn pop_line_len(&mut self) -> Option<u16> {
        if self.line_count == 0 {
            return None;
        }
        let len = self.line_lens[self.line_head];
        self.line_head = (self.line_head + 1) % TTY_MAX_LINES;
        self.line_count -= 1;
        Some(len)
    }
    fn first_line_len(&self) -> Option<u16> {
        if self.line_count == 0 {
            None
        } else {
            Some(self.line_lens[self.line_head])
        }
    }
    /// Append to the input queue; false when full (byte dropped,
    /// like a real tty overrun).
    fn in_push(&mut self, bytes: &[u8]) -> bool {
        if self.in_len + bytes.len() > TTY_IN_CAP {
            return false;
        }
        self.in_q[self.in_len..self.in_len + bytes.len()].copy_from_slice(bytes);
        self.in_len += bytes.len();
        true
    }
    fn in_consume(&mut self, n: usize) {
        let n = n.min(self.in_len);
        self.in_q.copy_within(n..self.in_len, 0);
        self.in_len -= n;
    }
    fn flush_input(&mut self) {
        self.in_len = 0;
        self.line_head = 0;
        self.line_count = 0;
        self.edit_len = 0;
    }
    fn flush_output(&mut self) {
        self.out_len = 0;
        self.out_stopped = false;
    }
}

static mut TTYS: [Tty; MAX_TTYS] = [const { Tty::new() }; MAX_TTYS];
static TTY_LOCK: SpinLock = SpinLock::new();

fn tty_with<R>(id: u8, f: impl FnOnce(&mut Tty) -> R) -> R {
    let flags = TTY_LOCK.lock();
    let out = f(unsafe { &mut (*ptr::addr_of_mut!(TTYS))[id as usize] });
    TTY_LOCK.unlock(flags);
    out
}

/// Console winsize from the framebuffer terminal geometry.
pub fn tty_set_console_winsize(rows: u16, cols: u16) {
    tty_with(0, |t| {
        t.rows = rows;
        t.cols = cols;
    });
}

/// A new fd slot references this tty endpoint (dup/fork/open).
/// Console fds are not counted (tty0 never hangs up); the open
/// path counts the first reference itself via tty_ref too.
fn tty_ref(fd: &OpenFd) {
    if let OpenFd::Tty { id, master, .. } = fd {
        if *id == 0 {
            return;
        }
        tty_with(*id, |t| {
            if *master {
                t.master_refs += 1;
            } else {
                t.slave_refs += 1;
            }
        });
    }
}

/// An fd slot referencing this tty endpoint was destroyed.
/// Last master close hangs the slave up (SIGHUP deferred to
/// the timer sweep); the slot is freed when both sides close.
fn tty_unref(fd: &OpenFd) {
    if let OpenFd::Tty { id, master, .. } = fd {
        if *id == 0 {
            return;
        }
        tty_with(*id, |t| {
            if *master {
                t.master_refs = t.master_refs.saturating_sub(1);
                if t.master_refs == 0 && t.slave_refs > 0 {
                    t.hup_pending = true;
                }
            } else {
                t.slave_refs = t.slave_refs.saturating_sub(1);
            }
            if t.master_refs == 0 && t.slave_refs == 0 {
                t.reset();
            }
        });
    }
}

/// Timer-tick sweep: deliver deferred master-close SIGHUPs.
/// Called with no locks held (tick context; send_signal is
/// IRQ-safe like the alarm path).
pub fn tty_hangup_sweep() {
    for id in 1..MAX_TTYS as u8 {
        let fg = tty_with(id, |t| {
            if t.hup_pending {
                t.hup_pending = false;
                t.fg_pgid
            } else {
                0
            }
        });
        if fg != 0 {
            crate::klog!("[tty] pts{} master closed: SIGHUP to fg pgid {}", id, fg);
            let _ = send_signal_pgrp(fg, SIG_HUP, 128);
            let _ = send_signal_pgrp(fg, SIG_CONT, 128);
        }
    }
}

/// Allocate a pty pair for /dev/ptmx. Returns the pts id.
/// The slave starts locked (unlockpt) with default termios,
/// inheriting the console winsize like a fresh terminal.
fn tty_alloc_pty() -> Option<u8> {
    let flags = TTY_LOCK.lock();
    let ttys = unsafe { &mut *ptr::addr_of_mut!(TTYS) };
    let (rows, cols) = (ttys[0].rows, ttys[0].cols);
    let mut out = None;
    for id in 1..MAX_TTYS {
        if !ttys[id].allocated {
            ttys[id].reset();
            ttys[id].allocated = true;
            ttys[id].locked = true;
            ttys[id].rows = rows;
            ttys[id].cols = cols;
            out = Some(id as u8);
            break;
        }
    }
    TTY_LOCK.unlock(flags);
    out
}

/// Output post-processing (OPOST): ONLCR maps NL to CR-NL,
/// OCRNL maps CR to NL. Returns bytes written into `out`.
fn tty_opost(t: &Tty, bytes: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0usize;
    for &b in bytes {
        if t.termios.oflag & O_OPOST != 0 {
            if b == b'\n' && t.termios.oflag & O_ONLCR != 0 {
                if n + 2 > out.len() {
                    break;
                }
                out[n] = b'\r';
                out[n + 1] = b'\n';
                n += 2;
                continue;
            }
            if b == b'\r' && t.termios.oflag & O_OCRNL != 0 {
                if n + 1 > out.len() {
                    break;
                }
                out[n] = b'\n';
                n += 1;
                continue;
            }
        }
        if n + 1 > out.len() {
            break;
        }
        out[n] = b;
        n += 1;
    }
    n
}

/// Actions collected while processing one input byte under
/// TTY_LOCK, executed after dropping it.
struct TtyInputAction {
    echo: [u8; 32],
    echo_len: usize,
    signal: u8, // 0 = none
    fg_pgid: usize,
}

impl TtyInputAction {
    fn none() -> TtyInputAction {
        TtyInputAction {
            echo: [0; 32],
            echo_len: 0,
            signal: 0,
            fg_pgid: 0,
        }
    }
    fn echo_bytes(&mut self, t: &Tty, bytes: &[u8]) {
        // Echo goes through output post-processing (NL -> CR-NL
        // under ONLCR), capped at the action buffer.
        let mut tmp = [0u8; 32];
        let n = tty_opost(t, bytes, &mut tmp);
        let room = self.echo.len() - self.echo_len;
        let n = n.min(room);
        self.echo[self.echo_len..self.echo_len + n].copy_from_slice(&tmp[..n]);
        self.echo_len += n;
    }
    fn echo_char(&mut self, t: &Tty, b: u8) {
        if t.termios.lflag & L_ECHO == 0 {
            // ECHONL: echo NL even with ECHO off (canonical).
            if b == b'\n'
                && t.termios.lflag & L_ECHONL != 0
                && t.termios.canonical()
            {
                self.echo_bytes(t, b"\n");
            }
            return;
        }
        if b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b) {
            self.echo_bytes(t, &[b]);
        } else if t.termios.lflag & L_ECHOCTL != 0 && b < 0x20 {
            // ^X notation for control characters.
            self.echo_bytes(t, &[b'^', b + 0x40]);
        } else if b == 0x7f && t.termios.lflag & L_ECHOCTL != 0 {
            self.echo_bytes(t, b"^?");
        }
    }
}

/// Process one input byte through the line discipline.
/// Caller must NOT hold TTY_LOCK; echo/signal happen here
/// after the lock is dropped.
fn tty_input_byte(id: u8, raw: u8) {
    let act = tty_with(id, |t| {
        let mut act = TtyInputAction::none();
        act.fg_pgid = t.fg_pgid;
        let tio = t.termios;
        let mut b = raw;
        // Input mapping.
        if tio.iflag & I_ISTRIP != 0 {
            b &= 0x7f;
        }
        if b == b'\r' {
            if tio.iflag & I_IGNCR != 0 {
                return act;
            }
            if tio.iflag & I_ICRNL != 0 {
                b = b'\n';
            }
        } else if b == b'\n' && tio.iflag & I_INLCR != 0 {
            b = b'\r';
        }
        // IXON flow control characters are consumed, not queued.
        if tio.iflag & I_IXON != 0 && !t.lnext {
            if b == tio.cc[CC_VSTOP] && b != 0 {
                t.out_stopped = true;
                return act;
            }
            if b == tio.cc[CC_VSTART] && b != 0 {
                t.out_stopped = false;
                return act;
            }
            if t.out_stopped && tio.iflag & I_IXANY != 0 {
                t.out_stopped = false;
            }
        }
        let literal = t.lnext;
        t.lnext = false;
        if !literal && tio.lflag & L_IEXTEN != 0 && b == tio.cc[CC_VLNEXT] && b != 0 {
            t.lnext = true;
            if tio.lflag & L_ECHO != 0 {
                act.echo_bytes(t, b"^V");
            }
            return act;
        }
        // ISIG characters: signal the foreground group, flush
        // the edit line (unless NOFLSH), echo ^C etc.
        if !literal && tio.lflag & L_ISIG != 0 {
            let sig = if b == tio.cc[CC_VINTR] && b != 0 {
                SIG_INT
            } else if b == tio.cc[CC_VQUIT] && b != 0 {
                SIG_QUIT
            } else if b == tio.cc[CC_VSUSP] && b != 0 {
                SIG_TSTP
            } else {
                0
            };
            if sig != 0 {
                act.echo_char(t, b);
                if tio.lflag & L_ECHO != 0 {
                    act.echo_bytes(t, b"\n");
                }
                if tio.lflag & L_NOFLSH == 0 {
                    t.flush_input();
                }
                act.signal = sig;
                return act;
            }
        }
        if !tio.canonical() {
            // Raw mode: queue as-is (echo still applies).
            if t.in_push(&[b]) {
                act.echo_char(t, b);
            }
            return act;
        }
        // Canonical mode editing.
        let erase = tio.cc[CC_VERASE];
        if !literal && (b == erase && b != 0 || b == 0x08 && (erase == 0x7f || erase == 0x08))
        {
            if t.edit_len > 0 {
                t.edit_len -= 1;
                if tio.lflag & L_ECHO != 0 && tio.lflag & L_ECHOE != 0 {
                    act.echo_bytes(t, b"\x08 \x08");
                }
            }
            return act;
        }
        if !literal && b == tio.cc[CC_VKILL] && b != 0 {
            if tio.lflag & L_ECHO != 0 {
                if tio.lflag & L_ECHOKE != 0 && tio.lflag & L_ECHOE != 0 {
                    // Erase the echoed line visually.
                    for _ in 0..t.edit_len.min(8) {
                        act.echo_bytes(t, b"\x08 \x08");
                    }
                }
                if tio.lflag & L_ECHOK != 0 {
                    act.echo_char(t, b);
                    act.echo_bytes(t, b"\n");
                }
            }
            t.edit_len = 0;
            return act;
        }
        if !literal && tio.lflag & L_IEXTEN != 0 && b == tio.cc[CC_VWERASE] && b != 0 {
            // Erase trailing blanks, then the word before them.
            let mut n = t.edit_len;
            while n > 0 && (t.edit[n - 1] == b' ' || t.edit[n - 1] == b'\t') {
                n -= 1;
            }
            while n > 0 && t.edit[n - 1] != b' ' && t.edit[n - 1] != b'\t' {
                n -= 1;
            }
            if tio.lflag & L_ECHO != 0 && tio.lflag & L_ECHOE != 0 {
                for _ in 0..(t.edit_len - n).min(8) {
                    act.echo_bytes(t, b"\x08 \x08");
                }
            }
            t.edit_len = n;
            return act;
        }
        if !literal && b == tio.cc[CC_VEOF] && b != 0 {
            // EOF: the edit buffer becomes a readable line
            // without a newline; empty buffer reads as EOF.
            let len = t.edit_len;
            let mut line = [0u8; TTY_LINE_CAP];
            line[..len].copy_from_slice(&t.edit[..len]);
            if t.in_push(&line[..len]) {
                t.push_line_len(len as u16);
            }
            t.edit_len = 0;
            return act;
        }
        if b == b'\n'
            || (!literal
                && ((b == tio.cc[CC_VEOL] && b != 0)
                    || (b == tio.cc[CC_VEOL2] && b != 0)))
        {
            // End of line: queue edit buffer + the terminator.
            let len = t.edit_len;
            let mut line = [0u8; TTY_LINE_CAP + 1];
            line[..len].copy_from_slice(&t.edit[..len]);
            line[len] = b;
            if t.in_push(&line[..len + 1]) {
                t.push_line_len((len + 1) as u16);
            }
            t.edit_len = 0;
            act.echo_char(t, b'\n');
            return act;
        }
        if t.edit_len < TTY_LINE_CAP {
            t.edit[t.edit_len] = b;
            t.edit_len += 1;
            act.echo_char(t, b);
        }
        act
    });
    // Echo first (so ^C is visible before the job dies), then
    // the signal. Console echo draws on the framebuffer;
    // pty echo goes to the master's output queue.
    if act.echo_len > 0 {
        if id == 0 {
            crate::tty_echo(&act.echo[..act.echo_len]);
        } else {
            tty_with(id, |t| {
                let n = act.echo_len.min(TTY_OUT_CAP - t.out_len);
                t.out_q[t.out_len..t.out_len + n]
                    .copy_from_slice(&act.echo[..n]);
                t.out_len += n;
            });
        }
    }
    if act.signal != 0 && act.fg_pgid != 0 {
        crate::klog!(
            "[tty] {} signal {} to fg pgid {}",
            if id == 0 { "console" } else { "pts" },
            act.signal,
            act.fg_pgid
        );
        let _ = send_signal_pgrp(act.fg_pgid, act.signal, 128);
    }
}

/// Feed input bytes (keyboard, master write, TIOCSTI).
fn tty_input(id: u8, bytes: &[u8]) {
    for &b in bytes {
        tty_input_byte(id, b);
    }
}

/// Feed console keyboard bytes from another input driver (USB
/// HID keyboard, 0.22.0) into the tty0 line discipline, exactly
/// like the PS/2 IRQ path does.
pub fn console_input(bytes: &[u8]) {
    tty_input(0, bytes);
}

/// Caller context for job-control checks.
struct TtyCaller {
    pgid: usize,
    sid: usize,
    ctty: i16,
    /// Disposition of `sig` for the caller: 0 DFL, 1 IGN, >1 handler.
    sig_handler: u64,
    sig_blocked: bool,
}

fn tty_caller(sig: u8) -> Option<TtyCaller> {
    let proc = current_proc()?;
    let mask = current_task_field(|t| t.sigmask).unwrap_or(0);
    Some(proc.with(|d| TtyCaller {
        pgid: d.pgid,
        sid: d.sid,
        ctty: d.ctty,
        sig_handler: d.sig_actions[(sig - 1) as usize].handler,
        sig_blocked: mask & sig_bit(sig) != 0,
    }))
}

/// Job-control gate for tty read (SIGTTIN), TOSTOP write and
/// tcsetpgrp (SIGTTOU). Returns Ok to proceed, or an errno:
/// EIO when the signal is blocked/ignored (read/write), EINTR
/// when a handler is installed, and otherwise sends the
/// signal (default action stops the group) and waits in the
/// kernel until the group becomes foreground — the Linux
/// restart-after-SIGCONT behaviour. A tty with no foreground
/// group (kernel shell owns the console) never gates.
fn tty_jobctl_gate(id: u8, sig: u8, allow_ignored: bool) -> Result<(), i64> {
    let mut sent_for_fg = usize::MAX;
    loop {
        let (fg, session) = tty_with(id, |t| (t.fg_pgid, t.session));
        let caller = match tty_caller(sig) {
            Some(c) => c,
            None => return Ok(()), // kernel task: no job control
        };
        if fg == 0 || caller.pgid == fg {
            return Ok(());
        }
        // Only the controlling-tty session is job-controlled;
        // an unrelated session touching the same pty (the demo
        // parent driving a child's slave) is not gated.
        if caller.ctty != id as i16 && session != 0 && session != caller.sid {
            return Ok(());
        }
        if caller.sig_blocked || caller.sig_handler == 1 {
            // Blocked/ignored: read/write fail EIO, tcsetpgrp
            // proceeds (that is how sh reclaims the terminal).
            return if allow_ignored {
                Ok(())
            } else {
                Err(ERR_EIO)
            };
        }
        if caller.sig_handler > 1 {
            let _ = send_signal_pgrp(caller.pgid, sig, 128);
            return Err(ERR_EINTR);
        }
        if sent_for_fg != fg {
            sent_for_fg = fg;
            crate::klog!(
                "[tty] bg pgid {} {} on tty{} (fg {})",
                caller.pgid,
                if sig == SIG_TTIN { "read" } else { "write/tcsetpgrp" },
                id,
                fg
            );
            let _ = send_signal_pgrp(caller.pgid, sig, 128);
        }
        if sig_eintr_pending() {
            return Err(ERR_EINTR);
        }
        sleep_ms(10);
    }
}

/// Read from a tty slave/console fd into a kernel buffer.
/// Blocking semantics per termios (canonical line / VMIN /
/// VTIME), O_NONBLOCK, hangup EIO, SIGTTIN gate.
fn tty_slave_read(id: u8, nonblock: bool, buf: &mut [u8]) -> i64 {
    if buf.is_empty() {
        return 0;
    }
    if let Err(e) = tty_jobctl_gate(id, SIG_TTIN, false) {
        return e;
    }
    let start = ticks();
    let mut first_byte_at: Option<u64> = None;
    loop {
        enum St {
            Data(usize),
            Wait,
            Eof,
            Hangup,
            Again,
            Timeout,
        }
        let st = tty_with(id, |t| {
            let tio = t.termios;
            if tio.canonical() {
                if let Some(line_len) = t.first_line_len() {
                    if line_len == 0 {
                        t.pop_line_len();
                        return St::Eof;
                    }
                    let n = (line_len as usize).min(buf.len()).min(t.in_len);
                    buf[..n].copy_from_slice(&t.in_q[..n]);
                    t.in_consume(n);
                    // Shrink the head line by what we took.
                    let head = t.line_head;
                    t.line_lens[head] -= n as u16;
                    if t.line_lens[head] == 0 {
                        t.pop_line_len();
                    }
                    return St::Data(n);
                }
            } else {
                let vmin = tio.cc[CC_VMIN] as usize;
                let vtime = tio.cc[CC_VTIME] as u64; // deciseconds
                if t.in_len > 0 {
                    if first_byte_at.is_none() {
                        first_byte_at = Some(ticks());
                    }
                    let want = vmin.min(buf.len());
                    let interbyte_expired = vtime > 0
                        && first_byte_at
                            .map(|f| ticks() >= f + vtime * 10)
                            .unwrap_or(false);
                    if t.in_len >= want || interbyte_expired || vmin == 0 {
                        let n = t.in_len.min(buf.len());
                        buf[..n].copy_from_slice(&t.in_q[..n]);
                        t.in_consume(n);
                        return St::Data(n);
                    }
                    // VMIN not yet met: keep waiting (VTIME is
                    // the inter-byte timer once data arrives).
                } else if vmin == 0 {
                    if vtime == 0 {
                        return St::Timeout; // poll: return 0 now
                    }
                    if ticks() >= start + vtime * 10 {
                        return St::Timeout;
                    }
                }
            }
            if id != 0 && t.master_refs == 0 {
                return St::Hangup;
            }
            if nonblock {
                return St::Again;
            }
            St::Wait
        });
        match st {
            St::Data(n) => return n as i64,
            St::Eof | St::Timeout => return 0,
            St::Hangup => return ERR_EIO,
            St::Again => return ERR_EAGAIN,
            St::Wait => {
                if sig_eintr_pending() {
                    return ERR_EINTR;
                }
                // Re-check the gate: fg may have moved away
                // while we slept (another job took the tty).
                if let Err(e) = tty_jobctl_gate(id, SIG_TTIN, false) {
                    return e;
                }
                sleep_ms(10);
            }
        }
    }
}

/// Write to a tty slave/console fd (output processing, TOSTOP
/// gate, IXON stop). Console output draws on the framebuffer
/// with the serial mirror; pty output queues for the master.
fn tty_slave_write(id: u8, nonblock: bool, bytes: &[u8]) -> i64 {
    let tostop = tty_with(id, |t| t.termios.lflag & L_TOSTOP != 0);
    if tostop {
        if let Err(e) = tty_jobctl_gate(id, SIG_TTOU, false) {
            return e;
        }
    }
    if id == 0 {
        // IXON: wait while output is stopped (^S), unless a
        // signal interrupts. Echo is not gated (Linux echoes
        // even while stopped... it does not, but our echo is
        // already queued by the input path; documented).
        loop {
            let stopped = tty_with(0, |t| t.out_stopped);
            if !stopped {
                break;
            }
            if nonblock {
                return ERR_EAGAIN;
            }
            if sig_eintr_pending() {
                return ERR_EINTR;
            }
            sleep_ms(10);
        }
        let mut out = [0u8; 2048];
        let n = tty_with(0, |t| tty_opost(t, bytes, &mut out));
        crate::user_write(&out[..n]);
        return bytes.len() as i64;
    }
    // Pty slave: queue processed bytes for the master, blocking
    // while the queue is full (or EAGAIN when nonblock).
    let mut done = 0usize;
    while done < bytes.len() {
        enum St {
            Wrote(usize),
            Full,
            Hangup,
        }
        let st = tty_with(id, |t| {
            if t.master_refs == 0 {
                return St::Hangup;
            }
            if t.out_stopped {
                return St::Full;
            }
            let room = TTY_OUT_CAP - t.out_len;
            if room == 0 {
                return St::Full;
            }
            // Process at most `room` input bytes (ONLCR can
            // expand, so feed half the room at a time).
            let feed = (bytes.len() - done).min((room / 2).max(1));
            let mut tmp = [0u8; 1024];
            let feed = feed.min(tmp.len());
            let n = tty_opost(t, &bytes[done..done + feed], &mut tmp);
            let n = n.min(room);
            t.out_q[t.out_len..t.out_len + n].copy_from_slice(&tmp[..n]);
            t.out_len += n;
            St::Wrote(feed)
        });
        match st {
            St::Wrote(n) => done += n,
            St::Hangup => {
                return if done > 0 {
                    done as i64
                } else {
                    ERR_EIO
                }
            }
            St::Full => {
                if nonblock {
                    return if done > 0 {
                        done as i64
                    } else {
                        ERR_EAGAIN
                    };
                }
                if sig_eintr_pending() {
                    return if done > 0 {
                        done as i64
                    } else {
                        ERR_EINTR
                    };
                }
                sleep_ms(10);
            }
        }
    }
    done as i64
}

/// Read from a pty master: slave output queue. EIO once the
/// slave side is fully closed and the queue is drained.
fn tty_master_read(id: u8, nonblock: bool, buf: &mut [u8]) -> i64 {
    if buf.is_empty() {
        return 0;
    }
    loop {
        enum St {
            Data(usize),
            Wait,
            Eio,
            Again,
        }
        let st = tty_with(id, |t| {
            if t.out_len > 0 {
                let n = t.out_len.min(buf.len());
                buf[..n].copy_from_slice(&t.out_q[..n]);
                t.out_q.copy_within(n..t.out_len, 0);
                t.out_len -= n;
                return St::Data(n);
            }
            if t.slave_refs == 0 {
                return St::Eio;
            }
            if nonblock {
                return St::Again;
            }
            St::Wait
        });
        match st {
            St::Data(n) => return n as i64,
            St::Eio => return ERR_EIO,
            St::Again => return ERR_EAGAIN,
            St::Wait => {
                if sig_eintr_pending() {
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
        }
    }
}

/// Readiness for poll/select: (readable, writable, err, hup).
fn tty_readiness(id: u8, master: bool) -> (bool, bool, bool, bool) {
    tty_with(id, |t| {
        if master {
            (
                t.out_len > 0 || t.slave_refs == 0,
                true,
                false,
                t.slave_refs == 0 && t.out_len == 0,
            )
        } else {
            let readable = if t.termios.canonical() {
                t.line_count > 0
            } else {
                t.in_len > 0
            };
            let hangup = id != 0 && t.master_refs == 0;
            (readable || hangup, !hangup, false, hangup)
        }
    })
}

/// Bytes available to read (FIONREAD).
fn tty_fionread(id: u8, master: bool) -> i64 {
    tty_with(id, |t| {
        if master {
            t.out_len as i64
        } else if t.termios.canonical() {
            // Only complete lines count.
            let mut total = 0i64;
            for i in 0..t.line_count {
                total += t.line_lens[(t.line_head + i) % TTY_MAX_LINES] as i64;
            }
            total
        } else {
            t.in_len as i64
        }
    })
}

/// Non-blocking console line read for the kernel shell: one
/// canonical line when ready (echo/editing already done by
/// the line discipline), a raw chunk in raw mode, None when
/// nothing is ready. EOF (^D on an empty line) yields Some(0).
pub fn console_poll_line(buf: &mut [u8]) -> Option<usize> {
    tty_with(0, |t| {
        if t.termios.canonical() {
            let line_len = t.first_line_len()?;
            if line_len == 0 {
                t.pop_line_len();
                return Some(0);
            }
            let n = (line_len as usize).min(buf.len()).min(t.in_len);
            buf[..n].copy_from_slice(&t.in_q[..n]);
            t.in_consume(n);
            let head = t.line_head;
            t.line_lens[head] -= n as u16;
            if t.line_lens[head] == 0 {
                t.pop_line_len();
            }
            Some(n)
        } else if t.in_len > 0 {
            let n = t.in_len.min(buf.len());
            buf[..n].copy_from_slice(&t.in_q[..n]);
            t.in_consume(n);
            Some(n)
        } else {
            None
        }
    })
}


/// Exit-time tty/job-control cleanup (0.21.0), called from
/// thread_terminate on the last thread after children are
/// reparented, with no locks held:
///   * session leader death revokes its controlling tty and
///     SIGHUP+SIGCONTs the foreground group;
///   * an orphaned process group (no member has a parent in
///     a different group of the same session) with a stopped
///     member gets SIGHUP + SIGCONT, so stopped jobs are not
///     left frozen forever when their shell dies.
fn tty_exit_cleanup(dying_tgid: usize) {
    // Session-leader controlling-tty hangup.
    if let Some(target) = sig_find_proc(dying_tgid) {
        let ctty = target.proc.with(|d| d.ctty);
        if target.sid == dying_tgid && ctty >= 0 {
            let fg = tty_with(ctty as u8, |t| {
                if t.session == dying_tgid {
                    t.session = 0;
                    let fg = t.fg_pgid;
                    t.fg_pgid = 0;
                    fg
                } else {
                    0
                }
            });
            if fg != 0 {
                crate::klog!(
                    "[tty] session leader {} died: SIGHUP to fg pgid {}",
                    dying_tgid,
                    fg
                );
                let _ = send_signal_pgrp(fg, SIG_HUP, 128);
                let _ = send_signal_pgrp(fg, SIG_CONT, 128);
            }
        }
    }
    // Orphaned stopped groups.
    // Snapshot: (tgid, parent, pgid, sid, stopped)
    let mut procs: [(usize, usize, usize, usize, bool); MAX_TASKS] =
        [(0, 0, 0, 0, false); MAX_TASKS];
    let mut n = 0usize;
    for tgid in 1..MAX_TASKS {
        if tgid == dying_tgid {
            continue;
        }
        if let Some(t) = sig_find_proc(tgid) {
            if t.finished {
                continue;
            }
            let stopped = t.proc.with(|d| d.stopped);
            procs[n] = (tgid, t.parent, t.pgid, t.sid, stopped);
            n += 1;
        }
    }
    let mut hup_groups: [usize; MAX_TASKS] = [0; MAX_TASKS];
    let mut hn = 0usize;
    for i in 0..n {
        let (_, _, pgid, sid, stopped) = procs[i];
        if !stopped || pgid == 0 {
            continue;
        }
        if hup_groups[..hn].contains(&pgid) {
            continue;
        }
        // Orphaned iff no member has a living parent in a
        // different group of the same session.
        let mut has_external_parent = false;
        for j in 0..n {
            let (_, parent, mpgid, msid, _) = procs[j];
            if mpgid != pgid || msid != sid || parent == 0 {
                continue;
            }
            for k in 0..n {
                let (ptgid, _, ppgid, psid, _) = procs[k];
                if ptgid == parent && psid == sid && ppgid != pgid {
                    has_external_parent = true;
                }
            }
        }
        if !has_external_parent {
            hup_groups[hn] = pgid;
            hn += 1;
        }
    }
    for &pgid in &hup_groups[..hn] {
        crate::klog!(
            "[tty] orphaned stopped pgid {}: SIGHUP + SIGCONT",
            pgid
        );
        let _ = send_signal_pgrp(pgid, SIG_HUP, 128);
        let _ = send_signal_pgrp(pgid, SIG_CONT, 128);
    }
}

struct Task {
    id: usize,
    name: &'static str,
    state: TaskState,
    rsp: u64,
    stack_base: u64, // direct-map VA of the kernel stack; 0 = boot stack (shell), never freed
    wake_tick: u64,
    ticks_run: u64,
    switches: u64,
    progress: u64, // demo counter, bumped via task_progress_inc()
    /// Top of this task's kernel stack: loaded into TSS.RSP0 and the
    /// syscall entry stack slot on every switch to this task.
    kstack_top: u64,
    /// 0 = kernel thread (kernel CR3); otherwise the user process's
    /// own PML4 physical address, loaded into CR3 on switch.
    /// Mirror of proc.cr3, kept per-task for the scheduler and
    /// user-pointer translation; threads share the value.
    cr3: u64,
    /// Shared process state (address space, fds, brk/mmap) for
    /// ring-3 tasks; None for kernel threads. Threads of one
    /// process hold clones of the same Arc.
    proc: Option<alloc::sync::Arc<ProcShared>>,
    /// Thread group id: the leader task's id (= getpid).
    tgid: usize,
    /// CLONE_CHILD_CLEARTID / set_tid_address target: on thread
    /// exit the kernel writes 0 here and futex-wakes it (this is
    /// how musl releases its thread-list lock). 0 = none.
    clear_tid: u64,
    /// Blocked-signal mask (per-thread, rt_sigprocmask).
    sigmask: u64,
    /// Set by futex_wake; checked by finalize_prev so a wakeup
    /// that lands before the waiter actually sleeps is not lost.
    futex_woken: bool,
    /// kill() requested while this kernel task was Running on
    /// another CPU: sched_tick terminates it there (a Running
    /// task cannot just be marked Finished from elsewhere).
    kill_pending: bool,
    /// Leader exited while threads remain: the zombie is not
    /// waitable (and the slot not reusable) until the last
    /// thread terminates. parent holds a sentinel meanwhile.
    exit_deferred: bool,
    /// Ring-3 entry point / initial user RSP (user tasks only).
    entry: u64,
    user_rsp: u64,
    exit_code: i64,
    /// True for ring-3 tasks (kept after reap clears cr3, for `ps`).
    ring3: bool,
    /// Parent process tgid (fork); 0 = kernel-spawned / reparented.
    /// Only the leader carries it; threads have parent 0 and are
    /// never waitable. A Finished leader with a live parent is a
    /// zombie: its slot (and exit_code) is kept until waitpid.
    parent: usize,
    /// True once the parent collected the exit code via waitpid.
    waited: bool,
    /// Fork-child resume state, consumed on first run.
    fork_regs: Option<UserRegs>,
    /// FS base MSR value for this task (TLS); loaded on switch.
    fs_base: u64,
    /// Syscall ABI selector: Linux numbers for musl static PIEs.
    linux_abi: bool,
    /// Nice value -20..19 (SCHED_OTHER weight; inherited on
    /// fork/clone, kept across exec).
    nice: i32,
    /// Scheduling policy: SCHED_OTHER / SCHED_FIFO / SCHED_RR.
    policy: u8,
    /// Real-time priority 1..99 (FIFO/RR only, else 0).
    rt_prio: u8,
    /// Virtual runtime (SCHED_OTHER accounting, see above).
    vruntime: u64,
    /// CPU affinity mask (bit per CPU index); pick_next never
    /// places the task outside it. u64::MAX = anywhere.
    affinity: u64,
    /// Thread-directed pending signals (bit sig-1, 0.20.0).
    sig_pending: u64,
    /// Sender/si_code for thread-directed pending (last one).
    sig_sender: i32,
    sig_code: i32,
    /// set_robust_list head (0 = none); walked on thread exit.
    robust_list: u64,
    /// Mirror of the process stopped flag for scheduler checks
    /// that cannot take the process lock (pick_next, tick wake).
    stopped: bool,
    /// Leader only: terminating signal (0 = exited normally).
    term_signal: u8,
    /// Leader only: unreported stop signal for waitpid
    /// WUNTRACED (0 = none); cleared when reported or continued.
    stop_report: u8,
    /// Leader only: unreported SIGCONT for waitpid WCONTINUED.
    cont_report: bool,
    /// sigaltstack registration (0 = none).
    altstack_sp: u64,
    /// Pre-sigsuspend mask to restore at sigreturn (0.20.0).
    sig_suspend_saved: Option<u64>,
    altstack_size: u64,
    /// CPU this task is running on / last ran on (-1 = never).
    cpu: i32,
    /// Pinned CPU for idle tasks (-1 = may run anywhere / migrate).
    pinned_cpu: i32,
    is_idle: bool,
}

impl Task {
    fn is_user(&self) -> bool {
        self.ring3
    }
}


/// Snapshot row for the `ps` command (copied out under SCHED_LOCK).
#[derive(Clone, Copy)]
pub struct TaskInfo {
    pub id: usize,
    pub name: &'static str,
    pub state: TaskState,
    pub ticks_run: u64,
    pub switches: u64,
    pub progress: u64,
    pub stack_kib: u64,
    pub user: bool,
    pub exit_code: i64,
    pub parent: usize,
    pub cpu: i32,
    pub tgid: usize,
    pub nice: i32,
    pub policy: u8,
    pub rt_prio: u8,
    pub affinity: u64,
    pub pgid: usize,
}

static mut TASKS: [Option<Task>; MAX_TASKS] = [const { None }; MAX_TASKS];
/// Guards TASKS. Taken with local interrupts off; never held across
/// a context switch or while waiting (see scheduler header).
static SCHED_LOCK: SpinLock = SpinLock::new();
static SCHED_STARTED: AtomicBool = AtomicBool::new(false);
static TOTAL_SWITCHES: AtomicU64 = AtomicU64::new(0);

pub fn total_switches() -> u64 {
    TOTAL_SWITCHES.load(Ordering::Relaxed)
}

/// True once the scheduler is running (sleep_ms usable). Early
/// bring-up code (USB enumeration before storage mount, 0.24.0)
/// uses this to pick a busy-wait delay instead.
pub fn sched_started() -> bool {
    SCHED_STARTED.load(Ordering::Relaxed)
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
    // the initial stack frame by spawn()). The planted rflags has
    // IF=0: muse_task_first_run finalises the previous task on this
    // CPU (SMP switch protocol) and only then enables interrupts.
    .global muse_task_trampoline
    muse_task_trampoline:
        call muse_task_first_run
        mov rcx, rbp
        call rbx
        call muse_task_exit
        cli
    .Lmuse_task_dead:
        hlt
        jmp .Lmuse_task_dead
    "#
);

/// First thing a spawned task does (IF=0 from the planted frame):
/// finalise the task this CPU switched away from, then sti.
#[no_mangle]
pub extern "C" fn muse_task_first_run() {
    finalize_prev();
    sti();
}

/// Called (via the trampoline) when a task entry function returns.
#[no_mangle]
pub extern "C" fn muse_task_exit() -> ! {
    cli();
    let cur = current_task_id();
    let name = {
        let flags = SCHED_LOCK.lock();
        let name = unsafe {
            match &(*ptr::addr_of!(TASKS))[cur] {
                Some(t) => t.name,
                None => "?",
            }
        };
        SCHED_LOCK.unlock(flags);
        name
    };
    crate::klog!("[sched] task {} ({}) finished", cur, name);
    // Switch away and never come back; the incoming task finalises
    // us as Finished, another task reaps the stack.
    schedule_to(TaskState::Finished);
    loop {
        hlt();
    }
}

/// Per-CPU idle loop (BSP idle task and every AP after bring-up).
fn idle_loop() -> ! {
    loop {
        reap_finished();
        // Sleep until the next interrupt on this CPU (APIC timer
        // tick, reschedule IPI, or keyboard/mouse on the BSP).
        sti();
        hlt();
        yield_now();
    }
}

fn idle_entry(_arg: u64) {
    idle_loop()
}

/// Register the current (boot/shell) context as task 0 and create
/// one pinned idle task per CPU. Called once from kernel::init on
/// the BSP, interrupts still off; APs adopt their idle task in
/// ap_entry when they come online.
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
            // Nominal: the shell runs on the boot stack and never
            // enters ring 3, so RSP0 is never actually loaded for it.
            kstack_top: ptr::addr_of!(KERNEL_STACK) as u64 + KERNEL_STACK_SIZE as u64,
            cr3: 0,
            proc: None,
            tgid: 0,
            clear_tid: 0,
            sigmask: 0,
            futex_woken: false,
            kill_pending: false,
            exit_deferred: false,
            entry: 0,
            user_rsp: 0,
            exit_code: 0,
            ring3: false,
            parent: 0,
            waited: false,
            fork_regs: None,
            fs_base: 0,
            linux_abi: false,
            nice: 0,
            policy: SCHED_OTHER,
            rt_prio: 0,
            vruntime: 0,
            affinity: u64::MAX,
            sig_pending: 0,
            sig_sender: 0,
            sig_code: 0,
            robust_list: 0,
            stopped: false,
            term_signal: 0,
            stop_report: 0,
            cont_report: false,
            altstack_sp: 0,
            sig_suspend_saved: None,
            altstack_size: 0,
            cpu: 0,
            pinned_cpu: -1,
            is_idle: false,
        });
    }
    percpu(0).current.store(0, Ordering::Relaxed);
    unsafe {
        *percpu(0).syscall_kstack.get() =
            ptr::addr_of!(KERNEL_STACK) as u64 + KERNEL_STACK_SIZE as u64;
    }
    for cpu in 0..cpu_count() {
        match spawn_inner("idle", idle_entry, cpu as u64, None, cpu as i32, true) {
            Some(id) => {
                percpu(cpu).idle_task.store(id, Ordering::Relaxed);
                crate::klog!("[sched] cpu{} idle task {}", cpu, id);
            }
            None => crate::klog!("[sched] WARNING: idle spawn failed for cpu{}", cpu),
        }
    }
    SCHED_STARTED.store(true, Ordering::SeqCst);
    crate::klog!(
        "[sched] scheduler ready: nice-weighted vruntime + FIFO/RR, quantum {} ticks, {} CPU(s)",
        QUANTUM_TICKS,
        cpu_count()
    );
}

/// Spawn a kernel thread. Returns its task id, or None if the table is
/// full / stack allocation failed. Safe to call from task context.
pub fn spawn(name: &'static str, entry: fn(u64), arg: u64) -> Option<usize> {
    spawn_inner(name, entry, arg, None, -1, false)
}

/// Free every frame a user address space owns.
fn free_user_frames(frames: &[u64]) {
    for f in frames {
        if *f != 0 {
            frame_ref_dec(*f);
        }
    }
}

/// `user` carries the address space for a ring-3 task; on failure its
/// frames are freed here, so the caller never has to clean up.
fn spawn_inner(
    name: &'static str,
    entry: fn(u64),
    arg: u64,
    mut user: Option<UserSpace>,
    pinned_cpu: i32,
    is_idle: bool,
) -> Option<usize> {
    reap_finished();
    // Scheduling attributes are inherited from the creator
    // (fork/clone semantics; kernel spawns inherit the shell's
    // defaults). Idle tasks are pinned separately and ignore
    // vruntime, but keep the fields for ps.
    let (inh_nice, inh_policy, inh_rt, inh_affinity, inh_vruntime) =
        current_task_field(|t| (t.nice, t.policy, t.rt_prio, t.affinity, t.vruntime))
            .unwrap_or((0, SCHED_OTHER, 0, u64::MAX, 0));
    // vruntime is inherited too (fork semantics): starting a
    // child at the global floor would let it starve a parent
    // whose vruntime advanced while it ran alone, and would
    // give forked children a fairness advantage over everyone
    // else. The floor only bounds it from below.
    let inh_vruntime = inh_vruntime.max(MIN_VRUNTIME.load(Ordering::Relaxed));
    let stack_phys = match alloc_frames(TASK_STACK_FRAMES) {
        Some(b) => b,
        None => {
            if let Some(u) = user.take() {
                free_user_frames(&u.frames);
            }
            return None;
        }
    };
    // Kernel stacks live in the direct map (high VA); the frames
    // are freed by converting back in reap_finished.
    let stack_base = phys_to_virt(stack_phys);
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
        *frame.add(28) = 0x002; // rflags: IF=0 (trampoline sti's), reserved bit 1
        *frame.add(29) = muse_task_trampoline as *const () as usize as u64;
        // Stack canary at the very bottom, checked on reap/ps.
        *(stack_base as *mut u64) = STACK_MAGIC;
    }
    let flags = SCHED_LOCK.lock();
    let mut slot = None;
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        for i in 1..MAX_TASKS {
            let free = match &tasks[i] {
                None => true,
                // A zombie (Finished, parent not yet waited) keeps
                // its slot so the exit code survives until waitpid.
                Some(t) => {
                    t.state == TaskState::Finished
                        && t.stack_base == 0
                        && (t.parent == 0 || t.waited)
                }
            };
            if free {
                // Build (or share) the process. A thread spawn
                // shares the caller's ProcShared and inherits its
                // tgid; a fresh process's leader is this task, so
                // its tgid is the slot id being allocated.
                let (cr3, proc, tgid, parent, uentry, ursp, fork_regs, fs_base, linux_abi, clear_tid, task_sigmask) =
                    match user.take() {
                        Some(mut u) => {
                            let (proc, tgid, parent) = match &u.shared {
                                Some(shared) => {
                                    // Count the thread only once its
                                    // slot is allocated (here), so a
                                    // failed spawn needs no rollback.
                                    let tgid = shared.with(|d| {
                                        d.live_threads += 1;
                                        d.tgid
                                    });
                                    (Some(shared.clone()), tgid, 0)
                                }
                                None => {
                                    let proc = ProcShared::new(ProcData {
                                        tgid: i,
                                        cr3: u.cr3,
                                        frames: core::mem::take(&mut u.frames),
                                        brk_base: u.brk_base,
                                        brk_cur: u.brk_cur,
                                        brk_max: u.brk_max,
                                        mmap_next: u.mmap_next,
                                        fds: match &u.fds {
                                            Some(f) => f.clone(),
                                            None if u.cr3 != 0 => stdio_fds(),
                                            None => empty_fds(),
                                        },
                                        cwd: core::mem::take(&mut u.cwd),
                                        linux_abi: u.linux_abi,
                                        parent: u.parent,
                                        live_threads: 1,
                                        group: GroupState::Running,
                                        exec_owner: 0,
                                        vmas: core::mem::take(&mut u.vmas),
                                        pgid: if u.pgid != 0 { u.pgid } else { i },
                                        sid: if u.sid != 0 { u.sid } else { i },
                                        ctty: u.ctty,
                                        sig_actions: u.sig_actions,
                                        sig_pending: 0,
                                        sig_senders: alloc::vec![0; 64].into_boxed_slice(),
                                        sig_codes: alloc::vec![0; 64].into_boxed_slice(),
                                        stopped: false,
                                        term_signal: 0,
                                        alarm_deadline: 0,
                                        alarm_interval: 0,
                                    });
                                    (Some(proc), i, u.parent)
                                }
                            };
                            let cr3 = proc
                                .as_ref()
                                .map(|p| p.with(|d| d.cr3))
                                .unwrap_or(u.cr3);
                            // clone settid: publish the tid into the
                            // shared address space before the task
                            // can run (still under SCHED_LOCK).
                            if u.settid_ptr != 0 {
                                write_u32_user_cr3(cr3, u.settid_ptr, i as u32);
                            }
                            (
                                cr3,
                                proc,
                                tgid,
                                parent,
                                u.entry,
                                u.rsp,
                                u.fork_regs,
                                u.fs_base,
                                u.linux_abi,
                                u.clear_tid,
                                u.sigmask,
                            )
                        }
                        None => (0, None, i, 0, 0, 0, None, 0, false, 0, 0),
                    };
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
                    kstack_top: stack_top,
                    cr3,
                    proc,
                    tgid,
                    clear_tid,
                    sigmask: task_sigmask,
                    futex_woken: false,
                    kill_pending: false,
                    exit_deferred: false,
                    entry: uentry,
                    user_rsp: ursp,
                    exit_code: 0,
                    ring3: cr3 != 0,
                    parent,
                    waited: false,
                    fork_regs,
                    fs_base,
                    linux_abi,
                    nice: inh_nice,
                    policy: inh_policy,
                    rt_prio: inh_rt,
                    vruntime: inh_vruntime,
                    affinity: inh_affinity,
                    sig_pending: 0,
                    sig_sender: 0,
                    sig_code: 0,
                    robust_list: 0,
                    stopped: false,
                    term_signal: 0,
                    stop_report: 0,
                    cont_report: false,
                    altstack_sp: 0,
                    sig_suspend_saved: None,
                    altstack_size: 0,
                    cpu: -1,
                    pinned_cpu,
                    is_idle,
                });
                slot = Some(i);
                break;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    match slot {
        Some(id) => {
            crate::klog!("[sched] spawned task {} ({}) stack {:#x}", id, name, stack_base);
            if !is_idle {
                kick_idle_cpus();
            }
            Some(id)
        }
        None => {
            let _ = free_frames_at(stack_phys, TASK_STACK_FRAMES);
            if let Some(u) = user.take() {
                free_user_frames(&u.frames);
            }
            None
        }
    }
}

/// Pick the next Ready task for `cpu` by priority: highest
/// SCHED_FIFO/RR rt_prio first, else smallest SCHED_OTHER
/// vruntime; ties break round-robin after `cur` so equal tasks
/// rotate. Affinity masks and idle pinning are honoured; this
/// CPU's idle task is chosen only when nothing else is ready.
/// Caller holds SCHED_LOCK.
fn pick_next(cur: usize, cpu: usize) -> Option<usize> {
    let tasks = unsafe { &*ptr::addr_of!(TASKS) };
    let mut idle = None;
    // (is_rt, rt_prio, vruntime, round-robin distance, id)
    let mut best: Option<(bool, u8, u64, usize, usize)> = None;
    for step in 1..=MAX_TASKS {
        let i = (cur + step) % MAX_TASKS;
        if let Some(t) = &tasks[i] {
            if t.state != TaskState::Ready || t.stopped {
                continue;
            }
            if t.pinned_cpu >= 0 && t.pinned_cpu as usize != cpu {
                continue;
            }
            if t.is_idle {
                idle = Some(i);
                continue;
            }
            if cpu < 64 && t.affinity & (1u64 << cpu) == 0 {
                continue;
            }
            let cand = (t.policy != SCHED_OTHER, t.rt_prio, t.vruntime, step, i);
            let better = match best {
                None => true,
                Some(b) => {
                    if cand.0 != b.0 {
                        cand.0 // RT outranks OTHER
                    } else if cand.0 {
                        cand.1 > b.1 // higher rt_prio; tie keeps earlier step
                    } else {
                        cand.2 < b.2 // smaller vruntime; tie keeps earlier step
                    }
                }
            };
            if better {
                best = Some(cand);
            }
        }
    }
    best.map(|b| b.4).or(idle)
}

/// Finalise the task this CPU switched away from (see the switch
/// protocol in the scheduler header). Runs on the incoming task
/// with IF=0, before it enables interrupts or returns to user mode.
/// Also the place where a Finished task's fds are closed if the
/// exit path did not already (kernel threads have none; user tasks
/// close theirs in user_task_terminate so peers see EOF promptly).
fn finalize_prev() {
    let cpu = cpu_id();
    let pc = percpu(cpu);
    let prev = unsafe { *pc.prev_task.get() };
    if prev == usize::MAX {
        return;
    }
    unsafe {
        *pc.prev_task.get() = usize::MAX;
    }
    let mut state = TaskState::from_u8(unsafe { *pc.prev_state.get() });
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[prev] {
            // Only finalise if it is still marked Running on this
            // CPU (it must be: nothing else may pick it meanwhile).
            if t.state == TaskState::Running {
                // A futex wakeup that landed while the waiter was
                // still switching away must not be lost: the task
                // goes back to Ready instead of Sleeping.
                if state == TaskState::Sleeping && t.futex_woken {
                    state = TaskState::Ready;
                    wake_clamp(t);
                }
                // A stop signal landed while switching away:
                // park instead of becoming runnable (0.20.0).
                if t.stopped
                    && matches!(state, TaskState::Ready | TaskState::Sleeping)
                {
                    state = TaskState::Stopped;
                }
                t.state = state;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    if state == TaskState::Ready {
        // Work just became runnable; an idle CPU may take it now
        // instead of at its next tick. (No-op on single CPU.)
        kick_idle_cpus();
    }
}

/// Core switch: move this CPU from its current task to the next
/// Ready one, finalising the current task into `next_state`.
/// Caller must have interrupts disabled; returns (in the resumed
/// task) with interrupts still disabled. If nobody else is ready
/// the current task simply keeps running (its state is untouched),
/// which callers that asked to sleep/exit must tolerate: sleepers
/// re-check the clock, and exit always has an idle task to go to.
fn schedule_to(next_state: TaskState) {
    if !SCHED_STARTED.load(Ordering::Relaxed) {
        return;
    }
    let cpu = cpu_id();
    let pc = percpu(cpu);
    let cur = pc.current.load(Ordering::Relaxed);
    let flags = SCHED_LOCK.lock();
    charge_current(cpu, cur);
    let next = match pick_next(cur, cpu) {
        Some(n) if n != cur => n,
        _ => {
            SCHED_LOCK.unlock(flags);
            return;
        }
    };
    let (new_rsp, next_kstack, next_cr3, next_fs) = unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        match &mut tasks[next] {
            Some(t) => {
                t.state = TaskState::Running;
                t.cpu = cpu as i32;
                t.switches += 1;
                (t.rsp, t.kstack_top, t.cr3, t.fs_base)
            }
            None => {
                SCHED_LOCK.unlock(flags);
                return;
            }
        }
    };
    // Record the outgoing task for finalisation by the incoming
    // one. It stays Running (unpickable) until then.
    unsafe {
        *pc.prev_task.get() = cur;
        *pc.prev_state.get() = next_state.to_u8();
        *pc.quantum_left.get() = QUANTUM_TICKS;
    }
    pc.current.store(next, Ordering::Relaxed);
    pc.switches.fetch_add(1, Ordering::Relaxed);
    TOTAL_SWITCHES.fetch_add(1, Ordering::Relaxed);
    let old_rsp_ptr = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            Some(t) => &mut t.rsp as *mut u64,
            None => {
                SCHED_LOCK.unlock(flags);
                return;
            }
        }
    };
    SCHED_LOCK.unlock(flags);
    // Per-CPU machine state for the incoming task, still IF=0:
    // TLS base, TSS.RSP0 + syscall stack slot, address space.
    wrmsr(0xC000_0100, next_fs); // IA32_FS_BASE
    set_tss_rsp0(cpu, next_kstack);
    unsafe {
        *pc.syscall_kstack.get() = next_kstack;
    }
    let want_cr3 = if next_cr3 != 0 { next_cr3 } else { kernel_cr3() };
    if want_cr3 != 0 {
        let cur_cr3: u64;
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cur_cr3, options(nomem, nostack));
            if cur_cr3 != want_cr3 {
                core::arch::asm!("mov cr3, {}", in(reg) want_cr3, options(nostack));
            }
        }
    }
    unsafe {
        muse_context_switch(old_rsp_ptr, new_rsp);
    }
    // Resumed here when this task is scheduled again (possibly on
    // a different CPU). Finalise whoever that CPU switched away
    // from; nothing cached above may be used.
    finalize_prev();
}

/// Voluntary/quantum switch: current task stays runnable.
fn schedule_locked() {
    schedule_to(TaskState::Ready);
}

/// Voluntarily give up the CPU.
pub fn yield_now() {
    cli();
    schedule_locked();
    sti();
}

/// Sleep for at least `n` timer ticks (10 ms each). If no other
/// task is ready the sleep degrades to a yield and the caller
/// re-checks (all sleep users loop on a deadline or condition).
pub fn sleep_ticks(n: u64) {
    if n == 0 {
        yield_now();
        return;
    }
    let deadline = ticks() + n;
    cli();
    let cur = current_task_id();
    {
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                t.wake_tick = deadline;
            }
        }
        SCHED_LOCK.unlock(flags);
    }
    schedule_to(TaskState::Sleeping);
    // Normally we slept until the BSP woke us at/after the
    // deadline. If schedule_to could not switch (nobody else
    // ready), wait out the remainder with hlt so sleep_ms keeps
    // its meaning instead of returning early.
    while ticks() < deadline {
        sti();
        hlt();
        cli();
    }
    sti();
    // Job control: freeze here while stopped (0.20.0); blocking
    // poll loops all funnel through sleep_ms, so a stopped
    // process stops mid-syscall and resumes after SIGCONT.
    sig_park_if_stopped();
    // exit_group checkpoint: blocking poll loops (pipe/socket/
    // waitpid/nanosleep) all funnel through here, so a thread
    // blocked in one dies within a tick of a group exit instead
    // of sleeping through it. No-op for kernel tasks.
    group_exit_checkpoint();
}

pub fn sleep_ms(ms: u64) {
    sleep_ticks((ms + 9) / 10);
}

/// Kill a task. Kernel demo tasks (Ready/Sleeping) are marked
/// Finished directly. A ring-3 task is killed as a whole process:
/// group-exit is flagged and every thread terminates at its next
/// checkpoint (timer tick from ring 3, syscall entry, futex/sleep
/// wakeup), so no thread is ever yanked out from under a kernel
/// lock. Shell and idle tasks cannot be killed.
pub fn kill(id: usize) -> bool {
    if id == 0 || id >= MAX_TASKS {
        return false;
    }
    let flags = SCHED_LOCK.lock();
    let mut name = None;
    let mut proc = None;
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[id] {
            if t.is_idle || t.state == TaskState::Finished {
                // not killable
            } else if t.proc.is_some() {
                proc = t.proc.clone();
                name = Some(t.name);
                // Wake sleepers so they hit the checkpoint now.
                let now = ticks();
                for o in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
                    if o.tgid == t.tgid && o.state == TaskState::Sleeping {
                        o.wake_tick = now;
                    }
                }
            } else if t.state == TaskState::Ready || t.state == TaskState::Sleeping {
                t.state = TaskState::Finished;
                t.exit_code = -9; // killed
                name = Some(t.name);
            } else if t.state == TaskState::Running {
                // Kernel task running on another CPU: flag it;
                // its next timer tick terminates it there.
                t.kill_pending = true;
                t.exit_code = -9;
                name = Some(t.name);
                kick_cpu(t.cpu.max(0) as usize);
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    match (name, proc) {
        (Some(n), Some(p)) => {
            p.with(|d| {
                if d.group == GroupState::Running {
                    d.group = GroupState::Exiting(-9);
                }
            });
            futex_wake_all(p.with(|d| d.tgid));
            kick_idle_cpus();
            crate::klog!("[sched] kill: process of task {} ({}) flagged group-exit", id, n);
            true
        }
        (Some(n), None) => {
            crate::klog!("[sched] killed task {} ({})", id, n);
            reap_finished();
            true
        }
        _ => false,
    }
}

/// Free stacks/address spaces of finished tasks. A Finished task
/// is by construction not running on any CPU (finalisation happens
/// after the switch away), so freeing here cannot pull a stack out
/// from under a core. The slot stays visible in `ps` until reused.
/// A process's frames are freed only once its last thread has
/// terminated (live_threads == 0); whichever finished thread is
/// reaped first after that takes them, the rest see an empty list.
pub fn reap_finished() {
    let flags = SCHED_LOCK.lock();
    // (kernel stack base, owned user frames)
    let mut to_free: alloc::vec::Vec<(u64, alloc::vec::Vec<u64>)> =
        alloc::vec::Vec::new();
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        for i in 0..MAX_TASKS {
            if let Some(t) = &mut tasks[i] {
                if t.state != TaskState::Finished {
                    continue;
                }
                // Frames are collectable only when no thread of
                // the process can still touch the address space.
                let frames = match &t.proc {
                    Some(p) => p.with(|d| {
                        if d.live_threads == 0 {
                            // Backstop fd close (normally done by
                            // the last thread at exit). Lock order
                            // SCHED -> PROC -> PIPE.
                            release_fds(&mut d.fds);
                            core::mem::take(&mut d.frames)
                        } else {
                            alloc::vec::Vec::new()
                        }
                    }),
                    None => alloc::vec::Vec::new(),
                };
                if t.stack_base != 0 || !frames.is_empty() {
                    if t.stack_base != 0 {
                        let canary_ok =
                            *(t.stack_base as *const u64) == STACK_MAGIC;
                        if !canary_ok {
                            crate::klog!(
                                "[sched] WARNING: task {} ({}) stack canary smashed",
                                i, t.name
                            );
                        }
                    }
                    to_free.push((t.stack_base, frames));
                    t.stack_base = 0;
                    t.rsp = 0;
                    t.cr3 = 0;
                }
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    for (base, frames) in to_free.iter() {
        if *base != 0 {
            // stack_base is a direct-map VA; frames free by phys.
            let _ = free_frames_at(virt_to_phys(*base), TASK_STACK_FRAMES);
        }
        for f in frames.iter() {
            if *f != 0 {
                frame_ref_dec(*f);
            }
        }
    }
}

pub fn current_task_id() -> usize {
    percpu(cpu_id()).current.load(Ordering::Relaxed)
}

/// Read a field of the current task under SCHED_LOCK.
fn current_task_field<T>(f: impl FnOnce(&Task) -> T) -> Option<T> {
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    let out = unsafe {
        match &(*ptr::addr_of!(TASKS))[cur] {
            Some(t) => Some(f(t)),
            None => None,
        }
    };
    SCHED_LOCK.unlock(flags);
    out
}

/// Kernel stack top of a task (0 if the slot is empty).
fn task_kstack_top(id: usize) -> u64 {
    let flags = SCHED_LOCK.lock();
    let top = task_kstack_top_locked(id);
    SCHED_LOCK.unlock(flags);
    top
}

/// Caller holds SCHED_LOCK.
fn task_kstack_top_locked(id: usize) -> u64 {
    unsafe {
        match &(*ptr::addr_of!(TASKS))[id] {
            Some(t) => t.kstack_top,
            None => 0,
        }
    }
}

/// Bump the running task's progress counter (demo tasks).
pub fn task_progress_inc() -> u64 {
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    let out = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            Some(t) => {
                t.progress = t.progress.wrapping_add(1);
                t.progress
            }
            None => 0,
        }
    };
    SCHED_LOCK.unlock(flags);
    out
}

/// Copy the task table out for `ps`.
pub fn task_snapshot(out: &mut [Option<TaskInfo>; MAX_TASKS]) -> usize {
    reap_finished();
    let flags = SCHED_LOCK.lock();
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
                user: t.is_user(),
                exit_code: t.exit_code,
                parent: t.parent,
                cpu: t.cpu,
                tgid: t.tgid,
                nice: t.nice,
                policy: t.policy,
                rt_prio: t.rt_prio,
                affinity: t.affinity,
                pgid: t
                    .proc
                    .as_ref()
                    .map(|p| p.with(|d| d.pgid))
                    .unwrap_or(0),
            });
            if out[i].is_some() {
                count += 1;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    count
}

/// Exit code of a finished task, or None while it still runs.
/// The kernel shell uses this to run the user shell in the
/// foreground (so only one shell reads the keyboard at a time).
pub fn task_exit_code(id: usize) -> Option<i64> {
    if id >= MAX_TASKS {
        return Some(0);
    }
    let flags = SCHED_LOCK.lock();
    let out = unsafe {
        match &(*ptr::addr_of!(TASKS))[id] {
            Some(t) if t.state == TaskState::Finished => Some(t.exit_code),
            Some(_) => None,
            None => Some(0),
        }
    };
    SCHED_LOCK.unlock(flags);
    out
}

/// Snapshot row for the `cpu` command.
#[derive(Clone, Copy)]
pub struct CpuInfo {
    pub cpu: usize,
    pub apic_id: u32,
    pub online: bool,
    pub current: usize,
    pub current_name: &'static str,
    pub ticks: u64,
    pub switches: u64,
    pub resched_ipis: u64,
    pub tlb_ipis: u64,
}

pub fn cpu_snapshot(out: &mut [Option<CpuInfo>; MAX_CPUS]) -> usize {
    let flags = SCHED_LOCK.lock();
    let n = cpu_count();
    for cpu in 0..MAX_CPUS {
        if cpu >= n {
            out[cpu] = None;
            continue;
        }
        let pc = percpu(cpu);
        let cur = pc.current.load(Ordering::Relaxed);
        let name = unsafe {
            match &(*ptr::addr_of!(TASKS))[cur.min(MAX_TASKS - 1)] {
                Some(t) => t.name,
                None => "?",
            }
        };
        out[cpu] = Some(CpuInfo {
            cpu,
            apic_id: pc.apic_id.load(Ordering::Relaxed),
            online: pc.online.load(Ordering::Relaxed),
            current: cur,
            current_name: name,
            ticks: pc.ticks.load(Ordering::Relaxed),
            switches: pc.switches.load(Ordering::Relaxed),
            resched_ipis: pc.resched_ipis.load(Ordering::Relaxed),
            tlb_ipis: pc.tlb_ipis.load(Ordering::Relaxed),
        });
    }
    SCHED_LOCK.unlock(flags);
    n
}

/// Timer IRQ hook for this CPU. Called from the IRQ dispatcher
/// with IF=0, after EOI. `advance_global` is true only on the BSP:
/// it advances the global tick, wakes sleepers and kicks idle CPUs
/// when work appeared. Every CPU accounts its current task and
/// preempts on quantum expiry. `from_user` (interrupted ring 3)
/// is the group-exit checkpoint for busy-looping threads: the
/// task holds no kernel locks in ring 3, so terminating it from
/// here (switching away from the IRQ frame, never returning) is
/// safe.
fn sched_tick(advance_global: bool, from_user: bool) {
    if !SCHED_STARTED.load(Ordering::Relaxed) {
        return;
    }
    if from_user {
        group_exit_checkpoint();
    }
    let cpu = cpu_id();
    let pc = percpu(cpu);
    let cur = pc.current.load(Ordering::Relaxed);
    let mut woke = false;
    let mut preempt = false;
    let kill_cur;
    let stop_cur;
    {
        let flags = SCHED_LOCK.lock();
        let now = ticks();
        // (policy, rt_prio, vruntime, nice, is_idle, affinity_ok, kill_pending, stopped)
        let mut cur_info = (SCHED_OTHER, 0u8, 0u64, 0i32, true, true, false, false);
        unsafe {
            let tasks = &mut *ptr::addr_of_mut!(TASKS);
            charge_current(cpu, cur);
            if let Some(t) = &mut tasks[cur] {
                t.ticks_run += 1;
                cur_info = (
                    t.policy,
                    t.rt_prio,
                    t.vruntime,
                    t.nice,
                    t.is_idle,
                    cpu >= 64 || t.affinity & (1u64 << cpu) != 0,
                    t.kill_pending && t.proc.is_none(),
                    t.stopped && t.proc.is_some(),
                );
            }
            if advance_global {
                for t in tasks.iter_mut().flatten() {
                    if t.state == TaskState::Sleeping && now >= t.wake_tick {
                        if t.stopped {
                            // Deadline passed while stopped: park
                            // until SIGCONT (0.20.0).
                            t.state = TaskState::Stopped;
                        } else {
                            t.state = TaskState::Ready;
                            wake_clamp(t);
                            woke = true;
                        }
                    }
                }
            }
            // Advance the vruntime floor (monotonic): the
            // smallest vruntime among runnable OTHER tasks.
            let mut min_v = u64::MAX;
            for t in tasks.iter().flatten() {
                if t.policy == SCHED_OTHER
                    && !t.is_idle
                    && matches!(t.state, TaskState::Ready | TaskState::Running)
                {
                    min_v = min_v.min(t.vruntime);
                }
            }
            if min_v != u64::MAX {
                let old = MIN_VRUNTIME.load(Ordering::Relaxed);
                if min_v > old {
                    MIN_VRUNTIME.store(min_v, Ordering::Relaxed);
                }
            }
        }
        let q = unsafe { &mut *pc.quantum_left.get() };
        *q = q.saturating_sub(1);
        let quantum_expired = *q == 0;
        if quantum_expired {
            *q = QUANTUM_TICKS;
        }
        // Preemption decision (see the priority header): RT
        // strictly by rt_prio (RR rotates on quantum), OTHER by
        // vruntime lag, affinity mismatch always migrates.
        if !cur_info.5 {
            preempt = true; // affinity excludes this CPU
        } else if let Some(next) = pick_next(cur, cpu) {
            if next != cur {
                let next_info = unsafe {
                    match &(*ptr::addr_of!(TASKS))[next] {
                        Some(t) => (t.policy, t.rt_prio, t.vruntime, t.is_idle),
                        None => (SCHED_OTHER, 0, 0, true),
                    }
                };
                preempt = if next_info.3 {
                    false // never preempt for idle
                } else if cur_info.4 {
                    true // idle yields to real work immediately
                } else if next_info.0 != SCHED_OTHER && cur_info.0 == SCHED_OTHER {
                    true // RT became ready
                } else if next_info.0 != SCHED_OTHER && cur_info.0 != SCHED_OTHER {
                    next_info.1 > cur_info.1
                        || (cur_info.0 == SCHED_RR
                            && quantum_expired
                            && next_info.1 == cur_info.1)
                } else if cur_info.0 != SCHED_OTHER {
                    false // RT keeps the CPU over OTHER
                } else {
                    // OTHER vs OTHER: preempt when the best
                    // Ready task lags the running one by more
                    // than half a tick of its charge, or the
                    // quantum expired and it is not ahead.
                    let lag = vruntime_delta(cur_info.3) / 2;
                    next_info.2 + lag < cur_info.2
                        || (quantum_expired && next_info.2 <= cur_info.2)
                };
            }
        }
        kill_cur = cur_info.6;
        stop_cur = cur_info.7;
        SCHED_LOCK.unlock(flags);
    }
    if woke {
        kick_idle_cpus();
    }
    if advance_global {
        sig_alarm_scan();
        tty_hangup_sweep();
    }
    if kill_cur {
        // kill() flagged this kernel task while it was running
        // here; terminate from the tick (never returns to it).
        crate::klog!("[sched] killed running task {} (tick)", cur);
        schedule_to(TaskState::Finished);
    } else if from_user && stop_cur {
        // Stop signal for the busy ring-3 task on this CPU:
        // park it from the tick (IRQ frame stays on its kernel
        // stack; SIGCONT resumes it into the checkpoint).
        schedule_to(TaskState::Stopped);
    } else if preempt {
        schedule_locked();
    }
}

// ---------------------------------------------------------------------------
// User mode (ring 3) + system calls.
//
// Address space: each user process gets its own PML4. The kernel half
// (PML4[256..512]: direct map + image alias) is shared
// supervisor-only, so kernel memory, the framebuffer and MMIO are
// mapped but ring 3 cannot touch them (U/S=0 at every leaf), and
// no identity mappings exist for ring 3 to guess at. User pages
// live in a separate PML4 slot:
//
//   0x0000_0080_0000_0000  ELF segments / embedded blob code (W^X per segment)
//   ...                    brk heap right after the image (RW, NX, grows up)
//   0x0000_0080_0080_0000  PT_INTERP interpreter image (ld-musl, dynamic
//                          programs only; brk is capped below it)
//   0x0000_0080_0100_0000  mmap region (bump, up to stack guard; anonymous
//                          and file-backed MAP_PRIVATE mappings)
//   0x0000_0080_01FF_7000  guard page (not mapped)
//   0x0000_0080_01FF_8000  stack, 8 pages (RW, NX, user)
//   0x0000_0080_0200_0000  stack top / user window limit (32 MiB window)
//
// CR3 is switched in schedule_locked(); TSS.RSP0 and the syscall stack
// slot follow the current task, so interrupts and syscalls from ring 3
// land on that task's kernel stack.
//
// Syscall ABI (syscall/sysret, STAR/LSTAR/SFMASK):
//   rax = number, rdi/rsi/rdx = args, rax = return (negative = -errno)
//   all other registers preserved (rcx/r11 are saved/restored by the
//   entry stub even though the syscall instruction clobbers them)
//   0 write(fd, buf, len)   fd 1/2 -> console; user buf validated
//   1 getpid()              -> task id
//   2 yield()               -> 0
//   3 sleep_ms(ms)          -> 0
//   4 exit(code)            -> never returns
//   5 uptime_ticks()        -> PIT ticks since boot
//   6 progress()            -> bump ps PROGRESS counter, returns it
//   7 brk(addr)             -> new break (0 = query; failure = old break)
//   8 mmap(len, prot)       -> addr / -errno (prot 1=R 2=W 4=X, no W+X)
//   9 munmap(addr, len)     -> 0 / -errno (mmap region only)
//  10 open(path, flags)     -> fd / -errno (flags: acc 0/1/2 = R/W/RW,
//                              O_CREAT 64, O_EXCL 128, O_TRUNC 512,
//                              O_APPEND 1024; created names must be 8.3)
//  11 read(fd, buf, len)    -> bytes / -errno (fd 0 = keyboard, blocking)
//  12 close(fd)             -> 0 / -errno
//  13 lseek(fd, off, whence)-> new offset / -errno (whence 0/1/2)
//  14 unlink(path)          -> 0 / -errno
//  15 mkdir(path)           -> 0 / -errno (8.3 name)
//  16 stat(path, buf)       -> 0 / -errno; buf = {u64 size, u64 is_dir}
//  17 fstat(fd, buf)        -> same struct for an open fd
//  18 getdents(fd, buf, len)-> bytes of 64-byte records
//                              {char name[48], u64 size, u64 is_dir},
//                              fd offset = entry index
//  write(fd,...) is generalised: fd 1/2 console, file fds write to
//  the FAT disk (write-through, flushed before returning).
//  19 fork()                -> child pid in parent, 0 in child
//                              (COW address-space share, fds cloned)
//  20 execve(path, argv)    -> never returns on success; argv is a
//                              NULL-terminated char* array (or 0).
//                              ELF from FAT disk (embedded sh/hello
//                              fallback); fds survive; failure keeps
//                              the old image and returns -errno
//  21 waitpid(pid, status*) -> reaped child pid / -ECHILD; pid -1 =
//                              any child; *status = raw exit code
//                              (fault-killed children: 128+vector)
//  22 pipe(fds[2])          -> 0 / -errno; 4 KiB ring, blocking
//                              read/write, EOF on last writer close,
//                              -EPIPE on write with no readers
//  23 dup(old)              -> lowest free fd / -errno
//  24 dup2(old, new)        -> new / -errno (new closed first)
//  25 getppid()             -> parent task id (0 = kernel-spawned)
//  read/write are generalised to pipe fds too. Children whose
//  parent exits are reparented to the kernel (parent 0) and their
//  slots become reusable without a wait.
// ---------------------------------------------------------------------------

pub const USER_BASE: u64 = 0x0000_0080_0000_0000;
const USER_CODE_VA: u64 = USER_BASE;
/// End of the user window (exclusive). Everything user-accessible
/// lives in [USER_BASE, USER_LIMIT); the stack top is the limit.
const USER_LIMIT: u64 = USER_BASE + 0x200_0000; // 32 MiB window
const USER_STACK_TOP: u64 = USER_LIMIT;
// Stack reservation (0.19.0): 64 pages (256 KiB) of VMA, demand
// paged with a growth check against rsp; only the top
// USER_STACK_EAGER pages are mapped at exec (argv/env/auxv).
const USER_STACK_PAGES: u64 = 64;
const USER_STACK_EAGER: u64 = 4;
const USER_STACK_BASE: u64 = USER_STACK_TOP - USER_STACK_PAGES * FRAME_SIZE;
const USER_STACK_GUARD: u64 = USER_STACK_BASE - FRAME_SIZE;
/// ELF image footprint cap (segments only) and brk heap cap.
const ELF_MAX_SPAN: u64 = 0x80_0000; // 8 MiB
const BRK_MAX_SIZE: u64 = 0x40_0000; // 4 MiB of heap pages
/// PT_INTERP interpreter (ld-musl) load base: the second 8 MiB of
/// the window. The main image span cap keeps it below this, and
/// brk growth is capped here for dynamic programs.
const INTERP_BASE: u64 = USER_BASE + 0x80_0000; // +8 MiB
/// mmap bump region: [USER_MMAP_BASE, USER_STACK_GUARD).
const USER_MMAP_BASE: u64 = USER_BASE + 0x100_0000; // +16 MiB
const MMAP_MAX_LEN: u64 = 0x40_0000; // 4 MiB per mapping

const SYS_WRITE: u64 = 0;
const SYS_GETPID: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_SLEEP_MS: u64 = 3;
const SYS_EXIT: u64 = 4;
const SYS_UPTIME: u64 = 5;
const SYS_PROGRESS: u64 = 6;
const SYS_BRK: u64 = 7;
const SYS_MMAP: u64 = 8;
const SYS_MUNMAP: u64 = 9;
const SYS_OPEN: u64 = 10;
const SYS_READ: u64 = 11;
const SYS_CLOSE: u64 = 12;
const SYS_LSEEK: u64 = 13;
const SYS_UNLINK: u64 = 14;
const SYS_MKDIR: u64 = 15;
const SYS_STAT: u64 = 16;
const SYS_FSTAT: u64 = 17;
const SYS_GETDENTS: u64 = 18;
const SYS_FORK: u64 = 19;
const SYS_EXECVE: u64 = 20;
const SYS_WAITPID: u64 = 21;
const SYS_PIPE: u64 = 22;
const SYS_DUP: u64 = 23;
const SYS_DUP2: u64 = 24;
const SYS_GETPPID: u64 = 25;
const SYS_SOCKET: u64 = 26;
const SYS_CONNECT: u64 = 27;
const SYS_BIND: u64 = 28;
const SYS_LISTEN: u64 = 29;
const SYS_ACCEPT: u64 = 30;
const SYS_SEND: u64 = 31;
const SYS_RECV: u64 = 32;
const SYS_SENDTO: u64 = 33;
const SYS_RECVFROM: u64 = 34;
const SYS_SHUTDOWN: u64 = 35;
const SYS_GETSOCKNAME: u64 = 36;
const SYS_CHDIR: u64 = 37;
const SYS_GETCWD: u64 = 38;
const SYS_FCHDIR: u64 = 39;
const SYS_RENAME: u64 = 40;
const SYS_SYMLINK: u64 = 41;
const SYS_READLINK: u64 = 42;
const SYS_SETPRIORITY: u64 = 43; // setpriority(nice) for self, clamped
const SYS_GETPRIORITY: u64 = 44; // getpriority() -> own nice
const SYS_KILL: u64 = 45; // kill(pid, sig) — pid forms like Linux
const SYS_SIGACTION: u64 = 46; // sigaction(sig, handler 0=DFL 1=IGN)
const SYS_SETPGID: u64 = 47; // setpgid(pid, pgid)
const SYS_GETPGID: u64 = 48; // getpgid(pid) (0 = self)
const SYS_TCGETPGRP: u64 = 49; // console foreground pgid
const SYS_TCSETPGRP: u64 = 50; // set console foreground pgid

const ERR_EBADF: i64 = -9;
const ERR_ECHILD: i64 = -10;
const ERR_ENOENT: i64 = -2;
const ERR_ENOEXEC: i64 = -8;
const ERR_EPIPE: i64 = -32;
const ERR_ENFILE: i64 = -23;
const ERR_EFAULT: i64 = -14;
const ERR_EINVAL: i64 = -22;
const ERR_ENOSYS: i64 = -38;
const ERR_ENOMEM: i64 = -12;
const ERR_EMFILE: i64 = -24;
const ERR_ESPIPE: i64 = -29;
const ERR_ENAMETOOLONG: i64 = -36;

static SYSCALL_READY: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn muse_syscall_entry_0();
    fn muse_syscall_entry_1();
    fn muse_syscall_entry_2();
    fn muse_syscall_entry_3();
    fn muse_syscall_entry_4();
    fn muse_syscall_entry_5();
    fn muse_syscall_entry_6();
    fn muse_syscall_entry_7();
    fn muse_syscall_entry_8();
    fn muse_syscall_entry_9();
    fn muse_syscall_entry_10();
    fn muse_syscall_entry_11();
    fn muse_syscall_entry_12();
    fn muse_syscall_entry_13();
    fn muse_syscall_entry_14();
    fn muse_syscall_entry_15();
    fn muse_enter_user(rip: u64, rsp: u64);
    fn muse_enter_user_regs(regs: *const UserRegs);
    static muse_user_hello_start: u8;
    static muse_user_hello_end: u8;
    static muse_user_bad_start: u8;
    static muse_user_bad_end: u8;
    static muse_user_busy_start: u8;
    static muse_user_busy_end: u8;
}

// Syscall entry stubs. On entry CPL=0 but RSP is still the *user*
// stack and IF is clear (SFMASK). We must not push anything until
// RSP points at the current task's kernel stack. Each CPU's LSTAR
// points at its own clone, which addresses that CPU's PerCpu slot
// (MUSE_PERCPU + cpu*256: +0 syscall_kstack, +8 user_rsp scratch,
// maintained by the scheduler) RIP-relative — no GS/swapgs needed
// and migration cannot confuse it, because LSTAR is per-CPU.
global_asm!(
    r#"
    .macro SYSCALL_ENTRY cpu
    .global muse_syscall_entry_\cpu
    muse_syscall_entry_\cpu:
        mov [rip + MUSE_PERCPU + \cpu * 256 + 8], rsp
        mov rsp, [rip + MUSE_PERCPU + \cpu * 256]
        push qword ptr [rip + MUSE_PERCPU + \cpu * 256 + 8]
        jmp muse_syscall_common
    .endm
    SYSCALL_ENTRY 0
    SYSCALL_ENTRY 1
    SYSCALL_ENTRY 2
    SYSCALL_ENTRY 3
    SYSCALL_ENTRY 4
    SYSCALL_ENTRY 5
    SYSCALL_ENTRY 6
    SYSCALL_ENTRY 7
    SYSCALL_ENTRY 8
    SYSCALL_ENTRY 9
    SYSCALL_ENTRY 10
    SYSCALL_ENTRY 11
    SYSCALL_ENTRY 12
    SYSCALL_ENTRY 13
    SYSCALL_ENTRY 14
    SYSCALL_ENTRY 15
    muse_syscall_common:
        push r11
        push rcx
        push rax
        push rdi
        push rsi
        push rdx
        push rbx
        push rbp
        push r8
        push r9
        push r10
        push r12
        push r13
        push r14
        push r15
        // SyscallFrame is at rsp now (see struct below).
        mov rcx, rsp
        mov rbp, rsp
        and rsp, -16
        sub rsp, 32
        cld
        call muse_syscall_dispatch
        mov rsp, rbp
        pop r15
        pop r14
        pop r13
        pop r12
        pop r10
        pop r9
        pop r8
        pop rbp
        pop rbx
        pop rdx
        pop rsi
        pop rdi
        pop rax
        pop rcx
        pop r11
        pop rsp
        sysretq

    // muse_enter_user(rip=rcx, rsp=rdx): drop to ring 3 via iretq.
    // Registers are zeroed so no kernel values leak into user mode.
    .global muse_enter_user
    muse_enter_user:
        push 0x1B
        push rdx
        push 0x202
        push 0x23
        push rcx
        xor eax, eax
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        xor esi, esi
        xor edi, edi
        xor ebp, ebp
        xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        xor r12d, r12d
        xor r13d, r13d
        xor r14d, r14d
        xor r15d, r15d
        iretq

    // muse_enter_user_regs(regs=rcx): fork child first run. Restore
    // the parent's full register state (rax already zeroed by the
    // kernel, so fork returns 0 in the child) and iretq to the
    // instruction after the parent's syscall. Offsets match UserRegs.
    .global muse_enter_user_regs
    muse_enter_user_regs:
        push 0x1B
        push qword ptr [rcx + 120]
        push qword ptr [rcx + 128]
        push 0x23
        push qword ptr [rcx + 16]
        mov rax, [rcx + 0]
        mov rbx, [rcx + 8]
        mov rdx, [rcx + 24]
        mov rsi, [rcx + 32]
        mov rdi, [rcx + 40]
        mov rbp, [rcx + 48]
        mov r8, [rcx + 56]
        mov r9, [rcx + 64]
        mov r10, [rcx + 72]
        mov r11, [rcx + 80]
        mov r12, [rcx + 88]
        mov r13, [rcx + 96]
        mov r14, [rcx + 104]
        mov r15, [rcx + 112]
        mov rcx, [rcx + 16]
        iretq
    "#
);

/// Register frame built by muse_syscall_entry (push order reversed).
#[repr(C)]
pub(crate) struct SyscallFrame {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rax: u64,
    rcx: u64,      // user return RIP (set by syscall instruction)
    r11: u64,      // user RFLAGS
    user_rsp: u64,
}

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi,
            options(nomem, nostack));
    }
    ((hi as u64) << 32) | lo as u64
}

fn wrmsr(msr: u32, val: u64) {
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") msr, in("eax") val as u32,
            in("edx") (val >> 32) as u32, options(nomem, nostack));
    }
}

fn syscall_entry(cpu: usize) -> u64 {
    let f: unsafe extern "C" fn() = match cpu {
        0 => muse_syscall_entry_0,
        1 => muse_syscall_entry_1,
        2 => muse_syscall_entry_2,
        3 => muse_syscall_entry_3,
        4 => muse_syscall_entry_4,
        5 => muse_syscall_entry_5,
        6 => muse_syscall_entry_6,
        7 => muse_syscall_entry_7,
        8 => muse_syscall_entry_8,
        9 => muse_syscall_entry_9,
        10 => muse_syscall_entry_10,
        11 => muse_syscall_entry_11,
        12 => muse_syscall_entry_12,
        13 => muse_syscall_entry_13,
        14 => muse_syscall_entry_14,
        _ => muse_syscall_entry_15,
    };
    f as *const () as usize as u64
}

/// Program STAR/LSTAR/SFMASK and enable EFER.SCE on this CPU.
/// LSTAR points at this CPU's entry clone (see above).
fn init_syscall_cpu(cpu: usize) {
    let supported = cpuid(0x8000_0000, 0).0 >= 0x8000_0001
        && cpuid(0x8000_0001, 0).3 & (1 << 11) != 0; // EDX.SCE
    if !supported {
        crate::klog!("[kernel] WARNING: CPU has no syscall/sysret, user mode disabled");
        return;
    }
    // STAR: [47:32]=kernel CS (SS = +8), [63:48]=sysret base
    // (SS = base+8 = 0x18 user data, CS = base+16 = 0x20 user code).
    wrmsr(0xC000_0081, (0x10u64 << 48) | (0x08u64 << 32));
    wrmsr(0xC000_0082, syscall_entry(cpu)); // LSTAR (per-CPU clone)
    wrmsr(0xC000_0084, 0x700); // SFMASK: clear TF|IF|DF on entry
    let efer = rdmsr(0xC000_0080);
    wrmsr(0xC000_0080, efer | 1); // EFER.SCE (keep NXE etc.)
    if cpu == 0 {
        SYSCALL_READY.store(true, Ordering::SeqCst);
        crate::klog!(
            "[kernel] syscall/sysret ready: STAR kCS=0x08 uCS=0x23 uSS=0x1b, LSTAR={:#x} (per-CPU clones)",
            syscall_entry(0)
        );
    }
}

pub fn user_mode_ready() -> bool {
    SYSCALL_READY.load(Ordering::SeqCst) && kernel_cr3() != 0
}

/// Translate a user VA through the current task's page tables.
/// Returns the physical address only if every level is present and
/// user-accessible; kernel pointers therefore never validate.
fn translate_user(va: u64) -> Option<u64> {
    translate_user_perm(va, false)
}

fn translate_user_perm(va: u64, need_write: bool) -> Option<u64> {
    let cr3 = match current_task_field(|t| t.cr3) {
        Some(c) if c != 0 => c,
        _ => return None,
    };
    translate_cr3(cr3, va, need_write)
}

/// Walk an explicit address space (clone settid writes into the
/// shared space before the child runs; clear_tid likewise).
/// Page-table pages are read through the direct map; the result
/// is the physical address behind the user VA.
fn translate_cr3(cr3: u64, va: u64, need_write: bool) -> Option<u64> {
    if va < USER_BASE || va >= USER_LIMIT {
        return None;
    }
    let mut table = cr3;
    for level in 0..4 {
        let shift = 39 - level * 9;
        let idx = ((va >> shift) & 511) as usize;
        let entry = unsafe { *(phys_to_virt(table) as *const u64).add(idx) };
        if entry & PTE_P == 0 || entry & PTE_U == 0 {
            return None;
        }
        if level == 3 {
            if need_write && entry & PTE_W == 0 {
                return None;
            }
            return Some((entry & PTE_ADDR) | (va & (FRAME_SIZE - 1)));
        }
        if entry & PTE_PS != 0 {
            return None; // no huge user pages in our layout
        }
        table = entry & PTE_ADDR;
    }
    None
}

/// Copy `len` bytes from user memory into `dst`, validating every page
/// and reading the frame through the direct map, so the kernel
/// never dereferences a user VA directly (SMAP-safe by construction).
fn copy_from_user(dst: &mut [u8], user_ptr: u64, len: usize) -> bool {
    if len > dst.len() {
        return false;
    }
    let end = match user_ptr.checked_add(len as u64) {
        Some(e) => e,
        None => return false,
    };
    if user_ptr < USER_BASE || end > USER_LIMIT {
        return false;
    }
    let mut done = 0usize;
    while done < len {
        let va = user_ptr + done as u64;
        // Demand-page the buffer in (0.19.0): an untouched VMA
        // page is a valid syscall buffer, not EFAULT.
        if !ensure_user_page(va, false) {
            return false;
        }
        let phys = match translate_user(va) {
            Some(p) => p,
            None => return false,
        };
        let chunk = ((FRAME_SIZE - (va & (FRAME_SIZE - 1))) as usize).min(len - done);
        unsafe {
            ptr::copy_nonoverlapping(phys_to_virt(phys) as *const u8, dst.as_mut_ptr().add(done), chunk);
        }
        done += chunk;
    }
    true
}

/// Copy `src` to user memory, validating every page is present,
/// user-accessible and writable; writes through the direct map
/// like copy_from_user.
fn copy_to_user(user_ptr: u64, src: &[u8]) -> bool {
    let len = src.len();
    let end = match user_ptr.checked_add(len as u64) {
        Some(e) => e,
        None => return false,
    };
    if user_ptr < USER_BASE || end > USER_LIMIT {
        return false;
    }
    let mut done = 0usize;
    while done < len {
        let va = user_ptr + done as u64;
        if !ensure_user_page(va, true) {
            return false;
        }
        let phys = match translate_user_perm(va, true) {
            Some(p) => p,
            None => return false,
        };
        let chunk = ((FRAME_SIZE - (va & (FRAME_SIZE - 1))) as usize).min(len - done);
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr().add(done), phys_to_virt(phys) as *mut u8, chunk);
        }
        done += chunk;
    }
    true
}

/// Write a u32 into an explicit address space (clone settid /
/// clear_tid). Best-effort: an unmapped target is ignored, like
/// Linux ignoring a bad clear_child_tid at exit.
fn write_u32_user_cr3(cr3: u64, user_ptr: u64, value: u32) {
    if user_ptr % 4 != 0 {
        return;
    }
    if let Some(phys) = translate_cr3(cr3, user_ptr, true) {
        // The 4 bytes cannot straddle a page (aligned).
        unsafe {
            core::arch::asm!("mfence", options(nostack));
            *(phys_to_virt(phys) as *mut u32) = value;
            core::arch::asm!("mfence", options(nostack));
        }
    }
}

/// Check a user range is fully mapped (and writable if asked)
/// without copying. Used before read() touches the disk so a bad
/// buffer fails with EFAULT and the fd offset stays put.
fn validate_user_range(user_ptr: u64, len: usize, writable: bool) -> bool {
    if len == 0 {
        return true;
    }
    let end = match user_ptr.checked_add(len as u64) {
        Some(e) => e,
        None => return false,
    };
    if user_ptr < USER_BASE || end > USER_LIMIT {
        return false;
    }
    let mut va = user_ptr & !(FRAME_SIZE - 1);
    while va < end {
        if !ensure_user_page(va, writable) {
            return false;
        }
        va += FRAME_SIZE;
    }
    true
}

/// Copy a NUL-terminated path from user memory (max 255 bytes).
/// Err is a negative errno: EFAULT for kernel/unmapped pointers,
/// ENAMETOOLONG when no NUL shows up, EINVAL for non-UTF8/empty.
fn copy_path_from_user(user_ptr: u64) -> Result<alloc::string::String, i64> {
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    loop {
        if len >= buf.len() {
            return Err(ERR_ENAMETOOLONG);
        }
        let mut byte = [0u8; 1];
        if !copy_from_user(&mut byte, user_ptr + len as u64, 1) {
            return Err(ERR_EFAULT);
        }
        if byte[0] == 0 {
            break;
        }
        buf[len] = byte[0];
        len += 1;
    }
    if len == 0 {
        return Err(ERR_EINVAL);
    }
    match core::str::from_utf8(&buf[..len]) {
        Ok(s) => Ok(alloc::string::String::from(s)),
        Err(_) => Err(ERR_EINVAL),
    }
}

/// Copy a NUL-terminated string from user memory with a caller
/// chosen cap (execve env entries may be longer than paths).
fn copy_cstr_from_user(user_ptr: u64, max: usize) -> Result<alloc::string::String, i64> {
    let mut buf = alloc::vec![0u8; max + 1];
    let mut len = 0usize;
    loop {
        if len > max {
            return Err(ERR_E2BIG);
        }
        let mut byte = [0u8; 1];
        if !copy_from_user(&mut byte, user_ptr + len as u64, 1) {
            return Err(ERR_EFAULT);
        }
        if byte[0] == 0 {
            break;
        }
        buf[len] = byte[0];
        len += 1;
    }
    match core::str::from_utf8(&buf[..len]) {
        Ok(s) => Ok(alloc::string::String::from(s)),
        Err(_) => Err(ERR_EINVAL),
    }
}

// ---------------------------------------------------------------------------
// Paths, cwd, dirfd (0.16.0).
//
// Every path a syscall receives is canonicalised to an absolute
// path before it reaches the FAT layer: relative paths resolve
// against the process cwd (shared by all threads, CLONE_FS) or
// against a dirfd's stored canonical path (FileHandle::path).
// Normalisation is purely lexical — "." and duplicate slashes
// vanish, ".." pops one component and clamps at the root, so a
// relative path can never escape above "/". There are no
// symlinks, so lexical and physical resolution agree. Case is
// preserved as typed; FAT lookup itself is case-insensitive, so
// getcwd reports the spelling chdir used. Canonical paths are
// capped at 255 bytes (ENAMETOOLONG).
// ---------------------------------------------------------------------------

const ERR_ENOTDIR: i64 = -20;
const ERR_ERANGE: i64 = -34;
const ERR_E2BIG: i64 = -7;
const AT_FDCWD: i64 = -100;
const MAX_PATH_LEN: usize = 255;

fn normalize_path(base: &str, path: &str) -> Result<alloc::string::String, i64> {
    let mut comps: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    if !path.starts_with('/') {
        comps.extend(base.split('/').filter(|c| !c.is_empty()));
    }
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                comps.pop(); // clamp: root has no parent
            }
            c => comps.push(c),
        }
    }
    let mut out = alloc::string::String::from("/");
    out.push_str(&comps.join("/"));
    if out.len() > MAX_PATH_LEN {
        return Err(ERR_ENAMETOOLONG);
    }
    Ok(out)
}

/// The calling process's cwd ("/" for kernel tasks).
fn current_cwd() -> alloc::string::String {
    match current_proc() {
        Some(p) => p.with(|d| d.cwd.clone()),
        None => alloc::string::String::from("/"),
    }
}

/// Canonicalise a user path against the process cwd.
fn resolve_cwd_path(path: &str) -> Result<alloc::string::String, i64> {
    normalize_path(&current_cwd(), path)
}

/// Canonicalise a user path against a dirfd, AT_FDCWD, or the
/// root for absolute paths (dirfd ignored entirely, as on Linux,
/// even when it is not a valid fd).
fn resolve_at_path(dirfd: i64, path: &str) -> Result<alloc::string::String, i64> {
    if path.starts_with('/') {
        return normalize_path("/", path);
    }
    if dirfd == AT_FDCWD {
        return resolve_cwd_path(path);
    }
    if dirfd < 0 {
        return Err(ERR_EBADF);
    }
    match current_fd(dirfd as u64) {
        None => Err(ERR_EBADF),
        Some(OpenFd::File { handle, .. }) => {
            if handle.is_dir {
                normalize_path(&handle.path, path)
            } else {
                Err(ERR_ENOTDIR)
            }
        }
        Some(_) => Err(ERR_ENOTDIR),
    }
}

/// chdir(path): the target must exist and be a directory. The
/// virtual /dev and /etc are not chdir-able (they have no FAT
/// directory behind them); relative opens of dev/null from "/"
/// still hit the device nodes via canonicalisation.
fn sys_chdir(path_ptr: u64) -> i64 {
    let path = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let canon = match resolve_cwd_path(&path) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if canon != "/" {
        match crate::storage::fs_stat(&canon) {
            Ok((_, true, _)) => {}
            Ok((_, false, _)) => return ERR_ENOTDIR,
            Err(e) => return e.errno(),
        }
    }
    match current_proc() {
        Some(p) => {
            p.with(|d| d.cwd = canon.clone());
            crate::klog!("[proc] chdir -> {}", canon);
            0
        }
        None => ERR_EINVAL,
    }
}

/// fchdir(fd): cwd becomes the directory fd's stored path. The
/// directory is not revalidated (Linux semantics): if it was
/// unlinked after opening, later relative lookups fail ENOENT.
fn sys_fchdir(fd: u64) -> i64 {
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::File { handle, .. }) => {
            if !handle.is_dir {
                return ERR_ENOTDIR;
            }
            match current_proc() {
                Some(p) => {
                    p.with(|d| d.cwd = handle.path.clone());
                    crate::klog!("[proc] fchdir -> {}", handle.path);
                    0
                }
                None => ERR_EINVAL,
            }
        }
        Some(_) => ERR_ENOTDIR,
    }
}

/// getcwd(buf, size): Linux returns the buffer pointer, the Muse
/// ABI returns the byte length (without NUL). ERANGE when the
/// buffer cannot hold cwd + NUL.
fn sys_getcwd(buf_ptr: u64, size: u64, linux: bool) -> i64 {
    let cwd = current_cwd();
    if (size as usize) < cwd.len() + 1 {
        return ERR_ERANGE;
    }
    let mut out = cwd.into_bytes();
    let len = out.len();
    out.push(0);
    if copy_to_user(buf_ptr, &out) {
        if linux {
            buf_ptr as i64
        } else {
            len as i64
        }
    } else {
        ERR_EFAULT
    }
}

// ---------------------------------------------------------------------------
// Futex (0.14.0): real wait queues, the substrate under musl's
// mutex/condvar/rwlock/barrier/join. Waiters are keyed by
// (tgid, user address) — private futexes; process-shared futexes
// across processes are not supported (documented). The value
// check and enqueue happen atomically under FUTEX_LOCK, and wake
// takes the same lock, so no wakeup can slip between a waiter's
// check and its sleep. A wakeup that lands while the waiter is
// still switching away is caught by Task::futex_woken in
// finalize_prev. Timeouts ride the scheduler's wake_tick.
// Lock order: FUTEX -> SCHED (and FUTEX -> PROC is never taken).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct FutexWaiter {
    tgid: usize,
    addr: u64,
    task: usize,
    bitset: u32,
}

const MAX_FUTEX_WAITERS: usize = 32;
static mut FUTEX_WAITERS: [Option<FutexWaiter>; MAX_FUTEX_WAITERS] =
    [const { None }; MAX_FUTEX_WAITERS];
static FUTEX_LOCK: SpinLock = SpinLock::new();

const ERR_EAGAIN: i64 = -11;
const ERR_ETIMEDOUT: i64 = -110;

/// Wake up to `n` waiters on (tgid, addr) whose bitset overlaps.
/// Returns how many were woken. Woken tasks are marked Ready if
/// already Sleeping; if still switching away, futex_woken makes
/// finalize_prev put them back to Ready.
fn futex_wake(tgid: usize, addr: u64, n: i64, bitset: u32) -> i64 {
    if n <= 0 {
        return 0;
    }
    let mut woken: [usize; MAX_FUTEX_WAITERS] = [0; MAX_FUTEX_WAITERS];
    let mut count = 0usize;
    {
        let flags = FUTEX_LOCK.lock();
        let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
        for slot in waiters.iter_mut() {
            if count as i64 >= n {
                break;
            }
            if let Some(w) = slot {
                if w.tgid == tgid && w.addr == addr && w.bitset & bitset != 0 {
                    woken[count] = w.task;
                    count += 1;
                    *slot = None;
                }
            }
        }
        FUTEX_LOCK.unlock(flags);
    }
    if count > 0 {
        let flags = SCHED_LOCK.lock();
        unsafe {
            let tasks = &mut *ptr::addr_of_mut!(TASKS);
            for &id in woken[..count].iter() {
                if let Some(t) = &mut tasks[id] {
                    t.futex_woken = true;
                    if t.state == TaskState::Sleeping && !t.stopped {
                        t.state = TaskState::Ready;
                        wake_clamp(t);
                    }
                }
            }
        }
        SCHED_LOCK.unlock(flags);
        kick_idle_cpus();
    }
    count as i64
}

/// Wake every futex waiter of a process (group exit / exec kill:
/// they re-check the group state and terminate).
fn futex_wake_all(tgid: usize) {
    let mut woken: [usize; MAX_FUTEX_WAITERS] = [0; MAX_FUTEX_WAITERS];
    let mut count = 0usize;
    {
        let flags = FUTEX_LOCK.lock();
        let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
        for slot in waiters.iter_mut() {
            if let Some(w) = slot {
                if w.tgid == tgid {
                    woken[count] = w.task;
                    count += 1;
                    *slot = None;
                }
            }
        }
        FUTEX_LOCK.unlock(flags);
    }
    if count > 0 {
        let flags = SCHED_LOCK.lock();
        unsafe {
            let tasks = &mut *ptr::addr_of_mut!(TASKS);
            for &id in woken[..count].iter() {
                if let Some(t) = &mut tasks[id] {
                    t.futex_woken = true;
                    if t.state == TaskState::Sleeping && !t.stopped {
                        t.state = TaskState::Ready;
                        wake_clamp(t);
                    }
                }
            }
        }
        SCHED_LOCK.unlock(flags);
        kick_idle_cpus();
    }
}

/// FUTEX_WAIT / FUTEX_WAIT_BITSET. `deadline` is an absolute tick
/// count (u64::MAX = wait forever).
fn futex_wait(addr: u64, val: u32, deadline: u64, bitset: u32) -> i64 {
    if addr % 4 != 0 || bitset == 0 {
        return ERR_EINVAL;
    }
    let cur = current_task_id();
    let tgid = current_tgid();
    // Fault the futex word in before taking FUTEX_LOCK (the
    // copy under the lock then only walks present pages).
    if !ensure_user_page(addr, false) {
        return ERR_EFAULT;
    }
    loop {
        // Clear the wake flag and arm the timeout BEFORE
        // enqueueing: a wake that lands after enqueue sets
        // futex_woken, and finalize_prev honours it, so the
        // wakeup cannot be lost in the switch-away window.
        {
            let flags = SCHED_LOCK.lock();
            unsafe {
                if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                    t.wake_tick = deadline;
                    t.futex_woken = false;
                }
            }
            SCHED_LOCK.unlock(flags);
        }
        // Check + enqueue atomically under FUTEX_LOCK. Reading the
        // user word takes SCHED_LOCK briefly (current_task_field
        // in translate), keeping the FUTEX -> SCHED order.
        let enqueued = {
            let flags = FUTEX_LOCK.lock();
            let mut raw = [0u8; 4];
            if !copy_from_user(&mut raw, addr, 4) {
                FUTEX_LOCK.unlock(flags);
                return ERR_EFAULT;
            }
            if u32::from_le_bytes(raw) != val {
                FUTEX_LOCK.unlock(flags);
                return ERR_EAGAIN;
            }
            let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
            let mut ok = false;
            for slot in waiters.iter_mut() {
                if slot.is_none() {
                    *slot = Some(FutexWaiter {
                        tgid,
                        addr,
                        task: cur,
                        bitset,
                    });
                    ok = true;
                    break;
                }
            }
            FUTEX_LOCK.unlock(flags);
            ok
        };
        if !enqueued {
            return ERR_ENOMEM; // waiter table full
        }
        // Sleep until woken or the deadline passes. wake_tick is
        // the timeout; futex_wake flips us back to Ready directly.
        cli();
        schedule_to(TaskState::Sleeping);
        sti();
        // Group exit wins over any futex outcome.
        group_exit_checkpoint();
        // A handler signal interrupts the wait (0.20.0): the
        // handler runs at syscall return. SA_RESTART waits are
        // not interrupted (documented: handler deferred).
        if sig_eintr_pending() {
            let flags = FUTEX_LOCK.lock();
            let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
            for slot in waiters.iter_mut() {
                if matches!(slot, Some(w) if w.task == cur && w.tgid == tgid && w.addr == addr) {
                    *slot = None;
                }
            }
            FUTEX_LOCK.unlock(flags);
            return ERR_EINTR;
        }
        // Still enqueued => we timed out (or a spurious scheduler
        // wakeup); dequeued => a real wake.
        let still_queued = {
            let flags = FUTEX_LOCK.lock();
            let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
            let mut found = false;
            for slot in waiters.iter_mut() {
                if let Some(w) = slot {
                    if w.task == cur && w.tgid == tgid && w.addr == addr {
                        *slot = None;
                        found = true;
                    }
                }
            }
            FUTEX_LOCK.unlock(flags);
            found
        };
        if !still_queued {
            return 0; // woken
        }
        if ticks() >= deadline {
            return ERR_ETIMEDOUT;
        }
        // Spurious early wakeup: loop and re-wait (value re-checked).
    }
}

/// FUTEX_REQUEUE / FUTEX_CMP_REQUEUE: wake up to `wake_n` waiters
/// on `addr`, move up to `move_n` more to `addr2` (musl condvar
/// unlock path). Returns total woken + moved, like Linux.
fn futex_requeue(addr: u64, wake_n: i64, move_n: i64, addr2: u64) -> i64 {
    let tgid = current_tgid();
    let mut woken: [usize; MAX_FUTEX_WAITERS] = [0; MAX_FUTEX_WAITERS];
    let mut woken_count = 0usize;
    let mut moved = 0i64;
    {
        let flags = FUTEX_LOCK.lock();
        let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
        for slot in waiters.iter_mut() {
            let is_match = matches!(slot, Some(w) if w.tgid == tgid && w.addr == addr);
            if !is_match {
                continue;
            }
            if (woken_count as i64) < wake_n {
                woken[woken_count] = slot.unwrap().task;
                woken_count += 1;
                *slot = None;
            } else if moved < move_n {
                if let Some(w) = slot {
                    w.addr = addr2;
                }
                moved += 1;
            } else {
                break;
            }
        }
        FUTEX_LOCK.unlock(flags);
    }
    if woken_count > 0 {
        let flags = SCHED_LOCK.lock();
        unsafe {
            let tasks = &mut *ptr::addr_of_mut!(TASKS);
            for &id in woken[..woken_count].iter() {
                if let Some(t) = &mut tasks[id] {
                    t.futex_woken = true;
                    if t.state == TaskState::Sleeping && !t.stopped {
                        t.state = TaskState::Ready;
                        wake_clamp(t);
                    }
                }
            }
        }
        SCHED_LOCK.unlock(flags);
        kick_idle_cpus();
    }
    woken_count as i64 + moved
}

/// Terminate the current thread. `group` (exit_group / fatal
/// fault) flags the whole process Exiting so every other thread
/// terminates at its next checkpoint; a plain exit ends only this
/// thread, and the process lives until its last thread ends.
/// Never returns.
/// Walk the exiting thread's robust list (0.20.0): mutexes it
/// still owns get FUTEX_OWNER_DIED and their waiters are woken,
/// so pthread_mutex_lock returns EOWNERDEAD instead of hanging.
/// Best-effort against the user list: bounded, pointer-checked,
/// only present pages (a held mutex is necessarily touched).
fn robust_list_exit(tgid: usize, tid: usize, cr3: u64, head: u64) {
    if head == 0 || cr3 == 0 {
        return;
    }
    let read64 = |va: u64| -> Option<u64> {
        let phys = translate_cr3(cr3, va, false)?;
        if va % 8 != 0 {
            return None;
        }
        Some(unsafe { *(phys_to_virt(phys) as *const u64) })
    };
    let read32 = |va: u64| -> Option<u32> {
        let phys = translate_cr3(cr3, va, false)?;
        if va % 4 != 0 {
            return None;
        }
        Some(unsafe { *(phys_to_virt(phys) as *const u32) })
    };
    // robust_list_head { list.next, futex_offset, list_op_pending }
    let (mut entry, offset, pending) =
        match (read64(head), read64(head + 8), read64(head + 16)) {
            (Some(a), Some(b), Some(c)) => (a, b as i64, c),
            _ => return,
        };
    let handle = |entry: u64| {
        let futex_va = (entry as i64).wrapping_add(offset) as u64;
        if let Some(word) = read32(futex_va) {
            // Owner tid in low 30 bits; keep WAITERS, set DIED.
            if word & 0x3fff_ffff == tid as u32 {
                write_u32_user_cr3(cr3, futex_va, word | 0x4000_0000);
                futex_wake(tgid, futex_va, 1, u32::MAX);
            }
        }
    };
    if pending != 0 && pending != head {
        handle(pending);
    }
    for _ in 0..64 {
        if entry == 0 || entry == head {
            break;
        }
        handle(entry);
        match read64(entry) {
            Some(next) => entry = next,
            None => break,
        }
    }
}

fn thread_terminate(code: i64, why: &str, group: bool) -> ! {
    cli();
    let cur = current_task_id();
    let (name, proc, tgid, clear_tid, cr3, robust_list) = {
        let flags = SCHED_LOCK.lock();
        let out = unsafe {
            match &(*ptr::addr_of!(TASKS))[cur] {
                Some(t) => (
                    t.name,
                    t.proc.clone(),
                    t.tgid,
                    t.clear_tid,
                    t.cr3,
                    t.robust_list,
                ),
                None => ("?", None, cur, 0, 0, 0),
            }
        };
        SCHED_LOCK.unlock(flags);
        out
    };
    let mut last = true;
    let mut final_code = code;
    let mut notify_parent = 0usize;
    if let Some(p) = &proc {
        // Robust mutexes owned by this thread become owner-died
        // before joiners are released (0.20.0).
        robust_list_exit(tgid, cur, cr3, robust_list);
        // clear_child_tid: zero the word and wake its futex before
        // anything is freed. For musl this releases the thread
        // list lock the exiting thread still holds.
        if clear_tid != 0 && cr3 != 0 {
            write_u32_user_cr3(cr3, clear_tid, 0);
            futex_wake(tgid, clear_tid, 1, u32::MAX);
        }
        let (live, group_state, parent) = p.with(|d| {
            if group && d.group == GroupState::Running {
                d.group = GroupState::Exiting(code);
            }
            d.live_threads = d.live_threads.saturating_sub(1);
            (d.live_threads, d.group, d.parent)
        });
        last = live == 0;
        if let GroupState::Exiting(c) = group_state {
            final_code = c;
        }
        if last {
            notify_parent = parent;
        }
        if group {
            // Wake blocked threads so they hit the checkpoint.
            futex_wake_all(tgid);
            let flags = SCHED_LOCK.lock();
            unsafe {
                let now = ticks();
                for o in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
                    if o.tgid == tgid && o.state == TaskState::Sleeping {
                        o.wake_tick = now;
                    }
                }
            }
            SCHED_LOCK.unlock(flags);
            kick_idle_cpus();
        }
        if last {
            // Shared-mapping stores reach the disk before the
            // address space goes away (exit is a writeback
            // point, like msync). Disk polling is safe with
            // interrupts off here.
            let (wcr3, wvmas) = p.with(|d| (d.cr3, d.vmas.clone()));
            if wcr3 != 0 {
                writeback_shared(wcr3, &wvmas);
            }
            // Process is dead: close fds now (pipe peers see EOF
            // promptly); frames are freed by reap_finished.
            p.with(|d| release_fds(&mut d.fds));
            // Orphaned children are reparented to the kernel.
            let flags = SCHED_LOCK.lock();
            unsafe {
                let tasks = &mut *ptr::addr_of_mut!(TASKS);
                for t in tasks.iter_mut().flatten() {
                    if t.parent == tgid && t.id != tgid {
                        t.parent = 0;
                    }
                    if let Some(cp) = &t.proc {
                        if cp.with(|d| d.parent) == tgid && t.id == t.tgid {
                            cp.with(|d| d.parent = 0);
                            if t.exit_deferred {
                                // Its zombie becomes kernel-owned
                                // when its last thread ends.
                            } else if t.state == TaskState::Finished {
                                t.parent = 0;
                            }
                        }
                    }
                }
                // Publish the zombie on the leader slot (which may
                // not be us if the leader exited earlier).
                if tgid != cur {
                    if let Some(leader) = &mut tasks[tgid] {
                        if leader.tgid == tgid {
                            leader.exit_code = final_code;
                            leader.exit_deferred = false;
                            leader.parent = parent;
                            leader.term_signal = p.with(|d| d.term_signal);
                        }
                    }
                }
            }
            SCHED_LOCK.unlock(flags);
        }
    }
    {
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                // State stays Running until the incoming task
                // finalises us as Finished after the switch.
                t.exit_code = if last { final_code } else { code };
                if last && cur == tgid {
                    if let Some(p) = &proc {
                        t.term_signal = p.with(|d| d.term_signal);
                    }
                }
                if !last && cur == tgid {
                    // Leader gone, threads remain: keep the slot
                    // (tgid must not be reused) and defer the
                    // zombie until the last thread ends.
                    t.exit_deferred = true;
                    t.parent = usize::MAX;
                }
            }
        }
        SCHED_LOCK.unlock(flags);
    }
    if last && proc.is_some() {
        tty_exit_cleanup(tgid);
    }
    if notify_parent != 0 {
        sig_notify_parent(notify_parent, false);
    }
    crate::klog!(
        "[user] task {} ({}) {} code={}{}",
        cur,
        name,
        why,
        code,
        if last { " (last thread)" } else { "" }
    );
    schedule_to(TaskState::Finished);
    loop {
        hlt();
    }
}

/// Backwards-compatible name for single-threaded callers.
fn user_task_terminate(code: i64, why: &str) -> ! {
    thread_terminate(code, why, false)
}


// ---------------------------------------------------------------------------
// Virtual memory areas, page cache, demand paging (0.19.0).
//
// Every user region is described by a Vma in the process: ELF
// segments, the stack reservation, brk, and mmap ranges. Pages
// are materialised on fault (demand paging) instead of eagerly:
//   * anonymous pages are zero-filled private frames;
//   * file pages come from the page cache, keyed by
//     (file ino, page index). A read/exec fault on a private
//     file mapping maps the cache frame directly (shared with
//     every other mapper and with read()); a write fault copies
//     it first (COW). MAP_SHARED maps the cache frame writable,
//     so stores are visible to other mappers and to read()
//     immediately, and reach the disk on msync/fsync/close, at
//     munmap/exec/exit, or when the cache evicts the page.
//   * fork shares present pages copy-on-write (shared mappings
//     stay shared); the child clones the VMA list, so untouched
//     pages fault in independently in both processes.
//
// Ownership: a mapped leaf frame is one reference (see frame
// refcounts); the process records one entry per mapped page in
// ProcData::frames, page-table frames included as legacy
// entries. munmap/exit drop exactly the references they remove.
//
// Locking: CACHE_LOCK guards the cache table and is held across
// the disk read/writeback of a page (the virtio driver polls and
// never sleeps, so the hold is bounded; other CPUs spin with
// interrupts off meanwhile — a documented simplification).
// Order: FUTEX -> SCHED -> PROC -> CACHE -> DISK, and PROC is
// never held while taking CACHE (VMAs are cloned out first, the
// page is fetched, then PROC is retaken to install the PTE and
// re-validate the VMA). The fault handler runs with interrupts
// off (interrupt gate) and never sleeps.
// ---------------------------------------------------------------------------

const PTE_COW: u64 = 1 << 9; // available bit: copy on write
const PTE_DIRTY: u64 = 1 << 6;
const PROT_R: u8 = 1;
const PROT_W: u8 = 2;
const PROT_X: u8 = 4;
const MAX_VMAS: usize = 256;

#[derive(Clone)]
enum VmaKind {
    /// Zero-filled pages. `shared` keeps the frame shared across
    /// fork (MAP_SHARED|MAP_ANONYMOUS); private anon is COW.
    Anon { shared: bool },
    /// File-backed pages through the page cache. `off` is the
    /// file offset corresponding to `start`. For ELF segments
    /// `elf_valid_end` is the VA where file bytes end (bss past
    /// it reads as zero, and the straddling page is a private
    /// copy with a zeroed tail); for plain mmap it is u64::MAX
    /// and the live file size decides (access to a page fully
    /// past EOF is SIGBUS, the partial last page zero-fills).
    File {
        handle: crate::storage::FileHandle,
        off: u64,
        shared: bool,
        elf_valid_end: u64,
    },
    /// Embedded ELF bytes in the kernel image (sh/hello fallback
    /// when the disk has no copy). Faults copy out of the image;
    /// the image page itself is never mapped into ring 3.
    Embedded {
        base: u64,
        len: u64,
        off: u64,
        valid_end: u64,
    },
}

impl VmaKind {
    fn shared(&self) -> bool {
        match self {
            VmaKind::Anon { shared } => *shared,
            VmaKind::File { shared, .. } => *shared,
            VmaKind::Embedded { .. } => false,
        }
    }
    /// Same backing, for VMA merging and fault re-validation.
    fn same_backing(&self, other: &VmaKind) -> bool {
        match (self, other) {
            (VmaKind::Anon { shared: a }, VmaKind::Anon { shared: b }) => a == b,
            (
                VmaKind::File {
                    handle: ha,
                    shared: sa,
                    ..
                },
                VmaKind::File {
                    handle: hb,
                    shared: sb,
                    ..
                },
            ) => sa == sb && ha.ino() == hb.ino(),
            (
                VmaKind::Embedded {
                    base: ba,
                    len: la,
                    off: oa,
                    valid_end: va,
                },
                VmaKind::Embedded {
                    base: bb,
                    len: lb,
                    off: ob,
                    valid_end: vb,
                },
            ) => ba == bb && la == lb && oa == ob && va == vb,
            _ => false,
        }
    }
}

#[derive(Clone)]
struct Vma {
    start: u64,
    end: u64, // page-aligned, exclusive
    prot: u8, // PROT_R/W/X; 0 = PROT_NONE (any access faults)
    kind: VmaKind,
    /// Stack reservation: faults are only honoured near the
    /// current stack pointer (growth), not for wild pointers
    /// that happen to land in the reservation.
    grow_down: bool,
}

impl Vma {
    fn contains(&self, va: u64) -> bool {
        va >= self.start && va < self.end
    }
    /// File offset of the page at `va` (File kind only).
    fn file_off_at(&self, va: u64) -> u64 {
        match &self.kind {
            VmaKind::File { off, .. } => off + (va - self.start),
            _ => 0,
        }
    }
}

fn vma_find(vmas: &[Vma], va: u64) -> Option<usize> {
    vmas.iter().position(|v| v.contains(va))
}

/// Insert keeping the list sorted and non-overlapping; merges
/// with an adjacent compatible VMA (same prot/kind continuity)
/// so brk growth and repeated anon mmaps stay one entry.
/// Returns false on overlap or when the table is full.
fn vma_insert(vmas: &mut alloc::vec::Vec<Vma>, vma: Vma) -> bool {
    if vma.start >= vma.end {
        return true; // empty range: nothing to record
    }
    for v in vmas.iter() {
        if vma.start < v.end && v.start < vma.end {
            return false; // overlap
        }
    }
    // Merge with previous / next when contiguous and compatible.
    let mut vma = vma;
    if let Some(i) = vmas.iter().position(|v| v.end == vma.start) {
        let prev = &vmas[i];
        let mergeable = prev.prot == vma.prot
            && prev.grow_down == vma.grow_down
            && prev.kind.same_backing(&vma.kind)
            && match (&prev.kind, &vma.kind) {
                (VmaKind::Anon { .. }, VmaKind::Anon { .. }) => true,
                (
                    VmaKind::File { off: po, elf_valid_end: pe, .. },
                    VmaKind::File { off: no, elf_valid_end: ne, .. },
                ) => {
                    *pe == u64::MAX
                        && *ne == u64::MAX
                        && *no == po + (prev.end - prev.start)
                }
                _ => false,
            };
        if mergeable {
            vma.start = prev.start;
            if let (VmaKind::File { off, .. }, VmaKind::File { off: po, .. }) =
                (&mut vma.kind, &prev.kind)
            {
                *off = *po;
            }
            vmas.remove(i);
        }
    }
    if let Some(i) = vmas.iter().position(|v| v.start == vma.end) {
        let next = &vmas[i];
        let mergeable = next.prot == vma.prot
            && next.grow_down == vma.grow_down
            && next.kind.same_backing(&vma.kind)
            && match (&vma.kind, &next.kind) {
                (VmaKind::Anon { .. }, VmaKind::Anon { .. }) => true,
                (
                    VmaKind::File { off: vo, elf_valid_end: ve, .. },
                    VmaKind::File { off: no, elf_valid_end: ne, .. },
                ) => {
                    *ve == u64::MAX
                        && *ne == u64::MAX
                        && *no == vo + (vma.end - vma.start)
                }
                _ => false,
            };
        if mergeable {
            vma.end = next.end;
            vmas.remove(i);
        }
    }
    if vmas.len() >= MAX_VMAS {
        return false;
    }
    let pos = vmas
        .iter()
        .position(|v| v.start > vma.start)
        .unwrap_or(vmas.len());
    vmas.insert(pos, vma);
    true
}

/// Ensure a VMA boundary exists at `addr` (split the containing
/// VMA). No-op at an existing boundary or outside all VMAs.
fn vma_split(vmas: &mut alloc::vec::Vec<Vma>, addr: u64) {
    if let Some(i) = vma_find(vmas, addr) {
        let v = &vmas[i];
        if v.start == addr {
            return;
        }
        let mut hi = v.clone();
        hi.start = addr;
        match &mut hi.kind {
            VmaKind::File { off, .. } => *off += addr - v.start,
            VmaKind::Embedded { off, .. } => *off += addr - v.start,
            VmaKind::Anon { .. } => {}
        }
        vmas[i].end = addr;
        vmas.insert(i + 1, hi);
    }
}

/// Remove VMAs covering [start, end); returns the removed pieces
/// (for dirty-marking shared file pages before unmapping).
fn vma_remove_range(
    vmas: &mut alloc::vec::Vec<Vma>,
    start: u64,
    end: u64,
) -> alloc::vec::Vec<Vma> {
    vma_split(vmas, start);
    vma_split(vmas, end);
    let mut removed = alloc::vec::Vec::new();
    let mut i = 0;
    while i < vmas.len() {
        if vmas[i].start >= start && vmas[i].end <= end {
            removed.push(vmas.remove(i));
        } else {
            i += 1;
        }
    }
    removed
}

/// True when [start, end) is fully covered by VMAs.
fn vma_covers(vmas: &[Vma], start: u64, end: u64) -> bool {
    let mut cur = start;
    while cur < end {
        match vmas.iter().find(|v| v.contains(cur)) {
            Some(v) => cur = v.end,
            None => return false,
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Page cache: 256 pages (1 MiB) of file data, LRU-approximate
// eviction (least recently used among pages no PTE maps; clean
// victims first, dirty victims are written back). The cap is
// soft: if every cached page is currently mapped, the cache
// grows past it rather than breaking sharing coherence.
// ---------------------------------------------------------------------------

const CACHE_PAGES: usize = 256;

struct CacheEntry {
    ino: u64,
    index: u64, // page index in the file
    frame: u64, // cache owns one reference
    dirty: bool,
    last_used: u64,
    handle: crate::storage::FileHandle, // for writeback
}

static CACHE_LOCK: SpinLock = SpinLock::new();
static mut CACHE: Option<alloc::vec::Vec<CacheEntry>> = None;
static CACHE_SEQ: AtomicU64 = AtomicU64::new(1);
static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static CACHE_WRITEBACKS: AtomicU64 = AtomicU64::new(0);
static CACHE_DISK_READS: AtomicU64 = AtomicU64::new(0);
static FAULT_DEMAND: AtomicU64 = AtomicU64::new(0);
static FAULT_COW: AtomicU64 = AtomicU64::new(0);
static FAULT_SIGBUS: AtomicU64 = AtomicU64::new(0);

pub struct CacheStats {
    pub entries: usize,
    pub dirty: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub writebacks: u64,
    pub disk_reads: u64,
    pub demand_faults: u64,
    pub cow_faults: u64,
    pub sigbus_faults: u64,
}

pub fn cache_stats() -> CacheStats {
    let flags = CACHE_LOCK.lock();
    let (entries, dirty) = unsafe {
        match &*ptr::addr_of!(CACHE) {
            Some(c) => (c.len(), c.iter().filter(|e| e.dirty).count()),
            None => (0, 0),
        }
    };
    CACHE_LOCK.unlock(flags);
    CacheStats {
        entries,
        dirty,
        hits: CACHE_HITS.load(Ordering::Relaxed),
        misses: CACHE_MISSES.load(Ordering::Relaxed),
        evictions: CACHE_EVICTIONS.load(Ordering::Relaxed),
        writebacks: CACHE_WRITEBACKS.load(Ordering::Relaxed),
        disk_reads: CACHE_DISK_READS.load(Ordering::Relaxed),
        demand_faults: FAULT_DEMAND.load(Ordering::Relaxed),
        cow_faults: FAULT_COW.load(Ordering::Relaxed),
        sigbus_faults: FAULT_SIGBUS.load(Ordering::Relaxed),
    }
}

/// Caller holds CACHE_LOCK. Write one dirty entry back to disk
/// (only the bytes inside the current file size; a shared store
/// past EOF never extends the file). Clears dirty on success.
fn cache_writeback_entry(entry: &mut CacheEntry) -> Result<(), i64> {
    if !entry.dirty {
        return Ok(());
    }
    let mut handle = entry.handle.clone();
    let _ = crate::storage::fs_refresh(&mut handle);
    entry.handle.size = handle.size;
    let start = entry.index * FRAME_SIZE;
    if start >= handle.size as u64 {
        entry.dirty = false; // file shrank past this page: discard
        return Ok(());
    }
    let n = ((handle.size as u64 - start) as usize).min(FRAME_SIZE as usize);
    let mut buf = alloc::vec![0u8; n];
    unsafe {
        ptr::copy_nonoverlapping(
            phys_to_virt(entry.frame) as *const u8,
            buf.as_mut_ptr(),
            n,
        );
    }
    crate::storage::fs_write(&mut handle, start, &buf).map_err(|e| e.errno())?;
    entry.handle.size = handle.size;
    entry.dirty = false;
    CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Write back every dirty cached page of one file (or all files
/// when `ino` is None). Returns 0 or the first errno.
fn cache_writeback(ino: Option<u64>) -> i64 {
    let flags = CACHE_LOCK.lock();
    let mut result = 0i64;
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            for entry in cache.iter_mut() {
                if ino.map_or(true, |i| i == entry.ino) && entry.dirty {
                    if let Err(e) = cache_writeback_entry(entry) {
                        if result == 0 {
                            result = e;
                        }
                    }
                }
            }
        }
    }
    CACHE_LOCK.unlock(flags);
    result
}

fn cache_mark_dirty(ino: u64, index: u64) {
    let flags = CACHE_LOCK.lock();
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            for entry in cache.iter_mut() {
                if entry.ino == ino && entry.index == index {
                    entry.dirty = true;
                }
            }
        }
    }
    CACHE_LOCK.unlock(flags);
}

/// Drop every cached page of a file (unlink/truncate): dirty
/// data that was never written back is discarded, mapped frames
/// survive on their PTE references. Documented deviation from
/// POSIX keep-alive semantics, matching the FAT handle model.
pub fn cache_invalidate_ino(ino: u64) {
    let flags = CACHE_LOCK.lock();
    let mut dropped = alloc::vec::Vec::new();
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            let mut i = 0;
            while i < cache.len() {
                if cache[i].ino == ino {
                    dropped.push(cache.remove(i).frame);
                } else {
                    i += 1;
                }
            }
        }
    }
    CACHE_LOCK.unlock(flags);
    for f in dropped {
        frame_ref_dec(f);
    }
}

/// Drop the whole page cache (0.24.0: the mounted USB disk was
/// removed and a different one is being mounted in its place;
/// cached pages belong to the old volume). Dirty pages are
/// discarded — their disk is gone. Callers must not hold
/// DISK_LOCK (lock order is CACHE -> DISK, see cache_writeback).
pub fn cache_invalidate_all() {
    let flags = CACHE_LOCK.lock();
    let mut dropped = alloc::vec::Vec::new();
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            for entry in cache.drain(..) {
                dropped.push(entry.frame);
            }
        }
    }
    CACHE_LOCK.unlock(flags);
    if !dropped.is_empty() {
        crate::klog!("[cache] invalidated {} pages (disk replaced)", dropped.len());
    }
    for f in dropped {
        frame_ref_dec(f);
    }
}

/// Rename: the overwritten file's pages (new ino) are dropped,
/// then the moved file's pages follow it to its new identity.
pub fn cache_rename_ino(old_ino: u64, new_ino: u64, new_handle: &crate::storage::FileHandle) {
    if old_ino == new_ino {
        return;
    }
    cache_invalidate_ino(new_ino);
    let flags = CACHE_LOCK.lock();
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            for entry in cache.iter_mut() {
                if entry.ino == old_ino {
                    entry.ino = new_ino;
                    entry.handle = new_handle.clone();
                }
            }
        }
    }
    CACHE_LOCK.unlock(flags);
}

/// Coherence for fd write(): bytes just written through to disk
/// are merged into the cached page when one exists, so mappers
/// and later readers see them. Absent pages are not populated
/// (a later fault reads them from disk).
fn cache_update(ino: u64, offset: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let flags = CACHE_LOCK.lock();
    unsafe {
        if let Some(cache) = &mut *ptr::addr_of_mut!(CACHE) {
            let mut done = 0usize;
            while done < data.len() {
                let pos = offset + done as u64;
                let index = pos / FRAME_SIZE;
                let within = (pos % FRAME_SIZE) as usize;
                let n = (FRAME_SIZE as usize - within).min(data.len() - done);
                for entry in cache.iter_mut() {
                    if entry.ino == ino && entry.index == index {
                        ptr::copy_nonoverlapping(
                            data.as_ptr().add(done),
                            (phys_to_virt(entry.frame) as *mut u8).add(within),
                            n,
                        );
                    }
                }
                done += n;
            }
        }
    }
    CACHE_LOCK.unlock(flags);
}

enum CacheGet {
    /// Frame with one reference owned by the caller.
    Page(u64),
    /// Page is fully past the current EOF (SIGBUS territory).
    PastEof,
    Err(i64),
}

/// Fetch one file page through the cache, reading it from disk
/// on a miss (the partial last page zero-fills past EOF).
fn cache_get(handle: &crate::storage::FileHandle, index: u64) -> CacheGet {
    let ino = handle.ino();
    let flags = CACHE_LOCK.lock();
    // Hit?
    let hit = unsafe {
        let cache = (*ptr::addr_of_mut!(CACHE)).get_or_insert_with(alloc::vec::Vec::new);
        let mut found = None;
        for entry in cache.iter_mut() {
            if entry.ino == ino && entry.index == index {
                entry.last_used = CACHE_SEQ.fetch_add(1, Ordering::Relaxed);
                frame_ref_inc(entry.frame);
                found = Some(entry.frame);
                break;
            }
        }
        found
    };
    if let Some(frame) = hit {
        CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        CACHE_LOCK.unlock(flags);
        return CacheGet::Page(frame);
    }
    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    // Miss: check EOF against the live size, then read the page.
    let mut handle = handle.clone();
    if crate::storage::fs_refresh(&mut handle).is_err() {
        CACHE_LOCK.unlock(flags);
        return CacheGet::Err(-5); // EIO: entry gone (unlinked?)
    }
    if index * FRAME_SIZE >= handle.size as u64 {
        CACHE_LOCK.unlock(flags);
        return CacheGet::PastEof;
    }
    let frame = match alloc_frame_ref() {
        Some(f) => f,
        None => {
            CACHE_LOCK.unlock(flags);
            return CacheGet::Err(ERR_ENOMEM);
        }
    };
    let buf = unsafe {
        core::slice::from_raw_parts_mut(phys_to_virt(frame) as *mut u8, FRAME_SIZE as usize)
    };
    match crate::storage::fs_read(&mut handle, index * FRAME_SIZE, buf) {
        Ok(_) => {
            CACHE_DISK_READS.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => {
            CACHE_LOCK.unlock(flags);
            frame_ref_dec(frame);
            return CacheGet::Err(e.errno());
        }
    }
    // Insert, evicting LRU unmapped pages when over capacity.
    // The new entry holds the allocation reference; the caller
    // gets a second one.
    frame_ref_inc(frame);
    unsafe {
        let cache = (*ptr::addr_of_mut!(CACHE)).get_or_insert_with(alloc::vec::Vec::new);
        cache.push(CacheEntry {
            ino,
            index,
            frame,
            dirty: false,
            last_used: CACHE_SEQ.fetch_add(1, Ordering::Relaxed),
            handle,
        });
        while cache.len() > CACHE_PAGES {
            // Victim: least recently used, not mapped anywhere
            // (refcount 1 = cache only), clean preferred.
            let mut victim: Option<usize> = None;
            for pass in 0..2 {
                let mut best_used = u64::MAX;
                for (i, e) in cache.iter().enumerate() {
                    if e.frame == frame {
                        continue; // never evict the page just fetched
                    }
                    if pass == 0 && e.dirty {
                        continue;
                    }
                    if frame_ref_count(e.frame) > 1 {
                        continue; // mapped: eviction would break sharing
                    }
                    if e.last_used < best_used {
                        best_used = e.last_used;
                        victim = Some(i);
                    }
                }
                if victim.is_some() {
                    break;
                }
            }
            match victim {
                Some(i) => {
                    if cache[i].dirty {
                        let _ = cache_writeback_entry(&mut cache[i]);
                    }
                    let evicted = cache.remove(i);
                    CACHE_EVICTIONS.fetch_add(1, Ordering::Relaxed);
                    frame_ref_dec(evicted.frame);
                }
                None => break, // everything mapped: soft cap exceeded
            }
        }
    }
    CACHE_LOCK.unlock(flags);
    CacheGet::Page(frame)
}


// ---------------------------------------------------------------------------
// Demand paging fault path, shared by the ring-3 #PF handler and
// by kernel copy_from/to_user (which faults syscall buffers in
// instead of returning EFAULT for untouched VMA pages).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Exec,
}

enum FaultResult {
    Handled,
    /// Kill the process with this exit code (128+signal).
    Kill(i64, &'static str),
}

/// Leaf PTE pointer for `va` in `cr3`, when the intermediate
/// tables exist (present or not at the leaf).
fn leaf_pte(cr3: u64, va: u64) -> Option<*mut u64> {
    if va < USER_BASE || va >= USER_LIMIT {
        return None;
    }
    let mut table = cr3;
    for level in 0..3 {
        let shift = 39 - level * 9;
        let entry = unsafe { *(phys_to_virt(table) as *const u64).add(((va >> shift) & 511) as usize) };
        if entry & PTE_P == 0 || entry & PTE_PS != 0 || entry & PTE_U == 0 {
            return None;
        }
        table = entry & PTE_ADDR;
    }
    Some(unsafe { (phys_to_virt(table) as *mut u64).add(((va >> 12) & 511) as usize) })
}

fn invlpg(va: u64) {
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
    }
}

/// Remove one occurrence of `frame` from the owned-frames list
/// (each entry is one reference; the same frame may legitimately
/// appear several times when mapped at several VAs).
fn remove_frame_ref(frames: &mut alloc::vec::Vec<u64>, frame: u64) {
    if let Some(i) = frames.iter().position(|f| *f == frame) {
        frames.swap_remove(i);
    }
}

/// Mark dirty every present shared-file page in `vmas` whose PTE
/// dirty bit is set, so cache writeback knows about stores that
/// happened through the mapping. Caller then cache_writebacks.
fn mark_shared_dirty(cr3: u64, vmas: &[Vma]) {
    for vma in vmas {
        if let VmaKind::File { handle, shared: true, .. } = &vma.kind {
            let mut va = vma.start;
            while va < vma.end {
                if let Some(pte) = leaf_pte(cr3, va) {
                    let entry = unsafe { *pte };
                    if entry & PTE_P != 0 && entry & PTE_DIRTY != 0 {
                        cache_mark_dirty(handle.ino(), vma.file_off_at(va) / FRAME_SIZE);
                    }
                }
                va += FRAME_SIZE;
            }
        }
    }
}

/// Write back shared-mapping stores of a whole address space
/// (exit/exec path): dirty-mark from PTEs, then flush the cache
/// pages of every file that was shared-mapped.
fn writeback_shared(cr3: u64, vmas: &[Vma]) {
    mark_shared_dirty(cr3, vmas);
    let mut inos: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for vma in vmas {
        if let VmaKind::File { handle, shared: true, .. } = &vma.kind {
            if !inos.contains(&handle.ino()) {
                inos.push(handle.ino());
            }
        }
    }
    for ino in inos {
        let _ = cache_writeback(Some(ino));
    }
}

/// Resolve one user page fault. `rsp` is the interrupted user
/// stack pointer for stack-growth checks (0 from kernel copy
/// paths, which skip the proximity check). Never sleeps; disk
/// reads poll. On Kill the caller terminates the process (or
/// returns EFAULT, for syscall buffers).
fn resolve_user_fault(va: u64, access: Access, rsp: u64) -> FaultResult {
    const SIGSEGV: i64 = 128 + 14; // historical #PF kill code
    const SIGBUS: i64 = 128 + 7;
    if va < USER_BASE || va >= USER_LIMIT {
        return FaultResult::Kill(SIGSEGV, "address outside user window");
    }
    let page = va & !(FRAME_SIZE - 1);
    let proc = match current_proc() {
        Some(p) => p,
        None => return FaultResult::Kill(SIGSEGV, "no process"),
    };
    // Two passes at most: a sibling thread may install the page
    // (or COW it) while we fetch from disk.
    for _ in 0..2 {
        let (cr3, vma) = proc.with(|d| {
            (
                d.cr3,
                vma_find(&d.vmas, va).map(|i| d.vmas[i].clone()),
            )
        });
        if cr3 == 0 {
            return FaultResult::Kill(SIGSEGV, "no address space");
        }
        let vma = match vma {
            Some(v) => v,
            None => return FaultResult::Kill(SIGSEGV, "no VMA for address"),
        };
        // Permission check against the VMA (PROT_NONE kills).
        let allowed = match access {
            Access::Read => vma.prot != 0,
            Access::Write => vma.prot & PROT_W != 0,
            Access::Exec => vma.prot & PROT_X != 0,
        };
        if !allowed {
            return FaultResult::Kill(SIGSEGV, "VMA permission denied");
        }
        if vma.grow_down && rsp != 0 && va + 64 * 1024 < rsp {
            return FaultResult::Kill(SIGSEGV, "stack growth too far from rsp");
        }
        // Present page: COW or stale-TLB cases.
        if let Some(pte) = leaf_pte(cr3, page) {
            let entry = unsafe { *pte };
            if entry & PTE_P != 0 {
                let frame = entry & PTE_ADDR;
                if access == Access::Write && entry & PTE_W == 0 {
                    if entry & PTE_COW == 0 {
                        return FaultResult::Kill(SIGSEGV, "write to read-only page");
                    }
                    // COW: sole owner just flips writable; shared
                    // frame gets a private copy.
                    if frame_ref_count(frame) <= 1 {
                        proc.with(|_| {
                            unsafe { *pte = (entry | PTE_W) & !PTE_COW };
                        });
                        invlpg(page);
                        FAULT_COW.fetch_add(1, Ordering::Relaxed);
                        return FaultResult::Handled;
                    }
                    let copy = match alloc_frame_ref() {
                        Some(f) => f,
                        None => return FaultResult::Kill(SIGSEGV, "COW out of frames"),
                    };
                    unsafe {
                        ptr::copy_nonoverlapping(
                            phys_to_virt(frame) as *const u8,
                            phys_to_virt(copy) as *mut u8,
                            FRAME_SIZE as usize,
                        );
                    }
                    let installed = proc.with(|d| {
                        // Re-validate under the lock: VMA still
                        // there, PTE still the COW page we copied.
                        let still = vma_find(&d.vmas, va)
                            .map(|i| d.vmas[i].kind.same_backing(&vma.kind))
                            .unwrap_or(false);
                        if !still {
                            return false;
                        }
                        let cur = unsafe { *pte };
                        if cur & PTE_P == 0 || cur & PTE_ADDR != frame {
                            return false;
                        }
                        if cur & PTE_W != 0 {
                            return true; // sibling already COWed it
                        }
                        unsafe {
                            *pte = (copy & PTE_ADDR)
                                | (cur & (PTE_P | PTE_U | PTE_NX))
                                | PTE_W;
                        }
                        remove_frame_ref(&mut d.frames, frame);
                        d.frames.push(copy);
                        true
                    });
                    if installed {
                        // If a sibling beat us, our copy is spare.
                        let cur = unsafe { *pte };
                        if cur & PTE_ADDR != copy {
                            frame_ref_dec(copy);
                        } else {
                            frame_ref_dec(frame);
                        }
                        invlpg(page);
                        FAULT_COW.fetch_add(1, Ordering::Relaxed);
                        return FaultResult::Handled;
                    }
                    frame_ref_dec(copy);
                    continue; // state changed: re-evaluate once
                }
                // Present and access is permitted by the PTE
                // itself (stale TLB after a sibling's COW or
                // mprotect): drop the stale entry and retry.
                let pte_allows = match access {
                    Access::Read => entry & PTE_U != 0,
                    Access::Write => entry & PTE_W != 0,
                    Access::Exec => entry & PTE_NX == 0,
                };
                if pte_allows {
                    invlpg(page);
                    return FaultResult::Handled;
                }
                return FaultResult::Kill(SIGSEGV, "page protection denied");
            }
        }
        // Not present: demand-page it in.
        let (frame, leaf_flags) = match demand_frame(&vma, page, access) {
            Ok(v) => v,
            Err(FaultResult::Kill(code, why)) => {
                if code == SIGBUS {
                    FAULT_SIGBUS.fetch_add(1, Ordering::Relaxed);
                }
                return FaultResult::Kill(code, why);
            }
            Err(_) => unreachable!(),
        };
        // Install under the process lock, re-validating the VMA
        // (a sibling munmap/mprotect may have raced the fetch).
        let mut table_frames = alloc::vec::Vec::new();
        let installed = proc.with(|d| {
            let still = vma_find(&d.vmas, va)
                .map(|i| {
                    let cur = &d.vmas[i];
                    cur.kind.same_backing(&vma.kind)
                        && match access {
                            Access::Read => cur.prot != 0,
                            Access::Write => cur.prot & PROT_W != 0,
                            Access::Exec => cur.prot & PROT_X != 0,
                        }
                })
                .unwrap_or(false);
            if !still || d.cr3 != cr3 {
                return false;
            }
            if let Some(pte) = leaf_pte(cr3, page) {
                if unsafe { *pte } & PTE_P != 0 {
                    return false; // sibling installed it first
                }
            }
            match map_user_page_flags(cr3, page, frame, leaf_flags, &mut table_frames) {
                Some(()) => {
                    d.frames.push(frame);
                    d.frames.extend_from_slice(&table_frames);
                    true
                }
                None => false,
            }
        });
        if installed {
            invlpg(page);
            FAULT_DEMAND.fetch_add(1, Ordering::Relaxed);
            return FaultResult::Handled;
        }
        frame_ref_dec(frame);
        // Table frames stay linked from the PML4 if any were
        // created; keep them owned by the process.
        if !table_frames.is_empty() {
            proc.with(|d| d.frames.extend_from_slice(&table_frames));
        }
        // Loop once more: the page may now be present (sibling)
        // or the VMA gone (then we kill with SIGSEGV).
    }
    FaultResult::Kill(SIGSEGV, "fault did not resolve")
}

/// Produce the frame + leaf flags for a not-present page in
/// `vma`. The returned frame carries one caller reference,
/// consumed by installing the PTE.
fn demand_frame(vma: &Vma, page: u64, access: Access) -> Result<(u64, u64), FaultResult> {
    const SIGBUS: i64 = 128 + 7;
    const SIGSEGV: i64 = 128 + 14; // historical #PF kill code
    let nx = if vma.prot & PROT_X != 0 { 0 } else { PTE_NX };
    match &vma.kind {
        VmaKind::Anon { .. } => {
            let frame = alloc_frame_ref()
                .ok_or(FaultResult::Kill(SIGSEGV, "demand out of frames"))?;
            let w = if vma.prot & PROT_W != 0 { PTE_W } else { 0 };
            Ok((frame, PTE_U | w | nx))
        }
        VmaKind::Embedded {
            base,
            len,
            off,
            valid_end,
        } => {
            let frame = alloc_frame_ref()
                .ok_or(FaultResult::Kill(SIGSEGV, "demand out of frames"))?;
            // Copy the file bytes that fall into this page; the
            // rest (bss tail / past valid_end) stays zero.
            let src_off = off + (page - vma.start);
            let valid_here = if *valid_end > page {
                (*valid_end - page).min(FRAME_SIZE)
            } else {
                0
            };
            let avail = len.saturating_sub(src_off).min(valid_here);
            if avail > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        (base + src_off) as *const u8,
                        phys_to_virt(frame) as *mut u8,
                        avail as usize,
                    );
                }
            }
            let w = if vma.prot & PROT_W != 0 { PTE_W } else { 0 };
            Ok((frame, PTE_U | w | nx))
        }
        VmaKind::File {
            handle,
            shared,
            elf_valid_end,
            ..
        } => {
            let file_off = vma.file_off_at(page);
            let index = file_off / FRAME_SIZE;
            // ELF bss: page fully past the file bytes is anon.
            if *elf_valid_end != u64::MAX && page >= *elf_valid_end {
                let frame = alloc_frame_ref()
                    .ok_or(FaultResult::Kill(SIGSEGV, "demand out of frames"))?;
                let w = if vma.prot & PROT_W != 0 { PTE_W } else { 0 };
                return Ok((frame, PTE_U | w | nx));
            }
            let cache_frame = match cache_get(handle, index) {
                CacheGet::Page(f) => f,
                CacheGet::PastEof => {
                    return Err(FaultResult::Kill(SIGBUS, "file page past EOF"));
                }
                CacheGet::Err(_) => {
                    return Err(FaultResult::Kill(SIGBUS, "file page read failed"));
                }
            };
            // ELF straddle page: private copy, zero the tail
            // past the segment's file bytes.
            let straddle = *elf_valid_end != u64::MAX
                && *elf_valid_end > page
                && *elf_valid_end < page + FRAME_SIZE;
            if *shared {
                let w = if vma.prot & PROT_W != 0 { PTE_W } else { 0 };
                return Ok((cache_frame, PTE_U | w | nx));
            }
            if access == Access::Write || straddle {
                // Private copy (COW materialised immediately).
                let copy = match alloc_frame_ref() {
                    Some(f) => f,
                    None => {
                        frame_ref_dec(cache_frame);
                        return Err(FaultResult::Kill(SIGSEGV, "demand out of frames"));
                    }
                };
                unsafe {
                    ptr::copy_nonoverlapping(
                        phys_to_virt(cache_frame) as *const u8,
                        phys_to_virt(copy) as *mut u8,
                        FRAME_SIZE as usize,
                    );
                    if straddle {
                        let tail = (*elf_valid_end - page) as usize;
                        ptr::write_bytes(
                            (phys_to_virt(copy) as *mut u8).add(tail),
                            0,
                            FRAME_SIZE as usize - tail,
                        );
                    }
                }
                frame_ref_dec(cache_frame);
                let w = if vma.prot & PROT_W != 0 { PTE_W } else { 0 };
                return Ok((copy, PTE_U | w | nx));
            }
            // Read/exec on a private mapping: share the cache
            // frame read-only; COW bit arms the write copy.
            let cow = if vma.prot & PROT_W != 0 { PTE_COW } else { 0 };
            Ok((cache_frame, PTE_U | cow | nx))
        }
    }
}

/// Fault a user page in for a kernel copy (syscall buffer).
/// Returns false when the address is not legitimately accessible
/// (the caller reports EFAULT; the process is not killed).
fn ensure_user_page(va: u64, write: bool) -> bool {
    if translate_user_perm(va, write).is_some() {
        return true;
    }
    // A present COW page also needs resolving for write copies:
    // translate fails on the missing W bit, resolve copies it.
    matches!(
        resolve_user_fault(
            va,
            if write { Access::Write } else { Access::Read },
            0
        ),
        FaultResult::Handled
    ) && translate_user_perm(va, write).is_some()
}


// ---------------------------------------------------------------------------
// File syscalls. The fd table lives in the shared process state
// (CLONE_FILES): every access takes the per-process lock, handles
// are cloned out, the disk op runs unlocked (storage has its own
// lock), and file offsets are written back as deltas so concurrent
// readers/writers on one fd share the offset like Linux. New fds
// are reserved atomically (placeholder) so two threads opening at
// once cannot claim the same slot.
// ---------------------------------------------------------------------------

fn current_fd(fd: u64) -> Option<OpenFd> {
    if fd as usize >= MAX_FDS {
        return None;
    }
    current_proc()?.with(|d| d.fds[fd as usize].clone())
}

fn store_fd(fd: u64, value: Option<OpenFd>) {
    if fd as usize >= MAX_FDS {
        return;
    }
    if let Some(p) = current_proc() {
        p.with(|d| d.fds[fd as usize] = value);
    }
}

/// Remove and return the fd slot's contents (close/dup2). The caller
/// owns the returned fd and must pipe_unref it.
fn take_fd(fd: u64) -> Option<OpenFd> {
    if fd as usize >= MAX_FDS {
        return None;
    }
    current_proc()?.with(|d| d.fds[fd as usize].take())
}

/// Atomically claim the lowest free fd slot with a placeholder.
/// The caller must replace it with the real fd or clear it
/// (store_fd(fd, None)) on failure.
fn reserve_fd() -> Option<u64> {
    current_proc()?.with(|d| {
        for (i, slot) in d.fds.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(OpenFd::DevNull); // placeholder
                return Some(i as u64);
            }
        }
        None
    })
}

/// Advance a file/virtual fd's shared offset by `delta` after a
/// completed transfer (no-op if the fd was closed/replaced
/// meanwhile). Returns the new offset.
fn fd_advance_offset(fd: u64, delta: u64) -> u64 {
    match current_proc() {
        Some(p) => p.with(|d| match &mut d.fds[fd as usize] {
            Some(OpenFd::File { offset, .. }) | Some(OpenFd::Virtual { offset, .. }) => {
                *offset += delta;
                *offset
            }
            _ => 0,
        }),
        None => 0,
    }
}

/// Set a file/virtual fd's shared offset absolutely (lseek,
/// O_APPEND write landing).
fn fd_set_offset(fd: u64, value: u64) {
    if let Some(p) = current_proc() {
        p.with(|d| match &mut d.fds[fd as usize] {
            Some(OpenFd::File { offset, .. }) | Some(OpenFd::Virtual { offset, .. }) => {
                *offset = value;
            }
            _ => {}
        });
    }
}

fn sys_open(path_ptr: u64, flags: u64) -> i64 {
    let path = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_cwd_path(&path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    sys_open_resolved(&path, flags)
}

/// Open an already-canonicalised absolute path. The handle
/// remembers it, which is what later dirfd-relative opens and
/// fchdir resolve against.
fn sys_open_resolved(path: &str, flags: u64) -> i64 {
    let access = flags & 3;
    if access == 3 {
        return ERR_EINVAL;
    }
    let open_flags = crate::storage::OpenFlags {
        read: access == 0 || access == 2,
        write: access == 1 || access == 2,
        create: flags & 64 != 0,    // O_CREAT
        excl: flags & 128 != 0,     // O_EXCL
        trunc: flags & 512 != 0,    // O_TRUNC
        append: flags & 1024 != 0,  // O_APPEND
        nofollow: flags & 0o400000 != 0, // O_NOFOLLOW
    };
    // Reserve an fd before creating/truncating anything (atomic
    // across threads sharing the table).
    let fd = match reserve_fd() {
        Some(f) => f,
        None => return ERR_EMFILE,
    };
    match crate::storage::fs_open(path, open_flags) {
        Ok(handle) => {
            crate::klog!("[file] open {} -> fd {}", path, fd);
            store_fd(fd, Some(OpenFd::File { handle, offset: 0 }));
            fd as i64
        }
        Err(e) => {
            store_fd(fd, None);
            e.errno()
        }
    }
}

fn sys_read(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    sys_read_off(fd, buf_ptr, len, None)
}

/// `at` = explicit offset (pread): the shared fd offset is
/// neither read nor moved, so concurrent threads cannot disturb
/// each other the way lseek+read+restore would.
fn sys_read_off(fd: u64, buf_ptr: u64, len: u64, at: Option<u64>) -> i64 {
    if len > 64 * 1024 {
        return ERR_EINVAL;
    }
    let len = len as usize;
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::PipeWrite(_)) => ERR_EBADF,
        Some(OpenFd::Tty {
            readable: false, ..
        }) => ERR_EBADF,
        Some(OpenFd::PipeRead(id)) => {
            if len == 0 {
                return 0;
            }
            if !validate_user_range(buf_ptr, len, true) {
                return ERR_EFAULT;
            }
            // Blocking: sleep-poll until data arrives or the last
            // writer closes (EOF). Polling at timer granularity is
            // the wait queue (no wait queues yet).
            loop {
                let mut chunk = [0u8; 1024];
                let mut n = 0usize;
                let eof: bool;
                let flags = PIPE_LOCK.lock();
                unsafe {
                    match &mut (*ptr::addr_of_mut!(PIPES))[id as usize] {
                        Some(p) => {
                            n = len.min(p.len).min(chunk.len());
                            for i in 0..n {
                                chunk[i] = p.buf[(p.head + i) % PIPE_CAP];
                            }
                            p.head = (p.head + n) % PIPE_CAP;
                            p.len -= n;
                            eof = n == 0 && p.writers == 0;
                        }
                        None => eof = true, // pipe already freed
                    }
                }
                PIPE_LOCK.unlock(flags);
                if n > 0 {
                    return if copy_to_user(buf_ptr, &chunk[..n]) {
                        n as i64
                    } else {
                        ERR_EFAULT
                    };
                }
                if eof {
                    return 0;
                }
                if sig_eintr_pending() {
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
        }
        Some(OpenFd::DevNull) => 0,
        Some(OpenFd::DevZero) => {
            let zeros = alloc::vec![0u8; len];
            if copy_to_user(buf_ptr, &zeros) {
                len as i64
            } else {
                ERR_EFAULT
            }
        }
        Some(OpenFd::Tty {
            id,
            master,
            nonblock,
            ..
        }) => {
            // TTY read (0.21.0): line discipline semantics —
            // canonical lines, raw VMIN/VTIME, hangup EIO,
            // SIGTTIN for background groups.
            if !validate_user_range(buf_ptr, len, true) {
                return ERR_EFAULT;
            }
            let mut buf = alloc::vec![0u8; len];
            let n = if master {
                tty_master_read(id, nonblock, &mut buf)
            } else {
                tty_slave_read(id, nonblock, &mut buf)
            };
            if n > 0 && !copy_to_user(buf_ptr, &buf[..n as usize]) {
                return ERR_EFAULT;
            }
            n
        }
        Some(OpenFd::Socket(id)) => {
            if !validate_user_range(buf_ptr, len, true) {
                return ERR_EFAULT;
            }
            let mut buf = alloc::vec![0u8; len];
            let n = sock_recv_blocking(id, &mut buf, false);
            if n > 0 && !copy_to_user(buf_ptr, &buf[..n as usize]) {
                return ERR_EFAULT;
            }
            n
        }
        Some(OpenFd::Virtual { kind, offset }) => {
            if !validate_user_range(buf_ptr, len, true) {
                return ERR_EFAULT;
            }
            let content = virtual_file_content(kind);
            let start = (at.unwrap_or(offset) as usize).min(content.len());
            let n = len.min(content.len() - start);
            if !copy_to_user(buf_ptr, &content[start..start + n]) {
                return ERR_EFAULT;
            }
            if at.is_none() {
                fd_advance_offset(fd, n as u64);
            }
            n as i64
        }
        Some(OpenFd::File { mut handle, offset }) => {
            if !handle.readable {
                return ERR_EBADF;
            }
            if handle.is_dir {
                return -21; // EISDIR (use getdents)
            }
            if !validate_user_range(buf_ptr, len, true) {
                return ERR_EFAULT;
            }
            // Read through the page cache (0.19.0): coherent
            // with MAP_SHARED stores that have not reached the
            // disk yet, and populates the cache for later
            // faults/execs of the same file.
            let start = at.unwrap_or(offset);
            let _ = crate::storage::fs_refresh(&mut handle);
            if start >= handle.size as u64 {
                return 0;
            }
            let want = len.min((handle.size as u64 - start) as usize);
            let mut buf = alloc::vec![0u8; want];
            let mut done = 0usize;
            while done < want {
                let pos = start + done as u64;
                match cache_get(&handle, pos / FRAME_SIZE) {
                    CacheGet::Page(frame) => {
                        let within = (pos % FRAME_SIZE) as usize;
                        let n = (FRAME_SIZE as usize - within).min(want - done);
                        unsafe {
                            ptr::copy_nonoverlapping(
                                (phys_to_virt(frame) as *const u8).add(within),
                                buf.as_mut_ptr().add(done),
                                n,
                            );
                        }
                        frame_ref_dec(frame);
                        done += n;
                    }
                    CacheGet::PastEof => break, // shrank under us
                    CacheGet::Err(e) => {
                        return if done > 0 { done as i64 } else { e };
                    }
                }
            }
            if !copy_to_user(buf_ptr, &buf[..done]) {
                return ERR_EFAULT;
            }
            if at.is_none() {
                fd_advance_offset(fd, done as u64);
            }
            done as i64
        }
    }
}

fn sys_write(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    sys_write_off(fd, buf_ptr, len, None)
}

/// `at` = explicit offset (pwrite); shared offset untouched.
/// O_APPEND still wins over `at`, like Linux.
fn sys_write_off(fd: u64, buf_ptr: u64, len: u64, at: Option<u64>) -> i64 {
    if len > 64 * 1024 {
        return ERR_EINVAL;
    }
    let len = len as usize;
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::PipeRead(_)) => ERR_EBADF,
        Some(OpenFd::Tty {
            writable: false, ..
        }) => ERR_EBADF,
        Some(OpenFd::PipeWrite(id)) => {
            if len == 0 {
                return 0;
            }
            if !validate_user_range(buf_ptr, len, false) {
                return ERR_EFAULT;
            }
            // Blocking: feed the ring as the reader drains it.
            // No readers left -> EPIPE (or a short count if some
            // bytes already went through).
            let mut done = 0usize;
            while done < len {
                let want = (len - done).min(1024);
                let mut chunk = [0u8; 1024];
                if !copy_from_user(&mut chunk, buf_ptr + done as u64, want) {
                    return if done > 0 { done as i64 } else { ERR_EFAULT };
                }
                let mut off = 0usize;
                while off < want {
                    let mut wrote = 0usize;
                    let mut broken = false;
                    let flags = PIPE_LOCK.lock();
                    unsafe {
                        match &mut (*ptr::addr_of_mut!(PIPES))[id as usize] {
                            Some(p) => {
                                if p.readers == 0 {
                                    broken = true;
                                } else {
                                    wrote = (want - off).min(PIPE_CAP - p.len);
                                    for i in 0..wrote {
                                        let at = (p.head + p.len + i) % PIPE_CAP;
                                        p.buf[at] = chunk[off + i];
                                    }
                                    p.len += wrote;
                                }
                            }
                            None => broken = true,
                        }
                    }
                    PIPE_LOCK.unlock(flags);
                    if broken {
                        if done + off == 0 {
                            // SIGPIPE for Linux-ABI programs
                            // (0.20.0); the Muse ABI keeps the
                            // plain -EPIPE contract sh relies on.
                            if linux_abi_current() {
                                let _ = send_signal(
                                    current_tgid(),
                                    SIG_PIPE,
                                    Some(current_task_id()),
                                    128,
                                );
                            }
                            return ERR_EPIPE;
                        }
                        return (done + off) as i64;
                    }
                    off += wrote;
                    if wrote == 0 {
                        if done == 0 && sig_eintr_pending() {
                            return ERR_EINTR;
                        }
                        sleep_ms(10); // ring full: wait for reader
                    }
                }
                done += want;
            }
            done as i64
        }
        Some(OpenFd::DevNull) | Some(OpenFd::DevZero) => {
            if validate_user_range(buf_ptr, len, false) {
                len as i64
            } else {
                ERR_EFAULT
            }
        }
        Some(OpenFd::Tty {
            id,
            master,
            nonblock,
            ..
        }) => {
            // TTY write (0.21.0): master writes feed the slave
            // line discipline; slave/console writes go through
            // output post-processing (OPOST/ONLCR, TOSTOP).
            if len > 4096 {
                return ERR_EINVAL; // tty writes stay bounded
            }
            let mut buf = [0u8; 4096];
            if !copy_from_user(&mut buf, buf_ptr, len) {
                return ERR_EFAULT;
            }
            if master {
                tty_input(id, &buf[..len]);
                len as i64
            } else {
                tty_slave_write(id, nonblock, &buf[..len])
            }
        }
        Some(OpenFd::Socket(id)) => {
            let mut buf = alloc::vec![0u8; len];
            if !copy_from_user(&mut buf, buf_ptr, len) {
                return ERR_EFAULT;
            }
            sock_send_blocking(id, &buf, None)
        }
        Some(OpenFd::Virtual { .. }) => ERR_EBADF,
        Some(OpenFd::File { mut handle, offset }) => {
            if !handle.writable {
                return ERR_EBADF;
            }
            if handle.is_dir {
                return -21; // EISDIR
            }
            let mut buf = alloc::vec![0u8; len];
            if !copy_from_user(&mut buf, buf_ptr, len) {
                return ERR_EFAULT;
            }
            let pos = if handle.append {
                // Another thread may have grown the file since
                // this handle was cloned out; refresh first.
                let _ = crate::storage::fs_refresh(&mut handle);
                handle.size as u64
            } else {
                at.unwrap_or(offset)
            };
            match crate::storage::fs_write(&mut handle, pos, &buf) {
                Ok(n) => {
                    // Merge into cached pages so mappers and
                    // later readers see the new bytes (the disk
                    // copy is already write-through).
                    cache_update(handle.ino(), pos, &buf[..n]);
                    // Write back the refreshed size so fstat and
                    // later appends see it; move the shared offset
                    // by delta (absolute for append landing).
                    if let Some(p) = current_proc() {
                        p.with(|d| {
                            if let Some(OpenFd::File {
                                handle: stored,
                                offset: stored_off,
                            }) = &mut d.fds[fd as usize]
                            {
                                stored.size = handle.size;
                                if handle.append {
                                    *stored_off = pos + n as u64;
                                } else if at.is_none() {
                                    *stored_off += n as u64;
                                }
                            }
                        });
                    }
                    n as i64
                }
                Err(e) => e.errno(),
            }
        }
    }
}

fn sys_close(fd: u64) -> i64 {
    match take_fd(fd) {
        None => ERR_EBADF,
        Some(f) => {
            if let OpenFd::File { handle, .. } = &f {
                // close is a writeback point for MAP_SHARED
                // stores of this file (0.19.0).
                if let Some(p) = current_proc() {
                    let (cr3, vmas) = p.with(|d| (d.cr3, d.vmas.clone()));
                    mark_shared_dirty(cr3, &vmas);
                }
                let _ = cache_writeback(Some(handle.ino()));
            }
            pipe_unref(&f);
            0
        }
    }
}

fn sys_pipe(fds_ptr: u64) -> i64 {
    if !validate_user_range(fds_ptr, 8, true) {
        return ERR_EFAULT;
    }
    let rfd = match reserve_fd() {
        Some(f) => f,
        None => return ERR_EMFILE,
    };
    let wfd = match reserve_fd() {
        Some(f) => f,
        None => {
            store_fd(rfd, None);
            return ERR_EMFILE;
        }
    };
    let id = match pipe_alloc() {
        Some(i) => i,
        None => {
            store_fd(rfd, None);
            store_fd(wfd, None);
            return ERR_ENFILE;
        }
    };
    store_fd(rfd, Some(OpenFd::PipeRead(id)));
    store_fd(wfd, Some(OpenFd::PipeWrite(id)));
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
    out[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
    if copy_to_user(fds_ptr, &out) {
        crate::klog!("[pipe] pipe {} -> fds {} (read) {} (write)", id, rfd, wfd);
        0
    } else {
        // Roll back: closing both ends frees the pipe.
        if let Some(f) = take_fd(rfd) {
            pipe_unref(&f);
        }
        if let Some(f) = take_fd(wfd) {
            pipe_unref(&f);
        }
        ERR_EFAULT
    }
}

fn sys_dup(old: u64) -> i64 {
    let f = match current_fd(old) {
        Some(f) => f,
        None => return ERR_EBADF,
    };
    let new = match reserve_fd() {
        Some(n) => n,
        None => return ERR_EMFILE,
    };
    pipe_ref(&f);
    store_fd(new, Some(f));
    new as i64
}

fn sys_dup2(old: u64, new: u64) -> i64 {
    if new as usize >= MAX_FDS {
        return ERR_EBADF;
    }
    let f = match current_fd(old) {
        Some(f) => f,
        None => return ERR_EBADF,
    };
    if old == new {
        return new as i64;
    }
    if let Some(prev) = take_fd(new) {
        pipe_unref(&prev);
    }
    pipe_ref(&f);
    store_fd(new, Some(f));
    new as i64
}

fn sys_lseek(fd: u64, off: i64, whence: u64) -> i64 {
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::File { mut handle, offset }) => {
            if handle.is_dir && whence != 0 {
                // Directory offset is a getdents index; only rewind.
                if off == 0 && whence == 0 {
                    fd_set_offset(fd, 0);
                    return 0;
                }
                return ERR_EINVAL;
            }
            if whence == 2 {
                let _ = crate::storage::fs_refresh(&mut handle);
            }
            let base: i64 = match whence {
                0 => 0,
                1 => offset as i64,
                2 => handle.size as i64,
                _ => return ERR_EINVAL,
            };
            let new = base.checked_add(off).unwrap_or(-1);
            if new < 0 || new > 64 * 1024 * 1024 {
                return ERR_EINVAL;
            }
            fd_set_offset(fd, new as u64);
            new
        }
        Some(_) => ERR_ESPIPE,
    }
}

fn write_stat(buf_ptr: u64, size: u32, is_dir: bool) -> i64 {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&(size as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&(is_dir as u64).to_le_bytes());
    if copy_to_user(buf_ptr, &buf) {
        0
    } else {
        ERR_EFAULT
    }
}

fn sys_getdents(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    // 64-byte records: name[48] NUL-padded, u64 size, u64 kind
    // (0=file, 1=dir, 2=symlink; was is_dir before 0.17.0).
    const REC: usize = 64;
    if len < REC as u64 || len > 64 * 1024 {
        return ERR_EINVAL;
    }
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::File { handle, offset }) => {
            if !handle.is_dir {
                return -20; // ENOTDIR
            }
            let entries = match crate::storage::fs_list_handle(&handle) {
                Ok(e) => e,
                Err(e) => return e.errno(),
            };
            let max_recs = (len as usize) / REC;
            let start = offset as usize;
            if start >= entries.len() {
                return 0;
            }
            let count = max_recs.min(entries.len() - start);
            let mut buf = alloc::vec![0u8; count * REC];
            for (i, e) in entries[start..start + count].iter().enumerate() {
                let rec = &mut buf[i * REC..(i + 1) * REC];
                let name = e.name.as_bytes();
                let n = name.len().min(47);
                rec[..n].copy_from_slice(&name[..n]);
                rec[48..56].copy_from_slice(&(e.size as u64).to_le_bytes());
                rec[56..64].copy_from_slice(&(if e.is_symlink { 2u64 } else { e.is_dir as u64 }).to_le_bytes());
            }
            if !copy_to_user(buf_ptr, &buf) {
                return ERR_EFAULT;
            }
            fd_advance_offset(fd, count as u64);
            (count * REC) as i64
        }
        Some(_) => -20, // ENOTDIR
    }
}

// ---------------------------------------------------------------------------
// Process syscalls: fork / execve / waitpid.
// ---------------------------------------------------------------------------

/// Share the user subtree of a page table into a fresh PML4
/// copy-on-write (0.19.0): every present user leaf is mapped in
/// the child with a new frame reference; writable private pages
/// are downgraded to read-only+COW in both parent and child, so
/// the first writer copies. Shared mappings (MAP_SHARED file or
/// anon) stay writable and truly shared. Untouched demand pages
/// have no PTE to copy — the cloned VMA list faults them in
/// independently in each process. `level` 1 = PDPT, 3 = PT
/// (leaves). Returns false on frame exhaustion / unexpected
/// huge pages; the caller frees `frames` (which owns every
/// reference taken here). Caller holds the process lock.
fn cow_user_subtree(
    table: u64,
    level: u32,
    va_base: u64,
    new_pml4: u64,
    frames: &mut alloc::vec::Vec<u64>,
    pages: &mut usize,
    vmas: &[Vma],
    downgraded: &mut bool,
) -> bool {
    let shift = 39 - level * 9;
    for idx in 0..512u64 {
        let entry_ptr =
            unsafe { (phys_to_virt(table) as *mut u64).add(idx as usize) };
        let entry = unsafe { *entry_ptr };
        if entry & PTE_P == 0 {
            continue;
        }
        if level < 3 && entry & PTE_U == 0 {
            continue; // supervisor subtree: not user memory
        }
        let va = va_base + (idx << shift);
        if level == 3 {
            // Leaf: U may be clear for PROT_NONE pages; those are
            // still user pages and must be inherited.
            let frame = entry & PTE_ADDR;
            let shared = vma_find(vmas, va)
                .map(|i| vmas[i].kind.shared())
                .unwrap_or(false);
            let mut leaf_flags = entry & (PTE_U | PTE_W | PTE_NX | PTE_COW);
            if entry & PTE_W != 0 && !shared {
                leaf_flags = (leaf_flags & !PTE_W) | PTE_COW;
                // Downgrade the parent's PTE too; the caller
                // shoots down stale writable TLB entries after
                // releasing the process lock.
                unsafe { *entry_ptr = (entry & !PTE_W) | PTE_COW };
                *downgraded = true;
            }
            frame_ref_inc(frame);
            frames.push(frame);
            if map_user_page_flags(new_pml4, va, frame, leaf_flags, frames).is_none() {
                return false;
            }
            *pages += 1;
        } else {
            if entry & PTE_PS != 0 {
                return false; // no huge user pages in our layout
            }
            if !cow_user_subtree(
                entry & PTE_ADDR,
                level + 1,
                va,
                new_pml4,
                frames,
                pages,
                vmas,
                downgraded,
            ) {
                return false;
            }
        }
    }
    true
}

/// fork(), and the child half of clone(CLONE_VM|CLONE_VFORK)
/// when `child_rsp` is set: the address space is shared
/// copy-on-write (no shared VM, parent not suspended — safer
/// than real vfork, and musl's posix_spawn child only touches
/// its own stack/args before execve, so the deviation is
/// invisible; documented). The child resumes at the clone
/// return address with rax=0 on the stack musl prepared.
fn sys_fork(frame: &SyscallFrame) -> i64 {
    sys_fork_rsp(frame, None)
}

fn sys_fork_rsp(frame: &SyscallFrame, child_rsp: Option<u64>) -> i64 {
    let cur = current_task_id();
    let (name, proc, fs_base, linux_abi, sigmask) = {
        let flags = SCHED_LOCK.lock();
        let snap = unsafe {
            match &(*ptr::addr_of!(TASKS))[cur] {
                Some(t) if t.cr3 != 0 => Some((
                    t.name,
                    t.proc.clone(),
                    t.fs_base,
                    t.linux_abi,
                    t.sigmask,
                )),
                _ => None,
            }
        };
        SCHED_LOCK.unlock(flags);
        match snap {
            Some((n, Some(p), f, l, s)) => (n, p, f, l, s),
            _ => return ERR_EINVAL,
        }
    };
    // Share the address space copy-on-write under the process
    // lock, so a sibling thread cannot mmap/munmap pages out
    // from under the walk. Only the calling thread exists in
    // the child (Linux fork); sibling threads' concurrent
    // writes to memory are not synchronised, exactly as on
    // Linux. One documented race: a sibling writing through a
    // stale writable TLB entry in the window between the COW
    // downgrade and the shootdown below can leak its store
    // into the child's snapshot.
    let mut frames = alloc::vec::Vec::new();
    let mut pages = 0usize;
    let mut downgraded = false;
    let (child_cr3, brk_base, brk_cur, brk_max, mmap_next, mut fds, child_cwd, child_vmas, child_pgid, child_sid, child_actions, child_ctty) = {
        let copied = proc.with(|d| {
            let parent_cr3 = d.cr3;
            let child_vmas = d.vmas.clone();
            let result = (|| -> Option<u64> {
                let pml4 = new_user_pml4(&mut frames)?;
                let pdpt_entry = unsafe { *(phys_to_virt(parent_cr3) as *const u64).add(1) };
                if pdpt_entry & PTE_P != 0
                    && !cow_user_subtree(
                        pdpt_entry & PTE_ADDR,
                        1,
                        USER_BASE,
                        pml4,
                        &mut frames,
                        &mut pages,
                        &d.vmas,
                        &mut downgraded,
                    )
                {
                    return None;
                }
                Some(pml4)
            })();
            (
                result,
                d.brk_base,
                d.brk_cur,
                d.brk_max,
                d.mmap_next,
                d.fds.clone(),
                d.cwd.clone(),
                child_vmas,
                d.pgid,
                d.sid,
                d.sig_actions.clone(),
                d.ctty,
            )
        });
        match copied.0 {
            Some(c) => (
                c,
                copied.1,
                copied.2,
                copied.3,
                copied.4,
                copied.5,
                copied.6,
                copied.7,
                copied.8,
                copied.9,
                copied.10,
                copied.11,
            ),
            None => {
                free_user_frames(&frames);
                if downgraded {
                    tlb_shootdown(u64::MAX);
                }
                return ERR_ENOMEM;
            }
        }
    };
    if downgraded {
        // Parent PTEs went read-only+COW: drop stale writable
        // TLB entries on every CPU before anyone writes again.
        tlb_shootdown(u64::MAX);
    }
    // The child inherits the fd table: pipe ends gain a reference.
    // Record them so a spawn failure can roll the counts back.
    let mut inherited_pipes: alloc::vec::Vec<OpenFd> = alloc::vec::Vec::new();
    for fd in fds.iter().flatten() {
        if matches!(
            fd,
            OpenFd::PipeRead(_)
                | OpenFd::PipeWrite(_)
                | OpenFd::Socket(_)
                | OpenFd::Tty { .. }
        ) {
            pipe_ref(fd);
            inherited_pipes.push(fd.clone());
        }
    }
    let regs = UserRegs {
        rax: 0, // fork returns 0 in the child
        rbx: frame.rbx,
        rcx: frame.rcx,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.r11,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rsp: child_rsp.unwrap_or(frame.user_rsp),
        // IF on, TF off, reserved bit set.
        rflags: (frame.r11 | 0x202) & !0x100,
    };
    let space = UserSpace {
        cr3: child_cr3,
        frames,
        entry: frame.rcx,
        rsp: child_rsp.unwrap_or(frame.user_rsp),
        brk_base,
        brk_cur,
        brk_max,
        mmap_next,
        // The child's parent is this process (tgid), whichever
        // thread called fork.
        parent: current_tgid(),
        fds: Some(core::mem::take(&mut fds)),
        fork_regs: Some(regs),
        fs_base,
        linux_abi,
        shared: None,
        settid_ptr: 0,
        clear_tid: 0,
        sigmask,
        pgid: child_pgid,
        sid: child_sid,
        ctty: child_ctty,
        sig_actions: child_actions,
        cwd: child_cwd,
        vmas: child_vmas,
    };
    match spawn_inner(name, user_task_entry, 0, Some(space), -1, false) {
        Some(id) => {
            crate::klog!(
                "[proc] fork: task {} -> child {} ({} user pages shared COW)",
                cur, id, pages
            );
            id as i64
        }
        None => {
            for fd in inherited_pipes.iter() {
                pipe_unref(fd);
            }
            ERR_ENOMEM
        }
    }
}

/// clone() with CLONE_THREAD: create a thread sharing this
/// process (address space, fd table, brk/mmap state). The child
/// resumes at the syscall return address with rax=0 on the stack
/// musl prepared (arg already pushed), FS base from CLONE_SETTLS,
/// exactly the contract musl's __clone asm expects. Returns the
/// new tid in the parent.
fn sys_clone_thread(
    frame: &SyscallFrame,
    flags: u64,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
) -> i64 {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_FS: u64 = 0x0000_0200;
    const CLONE_FILES: u64 = 0x0000_0400;
    const CLONE_SIGHAND: u64 = 0x0000_0800;
    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    // Linux requires VM|FILES|SIGHAND with CLONE_THREAD; FS and
    // SYSVSEM/DETACHED are accepted (no cwd/semaphores to share).
    if flags & (CLONE_VM | CLONE_FILES | CLONE_SIGHAND)
        != (CLONE_VM | CLONE_FILES | CLONE_SIGHAND)
    {
        return ERR_EINVAL;
    }
    let _ = CLONE_FS;
    if stack == 0 || !validate_user_range(stack, 8, true) {
        return ERR_EINVAL;
    }
    let cur = current_task_id();
    let (name, proc, fs_base, linux_abi, sigmask) = {
        let irq = SCHED_LOCK.lock();
        let snap = unsafe {
            match &(*ptr::addr_of!(TASKS))[cur] {
                Some(t) if t.cr3 != 0 => Some((
                    t.name,
                    t.proc.clone(),
                    t.fs_base,
                    t.linux_abi,
                    t.sigmask,
                )),
                _ => None,
            }
        };
        SCHED_LOCK.unlock(irq);
        match snap {
            Some((n, Some(p), f, l, s)) => (n, p, f, l, s),
            _ => return ERR_EINVAL,
        }
    };
    // A process already exiting/exec'ing takes no new threads.
    if proc.with(|d| d.group) != GroupState::Running {
        return ERR_EINVAL;
    }
    let regs = UserRegs {
        rax: 0, // clone returns 0 in the child
        rbx: frame.rbx,
        rcx: frame.rcx,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.r11,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rsp: stack,
        rflags: (frame.r11 | 0x202) & !0x100,
    };
    let settid_ptr = if flags & CLONE_PARENT_SETTID != 0 {
        parent_tid
    } else if flags & CLONE_CHILD_SETTID != 0 {
        child_tid
    } else {
        0
    };
    let space = UserSpace {
        cr3: 0, // from shared process
        frames: alloc::vec::Vec::new(),
        entry: frame.rcx,
        rsp: stack,
        brk_base: 0,
        brk_cur: 0,
        brk_max: 0,
        mmap_next: 0,
        parent: 0,
        fds: None,
        fork_regs: Some(regs),
        fs_base: if flags & CLONE_SETTLS != 0 { tls } else { fs_base },
        linux_abi,
        shared: Some(proc),
        settid_ptr,
        clear_tid: if flags & CLONE_CHILD_CLEARTID != 0 {
            child_tid
        } else {
            0
        },
        sigmask,
        pgid: 0, // shared proc: ignored
        sid: 0,
        ctty: -1, // shared proc: ignored
        sig_actions: sig_actions_default(),
        cwd: alloc::string::String::from("/"), // shared proc: ignored
        vmas: alloc::vec::Vec::new(), // shared proc: ignored
    };
    match spawn_inner(name, user_task_entry, 0, Some(space), -1, false) {
        Some(id) => {
            crate::klog!(
                "[thread] clone: task {} -> thread {} (tgid {}, stack {:#x})",
                cur,
                id,
                current_tgid(),
                stack
            );
            id as i64
        }
        None => -11, // EAGAIN: task table full (musl maps to EAGAIN)
    }
}

/// execve(path, argv, envp): replace the current image with an
/// ELF from the FAT disk (embedded sh/hello as fallback when the
/// disk has no such file). The path resolves against the cwd; a
/// bare name (no '/') that is not in the cwd falls back to the
/// root, which is the PATH=/ search the shell relies on after
/// `cd`. envp is copied into kernel memory before anything
/// changes (Linux ABI only; the Muse ABI passes has_envp=false
/// and gets the kernel default environment). Caps: 16 argv
/// entries, 32 env entries, 512 bytes per env entry, 8 KiB of
/// argv+env strings total — beyond that, E2BIG and the old
/// image is untouched. On success this never returns: the task
/// drops into ring 3 at the new entry point with its fd table
/// and cwd intact, which is what makes shell pipelines (dup2
/// then exec) work. On failure -errno is returned.
fn sys_exec(path_ptr: u64, argv_ptr: u64, envp_ptr: u64, has_envp: bool) -> i64 {
    let raw_path = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_cwd_path(&raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Copy argv/envp strings into kernel memory first.
    let mut argv: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    if argv_ptr != 0 {
        for i in 0..17u64 {
            let mut raw = [0u8; 8];
            if !copy_from_user(&mut raw, argv_ptr + i * 8, 8) {
                return ERR_EFAULT;
            }
            let ptr = u64::from_le_bytes(raw);
            if ptr == 0 {
                break;
            }
            if i == 16 {
                return ERR_E2BIG;
            }
            match copy_path_from_user(ptr) {
                Ok(s) => argv.push(s),
                Err(e) => return e,
            }
        }
    }
    let mut envp: Option<alloc::vec::Vec<alloc::string::String>> = None;
    if has_envp {
        let mut env: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
        if envp_ptr != 0 {
            for i in 0..33u64 {
                let mut raw = [0u8; 8];
                if !copy_from_user(&mut raw, envp_ptr + i * 8, 8) {
                    return ERR_EFAULT;
                }
                let ptr = u64::from_le_bytes(raw);
                if ptr == 0 {
                    break;
                }
                if i == 32 {
                    return ERR_E2BIG;
                }
                match copy_cstr_from_user(ptr, 512) {
                    Ok(s) => env.push(s),
                    Err(e) => return e,
                }
            }
        }
        envp = Some(env);
    }
    let total: usize = argv.iter().map(|s| s.len() + 1).sum::<usize>()
        + envp
            .as_ref()
            .map(|e| e.iter().map(|s| s.len() + 1).sum::<usize>())
            .unwrap_or(0);
    if total > 8192 {
        return ERR_E2BIG;
    }
    let base = raw_path.rsplit('/').next().unwrap_or(&raw_path);
    if argv.is_empty() {
        argv.push(alloc::string::String::from(base));
    }
    // Demand-paged exec (0.19.0): open the file and fault its
    // segment pages in through the page cache; the embedded
    // sh/hello images are the no-disk fallback.
    let disk_src = open_elf_disk(&path).ok().or_else(|| {
        // PATH=/ fallback for bare names after `cd` (documented
        // deviation from Linux execve, which never searches).
        if !raw_path.contains('/') && path != alloc::format!("/{}", raw_path) {
            open_elf_disk(&alloc::format!("/{}", raw_path)).ok()
        } else {
            None
        }
    });
    let source: ElfSource = match disk_src {
        Some(s) => s,
        None => {
            let upper: alloc::string::String =
                base.chars().map(|c| c.to_ascii_uppercase()).collect();
            match upper.as_str() {
                "SH" | "SH.ELF" => ElfSource::Embedded(SH_ELF),
                "HELLO" | "HELLO.ELF" => ElfSource::Embedded(HELLO_ELF),
                _ => return ERR_ENOENT,
            }
        }
    };
    let argv_refs: alloc::vec::Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let mut space = match build_elf_space(&source, &argv_refs, envp.as_deref()) {
        Ok(s) => s,
        Err(why) => {
            crate::klog!("[proc] exec {} failed: {}", path, why);
            return if why == "out of frames or conflicting segment pages" {
                ERR_ENOMEM
            } else if why == "interpreter not found" {
                ERR_ENOENT
            } else {
                ERR_ENOEXEC
            };
        }
    };
    // Commit point passed (image built): like Linux, execve
    // terminates every other thread of the process first. They
    // die at their checkpoints (tick from ring 3, syscall entry,
    // futex/sleep wakeup); we wait until we are the last thread
    // before freeing the old address space under them.
    let cur = current_task_id();
    if let Some(proc) = current_proc() {
        let live = proc.with(|d| {
            if d.live_threads > 1 && d.group == GroupState::Running {
                d.group = GroupState::ExecKill;
                d.exec_owner = cur;
            }
            d.live_threads
        });
        if live > 1 {
            crate::klog!(
                "[proc] exec: terminating {} sibling thread(s) first",
                live - 1
            );
            futex_wake_all(current_tgid());
            kick_idle_cpus();
            while proc.with(|d| d.live_threads) > 1 {
                sleep_ms(10);
            }
            proc.with(|d| {
                d.group = GroupState::Running;
                d.exec_owner = 0;
            });
        }
    }
    // Swap the address space, load the new CR3, then free the old
    // image. Kernel mappings are cloned into both PML4s, so
    // kernel code/stack stay reachable throughout. The fd table
    // (in the shared process) survives, as do tgid and parent.
    let short: alloc::string::String = base
        .chars()
        .take(10)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let name: &'static str = alloc::boxed::Box::leak(short.into_boxed_str());
    let (entry, rsp, old_frames, old_cr3, old_vmas) = {
        let flags = SCHED_LOCK.lock();
        let out = unsafe {
            match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                Some(t) => {
                    let (old, old_cr3, old_vmas) = match &t.proc {
                        Some(p) => p.with(|d| {
                            let old = core::mem::replace(
                                &mut d.frames,
                                core::mem::take(&mut space.frames),
                            );
                            let old_cr3 = d.cr3;
                            let old_vmas = core::mem::replace(
                                &mut d.vmas,
                                core::mem::take(&mut space.vmas),
                            );
                            d.cr3 = space.cr3;
                            d.brk_base = space.brk_base;
                            d.brk_cur = space.brk_cur;
                            d.brk_max = space.brk_max;
                            d.mmap_next = space.mmap_next;
                            d.linux_abi = space.linux_abi;
                            // execve signal reset (0.20.0):
                            // caught handlers revert to SIG_DFL,
                            // SIG_IGN dispositions, the pending
                            // mask and pgid/sid survive.
                            for act in d.sig_actions.iter_mut() {
                                if act.handler > 1 {
                                    *act = SIG_ACT_DFL;
                                }
                            }
                            d.alarm_deadline = 0;
                            d.alarm_interval = 0;
                            (old, old_cr3, old_vmas)
                        }),
                        None => (alloc::vec::Vec::new(), 0, alloc::vec::Vec::new()),
                    };
                    t.cr3 = space.cr3;
                    t.entry = space.entry;
                    t.user_rsp = space.rsp;
                    t.name = name;
                    t.fork_regs = None;
                    t.fs_base = 0;
                    t.clear_tid = 0;
                    t.altstack_sp = 0;
                    t.altstack_size = 0;
                    t.sig_suspend_saved = None;
                    t.linux_abi = space.linux_abi;
                    (space.entry, space.rsp, old, old_cr3, old_vmas)
                }
                None => (0, 0, alloc::vec::Vec::new(), 0, alloc::vec::Vec::new()),
            }
        };
        // Switch CR3 while interrupts are still off.
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) space.cr3, options(nostack));
        }
        SCHED_LOCK.unlock(flags);
        out
    };
    // Shared-mapping stores of the old image reach the disk
    // before its frames go back (exec is a writeback point).
    if old_cr3 != 0 {
        writeback_shared(old_cr3, &old_vmas);
    }
    free_user_frames(&old_frames);
    wrmsr(0xC000_0100, 0); // new image starts with no TLS base
    crate::klog!(
        "[proc] exec: task {} now {} ({} bytes, entry {:#x})",
        cur,
        path,
        source.size(),
        entry
    );
    unsafe {
        muse_enter_user(entry, rsp);
    }
    loop {
        hlt();
    }
}

/// One waitable child event (0.20.0 job control).
enum WaitEvent {
    /// (pid, raw exit code, terminating signal or 0)
    Exited(usize, i64, u8),
    /// (pid, stop signal)
    Stopped(usize, u8),
    /// (pid)
    Continued(usize),
}

const WAIT_WNOHANG: u64 = 1;
const WAIT_WUNTRACED_LINUX: u64 = 2;
const WAIT_WCONTINUED_LINUX: u64 = 8;

/// One wait scan: Ok(Some(event)) for a reportable child state
/// change, Ok(None) children exist but nothing reportable,
/// Err(ECHILD) no (matching) children. pid forms follow Linux:
/// >0 that child, -1 any, 0 caller's process group, <-1 that
/// process group. A child whose leader exited but whose threads
/// still run counts as existing, not reapable. Stop/continue
/// reports are consumed exactly once.
fn wait_scan(pid_arg: i64, options: u64) -> Result<Option<WaitEvent>, i64> {
    let cur_tgid = current_tgid();
    let caller_pgid = current_proc().map(|p| p.with(|d| d.pgid)).unwrap_or(0);
    let mut found_child = false;
    let mut event: Option<WaitEvent> = None;
    let flags = SCHED_LOCK.lock();
    unsafe {
        let tasks = &mut *ptr::addr_of_mut!(TASKS);
        for t in tasks.iter_mut().flatten() {
            if t.id != t.tgid {
                continue; // only leaders are waitable
            }
            let (is_child, child_pgid) = match &t.proc {
                Some(p) => p.with(|d| (d.parent == cur_tgid, d.pgid)),
                None => (t.parent == cur_tgid, 0),
            };
            if !is_child || t.tgid == cur_tgid {
                continue;
            }
            let matches = if pid_arg > 0 {
                t.id as i64 == pid_arg
            } else if pid_arg == -1 {
                true
            } else if pid_arg == 0 {
                child_pgid == caller_pgid && caller_pgid != 0
            } else {
                child_pgid as i64 == -pid_arg
            };
            if !matches {
                continue;
            }
            if t.state == TaskState::Finished && t.waited {
                continue; // already reaped: no longer a child
            }
            found_child = true;
            if t.state == TaskState::Finished && !t.exit_deferred && !t.waited {
                t.waited = true;
                event = Some(WaitEvent::Exited(t.id, t.exit_code, t.term_signal));
                break;
            }
            if options & WAIT_WUNTRACED_LINUX != 0 && t.stop_report != 0 {
                let sig = t.stop_report;
                t.stop_report = 0;
                event = Some(WaitEvent::Stopped(t.id, sig));
                break;
            }
            if options & WAIT_WCONTINUED_LINUX != 0 && t.cont_report {
                t.cont_report = false;
                event = Some(WaitEvent::Continued(t.id));
                break;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    if event.is_some() || found_child {
        Ok(event)
    } else {
        Err(ERR_ECHILD)
    }
}

/// waitpid(pid, status*, options): Muse ABI. Options: WNOHANG 1,
/// WUNTRACED 2, WCONTINUED 4 (mapped to the Linux bits inside).
/// Status is the raw exit code (signal death: 128+sig, legacy),
/// -(1000+sig) for a stop report, -2000 for continued.
/// Returns -EINTR when a handler signal interrupts the wait.
fn sys_waitpid(pid_arg: i64, status_ptr: u64, options: u64) -> i64 {
    if status_ptr != 0 && !validate_user_range(status_ptr, 4, true) {
        return ERR_EFAULT;
    }
    let mut linux_opts = 0u64;
    if options & 2 != 0 {
        linux_opts |= WAIT_WUNTRACED_LINUX;
    }
    if options & 4 != 0 {
        linux_opts |= WAIT_WCONTINUED_LINUX;
    }
    let cur = current_task_id();
    loop {
        let (found_child, event) = match wait_scan(pid_arg, linux_opts) {
            Ok(r) => (true, r),
            Err(_) => (false, None),
        };
        if let Some(ev) = event {
            let (id, status) = match ev {
                WaitEvent::Exited(id, code, _) => (id, code),
                WaitEvent::Stopped(id, sig) => (id, -(1000 + sig as i64)),
                WaitEvent::Continued(id) => (id, -2000),
            };
            if status_ptr != 0 {
                let buf = (status as i32).to_le_bytes();
                if !copy_to_user(status_ptr, &buf) {
                    return ERR_EFAULT;
                }
            }
            crate::klog!("[proc] waitpid: task {} child {} status {}", cur, id, status);
            return id as i64;
        }
        if !found_child {
            return ERR_ECHILD;
        }
        if options & WAIT_WNOHANG != 0 {
            return 0;
        }
        if sig_eintr_pending() {
            return ERR_EINTR;
        }
        sleep_ms(10);
    }
}

// ---------------------------------------------------------------------------
// Signals + job control (0.20.0).
//
// Dispositions live in ProcData (shared by threads, inherited by
// fork, caught handlers reset to SIG_DFL by execve, SIG_IGN kept).
// Pending state is a bitmask per thread (tgkill/pthread_kill) plus
// one process-directed mask; standard signals coalesce, RT signals
// (32..64) are accepted with the same coalescing (no queueing —
// documented). SIGKILL/SIGSTOP cannot be caught, blocked or
// ignored.
//
// Delivery points, all on the way back to ring 3 so a handler
// frame can be built on the user stack:
//   * syscall return (both ABIs),
//   * interrupt return (timer/keyboard/mouse) to ring 3,
//   * synchronous faults (#PF SIGSEGV/SIGBUS, other exceptions).
// The frame is the Linux rt frame: [restorer][siginfo 128]
// [ucontext], handler called as (sig, &siginfo, &ucontext) when
// SA_SIGINFO, else (sig). musl supplies __restore_rt as restorer,
// which issues rt_sigreturn; the kernel restores registers and
// the saved mask from the ucontext. XMM state is not saved
// (fpregs = NULL): SysV treats xmm as caller-saved.
//
// Default actions run at send time when unblocked (terminate /
// stop / continue / ignore), so a busy-looping, sleeping or
// stopped process reacts without needing a checkpoint; blocked
// default-action signals stay pending and act at delivery.
// Handler signals stay pending until a delivery point; blocking
// syscall poll loops return EINTR for them unless SA_RESTART
// (then the handler is deferred until the call completes —
// documented deviation; the call itself is never failed).
//
// Job control: pgid/sid per process (fork inherits, fresh spawns
// are their own group/session leaders), foreground pgid per tty
// (0.21.0). The tty line discipline turns VINTR/VSUSP/VQUIT into
// SIGINT/SIGTSTP/SIGQUIT for the foreground group; background
// reads stop with SIGTTIN, TOSTOP writes with SIGTTOU. Stopping
// parks every thread
// (TaskState::Stopped, plus a per-task mirror flag the scheduler
// checks); SIGCONT resumes them. Parents get SIGCHLD and
// waitpid WUNTRACED/WCONTINUED reports.
//
// Locking: SCHED -> PROC as elsewhere. send_signal may be called
// from IRQ context (keyboard, alarm tick): it never allocates and
// every lock it takes is IRQ-off spin, so it cannot deadlock
// against a holder on the same CPU.
// ---------------------------------------------------------------------------

#[allow(dead_code)]
const SIG_HUP: u8 = 1;
const SIG_INT: u8 = 2;
const SIG_QUIT: u8 = 3;
const SIG_ILL: u8 = 4;
const SIG_TRAP: u8 = 5;
#[allow(dead_code)]
const SIG_ABRT: u8 = 6;
const SIG_BUS: u8 = 7;
const SIG_FPE: u8 = 8;
const SIG_KILL: u8 = 9;
#[allow(dead_code)]
const SIG_USR1: u8 = 10;
const SIG_SEGV: u8 = 11;
#[allow(dead_code)]
const SIG_USR2: u8 = 12;
const SIG_PIPE: u8 = 13;
const SIG_ALRM: u8 = 14;
#[allow(dead_code)]
const SIG_TERM: u8 = 15;
const SIG_CHLD: u8 = 17;
const SIG_CONT: u8 = 18;
const SIG_STOP: u8 = 19;
const SIG_TSTP: u8 = 20;
const SIG_TTIN: u8 = 21;
const SIG_TTOU: u8 = 22;
const SIG_URG: u8 = 23;
const SIG_WINCH: u8 = 28;

const SA_NOCLDSTOP: u64 = 1;
#[allow(dead_code)]
const SA_SIGINFO: u64 = 4;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const ERR_EINTR: i64 = -4;
const ERR_ESRCH_SIG: i64 = -3;
const ERR_EPERM_SIG: i64 = -1;

/// Console (tty0) foreground process group (0 = kernel shell
/// itself owns the console; job-control gates stay open).
pub fn set_fg_pgid(pgid: usize) {
    tty_with(0, |t| t.fg_pgid = pgid);
}

fn sig_bit(sig: u8) -> u64 {
    1u64 << (sig - 1)
}

/// Signals that can never be blocked/caught/ignored.
fn sig_uncatchable(sig: u8) -> bool {
    sig == SIG_KILL || sig == SIG_STOP
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigDefault {
    Term,
    Ign,
    Stop,
    Cont,
}

fn sig_default(sig: u8) -> SigDefault {
    match sig {
        SIG_CHLD | SIG_URG | SIG_WINCH => SigDefault::Ign,
        SIG_CONT => SigDefault::Cont,
        SIG_STOP | SIG_TSTP | SIG_TTIN | SIG_TTOU => SigDefault::Stop,
        _ => SigDefault::Term,
    }
}

/// Snapshot of one process for signal routing.
struct SigTarget {
    proc: alloc::sync::Arc<ProcShared>,
    tgid: usize,
    parent: usize,
    pgid: usize,
    sid: usize,
    finished: bool,
}

/// Find a process by tgid (leader slot). None = no such process.
fn sig_find_proc(tgid: usize) -> Option<SigTarget> {
    if tgid == 0 || tgid >= MAX_TASKS {
        return None;
    }
    let flags = SCHED_LOCK.lock();
    let out = unsafe {
        match &(*ptr::addr_of!(TASKS))[tgid] {
            Some(t) if t.tgid == tgid => t.proc.as_ref().map(|p| {
                let (parent, pgid, sid) = p.with(|d| (d.parent, d.pgid, d.sid));
                SigTarget {
                    proc: p.clone(),
                    tgid,
                    parent,
                    pgid,
                    sid,
                    finished: t.state == TaskState::Finished,
                }
            }),
            _ => None,
        }
    };
    SCHED_LOCK.unlock(flags);
    out
}

/// Wake threads of `tgid` so they reach a signal checkpoint:
/// sleeping poll loops get their deadline pulled to now, stopped
/// tasks become Ready when `unstick` (SIGKILL/SIGCONT), and one
/// futex waiter of the group is dequeued (its wait returns EINTR
/// or spurious-0 after re-checking, never a lost wakeup for the
/// futex word itself because waiters re-validate the value).
fn sig_wake_threads(tgid: usize, only_tid: Option<usize>, unstick: bool) {
    let flags = SCHED_LOCK.lock();
    let now = ticks();
    unsafe {
        for t in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
            if t.tgid != tgid || t.proc.is_none() {
                continue;
            }
            if let Some(tid) = only_tid {
                if t.id != tid {
                    continue;
                }
            }
            match t.state {
                TaskState::Sleeping => {
                    t.wake_tick = now;
                    t.futex_woken = true;
                }
                TaskState::Stopped if unstick => {
                    t.state = TaskState::Ready;
                    wake_clamp(t);
                }
                _ => {}
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    // Dequeue futex waiters of the target thread(s): a thread
    // blocked in FUTEX_WAIT must observe the signal. Siblings
    // woken this way re-check the futex word and re-wait.
    {
        let flags = FUTEX_LOCK.lock();
        let waiters = unsafe { &mut *ptr::addr_of_mut!(FUTEX_WAITERS) };
        for slot in waiters.iter_mut() {
            let hit = matches!(slot, Some(w) if w.tgid == tgid
                && only_tid.map_or(true, |tid| w.task == tid));
            if hit {
                *slot = None;
            }
        }
        FUTEX_LOCK.unlock(flags);
    }
    kick_idle_cpus();
}

/// Mark every thread of the group stopped/unstopped (mirror flag
/// + proc flag). Returns true if the state actually changed.
fn sig_set_stopped(tgid: usize, stopped: bool) -> bool {
    let target = match sig_find_proc(tgid) {
        Some(t) => t,
        None => return false,
    };
    let changed = target.proc.with(|d| {
        let was = d.stopped;
        d.stopped = stopped;
        was != stopped
    });
    let flags = SCHED_LOCK.lock();
    unsafe {
        for t in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
            if t.tgid == tgid && t.proc.is_some() {
                t.stopped = stopped;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    changed
}

/// Notify the parent of a child state change (exit/stop/cont):
/// SIGCHLD, honouring SA_NOCLDSTOP for stop/cont reports.
fn sig_notify_parent(parent: usize, stop_or_cont: bool) {
    if parent == 0 {
        return;
    }
    if stop_or_cont {
        if let Some(p) = sig_find_proc(parent) {
            let nocl = p
                .proc
                .with(|d| d.sig_actions[(SIG_CHLD - 1) as usize].flags & SA_NOCLDSTOP != 0);
            if nocl {
                return;
            }
        }
    }
    let _ = send_signal(parent, SIG_CHLD, None, 1);
}

/// Terminate a whole process by signal: group-exit with the
/// legacy 128+sig code, term_signal recorded for wait4.
fn sig_kill_process(target: &SigTarget, sig: u8) {
    let code = 128 + sig as i64;
    target.proc.with(|d| {
        if d.group == GroupState::Running {
            d.group = GroupState::Exiting(code);
            d.term_signal = sig;
        }
        d.stopped = false;
    });
    // Unstick stopped/sleeping threads so they hit the group-exit
    // checkpoint now (SIGKILL must work on a stopped process).
    let flags = SCHED_LOCK.lock();
    unsafe {
        for t in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
            if t.tgid == target.tgid && t.proc.is_some() {
                t.stopped = false;
                if t.state == TaskState::Stopped {
                    t.state = TaskState::Ready;
                    wake_clamp(t);
                }
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    sig_wake_threads(target.tgid, None, true);
    futex_wake_all(target.tgid);
    crate::klog!(
        "[sig] process {} terminated by signal {} (exit {})",
        target.tgid,
        sig,
        code
    );
}

/// Stop a whole process (default stop action). Records the
/// waitpid stop report on the leader and notifies the parent.
fn sig_stop_process(target: &SigTarget, sig: u8) {
    // Pending SIGCONT is discarded by a stop, and vice versa.
    target
        .proc
        .with(|d| d.sig_pending &= !sig_bit(SIG_CONT));
    if !sig_set_stopped(target.tgid, true) {
        return; // already stopped
    }
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(leader) = &mut (*ptr::addr_of_mut!(TASKS))[target.tgid] {
            if leader.tgid == target.tgid {
                leader.stop_report = sig;
                leader.cont_report = false;
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    crate::klog!("[sig] process {} stopped by signal {}", target.tgid, sig);
    sig_notify_parent(target.parent, true);
}

/// Continue a stopped process (SIGCONT default action).
fn sig_continue_process(target: &SigTarget) {
    // Pending stop signals are discarded by SIGCONT.
    target.proc.with(|d| {
        d.sig_pending &= !(sig_bit(SIG_STOP)
            | sig_bit(SIG_TSTP)
            | sig_bit(SIG_TTIN)
            | sig_bit(SIG_TTOU));
    });
    // Also drop thread-directed pending stops.
    let flags = SCHED_LOCK.lock();
    unsafe {
        for t in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
            if t.tgid == target.tgid {
                t.sig_pending &= !(sig_bit(SIG_STOP)
                    | sig_bit(SIG_TSTP)
                    | sig_bit(SIG_TTIN)
                    | sig_bit(SIG_TTOU));
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    if sig_set_stopped(target.tgid, false) {
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(leader) = &mut (*ptr::addr_of_mut!(TASKS))[target.tgid] {
                if leader.tgid == target.tgid {
                    leader.stop_report = 0;
                    leader.cont_report = true;
                }
            }
        }
        SCHED_LOCK.unlock(flags);
        crate::klog!("[sig] process {} continued", target.tgid);
        sig_wake_threads(target.tgid, None, true);
        sig_notify_parent(target.parent, true);
    }
}

/// Is `sig` blocked in the given thread (or in every thread of
/// the group when `tid` is None)? Also returns a tid that has it
/// unblocked, for waking.
fn sig_blocked_state(tgid: usize, tid: Option<usize>, sig: u8) -> (bool, Option<usize>) {
    if sig_uncatchable(sig) {
        return (false, None);
    }
    let flags = SCHED_LOCK.lock();
    let mut any_unblocked = None;
    let mut target_blocked = true;
    unsafe {
        for t in (*ptr::addr_of!(TASKS)).iter().flatten() {
            if t.tgid != tgid || t.proc.is_none() || t.state == TaskState::Finished {
                continue;
            }
            let blocked = t.sigmask & sig_bit(sig) != 0;
            if let Some(want) = tid {
                if t.id == want {
                    target_blocked = blocked;
                    if !blocked {
                        any_unblocked = Some(t.id);
                    }
                }
            } else if !blocked && any_unblocked.is_none() {
                any_unblocked = Some(t.id);
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    match tid {
        Some(_) => (target_blocked, any_unblocked),
        None => (any_unblocked.is_none(), any_unblocked),
    }
}

/// Send `sig` to a process (tid = None) or one thread.
/// `notify` is false for the internal SIGCHLD path to bound
/// recursion. Returns 0 or -errno.
fn send_signal(tgid: usize, sig: u8, tid: Option<usize>, si_code: i32) -> i64 {
    if sig == 0 {
        // Existence check only.
        return if sig_find_proc(tgid).is_some() {
            0
        } else {
            ERR_ESRCH_SIG
        };
    }
    if sig > 64 {
        return ERR_EINVAL;
    }
    let target = match sig_find_proc(tgid) {
        Some(t) => t,
        None => return ERR_ESRCH_SIG,
    };
    if target.finished {
        return 0; // zombie: kill succeeds, nothing happens
    }
    if let Some(want) = tid {
        // The thread must exist in this group.
        let flags = SCHED_LOCK.lock();
        let ok = unsafe {
            matches!(&(*ptr::addr_of!(TASKS))[want.min(MAX_TASKS - 1)],
                Some(t) if t.tgid == tgid && t.proc.is_some()
                    && t.state != TaskState::Finished)
        };
        SCHED_LOCK.unlock(flags);
        if want >= MAX_TASKS || !ok {
            return ERR_ESRCH_SIG;
        }
    }
    let act = target
        .proc
        .with(|d| d.sig_actions[(sig - 1) as usize]);
    let (blocked, unblocked_tid) = sig_blocked_state(tgid, tid, sig);

    // SIGCONT always continues first, handler or not.
    if sig == SIG_CONT {
        sig_continue_process(&target);
        if act.handler <= 1 {
            return 0;
        }
        // Handler installed: fall through to pending delivery.
    }
    // SIGKILL: immediate, uncatchable.
    if sig == SIG_KILL {
        sig_kill_process(&target, sig);
        return 0;
    }
    // SIGSTOP: immediate stop, uncatchable.
    if sig == SIG_STOP {
        sig_stop_process(&target, sig);
        return 0;
    }
    if act.handler == 1 {
        return 0; // SIG_IGN: discarded even when blocked
    }
    if act.handler == 0 {
        match sig_default(sig) {
            SigDefault::Ign => {
                if !blocked {
                    return 0;
                }
                // Blocked default-ignore stays pending (sigwait).
            }
            SigDefault::Cont => return 0, // handled above
            SigDefault::Stop => {
                if !blocked {
                    sig_stop_process(&target, sig);
                    return 0;
                }
            }
            SigDefault::Term => {
                if !blocked {
                    sig_kill_process(&target, sig);
                    return 0;
                }
            }
        }
    }
    // Pending delivery (handler, or blocked default action).
    // Record sender for siginfo (kernel-generated: pid 0).
    let sender = if current_proc().is_some() {
        current_tgid() as i32
    } else {
        0
    };
    match tid {
        Some(want) => {
            let flags = SCHED_LOCK.lock();
            unsafe {
                if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[want] {
                    t.sig_pending |= sig_bit(sig);
                    t.sig_sender = sender;
                    t.sig_code = si_code;
                }
            }
            SCHED_LOCK.unlock(flags);
            sig_wake_threads(tgid, Some(want), false);
        }
        None => {
            target.proc.with(|d| {
                d.sig_pending |= sig_bit(sig);
                d.sig_senders[(sig - 1) as usize] = sender;
                d.sig_codes[(sig - 1) as usize] = si_code;
            });
            sig_wake_threads(tgid, unblocked_tid, false);
        }
    }
    0
}

/// Send to every process in a process group. Returns 0 if at
/// least one process was signalled, else -ESRCH.
fn send_signal_pgrp(pgid: usize, sig: u8, si_code: i32) -> i64 {
    if pgid == 0 {
        return ERR_ESRCH_SIG;
    }
    let mut members: [usize; MAX_TASKS] = [0; MAX_TASKS];
    let mut n = 0usize;
    let flags = SCHED_LOCK.lock();
    unsafe {
        for t in (*ptr::addr_of!(TASKS)).iter().flatten() {
            if t.id == t.tgid && t.proc.is_some() && t.state != TaskState::Finished {
                if let Some(p) = &t.proc {
                    if p.with(|d| d.pgid) == pgid {
                        members[n] = t.id;
                        n += 1;
                    }
                }
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    if n == 0 {
        return ERR_ESRCH_SIG;
    }
    for &tgid in &members[..n] {
        let _ = send_signal(tgid, sig, None, si_code);
    }
    0
}

/// Deliverable handler signal pending for the current thread?
/// Used by blocking loops to decide EINTR. Returns the signal
/// and whether its handler has SA_RESTART.
fn sig_pending_handler() -> Option<(u8, bool)> {
    let proc = current_proc()?;
    let (mask, thread_pending) =
        current_task_field(|t| (t.sigmask, t.sig_pending)).unwrap_or((0, 0));
    proc.with(|d| {
        let pending = (thread_pending | d.sig_pending) & !mask;
        for sig in 1..=64u8 {
            if pending & sig_bit(sig) != 0 {
                let act = d.sig_actions[(sig - 1) as usize];
                if act.handler > 1 {
                    return Some((sig, act.flags & SA_RESTART != 0));
                }
            }
        }
        None
    })
}

/// Blocking-loop EINTR check: true when a handler signal is
/// pending without SA_RESTART (the loop should return -EINTR;
/// the handler then runs at syscall return).
fn sig_eintr_pending() -> bool {
    matches!(sig_pending_handler(), Some((_, false)))
}

/// Full register set saved into / restored from a signal frame.
#[derive(Clone, Copy, Default)]
struct SigRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rsp: u64,
    rflags: u64,
}

/// Build the rt signal frame on the user stack and rewrite
/// `regs` to enter the handler. `saved_mask` is the mask to
/// restore at sigreturn; the handler runs with mask | act.mask
/// | sig (unless SA_NODEFER). Returns false if the frame could
/// not be written (bad stack: caller kills with SIGSEGV).
fn sig_build_frame(
    regs: &mut SigRegs,
    sig: u8,
    act: &SigAct,
    saved_mask: u64,
    si_code: i32,
    si_addr: u64,
    si_pid: i32,
    si_status: i32,
) -> bool {
    // Stack selection: sigaltstack when SA_ONSTACK and registered.
    let (alt_sp, alt_size) =
        current_task_field(|t| (t.altstack_sp, t.altstack_size)).unwrap_or((0, 0));
    let top = if act.flags & SA_ONSTACK != 0 && alt_sp != 0 && alt_size >= 2048 {
        alt_sp + alt_size
    } else {
        // Skip the 128-byte red zone like Linux.
        regs.rsp.saturating_sub(128)
    };
    // Layout: [rsp]=restorer, rsp+8=siginfo(128), rsp+136=ucontext.
    // Handler entry rsp % 16 == 8 (as after a call).
    const UC_SIZE: u64 = 1024;
    let frame_size = 8 + 128 + UC_SIZE;
    let mut rsp = top.saturating_sub(frame_size) & !0xF;
    rsp = rsp.wrapping_sub(8); // now rsp % 16 == 8
    if rsp < USER_BASE || rsp + frame_size > USER_LIMIT {
        return false;
    }
    let siginfo_va = rsp + 8;
    let ucontext_va = rsp + 8 + 128;
    // siginfo_t (128 bytes).
    let mut si = [0u8; 128];
    si[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    si[8..12].copy_from_slice(&si_code.to_le_bytes());
    // _sifields at 16: fault signals carry si_addr there;
    // kill/timer/chld carry si_pid (16), si_uid (20, always 0),
    // and SIGCHLD si_status (24).
    if si_addr != 0 {
        si[16..24].copy_from_slice(&si_addr.to_le_bytes());
    } else {
        si[16..20].copy_from_slice(&si_pid.to_le_bytes());
        if sig == SIG_CHLD {
            si[24..28].copy_from_slice(&si_status.to_le_bytes());
        }
    }
    // ucontext_t: flags, link, stack(24), mcontext gregs[23] at
    // offset 40, fpregs NULL, reserved, uc_sigmask at 296.
    let mut uc = [0u8; 1024];
    let gregs: [u64; 23] = [
        regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14,
        regs.r15, regs.rdi, regs.rsi, regs.rbp, regs.rbx, regs.rdx, regs.rax,
        regs.rcx, regs.rsp, regs.rip, regs.rflags, 0x23, 0, 0, saved_mask, si_addr,
    ];
    for (i, g) in gregs.iter().enumerate() {
        uc[40 + i * 8..48 + i * 8].copy_from_slice(&g.to_le_bytes());
    }
    uc[296..304].copy_from_slice(&saved_mask.to_le_bytes());
    if !copy_to_user(rsp, &act.restorer.to_le_bytes())
        || !copy_to_user(siginfo_va, &si)
        || !copy_to_user(ucontext_va, &uc)
    {
        return false;
    }
    // Enter the handler.
    regs.rdi = sig as u64;
    regs.rsi = siginfo_va;
    regs.rdx = ucontext_va;
    regs.rip = act.handler;
    regs.rsp = rsp;
    regs.rflags = (regs.rflags | 0x202) & !0x100; // IF on, TF off
    // Handler mask.
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            let mut m = saved_mask | act.mask;
            if act.flags & SA_NODEFER == 0 {
                m |= sig_bit(sig);
            }
            t.sigmask = m & !(sig_bit(SIG_KILL) | sig_bit(SIG_STOP));
        }
    }
    SCHED_LOCK.unlock(flags);
    true
}

/// Claim the next deliverable signal for the current thread.
/// Returns (sig, action, saved_mask) with the pending bit
/// cleared, or None. Default-action signals are returned too
/// (handler 0) so the checkpoint can act on them.
fn sig_claim_next() -> Option<(u8, SigAct, u64, i32, i32)> {
    let proc = current_proc()?;
    let cur = current_task_id();
    let (mask, thread_pending, t_sender, t_code) = current_task_field(|t| {
        (t.sigmask, t.sig_pending, t.sig_sender, t.sig_code)
    })
    .unwrap_or((0, 0, 0, 0));
    let found = proc.with(|d| {
        let pending = (thread_pending | d.sig_pending) & !mask;
        (1..=64u8).find_map(|sig| {
            if pending & sig_bit(sig) != 0 {
                let (sender, code) = if thread_pending & sig_bit(sig) != 0 {
                    (t_sender, t_code)
                } else {
                    (
                        d.sig_senders[(sig - 1) as usize],
                        d.sig_codes[(sig - 1) as usize],
                    )
                };
                Some((sig, d.sig_actions[(sig - 1) as usize], sender, code))
            } else {
                None
            }
        })
    });
    if let Some((sig, act, sender, code)) = found {
        if act.handler == 1 {
            // Ignored after being queued: drop it, look again.
            sig_clear_pending(sig);
            return sig_claim_next();
        }
        sig_clear_pending(sig);
        // sigsuspend: sigreturn restores the pre-suspend mask,
        // not the suspend mask the handler was delivered under.
        let saved = {
            let flags = SCHED_LOCK.lock();
            let v = unsafe {
                match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                    Some(t) => t.sig_suspend_saved.take(),
                    None => None,
                }
            };
            SCHED_LOCK.unlock(flags);
            v.unwrap_or(mask)
        };
        return Some((sig, act, saved, sender, code));
    }
    None
}

fn sig_clear_pending(sig: u8) {
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            t.sig_pending &= !sig_bit(sig);
        }
    }
    SCHED_LOCK.unlock(flags);
    if let Some(p) = current_proc() {
        p.with(|d| d.sig_pending &= !sig_bit(sig));
    }
}

/// Signal checkpoint on the way back to ring 3: park while
/// stopped, run default actions, and enter at most one handler
/// (further pending signals deliver at the next checkpoint,
/// e.g. after rt_sigreturn). `regs` is rewritten in place when
/// a handler is entered. Never returns when a default-terminate
/// signal fires.
fn sig_checkpoint(regs: &mut SigRegs) {
    let proc = match current_proc() {
        Some(p) => p,
        None => return,
    };
    loop {
        group_exit_checkpoint();
        // Park while stopped (unless the process is exiting:
        // SIGKILL clears stopped, group-exit wins).
        let (stopped, group) = proc.with(|d| (d.stopped, d.group));
        if stopped && group == GroupState::Running {
            cli();
            schedule_to(TaskState::Stopped);
            sti();
            // If nobody else was ready we are still here: wait
            // for an interrupt instead of spinning.
            if proc.with(|d| d.stopped) {
                sti();
                hlt();
            }
            continue;
        }
        let (sig, act, saved_mask, sender, si_code) = match sig_claim_next() {
            Some(v) => v,
            None => return,
        };
        if act.handler == 0 {
            // Default action for a signal that was blocked when
            // sent (unblocked ones act at send time).
            match sig_default(sig) {
                SigDefault::Ign | SigDefault::Cont => continue,
                SigDefault::Stop => {
                    if let Some(t) = sig_find_proc(current_tgid()) {
                        sig_stop_process(&t, sig);
                    }
                    continue;
                }
                SigDefault::Term => {
                    let tgid = current_tgid();
                    if let Some(t) = sig_find_proc(tgid) {
                        sig_kill_process(&t, sig);
                    }
                    thread_terminate(128 + sig as i64, "killed by signal", true);
                }
            }
        }
        // Handler delivery. SA_RESETHAND resets to SIG_DFL first.
        if act.flags & SA_RESETHAND != 0 {
            proc.with(|d| {
                d.sig_actions[(sig - 1) as usize].handler = 0;
            });
        }
        if act.restorer == 0 {
            // No trampoline: the handler could never return.
            // musl always supplies one; treat as fatal SIGSEGV.
            crate::klog!("[sig] signal {} handler without restorer", sig);
            thread_terminate(128 + SIG_SEGV as i64, "signal frame", true);
        }
        if !sig_build_frame(regs, sig, &act, saved_mask, si_code, 0, sender, 0) {
            crate::klog!("[sig] signal {} frame build failed (bad stack)", sig);
            thread_terminate(128 + SIG_SEGV as i64, "signal frame", true);
        }
        return;
    }
}

/// Park the current thread while its process is stopped.
/// Called from sleep_ms so blocking poll loops freeze in place
/// and resume after SIGCONT.
fn sig_park_if_stopped() {
    let proc = match current_proc() {
        Some(p) => p,
        None => return,
    };
    while proc.with(|d| d.stopped && d.group == GroupState::Running) {
        cli();
        schedule_to(TaskState::Stopped);
        sti();
        if proc.with(|d| d.stopped) {
            hlt();
        }
    }
}

/// Alarm expiry scan (BSP tick): fire SIGALRM for due timers.
fn sig_alarm_scan() {
    let now = ticks();
    let mut due: [usize; MAX_TASKS] = [0; MAX_TASKS];
    let mut n = 0usize;
    let flags = SCHED_LOCK.lock();
    unsafe {
        for t in (*ptr::addr_of!(TASKS)).iter().flatten() {
            if t.id != t.tgid || t.state == TaskState::Finished {
                continue;
            }
            if let Some(p) = &t.proc {
                let fire = p.with(|d| {
                    if d.alarm_deadline != 0 && now >= d.alarm_deadline {
                        if d.alarm_interval != 0 {
                            d.alarm_deadline = now + d.alarm_interval;
                        } else {
                            d.alarm_deadline = 0;
                        }
                        true
                    } else {
                        false
                    }
                });
                if fire {
                    due[n] = t.id;
                    n += 1;
                }
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    for &tgid in &due[..n] {
        let _ = send_signal(tgid, SIG_ALRM, None, -2);
    }
}


/// rt_sigaction(sig, act, oldact, sigsetsize): kernel struct is
/// {handler, flags, restorer, mask} (musl converts its POSIX
/// struct). SIGKILL/SIGSTOP cannot be caught.
fn linux_rt_sigaction(sig: u64, act_ptr: u64, old_ptr: u64, size: u64) -> i64 {
    if size != 8 || sig == 0 || sig > 64 {
        return ERR_EINVAL;
    }
    let sig = sig as u8;
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    if old_ptr != 0 {
        let old = proc.with(|d| d.sig_actions[(sig - 1) as usize]);
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&old.handler.to_le_bytes());
        raw[8..16].copy_from_slice(&old.flags.to_le_bytes());
        raw[16..24].copy_from_slice(&old.restorer.to_le_bytes());
        raw[24..32].copy_from_slice(&old.mask.to_le_bytes());
        if !copy_to_user(old_ptr, &raw) {
            return ERR_EFAULT;
        }
    }
    if act_ptr != 0 {
        if sig_uncatchable(sig) {
            return ERR_EINVAL;
        }
        let mut raw = [0u8; 32];
        if !copy_from_user(&mut raw, act_ptr, 32) {
            return ERR_EFAULT;
        }
        let handler = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        if handler > 1 && !(USER_BASE..USER_LIMIT).contains(&handler) {
            return ERR_EINVAL;
        }
        let act = SigAct {
            handler,
            flags: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            restorer: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            mask: u64::from_le_bytes(raw[24..32].try_into().unwrap())
                & !(sig_bit(SIG_KILL) | sig_bit(SIG_STOP)),
        };
        proc.with(|d| {
            d.sig_actions[(sig - 1) as usize] = act;
            // Installing SIG_IGN discards pending instances.
            if handler == 1 {
                d.sig_pending &= !sig_bit(sig);
            }
        });
        if handler == 1 {
            let me = current_tgid();
            let flags = SCHED_LOCK.lock();
            unsafe {
                for t in (*ptr::addr_of_mut!(TASKS)).iter_mut().flatten() {
                    if t.tgid == me {
                        t.sig_pending &= !sig_bit(sig);
                    }
                }
            }
            SCHED_LOCK.unlock(flags);
        }
    }
    0
}

/// rt_sigreturn: restore registers + mask from the ucontext the
/// handler frame carries. On entry user_rsp points at siginfo
/// (the restorer was popped by the handler's ret), so the
/// ucontext is at user_rsp + 128. Returns the restored rax.
fn linux_rt_sigreturn(f: &mut SyscallFrame) -> i64 {
    let uc_va = f.user_rsp.wrapping_add(128);
    let mut uc = [0u8; 304];
    if !copy_from_user(&mut uc, uc_va, 304) {
        thread_terminate(128 + SIG_SEGV as i64, "bad sigreturn frame", true);
    }
    let g = |i: usize| -> u64 {
        u64::from_le_bytes(uc[40 + i * 8..48 + i * 8].try_into().unwrap())
    };
    let (rip, rsp) = (g(16), g(15));
    if !(USER_BASE..USER_LIMIT).contains(&rip)
        || !(USER_BASE..=USER_LIMIT).contains(&rsp)
    {
        thread_terminate(128 + SIG_SEGV as i64, "bad sigreturn context", true);
    }
    f.r8 = g(0);
    f.r9 = g(1);
    f.r10 = g(2);
    f.r11 = g(17); // rflags slot in the syscall frame
    f.r12 = g(4);
    f.r13 = g(5);
    f.r14 = g(6);
    f.r15 = g(7);
    f.rdi = g(8);
    f.rsi = g(9);
    f.rbp = g(10);
    f.rbx = g(11);
    f.rdx = g(12);
    f.rcx = rip;
    f.user_rsp = rsp;
    // Restore the saved mask (uc_sigmask at offset 296).
    let mask = u64::from_le_bytes(uc[296..304].try_into().unwrap())
        & !(sig_bit(SIG_KILL) | sig_bit(SIG_STOP));
    let cur = current_task_id();
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            t.sigmask = mask;
        }
    }
    SCHED_LOCK.unlock(flags);
    g(13) as i64 // restored rax
}

/// kill(pid, sig): pid > 0 process, 0 caller's group,
/// -1 every process except the caller (kernel tasks excluded),
/// < -1 process group -pid.
fn linux_kill(pid: i64, sig: u64) -> i64 {
    if sig > 64 {
        return ERR_EINVAL;
    }
    let sig = sig as u8;
    if pid > 0 {
        return send_signal(pid as usize, sig, None, 0);
    }
    if pid == 0 {
        let pgid = current_proc().map(|p| p.with(|d| d.pgid)).unwrap_or(0);
        return send_signal_pgrp(pgid, sig, 0);
    }
    if pid == -1 {
        let me = current_tgid();
        let mut any = false;
        for tgid in 1..MAX_TASKS {
            if tgid != me && sig_find_proc(tgid).is_some() {
                if send_signal(tgid, sig, None, 0) == 0 {
                    any = true;
                }
            }
        }
        return if any { 0 } else { ERR_ESRCH_SIG };
    }
    send_signal_pgrp((-pid) as usize, sig, 0)
}

/// setpgid(pid, pgid): move a process (self or a child that has
/// not exec'd — we do not track exec for this, documented) to a
/// group in the same session. pgid 0 = pid.
fn linux_setpgid(pid: u64, pgid: u64) -> i64 {
    let me = current_tgid();
    let target_pid = if pid == 0 { me } else { pid as usize };
    let target = match sig_find_proc(target_pid) {
        Some(t) => t,
        None => return ERR_ESRCH_SIG,
    };
    if target_pid != me && target.parent != me {
        return ERR_ESRCH_SIG;
    }
    let new_pgid = if pgid == 0 { target_pid } else { pgid as usize };
    if new_pgid == target.pgid {
        return 0; // already there
    }
    if target.sid == target_pid && target_pid == me {
        return ERR_EPERM_SIG; // session leader cannot change group
    }
    // The group must exist in the same session, or be the
    // target's own pid (creating a new group).
    if new_pgid != target_pid {
        let mut exists = false;
        for tgid in 1..MAX_TASKS {
            if let Some(p) = sig_find_proc(tgid) {
                if p.pgid == new_pgid && p.sid == target.sid {
                    exists = true;
                    break;
                }
            }
        }
        if !exists {
            return ERR_EPERM_SIG;
        }
    }
    target.proc.with(|d| d.pgid = new_pgid);
    0
}

/// setsid(): new session + group with the caller as leader.
/// Fails with EPERM when already a group leader.
fn linux_setsid() -> i64 {
    let me = current_tgid();
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EPERM_SIG,
    };
    let pgid = proc.with(|d| d.pgid);
    if pgid == me {
        return ERR_EPERM_SIG;
    }
    proc.with(|d| {
        d.sid = me;
        d.pgid = me;
        d.ctty = -1; // new session: no controlling tty
    });
    me as i64
}

/// alarm(seconds) / setitimer(ITIMER_REAL): one real timer per
/// process, SIGALRM on expiry (tick granularity 10 ms).
fn linux_alarm(seconds: u64) -> i64 {
    let proc = match current_proc() {
        Some(p) => p,
        None => return 0,
    };
    let now = ticks();
    let prev = proc.with(|d| {
        let prev = if d.alarm_deadline > now {
            (d.alarm_deadline - now + 99) / 100
        } else {
            0
        };
        d.alarm_interval = 0;
        d.alarm_deadline = if seconds == 0 {
            0
        } else {
            now + seconds.saturating_mul(100)
        };
        prev
    });
    prev as i64
}

fn linux_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    if which != 0 {
        return ERR_EINVAL; // only ITIMER_REAL
    }
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    let now = ticks();
    if old_ptr != 0 {
        let (interval, remain) = proc.with(|d| {
            (
                d.alarm_interval,
                d.alarm_deadline.saturating_sub(now),
            )
        });
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&((interval / 100) as i64).to_le_bytes());
        raw[8..16].copy_from_slice(&(((interval % 100) * 10_000) as i64).to_le_bytes());
        raw[16..24].copy_from_slice(&((remain / 100) as i64).to_le_bytes());
        raw[24..32].copy_from_slice(&(((remain % 100) * 10_000) as i64).to_le_bytes());
        if !copy_to_user(old_ptr, &raw) {
            return ERR_EFAULT;
        }
    }
    if new_ptr != 0 {
        let mut raw = [0u8; 32];
        if !copy_from_user(&mut raw, new_ptr, 32) {
            return ERR_EFAULT;
        }
        let rd = |i: usize| i64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
        let (isec, iusec, vsec, vusec) = (rd(0), rd(8), rd(16), rd(24));
        if isec < 0 || vsec < 0 || !(0..1_000_000).contains(&iusec)
            || !(0..1_000_000).contains(&vusec)
        {
            return ERR_EINVAL;
        }
        let to_ticks = |sec: i64, usec: i64| -> u64 {
            (sec as u64) * 100 + ((usec as u64) + 9_999) / 10_000
        };
        let value = to_ticks(vsec, vusec);
        proc.with(|d| {
            d.alarm_interval = to_ticks(isec, iusec);
            d.alarm_deadline = if value == 0 { 0 } else { now + value.max(1) };
        });
    }
    0
}

/// pause(): sleep until a handler signal arrives, then EINTR.
fn linux_pause() -> i64 {
    loop {
        if sig_eintr_pending() {
            return ERR_EINTR;
        }
        sleep_ms(10);
    }
}

/// rt_sigsuspend(mask, sigsetsize): atomically install `mask`
/// and wait for a deliverable signal; returns EINTR with the
/// handler delivered at syscall return and the original mask
/// restored by sigreturn (saved-mask override below).
fn linux_sigsuspend(mask_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return ERR_EINVAL;
    }
    let mut raw = [0u8; 8];
    if !copy_from_user(&mut raw, mask_ptr, 8) {
        return ERR_EFAULT;
    }
    let new_mask = u64::from_le_bytes(raw)
        & !(sig_bit(SIG_KILL) | sig_bit(SIG_STOP));
    let cur = current_task_id();
    let old_mask = current_task_field(|t| t.sigmask).unwrap_or(0);
    let set_mask = |m: u64| {
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                t.sigmask = m;
            }
        }
        SCHED_LOCK.unlock(flags);
    };
    set_mask(new_mask);
    loop {
        // Deliverable = handler pending, or a default-action
        // signal that will terminate/stop at the checkpoint.
        let proc = match current_proc() {
            Some(p) => p,
            None => break,
        };
        let thread_pending =
            current_task_field(|t| t.sig_pending).unwrap_or(0);
        let deliverable = proc.with(|d| {
            let pending = (thread_pending | d.sig_pending) & !new_mask;
            (1..=64u8).any(|sig| {
                pending & sig_bit(sig) != 0
                    && d.sig_actions[(sig - 1) as usize].handler != 1
            })
        });
        if deliverable {
            break;
        }
        sleep_ms(10);
    }
    // Leave the suspend mask installed for delivery; sigreturn
    // must restore the pre-suspend mask, so stash it where
    // sig_claim_next picks it up as the saved mask.
    let flags = SCHED_LOCK.lock();
    unsafe {
        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
            t.sig_suspend_saved = Some(old_mask);
        }
    }
    SCHED_LOCK.unlock(flags);
    ERR_EINTR
}

/// rt_sigtimedwait(set, info, timeout, sigsetsize): consume a
/// pending signal from `set` (which the caller blocks), waiting
/// up to the timeout (NULL = forever). Returns the signal.
fn linux_sigtimedwait(set_ptr: u64, info_ptr: u64, timeout_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return ERR_EINVAL;
    }
    let mut raw = [0u8; 8];
    if !copy_from_user(&mut raw, set_ptr, 8) {
        return ERR_EFAULT;
    }
    let set = u64::from_le_bytes(raw);
    let deadline = if timeout_ptr == 0 {
        u64::MAX
    } else {
        let mut traw = [0u8; 16];
        if !copy_from_user(&mut traw, timeout_ptr, 16) {
            return ERR_EFAULT;
        }
        let sec = i64::from_le_bytes(traw[0..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(traw[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return ERR_EINVAL;
        }
        ticks() + (sec as u64) * 100 + ((nsec as u64) + 9_999_999) / 10_000_000
    };
    loop {
        let proc = match current_proc() {
            Some(p) => p,
            None => return ERR_EINVAL,
        };
        let cur = current_task_id();
        let thread_pending =
            current_task_field(|t| t.sig_pending).unwrap_or(0);
        let proc_pending = proc.with(|d| d.sig_pending);
        let hit = (thread_pending | proc_pending) & set;
        if hit != 0 {
            let sig = (hit.trailing_zeros() + 1) as u8;
            // Consume it from wherever it was queued.
            let flags = SCHED_LOCK.lock();
            unsafe {
                if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                    t.sig_pending &= !sig_bit(sig);
                }
            }
            SCHED_LOCK.unlock(flags);
            proc.with(|d| d.sig_pending &= !sig_bit(sig));
            if info_ptr != 0 {
                let mut si = [0u8; 128];
                si[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
                if !copy_to_user(info_ptr, &si) {
                    return ERR_EFAULT;
                }
            }
            return sig as i64;
        }
        if ticks() >= deadline {
            return ERR_EAGAIN;
        }
        if sig_eintr_pending() {
            return ERR_EINTR;
        }
        sleep_ms(10);
    }
}

/// rt_sigpending(set, sigsetsize): blocked-and-pending mask.
fn linux_sigpending(set_ptr: u64, size: u64) -> i64 {
    if size != 8 {
        return ERR_EINVAL;
    }
    let (mask, thread_pending) =
        current_task_field(|t| (t.sigmask, t.sig_pending)).unwrap_or((0, 0));
    let proc_pending = current_proc()
        .map(|p| p.with(|d| d.sig_pending))
        .unwrap_or(0);
    let pending = (thread_pending | proc_pending) & mask;
    if copy_to_user(set_ptr, &pending.to_le_bytes()) {
        0
    } else {
        ERR_EFAULT
    }
}

/// sigaltstack(ss, old_ss): register the alternate signal stack.
fn linux_sigaltstack(ss_ptr: u64, old_ptr: u64) -> i64 {
    let cur = current_task_id();
    let (sp, size) =
        current_task_field(|t| (t.altstack_sp, t.altstack_size)).unwrap_or((0, 0));
    if old_ptr != 0 {
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&sp.to_le_bytes());
        raw[8..12].copy_from_slice(&(if sp == 0 { 2i32 } else { 0 }).to_le_bytes());
        raw[16..24].copy_from_slice(&size.to_le_bytes());
        if !copy_to_user(old_ptr, &raw) {
            return ERR_EFAULT;
        }
    }
    if ss_ptr != 0 {
        let mut raw = [0u8; 24];
        if !copy_from_user(&mut raw, ss_ptr, 24) {
            return ERR_EFAULT;
        }
        let new_sp = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let new_flags = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        let new_size = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let flags = SCHED_LOCK.lock();
        unsafe {
            if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                if new_flags & 2 != 0 {
                    // SS_DISABLE
                    t.altstack_sp = 0;
                    t.altstack_size = 0;
                } else {
                    t.altstack_sp = new_sp;
                    t.altstack_size = new_size;
                }
            }
        }
        SCHED_LOCK.unlock(flags);
    }
    0
}

// ---------------------------------------------------------------------------
// Linux x86_64 syscall compatibility layer (0.11.0, musl port).
//
// A self-relocating static PIE (PT_DYNAMIC, no PT_INTERP — what
// musl's rcrt1 produces) and a dynamically linked program
// (PT_INTERP ld-musl, loaded by the kernel as a second image)
// run with linux_abi set, and their syscalls land here instead
// of the Muse ABI table. Numbers and semantics follow Linux so
// an unmodified musl libc works: TLS via arch_prctl(ARCH_SET_FS),
// mallocng via mmap(PROT_NONE)+mprotect, stdio via
// writev/readv/ioctl(TCGETS/TIOCGWINSZ), fork/execve/wait4,
// clone(CLONE_THREAD) pthreads on a real futex, sockets,
// openat/newfstatat with the Linux struct stat layout,
// getdents64, clock_gettime, getrandom, uname, and demand-paged
// file mmap (MAP_PRIVATE is COW, MAP_SHARED maps page-cache
// frames; ld-musl maps shared libraries with MAP_PRIVATE +
// MAP_FIXED remaps, faulting pages in as it touches them).
//
// Signals landed in 0.20.0, tty/pty + termios in 0.21.0.
// Unknown numbers return -ENOSYS and are logged.
// ---------------------------------------------------------------------------

fn linux_abi_current() -> bool {
    current_task_field(|t| t.linux_abi).unwrap_or(false)
}


/// Chunked read: sys_read caps at 64 KiB; stop on a short read so
/// pipes/keyboard keep their blocking semantics.
fn linux_read(fd: u64, buf: u64, len: u64) -> i64 {
    if len <= 32 * 1024 {
        return sys_read(fd, buf, len);
    }
    let mut done = 0u64;
    while done < len {
        let want = (len - done).min(32 * 1024);
        let n = sys_read(fd, buf + done, want);
        if n < 0 {
            return if done > 0 { done as i64 } else { n };
        }
        done += n as u64;
        if (n as u64) < want {
            break;
        }
    }
    done as i64
}

/// Chunked write: console writes cap at 1024 bytes in sys_write.
fn linux_write(fd: u64, buf: u64, len: u64) -> i64 {
    let mut done = 0u64;
    while done < len {
        let want = (len - done).min(1024);
        let n = sys_write(fd, buf + done, want);
        if n < 0 {
            return if done > 0 { done as i64 } else { n };
        }
        if n == 0 {
            break;
        }
        done += n as u64;
    }
    done as i64
}

fn linux_iov(fd: u64, iov_ptr: u64, iovcnt: u64, write: bool) -> i64 {
    if iovcnt > 64 {
        return ERR_EINVAL;
    }
    let mut total = 0i64;
    for i in 0..iovcnt {
        let mut raw = [0u8; 16];
        if !copy_from_user(&mut raw, iov_ptr + i * 16, 16) {
            return if total > 0 { total } else { ERR_EFAULT };
        }
        let base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let n = if write {
            linux_write(fd, base, len)
        } else {
            linux_read(fd, base, len)
        };
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as u64) < len {
            break; // short transfer: stop like Linux
        }
    }
    total
}

/// Linux x86_64 struct stat (144 bytes). st_ino must differ per
/// file: ld-musl uses (st_dev, st_ino) to recognise libraries it
/// already loaded.
fn linux_write_stat(buf_ptr: u64, mode: u32, size: u64, is_dir: bool, ino: u64) -> i64 {
    let mut buf = [0u8; 144];
    let put64 = |buf: &mut [u8; 144], off: usize, v: u64| {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    let put32 = |buf: &mut [u8; 144], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    put64(&mut buf, 0, 1); // st_dev
    put64(&mut buf, 8, ino); // st_ino
    put64(&mut buf, 16, if is_dir { 2 } else { 1 }); // st_nlink
    put32(&mut buf, 24, mode); // st_mode
    // uid/gid/rdev stay 0
    put64(&mut buf, 48, size); // st_size
    put64(&mut buf, 56, 4096); // st_blksize
    put64(&mut buf, 64, (size + 511) / 512); // st_blocks
    if copy_to_user(buf_ptr, &buf) {
        0
    } else {
        ERR_EFAULT
    }
}

fn linux_fd_mode(fd: &OpenFd) -> (u32, u64, bool, u64) {
    match fd {
        OpenFd::Tty { id, master, .. } => (
            0o020620, // S_IFCHR
            0,
            false,
            0x4000 + *id as u64 + if *master { 0x100 } else { 0 },
        ),
        OpenFd::DevNull | OpenFd::DevZero => (0o020620, 0, false, 1), // S_IFCHR
        OpenFd::PipeRead(id) | OpenFd::PipeWrite(id) => {
            (0o010600, 0, false, 0x1000 + *id as u64) // S_IFIFO
        }
        OpenFd::Socket(id) => (0o140600, 0, false, 0x2000 + *id as u64), // S_IFSOCK
        OpenFd::Virtual { kind, .. } => (
            0o100444,
            virtual_file_content(*kind).len() as u64,
            false,
            0x3000 + *kind as u64,
        ),
        OpenFd::File { handle, .. } => {
            if handle.is_dir {
                (0o040755, 0, true, handle.ino()) // S_IFDIR
            } else {
                (0o100644, handle.size as u64, false, handle.ino()) // S_IFREG
            }
        }
    }
}


/// Open a tty device node (0.21.0): /dev/ptmx allocates a pty
/// pair, /dev/pts/N opens its slave (EIO while locked),
/// /dev/tty is the caller's controlling tty, /dev/console and
/// /dev/tty0 are the console. A session leader with no
/// controlling tty acquires an unlocked slave it opens
/// without O_NOCTTY (Linux rule). Returns None for non-tty
/// paths. The returned fd is NOT yet refcounted; the caller
/// tty_refs it once an fd slot is reserved.
fn tty_open_dev(path: &str, flags: u64) -> Option<Result<OpenFd, i64>> {
    const O_NOCTTY: u64 = 0o400;
    let acc = flags & 3;
    let mk = |id: u8, master: bool| OpenFd::Tty {
        id,
        master,
        readable: acc != 1,
        writable: acc != 0,
        nonblock: flags & 0o4000 != 0,
    };
    match path {
        "/dev/ptmx" => Some(match tty_alloc_pty() {
            Some(id) => Ok(mk(id, true)),
            None => Err(-28), // ENOSPC: musl maps to EAGAIN
        }),
        "/dev/console" | "/dev/tty0" => Some(Ok(mk(0, false))),
        "/dev/tty" => {
            let ctty = current_proc().map(|p| p.with(|d| d.ctty)).unwrap_or(-1);
            if ctty < 0 {
                Some(Err(ERR_ENXIO))
            } else {
                Some(Ok(mk(ctty as u8, false)))
            }
        }
        _ => {
            let rest = path.strip_prefix("/dev/pts/")?;
            let n: u8 = match rest.parse() {
                Ok(n) if (1..MAX_TTYS as u8).contains(&n) => n,
                _ => return Some(Err(ERR_ENOENT)),
            };
            let (allocated, locked) = tty_with(n, |t| (t.allocated, t.locked));
            if !allocated {
                return Some(Err(ERR_ENOENT));
            }
            if locked {
                return Some(Err(ERR_EIO));
            }
            // Controlling-tty acquisition on slave open.
            if flags & O_NOCTTY == 0 {
                if let Some(proc) = current_proc() {
                    let (me, sid, pgid, ctty) =
                        proc.with(|d| (d.tgid, d.sid, d.pgid, d.ctty));
                    if sid == me && ctty < 0 {
                        let acquired = tty_with(n, |t| {
                            if t.session == 0 {
                                t.session = sid;
                                t.fg_pgid = pgid;
                                true
                            } else {
                                false
                            }
                        });
                        if acquired {
                            proc.with(|d| d.ctty = n as i16);
                        }
                    }
                }
            }
            Some(Ok(mk(n, false)))
        }
    }
}

/// Does this path name a tty device node that exists?
/// (stat/access existence checks.)
fn tty_dev_exists(path: &str) -> Option<u64> {
    // Returns the st_ino to report.
    match path {
        "/dev/ptmx" => Some(0x40ff),
        "/dev/console" | "/dev/tty0" => Some(0x4000),
        "/dev/tty" => {
            let ctty = current_proc().map(|p| p.with(|d| d.ctty)).unwrap_or(-1);
            if ctty < 0 {
                None
            } else {
                Some(0x4000 + ctty as u64)
            }
        }
        _ => {
            let rest = path.strip_prefix("/dev/pts/")?;
            let n: u8 = rest.parse().ok()?;
            if !(1..MAX_TTYS as u8).contains(&n) {
                return None;
            }
            if tty_with(n, |t| t.allocated) {
                Some(0x4000 + n as u64)
            } else {
                None
            }
        }
    }
}

fn linux_open(path_ptr: u64, flags: u64) -> i64 {
    linux_open_at(AT_FDCWD, path_ptr, flags)
}

fn linux_open_at(dirfd: i64, path_ptr: u64, flags: u64) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Device nodes (/dev/null, /dev/zero, ttys) and virtual
    // /etc files, matched on the canonical path, so "dev/null"
    // from "/" works and from elsewhere does not.
    if let Some(opened) = tty_open_dev(&path, flags) {
        let dev = match opened {
            Ok(d) => d,
            Err(e) => return e,
        };
        return match reserve_fd() {
            Some(fd) => {
                tty_ref(&dev);
                store_fd(fd, Some(dev));
                fd as i64
            }
            None => {
                // Roll back a fresh pty allocation.
                tty_ref(&dev);
                tty_unref(&dev);
                ERR_EMFILE
            }
        };
    }
    let dev = match path.as_str() {
        "/dev/null" => Some(OpenFd::DevNull),
        "/dev/zero" => Some(OpenFd::DevZero),
        "/etc/resolv.conf" => Some(OpenFd::Virtual { kind: 0, offset: 0 }),
        "/etc/hosts" => Some(OpenFd::Virtual { kind: 1, offset: 0 }),
        "/proc/vmstat" => Some(OpenFd::Virtual { kind: 2, offset: 0 }),
        _ => None,
    };
    if let Some(dev) = dev {
        return match reserve_fd() {
            Some(fd) => {
                store_fd(fd, Some(dev));
                fd as i64
            }
            None => ERR_EMFILE,
        };
    }
    // Muse open flags already use Linux values for the bits we
    // honour (acc/O_CREAT/O_EXCL/O_TRUNC/O_APPEND/O_NOFOLLOW);
    // O_CLOEXEC, O_NONBLOCK etc. are accepted and ignored.
    let fd = sys_open_resolved(&path, flags & (3 | 64 | 128 | 512 | 1024 | 0o400000));
    if fd >= 0 && flags & 0o200000 != 0 {
        // O_DIRECTORY: fail if it is not a directory.
        let is_dir = matches!(
            current_fd(fd as u64),
            Some(OpenFd::File { handle, .. }) if handle.is_dir
        );
        if !is_dir {
            let _ = sys_close(fd as u64);
            return -20; // ENOTDIR
        }
    }
    fd
}

fn linux_stat_path(path_ptr: u64, buf_ptr: u64, follow: bool) -> i64 {
    linux_stat_at(AT_FDCWD, path_ptr, buf_ptr, follow)
}

fn linux_stat_at(dirfd: i64, path_ptr: u64, buf_ptr: u64, follow: bool) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path == "/dev/null" || path == "/dev/zero" {
        return linux_write_stat(buf_ptr, 0o020666, 0, false, 1);
    }
    if path.starts_with("/dev/") {
        return match tty_dev_exists(&path) {
            Some(ino) => linux_write_stat(buf_ptr, 0o020620, 0, false, ino),
            None => ERR_ENOENT,
        };
    }
    let virtual_kind = match path.as_str() {
        "/etc/resolv.conf" => Some(0u8),
        "/etc/hosts" => Some(1u8),
        "/proc/vmstat" => Some(2u8),
        _ => None,
    };
    if let Some(kind) = virtual_kind {
        let size = virtual_file_content(kind).len() as u64;
        return linux_write_stat(buf_ptr, 0o100444, size, false, 0x3000 + kind as u64);
    }
    if follow {
        match crate::storage::fs_stat(&path) {
            Ok((size, is_dir, ino)) => {
                let mode = if is_dir { 0o040755 } else { 0o100644 };
                linux_write_stat(buf_ptr, mode, size as u64, is_dir, ino)
            }
            Err(e) => e.errno(),
        }
    } else {
        match crate::storage::fs_lstat(&path) {
            Ok((size, is_dir, is_symlink, ino)) => {
                let mode = if is_symlink {
                    0o120777 // S_IFLNK
                } else if is_dir {
                    0o040755
                } else {
                    0o100644
                };
                linux_write_stat(buf_ptr, mode, size as u64, is_dir, ino)
            }
            Err(e) => e.errno(),
        }
    }
}

/// access/faccessat: existence via stat (mode bits are not
/// modelled; everything on FAT is readable/writable).
fn linux_access_at(dirfd: i64, path_ptr: u64) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if matches!(
        path.as_str(),
        "/etc/resolv.conf" | "/etc/hosts" | "/proc/vmstat" | "/dev/null" | "/dev/zero"
    ) {
        return 0;
    }
    if path.starts_with("/dev/") {
        return if tty_dev_exists(&path).is_some() {
            0
        } else {
            ERR_ENOENT
        };
    }
    match crate::storage::fs_stat(&path) {
        Ok(_) => 0,
        Err(e) => e.errno(),
    }
}

fn linux_mkdir_at(dirfd: i64, path_ptr: u64) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match crate::storage::fs_mkdir(&path) {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

/// unlink/unlinkat; `removedir` is AT_REMOVEDIR (rmdir semantics:
/// empty directories only). Without it, directories get EISDIR
/// from the FAT layer, matching Linux unlink.
fn linux_unlink_at(dirfd: i64, path_ptr: u64, removedir: bool) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let r = if removedir {
        crate::storage::fs_rmdir(&path)
    } else {
        crate::storage::fs_unlink(&path)
    };
    match r {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

/// readlink/readlinkat: copy the symlink target (not
/// NUL-terminated; truncated to the buffer, Linux-style).
/// Non-symlink is EINVAL, missing path ENOENT.
fn linux_readlink_at(dirfd: i64, path_ptr: u64, buf_ptr: u64, buf_len: u64) -> i64 {
    let raw = match copy_path_from_user(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if matches!(
        path.as_str(),
        "/etc/resolv.conf" | "/etc/hosts" | "/dev/null" | "/dev/zero"
    ) || path.starts_with("/dev/")
    {
        return ERR_EINVAL;
    }
    match crate::storage::fs_readlink(&path) {
        Ok(target) => {
            let n = target.len().min(buf_len as usize);
            if copy_to_user(buf_ptr, &target.as_bytes()[..n]) {
                n as i64
            } else {
                ERR_EFAULT
            }
        }
        Err(e) => e.errno(),
    }
}

/// symlink(target, linkpath) / symlinkat(target, dirfd, linkpath).
fn linux_symlink_at(target_ptr: u64, dirfd: i64, link_ptr: u64) -> i64 {
    let target = match copy_path_from_user(target_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let raw = match copy_path_from_user(link_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path = match resolve_at_path(dirfd, &raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match crate::storage::fs_symlink(&target, &path) {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

/// rename / renameat / renameat2. renameat2 flags: only
/// RENAME_NOREPLACE (1) is supported; EXCHANGE/WHITEOUT are
/// EINVAL (documented).
fn linux_rename_at(
    olddirfd: i64,
    old_ptr: u64,
    newdirfd: i64,
    new_ptr: u64,
    flags: u64,
) -> i64 {
    if flags & !1 != 0 {
        return ERR_EINVAL;
    }
    let old_raw = match copy_path_from_user(old_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_raw = match copy_path_from_user(new_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let old = match resolve_at_path(olddirfd, &old_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new = match resolve_at_path(newdirfd, &new_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match crate::storage::fs_rename(&old, &new, flags & 1 != 0) {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

/// getdents64: linux_dirent64 records from the FAT directory.
fn linux_getdents64(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    if len < 64 || len > 64 * 1024 {
        return ERR_EINVAL;
    }
    match current_fd(fd) {
        None => ERR_EBADF,
        Some(OpenFd::File { handle, offset }) => {
            if !handle.is_dir {
                return -20; // ENOTDIR
            }
            let entries = match crate::storage::fs_list_handle(&handle) {
                Ok(e) => e,
                Err(e) => return e.errno(),
            };
            let start = offset as usize;
            if start >= entries.len() {
                return 0;
            }
            let mut buf = alloc::vec![0u8; len as usize];
            let mut used = 0usize;
            let mut count = 0usize;
            for e in entries[start..].iter() {
                let name = e.name.as_bytes();
                let reclen = (19 + name.len() + 1 + 7) & !7;
                if used + reclen > buf.len() {
                    break;
                }
                let rec = &mut buf[used..used + reclen];
                rec[0..8].copy_from_slice(&1u64.to_le_bytes()); // d_ino
                rec[8..16]
                    .copy_from_slice(&((start + count + 1) as i64).to_le_bytes()); // d_off
                rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                rec[18] = if e.is_symlink { 10 } else if e.is_dir { 4 } else { 8 }; // DT_LNK/DT_DIR/DT_REG
                rec[19..19 + name.len()].copy_from_slice(name);
                used += reclen;
                count += 1;
            }
            if count == 0 {
                return ERR_EINVAL; // buffer too small for one record
            }
            if !copy_to_user(buf_ptr, &buf[..used]) {
                return ERR_EFAULT;
            }
            fd_advance_offset(fd, count as u64);
            used as i64
        }
        Some(_) => -20, // ENOTDIR
    }
}

/// Seconds since the Unix epoch from the CMOS RTC (UTC), plus the
/// sub-second part from the PIT tick count.
fn linux_realtime() -> (i64, i64) {
    let (y, mo, d, h, mi, sec) = rtc_time();
    // Days-from-civil (Howard Hinnant's algorithm).
    let yy = if mo <= 2 { y as i64 - 1 } else { y as i64 };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = if mo > 2 { mo as i64 - 3 } else { mo as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + h as i64 * 3600 + mi as i64 * 60 + sec as i64;
    (secs, ((ticks() % 100) * 10_000_000) as i64)
}

fn linux_clock(clock: u64, ts_ptr: u64) -> i64 {
    let (sec, nsec) = match clock {
        0 => linux_realtime(), // CLOCK_REALTIME
        1 | 4 | 7 => {
            // MONOTONIC / MONOTONIC_RAW / BOOTTIME: PIT ticks.
            let t = ticks();
            ((t / 100) as i64, ((t % 100) * 10_000_000) as i64)
        }
        2 | 3 => {
            // PROCESS/THREAD_CPUTIME: task ticks run.
            let run = current_task_field(|t| t.ticks_run).unwrap_or(0);
            ((run / 100) as i64, ((run % 100) * 10_000_000) as i64)
        }
        _ => return ERR_EINVAL,
    };
    if ts_ptr == 0 {
        return 0;
    }
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&sec.to_le_bytes());
    buf[8..16].copy_from_slice(&nsec.to_le_bytes());
    if copy_to_user(ts_ptr, &buf) {
        0
    } else {
        ERR_EFAULT
    }
}


// ---------------------------------------------------------------------------
// Sockets (0.12.0): syscall layer over net.rs. Blocking is sleep-
// polling at 10 ms granularity, like pipes; nonblocking sockets
// (SOCK_NONBLOCK / fcntl O_NONBLOCK / MSG_DONTWAIT) return -EAGAIN,
// and a nonblocking connect returns -EINPROGRESS with completion
// reported through poll POLLOUT + getsockopt SO_ERROR, which is
// the contract musl's resolver relies on.
// ---------------------------------------------------------------------------

fn virtual_file_content(kind: u8) -> alloc::vec::Vec<u8> {
    let info = crate::net::info();
    let mut text = alloc::string::String::new();
    match kind {
        0 => {
            // /etc/resolv.conf
            let dns = if info.dns != [0, 0, 0, 0] {
                info.dns
            } else {
                [10, 0, 2, 3]
            };
            // One nameserver only: musl's resolver fails the
            // whole lookup when a second (IPv6) server errors,
            // even if the first answers. AAAA queries work over
            // IPv4 transport, so prefer the DHCPv4 server and
            // use the RA/DHCPv6 one only when there is none.
            if info.dns != [0, 0, 0, 0] {
                text.push_str("nameserver ");
                text.push_str(&crate::net::ip_str(dns));
                text.push('\n');
            } else if let Some(dns6) = info.ra_dns {
                text.push_str("nameserver ");
                text.push_str(&crate::net::ip6_str(dns6));
                text.push('\n');
            } else {
                text.push_str("nameserver ");
                text.push_str(&crate::net::ip_str(dns));
                text.push('\n');
            }
            text.push_str("options timeout:2 attempts:2\n");
        }
        1 => {
            // /etc/hosts
            text.push_str("127.0.0.1 localhost\n::1 localhost ip6-localhost\n");
            if info.configured {
                text.push_str(&crate::net::ip_str(info.ip));
                text.push_str(" museos\n");
            }
        }
        _ => {
            // /proc/vmstat: page cache + demand paging counters.
            let s = cache_stats();
            text.push_str(&alloc::format!(
                "cache_entries {}\ncache_dirty {}\ncache_hits {}\ncache_misses {}\ncache_evictions {}\ncache_writebacks {}\ncache_disk_reads {}\ndemand_faults {}\ncow_faults {}\nsigbus_faults {}\n",
                s.entries,
                s.dirty,
                s.hits,
                s.misses,
                s.evictions,
                s.writebacks,
                s.disk_reads,
                s.demand_faults,
                s.cow_faults,
                s.sigbus_faults
            ));
        }
    }
    text.into_bytes()
}

fn sock_id_of(fd: u64) -> Result<u32, i64> {
    match current_fd(fd) {
        Some(OpenFd::Socket(id)) => Ok(id),
        Some(_) => Err(-88), // ENOTSOCK
        None => Err(ERR_EBADF),
    }
}

/// Parse a user sockaddr_in (16 bytes) or sockaddr_in6 (28
/// bytes: family u16 LE, port BE, flowinfo, addr, scope_id;
/// flowinfo/scope_id are accepted and ignored — one interface,
/// no zones). Other families -> EAFNOSUPPORT.
fn parse_sockaddr(ptr: u64, len: u64) -> Result<(crate::net::IpAddr, u16), i64> {
    if len < 16 {
        return Err(ERR_EINVAL);
    }
    let mut raw = [0u8; 28];
    let want = (len as usize).min(28);
    if !copy_from_user(&mut raw[..want], ptr, want) {
        return Err(ERR_EFAULT);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    match family {
        2 => {
            let ip: crate::net::Ip = raw[4..8].try_into().unwrap();
            Ok((crate::net::IpAddr::V4(ip), port))
        }
        10 => {
            if len < 28 {
                return Err(ERR_EINVAL);
            }
            let ip: crate::net::Ipv6 = raw[8..24].try_into().unwrap();
            Ok((crate::net::IpAddr::V6(ip), port))
        }
        _ => Err(-97), // EAFNOSUPPORT
    }
}

fn write_sockaddr(ptr: u64, len_ptr: u64, ip: crate::net::IpAddr, port: u16) -> i64 {
    if ptr == 0 {
        return 0;
    }
    let mut cap = [0u8; 4];
    if len_ptr == 0 || !copy_from_user(&mut cap, len_ptr, 4) {
        return ERR_EFAULT;
    }
    let cap = u32::from_le_bytes(cap);
    let (raw, total): ([u8; 28], usize) = match ip {
        crate::net::IpAddr::V4(v4) => {
            let mut raw = [0u8; 28];
            raw[0..2].copy_from_slice(&2u16.to_le_bytes());
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            raw[4..8].copy_from_slice(&v4);
            (raw, 16)
        }
        crate::net::IpAddr::V6(v6) => {
            let mut raw = [0u8; 28];
            raw[0..2].copy_from_slice(&10u16.to_le_bytes());
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            raw[8..24].copy_from_slice(&v6);
            (raw, 28)
        }
    };
    let n = (cap as usize).min(total);
    if n > 0 && !copy_to_user(ptr, &raw[..n]) {
        return ERR_EFAULT;
    }
    if !copy_to_user(len_ptr, &(total as u32).to_le_bytes()) {
        return ERR_EFAULT;
    }
    0
}

fn sys_socket(domain: u64, ty: u64, proto: u64) -> i64 {
    if domain != 2 && domain != 10 {
        return -97; // EAFNOSUPPORT (AF_INET / AF_INET6 only)
    }
    let nonblock = ty & 0o4000 != 0; // SOCK_NONBLOCK
    let base = ty & 0xFF;
    let kind = match (base, proto) {
        (1, 0) | (1, 6) => crate::net::SockKind::Stream,  // SOCK_STREAM/TCP
        (2, 0) | (2, 17) => crate::net::SockKind::Dgram,  // SOCK_DGRAM/UDP
        _ => return -93,                                    // EPROTONOSUPPORT
    };
    let fd = match reserve_fd() {
        Some(f) => f,
        None => return ERR_EMFILE,
    };
    match crate::net::sock_create(kind, nonblock, domain as u8) {
        Ok(id) => {
            store_fd(fd, Some(OpenFd::Socket(id)));
            crate::klog!("[net] socket -> fd {} (id {})", fd, id);
            fd as i64
        }
        Err(e) => {
            store_fd(fd, None);
            -e
        }
    }
}

fn sock_connect(fd: u64, addr_ptr: u64, len: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let (ip, port) = match parse_sockaddr(addr_ptr, len) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = crate::net::sock_connect_start(id, ip, port) {
        return -e;
    }
    // A nonblocking TCP connect reports EINPROGRESS even when the
    // refusal (RST) lands before we first look; completion and the
    // pending error are then reported via poll + SO_ERROR, which
    // is the contract musl's resolver and portable code rely on.
    if crate::net::sock_nonblock(id) {
        return match crate::net::sock_connect_status(id) {
            Ok(true) => 0,
            _ => -115, // EINPROGRESS
        };
    }
    // UDP connect is instant; TCP waits.
    loop {
        match crate::net::sock_connect_status(id) {
            Ok(true) => return 0,
            Ok(false) => {
                if crate::net::sock_nonblock(id) {
                    return -115; // EINPROGRESS
                }
                if sig_eintr_pending() {
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
            Err(e) => return -e,
        }
    }
}

fn sock_accept(fd: u64, addr_ptr: u64, len_ptr: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let new_fd = match reserve_fd() {
        Some(f) => f,
        None => return ERR_EMFILE,
    };
    let (rcvtimeo, _) = crate::net::sock_timeouts(id);
    let deadline = if rcvtimeo > 0 {
        ticks() + rcvtimeo / 10
    } else {
        u64::MAX
    };
    loop {
        match crate::net::sock_accept(id) {
            Ok(child) => {
                store_fd(new_fd, Some(OpenFd::Socket(child)));
                if addr_ptr != 0 {
                    if let Some((_, remote)) = crate::net::sock_addrs(child) {
                        let _ = write_sockaddr(addr_ptr, len_ptr, remote.0, remote.1);
                    }
                }
                return new_fd as i64;
            }
            Err(e) if e == crate::net::EAGAIN => {
                if crate::net::sock_nonblock(id) || ticks() >= deadline {
                    store_fd(new_fd, None);
                    return -crate::net::EAGAIN;
                }
                if sig_eintr_pending() {
                    store_fd(new_fd, None);
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
            Err(e) => {
                store_fd(new_fd, None);
                return -e;
            }
        }
    }
}

/// Blocking send of the whole buffer (TCP) or one datagram (UDP).
fn sock_send_blocking(id: u32, data: &[u8], dst: Option<(crate::net::IpAddr, u16)>) -> i64 {
    let (_, sndtimeo) = crate::net::sock_timeouts(id);
    let deadline = if sndtimeo > 0 {
        ticks() + sndtimeo / 10
    } else {
        u64::MAX
    };
    let mut done = 0usize;
    loop {
        match crate::net::sock_send(id, &data[done..], dst) {
            Ok(n) => {
                done += n;
                if done >= data.len() || dst.is_some() {
                    return done as i64;
                }
                if n == 0 {
                    if done == 0 && sig_eintr_pending() {
                        return ERR_EINTR;
                    }
                    sleep_ms(10);
                }
            }
            Err(e) if e == crate::net::EAGAIN => {
                if crate::net::sock_nonblock(id) || ticks() >= deadline {
                    return if done > 0 {
                        done as i64
                    } else {
                        -crate::net::EAGAIN
                    };
                }
                if done == 0 && sig_eintr_pending() {
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
            Err(e) => {
                return if done > 0 { done as i64 } else { -e };
            }
        }
    }
}

fn sock_recv_blocking(id: u32, buf: &mut [u8], peek: bool) -> i64 {
    match sock_recvfrom_blocking(id, buf, peek, false) {
        Ok((n, _)) => n as i64,
        Err(e) => -e,
    }
}

fn sock_recvfrom_blocking(
    id: u32,
    buf: &mut [u8],
    peek: bool,
    dontwait: bool,
) -> Result<(usize, Option<(crate::net::IpAddr, u16)>), i64> {
    let (rcvtimeo, _) = crate::net::sock_timeouts(id);
    let deadline = if rcvtimeo > 0 {
        ticks() + rcvtimeo / 10
    } else {
        u64::MAX
    };
    loop {
        match crate::net::sock_recv(id, buf, peek) {
            Ok(r) => return Ok(r),
            Err(e) if e == crate::net::EAGAIN => {
                if dontwait || crate::net::sock_nonblock(id) || ticks() >= deadline {
                    return Err(crate::net::EAGAIN);
                }
                if sig_eintr_pending() {
                    return Err(4); // EINTR
                }
                sleep_ms(10);
            }
            Err(e) => return Err(e),
        }
    }
}

fn sys_sendto(fd: u64, buf_ptr: u64, len: u64, flags: u64, addr_ptr: u64, addr_len: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if len > 64 * 1024 {
        return ERR_EINVAL;
    }
    let dst = if addr_ptr != 0 {
        match parse_sockaddr(addr_ptr, addr_len) {
            Ok(a) => Some(a),
            Err(e) => return e,
        }
    } else {
        None
    };
    let mut buf = alloc::vec![0u8; len as usize];
    if !copy_from_user(&mut buf, buf_ptr, len as usize) {
        return ERR_EFAULT;
    }
    let _ = flags; // MSG_NOSIGNAL etc. accepted; no signals exist
    sock_send_blocking(id, &buf, dst)
}

fn sys_recvfrom(fd: u64, buf_ptr: u64, len: u64, flags: u64, addr_ptr: u64, len_ptr: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if len > 64 * 1024 {
        return ERR_EINVAL;
    }
    if !validate_user_range(buf_ptr, len as usize, true) {
        return ERR_EFAULT;
    }
    let peek = flags & 0x2 != 0; // MSG_PEEK
    let dontwait = flags & 0x40 != 0; // MSG_DONTWAIT
    let mut buf = alloc::vec![0u8; len as usize];
    match sock_recvfrom_blocking(id, &mut buf, peek, dontwait) {
        Ok((n, from)) => {
            if !copy_to_user(buf_ptr, &buf[..n]) {
                return ERR_EFAULT;
            }
            if addr_ptr != 0 {
                if let Some((ip, port)) = from {
                    let _ = write_sockaddr(addr_ptr, len_ptr, ip, port);
                }
            }
            n as i64
        }
        Err(e) => -e,
    }
}

/// sendmsg/recvmsg with a single flat buffer assembled from the
/// iovec array (musl's resolver uses recvmsg for DNS answers).
fn sys_msg(fd: u64, msg_ptr: u64, flags: u64, send: bool) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    // struct msghdr: name*, namelen u32 (+pad), iov*, iovlen,
    // control*, controllen, flags i32. (x86_64 layout, 56 bytes)
    let mut raw = [0u8; 56];
    if !copy_from_user(&mut raw, msg_ptr, 56) {
        return ERR_EFAULT;
    }
    let name_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let name_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64;
    let iov_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let iov_len = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    if iov_len > 64 {
        return ERR_EINVAL;
    }
    let mut iovs: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    let mut total = 0u64;
    for i in 0..iov_len {
        let mut entry = [0u8; 16];
        if !copy_from_user(&mut entry, iov_ptr + i * 16, 16) {
            return ERR_EFAULT;
        }
        let base = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        total += len;
        if total > 64 * 1024 {
            return ERR_EINVAL;
        }
        iovs.push((base, len));
    }
    if send {
        let dst = if name_ptr != 0 && name_len >= 16 {
            match parse_sockaddr(name_ptr, name_len) {
                Ok(a) => Some(a),
                Err(e) => return e,
            }
        } else {
            None
        };
        let mut buf = alloc::vec![0u8; total as usize];
        let mut off = 0usize;
        for (base, len) in &iovs {
            if !copy_from_user(&mut buf[off..], *base, *len as usize) {
                return ERR_EFAULT;
            }
            off += *len as usize;
        }
        sock_send_blocking(id, &buf, dst)
    } else {
        let peek = flags & 0x2 != 0;
        let dontwait = flags & 0x40 != 0;
        let mut buf = alloc::vec![0u8; total as usize];
        match sock_recvfrom_blocking(id, &mut buf, peek, dontwait) {
            Ok((n, from)) => {
                let mut off = 0usize;
                for (base, len) in &iovs {
                    if off >= n {
                        break;
                    }
                    let chunk = (*len as usize).min(n - off);
                    if !copy_to_user(*base, &buf[off..off + chunk]) {
                        return ERR_EFAULT;
                    }
                    off += chunk;
                }
                if name_ptr != 0 {
                    if let Some((ip, port)) = from {
                        // msg_namelen is at offset 8 (u32).
                        let mut raw2 = [0u8; 28];
                        let total = match ip {
                            crate::net::IpAddr::V4(v4) => {
                                raw2[0..2].copy_from_slice(&2u16.to_le_bytes());
                                raw2[4..8].copy_from_slice(&v4);
                                16usize
                            }
                            crate::net::IpAddr::V6(v6) => {
                                raw2[0..2].copy_from_slice(&10u16.to_le_bytes());
                                raw2[8..24].copy_from_slice(&v6);
                                28usize
                            }
                        };
                        raw2[2..4].copy_from_slice(&port.to_be_bytes());
                        let cap = (name_len as usize).min(total);
                        if cap > 0 {
                            let _ = copy_to_user(name_ptr, &raw2[..cap]);
                        }
                        let _ = copy_to_user(msg_ptr + 8, &(total as u32).to_le_bytes());
                    }
                }
                // msg_flags = 0 (no MSG_TRUNC reporting: datagrams
                // larger than the buffer are truncated silently,
                // documented).
                let _ = copy_to_user(msg_ptr + 48, &0i32.to_le_bytes());
                n as i64
            }
            Err(e) => -e,
        }
    }
}

fn sys_setsockopt(fd: u64, level: u64, name: u64, val_ptr: u64, len: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut raw = [0u8; 16];
    let n = (len as usize).min(16);
    if n > 0 && !copy_from_user(&mut raw, val_ptr, n) {
        return ERR_EFAULT;
    }
    let value = i32::from_le_bytes(raw[0..4].try_into().unwrap());
    match (level, name) {
        (1, 2) => {
            // SO_REUSEADDR
            if value != 0 {
                crate::net::sock_set_reuseaddr(id);
            }
            0
        }
        (1, 6) | (1, 9) => 0, // SO_BROADCAST / SO_KEEPALIVE: accepted
        (1, 20) | (1, 21) => {
            // SO_RCVTIMEO / SO_SNDTIMEO (struct timeval)
            if len < 16 {
                return ERR_EINVAL;
            }
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if sec < 0 || usec < 0 {
                return ERR_EINVAL;
            }
            let ms = (sec as u64) * 1000 + (usec as u64) / 1000;
            crate::net::sock_set_timeout(id, name == 20, ms);
            0
        }
        (6, 1) => 0, // TCP_NODELAY: we never Nagle-delay anyway
        (41, 26) => 0, // IPV6_V6ONLY: accepted; v6 sockets are
        // always v6-only here (no v4-mapped addresses)
        _ => -92,    // ENOPROTOOPT (incl. TCP_FASTOPEN_CONNECT,
                     // which makes musl fall back to connect())
    }
}

fn sys_getsockopt(fd: u64, level: u64, name: u64, val_ptr: u64, len_ptr: u64) -> i64 {
    let id = match sock_id_of(fd) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut cap_raw = [0u8; 4];
    if !copy_from_user(&mut cap_raw, len_ptr, 4) {
        return ERR_EFAULT;
    }
    let cap = u32::from_le_bytes(cap_raw) as usize;
    let mut out = [0u8; 16];
    let out_len = match (level, name) {
        (1, 3) => {
            // SO_TYPE
            let ty: i32 = match crate::net::sock_kind(id) {
                Some(crate::net::SockKind::Stream) => 1,
                Some(crate::net::SockKind::Dgram) => 2,
                None => return ERR_EBADF,
            };
            out[0..4].copy_from_slice(&ty.to_le_bytes());
            4
        }
        (1, 4) => {
            // SO_ERROR: pending async error, cleared on read.
            let err = crate::net::sock_take_error(id) as i32;
            out[0..4].copy_from_slice(&err.to_le_bytes());
            4
        }
        (1, 20) | (1, 21) => {
            let (rcv, snd) = crate::net::sock_timeouts(id);
            let ms = if name == 20 { rcv } else { snd };
            out[0..8].copy_from_slice(&((ms / 1000) as i64).to_le_bytes());
            out[8..16].copy_from_slice(&(((ms % 1000) * 1000) as i64).to_le_bytes());
            16
        }
        (1, 2) | (6, 1) | (41, 26) => {
            out[0..4].copy_from_slice(&1i32.to_le_bytes());
            4
        }
        _ => return -92, // ENOPROTOOPT
    };
    let n = cap.min(out_len);
    if n > 0 && !copy_to_user(val_ptr, &out[..n]) {
        return ERR_EFAULT;
    }
    if !copy_to_user(len_ptr, &(out_len as u32).to_le_bytes()) {
        return ERR_EFAULT;
    }
    0
}

/// Readiness for poll/select: (readable, writable, err, hup).
fn fd_readiness(fd: u64) -> Option<(bool, bool, bool, bool)> {
    match current_fd(fd)? {
        OpenFd::Socket(id) => {
            let p = crate::net::sock_poll(id);
            Some((p.readable, p.writable, p.err, p.hup))
        }
        OpenFd::PipeRead(id) => {
            let flags = PIPE_LOCK.lock();
            let (len, writers) = unsafe {
                match &(*ptr::addr_of!(PIPES))[id as usize] {
                    Some(p) => (p.len, p.writers),
                    None => (0, 0),
                }
            };
            PIPE_LOCK.unlock(flags);
            Some((len > 0, false, false, writers == 0))
        }
        OpenFd::PipeWrite(id) => {
            let flags = PIPE_LOCK.lock();
            let readers = unsafe {
                match &(*ptr::addr_of!(PIPES))[id as usize] {
                    Some(p) => p.readers,
                    None => 0,
                }
            };
            PIPE_LOCK.unlock(flags);
            Some((false, readers > 0, readers == 0, false))
        }
        OpenFd::Tty { id, master, .. } => Some(tty_readiness(id, master)),
        _ => Some((true, true, false, false)),
    }
}


// ---------------------------------------------------------------------------
// Priority / affinity syscalls (0.18.0): getpriority/setpriority,
// sched_setscheduler family, sched_set/getaffinity. Nice and
// policy are per-task (per-thread), inherited on fork/clone and
// kept across exec, like Linux. There are no uids or process
// groups yet, so PRIO_PGRP/PRIO_USER are EINVAL and every task
// may renice any other (the shell's `nice` command uses the same
// path). SCHED_BATCH is treated as SCHED_OTHER, SCHED_IDLE as
// SCHED_OTHER at nice 19, SCHED_DEADLINE is EINVAL.
// ---------------------------------------------------------------------------

const ERR_ESRCH: i64 = -3;

/// Resolve a sched_* pid argument: 0 = calling task, otherwise a
/// task id, or a tgid (its leader). None = no such task.
fn sched_target(pid: u64) -> Option<usize> {
    if pid == 0 {
        return Some(current_task_id());
    }
    let flags = SCHED_LOCK.lock();
    let mut found = None;
    unsafe {
        let tasks = &*ptr::addr_of!(TASKS);
        if (pid as usize) < MAX_TASKS && tasks[pid as usize].is_some() {
            found = Some(pid as usize);
        } else {
            for t in tasks.iter().flatten() {
                if t.tgid as u64 == pid && t.id == t.tgid {
                    found = Some(t.id);
                    break;
                }
            }
        }
    }
    SCHED_LOCK.unlock(flags);
    found
}

/// Ask a CPU to re-evaluate scheduling at its next tick (used
/// after renice/affinity changes target a task running there).
fn kick_cpu(cpu: usize) {
    if apic_mode() && cpu != cpu_id() && cpu < cpu_count()
        && percpu(cpu).online.load(Ordering::Relaxed)
    {
        lapic_send_ipi(
            Some(percpu(cpu).apic_id.load(Ordering::Relaxed)),
            VEC_RESCHED_IPI,
            0,
        );
    }
}

/// getpriority(which, who): Linux returns 20-nice (1..40) so
/// libc can tell a -1 nice from an error; musl converts back.
fn linux_getpriority(which: u64, who: u64) -> i64 {
    if which != 0 {
        return ERR_EINVAL; // PRIO_PGRP / PRIO_USER: no groups/uids yet
    }
    match sched_target(who) {
        Some(id) => {
            let flags = SCHED_LOCK.lock();
            let nice = unsafe {
                match &(*ptr::addr_of!(TASKS))[id] {
                    Some(t) => Some(t.nice),
                    None => None,
                }
            };
            SCHED_LOCK.unlock(flags);
            match nice {
                Some(n) => 20 - n as i64,
                None => ERR_ESRCH,
            }
        }
        None => ERR_ESRCH,
    }
}

/// setpriority(which, who, prio): prio is clamped to -20..19,
/// like Linux.
fn linux_setpriority(which: u64, who: u64, prio: i64) -> i64 {
    if which != 0 {
        return ERR_EINVAL;
    }
    let id = match sched_target(who) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let (cpu, running) = {
        let flags = SCHED_LOCK.lock();
        let out = unsafe {
            match &mut (*ptr::addr_of_mut!(TASKS))[id] {
                Some(t) => {
                    t.nice = (prio as i32).clamp(-20, 19);
                    (t.cpu, t.state == TaskState::Running)
                }
                None => (-1, false),
            }
        };
        SCHED_LOCK.unlock(flags);
        out
    };
    kick_idle_cpus();
    if running && cpu >= 0 {
        kick_cpu(cpu as usize);
    }
    0
}

/// sched_setscheduler(pid, policy, param) and sched_setparam
/// (set_policy=false keeps the current policy). param is
/// struct sched_param { int sched_priority; }.
fn linux_sched_setscheduler(pid: u64, policy: u64, param_ptr: u64, set_policy: bool) -> i64 {
    let mut raw = [0u8; 4];
    if !copy_from_user(&mut raw, param_ptr, 4) {
        return ERR_EFAULT;
    }
    let prio = i32::from_le_bytes(raw);
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    // Map the requested policy; IDLE also drops nice to 19.
    let (new_policy, idle_nice) = if set_policy {
        match policy {
            0 | 3 => (SCHED_OTHER, false), // OTHER / BATCH
            1 => (SCHED_FIFO, false),
            2 => (SCHED_RR, false),
            5 => (SCHED_OTHER, true), // IDLE
            _ => return ERR_EINVAL,   // DEADLINE and unknowns
        }
    } else {
        (u8::MAX, false) // keep current, resolved under the lock
    };
    let flags = SCHED_LOCK.lock();
    let result = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[id] {
            Some(t) => {
                let eff_policy = if set_policy { new_policy } else { t.policy };
                let valid = if eff_policy == SCHED_OTHER {
                    prio == 0
                } else {
                    (1..=99).contains(&prio)
                };
                if !valid {
                    ERR_EINVAL
                } else {
                    t.policy = eff_policy;
                    t.rt_prio = if eff_policy == SCHED_OTHER { 0 } else { prio as u8 };
                    if idle_nice {
                        t.nice = 19;
                    }
                    // Entering OTHER (or changing class) starts
                    // at the vruntime floor, not wherever the
                    // task left off in another class.
                    if eff_policy == SCHED_OTHER {
                        t.vruntime = t
                            .vruntime
                            .max(MIN_VRUNTIME.load(Ordering::Relaxed));
                    }
                    0
                }
            }
            None => ERR_ESRCH,
        }
    };
    SCHED_LOCK.unlock(flags);
    if result == 0 {
        kick_idle_cpus();
    }
    result
}

fn linux_sched_getscheduler(pid: u64) -> i64 {
    match sched_target(pid) {
        Some(id) => {
            let flags = SCHED_LOCK.lock();
            let out = unsafe {
                match &(*ptr::addr_of!(TASKS))[id] {
                    Some(t) => t.policy as i64,
                    None => ERR_ESRCH,
                }
            };
            SCHED_LOCK.unlock(flags);
            out
        }
        None => ERR_ESRCH,
    }
}

/// sched_setattr(pid, attr, flags): the interface musl's
/// pthread actually uses (musl stubs sched_setscheduler as
/// ENOSYS). struct sched_attr: u32 size, u32 policy, u64 flags,
/// i32 nice, u32 priority, then DEADLINE fields we reject.
fn linux_sched_setattr(pid: u64, attr_ptr: u64, flags: u64) -> i64 {
    if flags != 0 {
        return ERR_EINVAL;
    }
    let mut raw = [0u8; 24];
    if !copy_from_user(&mut raw, attr_ptr, 24) {
        return ERR_EFAULT;
    }
    let size = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    if size < 24 {
        return ERR_EINVAL;
    }
    let policy = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let attr_flags = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if attr_flags != 0 {
        return ERR_EINVAL; // no RESET_ON_FORK/RECLAIM/etc.
    }
    let nice = i32::from_le_bytes(raw[16..20].try_into().unwrap());
    let prio = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as i32;
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let (new_policy, idle_nice) = match policy {
        0 | 3 => (SCHED_OTHER, false),
        1 => (SCHED_FIFO, false),
        2 => (SCHED_RR, false),
        5 => (SCHED_OTHER, true),
        _ => return ERR_EINVAL,
    };
    let valid = if new_policy == SCHED_OTHER {
        prio == 0
    } else {
        (1..=99).contains(&prio)
    };
    if !valid || !(-20..=19).contains(&nice) {
        return ERR_EINVAL;
    }
    let flags = SCHED_LOCK.lock();
    let result = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[id] {
            Some(t) => {
                t.policy = new_policy;
                t.rt_prio = if new_policy == SCHED_OTHER {
                    0
                } else {
                    prio as u8
                };
                t.nice = if idle_nice { 19 } else { nice };
                if new_policy == SCHED_OTHER {
                    t.vruntime = t
                        .vruntime
                        .max(MIN_VRUNTIME.load(Ordering::Relaxed));
                }
                0
            }
            None => ERR_ESRCH,
        }
    };
    SCHED_LOCK.unlock(flags);
    if result == 0 {
        kick_idle_cpus();
    }
    result
}

/// sched_getattr(pid, attr, size, flags).
fn linux_sched_getattr(pid: u64, attr_ptr: u64, size: u64, flags: u64) -> i64 {
    if flags != 0 || size < 24 {
        return ERR_EINVAL;
    }
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let f = SCHED_LOCK.lock();
    let fields = unsafe {
        (*ptr::addr_of_mut!(TASKS))[id]
            .as_ref()
            .map(|t| (t.policy, t.nice, t.rt_prio))
    };
    SCHED_LOCK.unlock(f);
    let (policy, nice, rt_prio) = match fields {
        Some(v) => v,
        None => return ERR_ESRCH,
    };
    let mut raw = [0u8; 48];
    raw[0..4].copy_from_slice(&48u32.to_le_bytes());
    raw[4..8].copy_from_slice(&(policy as u32).to_le_bytes());
    raw[16..20].copy_from_slice(&nice.to_le_bytes());
    raw[20..24].copy_from_slice(&(rt_prio as u32).to_le_bytes());
    let n = (size as usize).min(48);
    if copy_to_user(attr_ptr, &raw[..n]) {
        0
    } else {
        ERR_EFAULT
    }
}

fn linux_sched_getparam(pid: u64, param_ptr: u64) -> i64 {
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let flags = SCHED_LOCK.lock();
    let prio = unsafe {
        match &(*ptr::addr_of!(TASKS))[id] {
            Some(t) => Some(t.rt_prio as i32),
            None => None,
        }
    };
    SCHED_LOCK.unlock(flags);
    match prio {
        Some(p) => {
            if copy_to_user(param_ptr, &p.to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        None => ERR_ESRCH,
    }
}

/// sched_setaffinity(pid, size, mask): the mask must name at
/// least one online CPU. Setting your own mask to exclude the
/// current CPU migrates you at the next scheduling point.
fn linux_sched_setaffinity(pid: u64, size: u64, mask_ptr: u64) -> i64 {
    if size == 0 {
        return ERR_EINVAL;
    }
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let mut raw = [0u8; 8];
    let n = (size as usize).min(8);
    if !copy_from_user(&mut raw[..n], mask_ptr, n) {
        return ERR_EFAULT;
    }
    let online_mask: u64 = if cpu_count() >= 64 {
        u64::MAX
    } else {
        (1u64 << cpu_count()) - 1
    };
    let mask = u64::from_le_bytes(raw) & online_mask;
    if mask == 0 {
        return ERR_EINVAL;
    }
    let (cpu, running) = {
        let flags = SCHED_LOCK.lock();
        let out = unsafe {
            match &mut (*ptr::addr_of_mut!(TASKS))[id] {
                Some(t) => {
                    t.affinity = mask;
                    (t.cpu, t.state == TaskState::Running)
                }
                None => (-1, false),
            }
        };
        SCHED_LOCK.unlock(flags);
        out
    };
    kick_idle_cpus();
    if id == current_task_id() && mask & (1u64 << cpu_id()) == 0 {
        yield_now(); // migrate off this CPU now
    } else if running && cpu >= 0 {
        kick_cpu(cpu as usize);
    }
    0
}

fn linux_sched_getaffinity(pid: u64, size: u64, mask_ptr: u64) -> i64 {
    let id = match sched_target(pid) {
        Some(id) => id,
        None => return ERR_ESRCH,
    };
    let bytes = ((cpu_count() + 7) / 8).max(1);
    if (size as usize) < bytes {
        return ERR_EINVAL;
    }
    let flags = SCHED_LOCK.lock();
    let mask = unsafe {
        match &(*ptr::addr_of!(TASKS))[id] {
            Some(t) => Some(t.affinity & online_mask()),
            None => None,
        }
    };
    SCHED_LOCK.unlock(flags);
    match mask {
        Some(m) => {
            // Zero-fill the whole user cpu_set_t (musl passes
            // 128 bytes) so CPU_COUNT sees no stack garbage.
            let mut buf = [0u8; 128];
            buf[..8].copy_from_slice(&m.to_le_bytes());
            let n = (size as usize).min(128);
            if copy_to_user(mask_ptr, &buf[..n]) {
                bytes as i64
            } else {
                ERR_EFAULT
            }
        }
        None => ERR_ESRCH,
    }
}

/// Kernel-shell `nice <n> <id>` / priodemo support.
pub fn set_task_nice(id: usize, nice: i32) -> bool {
    let flags = SCHED_LOCK.lock();
    let ok = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[id.min(MAX_TASKS - 1)] {
            Some(t) if t.id == id && !t.is_idle => {
                t.nice = nice.clamp(-20, 19);
                true
            }
            _ => false,
        }
    };
    SCHED_LOCK.unlock(flags);
    if ok {
        kick_idle_cpus();
    }
    ok
}

/// Kernel-shell priodemo support: pin a task to a CPU mask.
pub fn set_task_affinity(id: usize, mask: u64) -> bool {
    let online_mask: u64 = (1u64 << cpu_count().min(63)) - 1;
    let mask = mask & online_mask;
    if mask == 0 {
        return false;
    }
    let flags = SCHED_LOCK.lock();
    let ok = unsafe {
        match &mut (*ptr::addr_of_mut!(TASKS))[id.min(MAX_TASKS - 1)] {
            Some(t) if t.id == id && !t.is_idle => {
                t.affinity = mask;
                true
            }
            _ => false,
        }
    };
    SCHED_LOCK.unlock(flags);
    if ok {
        kick_idle_cpus();
    }
    ok
}

/// ioctl(2) on a tty fd (0.21.0): termios get/set (TCSETS =
/// TCSANOW, TCSETSW = TCSADRAIN, TCSETSF = TCSAFLUSH — output
/// is never queued for the console and pty output drains to
/// the master queue synchronously, so DRAIN only differs by
/// the flush), winsize + SIGWINCH, foreground group, pty
/// number/lock, controlling-tty acquire/release, flush/flow/
/// break, FIONREAD, TIOCSTI input injection.
fn linux_tty_ioctl(fd: u64, req: u64, arg: u64) -> i64 {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TCSBRK: u64 = 0x5409;
    const TCXONC: u64 = 0x540A;
    const TCFLSH: u64 = 0x540B;
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCOUTQ: u64 = 0x5411;
    const TIOCSTI: u64 = 0x5412;
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    const FIONREAD: u64 = 0x541B;
    const TIOCNOTTY: u64 = 0x5422;
    const TIOCGSID: u64 = 0x5429;
    const TIOCGPTN: u64 = 0x8004_5430;
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const TIOCGPTLCK: u64 = 0x8004_5439;
    const FIONBIO: u64 = 0x5421;

    let (id, master) = match current_fd(fd) {
        None => return ERR_EBADF,
        Some(OpenFd::Tty { id, master, .. }) => (id, master),
        Some(_) => return ERR_ENOTTY,
    };
    match req {
        TCGETS => {
            let bytes = tty_with(id, |t| t.termios.to_bytes());
            if copy_to_user(arg, &bytes) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TCSETS | TCSETSW | TCSETSF => {
            let mut raw = [0u8; 36];
            if !copy_from_user(&mut raw, arg, 36) {
                return ERR_EFAULT;
            }
            let new = Termios::from_bytes(&raw);
            tty_with(id, |t| {
                let was_canonical = t.termios.canonical();
                t.termios = new;
                if req == TCSETSF {
                    t.flush_input();
                } else if was_canonical && !new.canonical() && t.edit_len > 0 {
                    // Canonical -> raw: the partial line becomes
                    // readable raw bytes.
                    let len = t.edit_len;
                    let mut line = [0u8; TTY_LINE_CAP];
                    line[..len].copy_from_slice(&t.edit[..len]);
                    t.in_push(&line[..len]);
                    t.edit_len = 0;
                } else if !was_canonical && new.canonical() && t.in_len > 0
                    && t.line_count == 0
                {
                    // Raw -> canonical: queued bytes form one line.
                    let len = t.in_len.min(u16::MAX as usize);
                    t.push_line_len(len as u16);
                }
            });
            0
        }
        TIOCGWINSZ => {
            let (rows, cols) = tty_with(id, |t| (t.rows, t.cols));
            let mut ws = [0u8; 8];
            ws[0..2].copy_from_slice(&rows.to_le_bytes());
            ws[2..4].copy_from_slice(&cols.to_le_bytes());
            if copy_to_user(arg, &ws) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCSWINSZ => {
            let mut ws = [0u8; 8];
            if !copy_from_user(&mut ws, arg, 8) {
                return ERR_EFAULT;
            }
            let rows = u16::from_le_bytes(ws[0..2].try_into().unwrap());
            let cols = u16::from_le_bytes(ws[2..4].try_into().unwrap());
            let (changed, fg) = tty_with(id, |t| {
                let changed = t.rows != rows || t.cols != cols;
                t.rows = rows;
                t.cols = cols;
                (changed, t.fg_pgid)
            });
            if changed && fg != 0 {
                let _ = send_signal_pgrp(fg, SIG_WINCH, 128);
            }
            0
        }
        TIOCGPGRP => {
            let fg = tty_with(id, |t| t.fg_pgid);
            if copy_to_user(arg, &(fg as i32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCSPGRP => {
            let mut raw = [0u8; 4];
            if !copy_from_user(&mut raw, arg, 4) {
                return ERR_EFAULT;
            }
            let pgid = i32::from_le_bytes(raw);
            if pgid <= 0 {
                return ERR_EINVAL;
            }
            // Background caller: SIGTTOU unless blocked/ignored
            // (sh ignores it, which is how it reclaims the tty).
            if let Err(e) = tty_jobctl_gate(id, SIG_TTOU, true) {
                return e;
            }
            // The group must exist in the caller's session
            // (console fg 0 / kernel shell is the exception
            // handled by set_fg_pgid from the kernel side).
            let caller_sid = current_proc().map(|p| p.with(|d| d.sid)).unwrap_or(0);
            let mut exists = false;
            for tgid in 1..MAX_TASKS {
                if let Some(p) = sig_find_proc(tgid) {
                    if p.pgid == pgid as usize && p.sid == caller_sid {
                        exists = true;
                        break;
                    }
                }
            }
            if !exists {
                return ERR_EPERM_SIG;
            }
            tty_with(id, |t| t.fg_pgid = pgid as usize);
            0
        }
        TIOCSCTTY => {
            // Acquire as controlling tty: session leader only,
            // tty must not belong to another session (arg=1
            // steals, like Linux's force flag).
            let proc = match current_proc() {
                Some(p) => p,
                None => return ERR_EPERM_SIG,
            };
            let (me, sid, pgid, ctty) =
                proc.with(|d| (d.tgid, d.sid, d.pgid, d.ctty));
            if sid != me {
                return ERR_EPERM_SIG;
            }
            if ctty >= 0 && ctty != id as i16 {
                return ERR_EPERM_SIG;
            }
            let steal = arg == 1;
            let ok = tty_with(id, |t| {
                if t.session != 0 && t.session != sid && !steal {
                    return false;
                }
                t.session = sid;
                t.fg_pgid = pgid;
                true
            });
            if !ok {
                return ERR_EPERM_SIG;
            }
            proc.with(|d| d.ctty = id as i16);
            0
        }
        TIOCNOTTY => {
            let proc = match current_proc() {
                Some(p) => p,
                None => return ERR_EPERM_SIG,
            };
            let (me, sid, ctty) = proc.with(|d| (d.tgid, d.sid, d.ctty));
            if ctty != id as i16 {
                return ERR_EINVAL;
            }
            if sid == me {
                // Session leader drops the ctty: foreground
                // group gets SIGHUP + SIGCONT (Linux revoke).
                let fg = tty_with(id, |t| {
                    t.session = 0;
                    let fg = t.fg_pgid;
                    t.fg_pgid = 0;
                    fg
                });
                if fg != 0 {
                    let _ = send_signal_pgrp(fg, SIG_HUP, 128);
                    let _ = send_signal_pgrp(fg, SIG_CONT, 128);
                }
            }
            proc.with(|d| d.ctty = -1);
            0
        }
        TIOCGSID => {
            let session = tty_with(id, |t| t.session);
            if copy_to_user(arg, &(session as i32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCGPTN => {
            if !master {
                return ERR_EINVAL;
            }
            if copy_to_user(arg, &(id as u32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCSPTLCK => {
            if !master {
                return ERR_EINVAL;
            }
            let mut raw = [0u8; 4];
            if !copy_from_user(&mut raw, arg, 4) {
                return ERR_EFAULT;
            }
            let lock = i32::from_le_bytes(raw) != 0;
            tty_with(id, |t| t.locked = lock);
            0
        }
        TIOCGPTLCK => {
            if !master {
                return ERR_EINVAL;
            }
            let locked = tty_with(id, |t| t.locked);
            if copy_to_user(arg, &(locked as i32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TCFLSH => {
            // arg: 0 TCIFLUSH, 1 TCOFLUSH, 2 TCIOFLUSH.
            match arg {
                0 => tty_with(id, |t| t.flush_input()),
                1 => tty_with(id, |t| t.flush_output()),
                2 => tty_with(id, |t| {
                    t.flush_input();
                    t.flush_output();
                }),
                _ => return ERR_EINVAL,
            }
            0
        }
        TCXONC => {
            // arg: 0 TCOOFF, 1 TCOON, 2 TCIOFF, 3 TCION.
            match arg {
                0 => tty_with(id, |t| t.out_stopped = true),
                1 => tty_with(id, |t| t.out_stopped = false),
                2 | 3 => {} // input flow: no peer to signal
                _ => return ERR_EINVAL,
            }
            0
        }
        TCSBRK => 0, // break: no serial line to hold; drain is instant
        FIONREAD => {
            let n = tty_fionread(id, master);
            if copy_to_user(arg, &(n as i32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCOUTQ => {
            let n = tty_with(id, |t| t.out_len);
            if copy_to_user(arg, &(n as i32).to_le_bytes()) {
                0
            } else {
                ERR_EFAULT
            }
        }
        TIOCSTI => {
            // Inject one byte as if typed.
            let mut raw = [0u8; 1];
            if !copy_from_user(&mut raw, arg, 1) {
                return ERR_EFAULT;
            }
            tty_input(id, &raw);
            0
        }
        FIONBIO => {
            let mut raw = [0u8; 4];
            if !copy_from_user(&mut raw, arg, 4) {
                return ERR_EFAULT;
            }
            let on = i32::from_le_bytes(raw) != 0;
            if let Some(p) = current_proc() {
                p.with(|d| {
                    if let Some(OpenFd::Tty { nonblock, .. }) =
                        &mut d.fds[fd as usize]
                    {
                        *nonblock = on;
                    }
                });
            }
            0
        }
        _ => ERR_ENOTTY,
    }
}

fn linux_dispatch(f: &mut SyscallFrame) -> i64 {
    let (a, b, c, d, e, g) = (f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9);
    // A sibling thread's exit_group/exec kills us here if we were
    // in the kernel when it fired (ring-3 threads die on the tick).
    group_exit_checkpoint();
    match f.rax {
        0 => linux_read(a, b, c),                    // read
        1 => linux_write(a, b, c),                   // write
        2 => linux_open(a, b),                       // open
        3 => sys_close(a),                           // close
        4 => linux_stat_path(a, b, true),            // stat
        6 => linux_stat_path(a, b, false),           // lstat
        5 => match current_fd(a) {                   // fstat
            None => ERR_EBADF,
            Some(fd) => {
                let (mode, size, is_dir, ino) = linux_fd_mode(&fd);
                linux_write_stat(b, mode, size, is_dir, ino)
            }
        },
        7 => {
            // poll: report readable/writable for stdio/pipes/files
            // without blocking semantics beyond the timeout==0 case
            // musl uses for its secure-mode fd check. A real wait
            // would need a wait queue; non-zero timeouts poll at
            // 10 ms granularity until something is ready.
            let nfds = b.min(64);
            let timeout_ms = c as i64;
            let deadline = if timeout_ms < 0 {
                u64::MAX
            } else {
                ticks() + (timeout_ms as u64 + 9) / 10
            };
            loop {
                let mut ready = 0i64;
                for i in 0..nfds {
                    let mut raw = [0u8; 8];
                    if !copy_from_user(&mut raw, a + i * 8, 8) {
                        return ERR_EFAULT;
                    }
                    let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
                    let events = i16::from_le_bytes(raw[4..6].try_into().unwrap());
                    let mut revents: i16 = 0;
                    if fd < 0 {
                        // Linux ignores negative fds.
                    } else {
                        match current_fd(fd as u64) {
                            None => revents = 0x20, // POLLNVAL
                            Some(OpenFd::PipeRead(id)) => {
                                let flags = PIPE_LOCK.lock();
                                let (len, writers) = unsafe {
                                    match &(*ptr::addr_of!(PIPES))[id as usize] {
                                        Some(p) => (p.len, p.writers),
                                        None => (0, 0),
                                    }
                                };
                                PIPE_LOCK.unlock(flags);
                                if events & 1 != 0 && len > 0 {
                                    revents |= 1; // POLLIN
                                }
                                if writers == 0 {
                                    revents |= 0x10; // POLLHUP
                                }
                            }
                            Some(OpenFd::PipeWrite(id)) => {
                                let flags = PIPE_LOCK.lock();
                                let readers = unsafe {
                                    match &(*ptr::addr_of!(PIPES))[id as usize] {
                                        Some(p) => p.readers,
                                        None => 0,
                                    }
                                };
                                PIPE_LOCK.unlock(flags);
                                if readers == 0 {
                                    revents |= 0x8; // POLLERR
                                } else if events & 4 != 0 {
                                    revents |= 4; // POLLOUT
                                }
                            }
                            Some(OpenFd::Tty { id, master, .. }) => {
                                let (r, w, err, hup) = tty_readiness(id, master);
                                if events & 1 != 0 && r {
                                    revents |= 1; // POLLIN
                                }
                                if events & 4 != 0 && w {
                                    revents |= 4; // POLLOUT
                                }
                                if err {
                                    revents |= 0x8; // POLLERR
                                }
                                if hup {
                                    revents |= 0x10; // POLLHUP
                                }
                            }
                            Some(OpenFd::Socket(id)) => {
                                let p = crate::net::sock_poll(id);
                                if events & 1 != 0 && p.readable {
                                    revents |= 1; // POLLIN
                                }
                                if events & 4 != 0 && p.writable {
                                    revents |= 4; // POLLOUT
                                }
                                if p.err {
                                    revents |= 0x8; // POLLERR
                                }
                                if p.hup {
                                    revents |= 0x10; // POLLHUP
                                }
                            }
                            Some(_) => {
                                revents = events & 0x5; // IN|OUT as asked
                            }
                        }
                    }
                    if revents != 0 {
                        ready += 1;
                    }
                    let out = revents.to_le_bytes();
                    if !copy_to_user(a + i * 8 + 6, &out) {
                        return ERR_EFAULT;
                    }
                }
                if ready > 0 || ticks() >= deadline {
                    return ready;
                }
                sleep_ms(10);
            }
        }
        8 => sys_lseek(a, b as i64, c),              // lseek
        9 => {
            // mmap(addr, len, prot, flags, fd, offset).
            // Demand-paged since 0.19.0: only a VMA is created;
            // file pages fault in through the page cache.
            // MAP_PRIVATE is COW, MAP_SHARED maps the cache
            // frames writable (stores reach disk on msync /
            // fsync / close / munmap / exit / eviction).
            // ld-musl maps shared libraries MAP_PRIVATE,
            // including MAP_FIXED segment remaps over its
            // reservation. The addr hint is ignored unless
            // MAP_FIXED, and fixed ranges must lie in the mmap
            // region.
            let flags = d;
            let shared = flags & 0x01 != 0; // MAP_SHARED
            let private = flags & 0x02 != 0; // MAP_PRIVATE
            let fixed = flags & 0x10 != 0; // MAP_FIXED
            let anon = flags & 0x20 != 0; // MAP_ANONYMOUS
            if shared == private {
                return ERR_EINVAL; // exactly one of SHARED/PRIVATE
            }
            if anon {
                // fd/offset ignored, as on Linux. MAP_SHARED|ANON
                // frames stay shared across fork.
                return sys_mmap_at(a, b, c, fixed, MmapBacking::Anon { shared });
            }
            if b == 0 || b > MMAP_MAX_LEN {
                return ERR_EINVAL;
            }
            if g % FRAME_SIZE != 0 {
                return ERR_EINVAL; // offset must be page-aligned
            }
            let handle = match current_fd(e) {
                Some(OpenFd::File { handle, .. }) if !handle.is_dir => handle,
                Some(_) => return -19, // ENODEV: not a regular file
                None => return ERR_EBADF,
            };
            if c & 1 != 0 && !handle.readable {
                return -13; // EACCES: PROT_READ needs a readable fd
            }
            if shared && c & 2 != 0 && !handle.writable {
                return -13; // EACCES: shared write needs a writable fd
            }
            sys_mmap_at(
                a,
                b,
                c,
                fixed,
                MmapBacking::File {
                    handle,
                    off: g,
                    shared,
                },
            )
        }
        26 => sys_msync(a, b), // msync(addr, len, flags)
        10 => sys_mprotect(a, b, c),                 // mprotect
        11 => sys_munmap(a, b),                      // munmap
        12 => sys_brk(a),                            // brk
        13 => linux_rt_sigaction(a, b, c, d), // rt_sigaction
        15 => linux_rt_sigreturn(f),          // rt_sigreturn
        14 => {
            // rt_sigprocmask(how, set, oldset): per-thread mask.
            // SIGKILL/SIGSTOP bits are silently dropped (they
            // cannot be blocked). how: 0=BLOCK 1=UNBLOCK 2=SETMASK.
            let cur = current_task_id();
            let old = current_task_field(|t| t.sigmask).unwrap_or(0);
            if b != 0 {
                let mut raw = [0u8; 8];
                if !copy_from_user(&mut raw, b, 8) {
                    return ERR_EFAULT;
                }
                let set = u64::from_le_bytes(raw);
                let new = match a {
                    0 => old | set,
                    1 => old & !set,
                    2 => set,
                    _ => return ERR_EINVAL,
                } & !(sig_bit(SIG_KILL) | sig_bit(SIG_STOP));
                let irq = SCHED_LOCK.lock();
                unsafe {
                    if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                        t.sigmask = new;
                    }
                }
                SCHED_LOCK.unlock(irq);
            }
            if c != 0 && !copy_to_user(c, &old.to_le_bytes()) {
                return ERR_EFAULT;
            }
            0
        }
        16 => linux_tty_ioctl(a, b, c), // ioctl (tty/pty, 0.21.0)
        17 => {
            // pread64(fd, buf, len, offset): lseek+read, restore.
            let cur = sys_lseek(a, 0, 1);
            if cur < 0 {
                return cur;
            }
            let at = sys_lseek(a, d as i64, 0);
            if at < 0 {
                return at;
            }
            let n = linux_read(a, b, c);
            let _ = sys_lseek(a, cur, 0);
            n
        }
        18 => {
            // pwrite64
            let cur = sys_lseek(a, 0, 1);
            if cur < 0 {
                return cur;
            }
            let at = sys_lseek(a, d as i64, 0);
            if at < 0 {
                return at;
            }
            let n = linux_write(a, b, c);
            let _ = sys_lseek(a, cur, 0);
            n
        }
        19 => linux_iov(a, b, c, false),             // readv
        20 => linux_iov(a, b, c, true),              // writev
        21 => linux_access_at(AT_FDCWD, a),          // access
        22 => sys_pipe(a),                           // pipe
        23 => {
            // select(nfds, readfds, writefds, exceptfds, timeout):
            // fd_set is a 128-byte bitmask; we only have 16 fds.
            let nfds = a.min(MAX_FDS as u64);
            let timeout_ms: i64 = if e == 0 {
                -1
            } else {
                let mut raw = [0u8; 16];
                if !copy_from_user(&mut raw, e, 16) {
                    return ERR_EFAULT;
                }
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
                let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                sec * 1000 + usec / 1000
            };
            let read_set = |ptr: u64| -> Option<[u8; 16]> {
                if ptr == 0 {
                    return Some([0u8; 16]);
                }
                let mut raw = [0u8; 16];
                if copy_from_user(&mut raw, ptr, 16) {
                    Some(raw)
                } else {
                    None
                }
            };
            let want_r = match read_set(b) {
                Some(v) => v,
                None => return ERR_EFAULT,
            };
            let want_w = match read_set(c) {
                Some(v) => v,
                None => return ERR_EFAULT,
            };
            let deadline = if timeout_ms < 0 {
                u64::MAX
            } else {
                ticks() + (timeout_ms as u64) / 10
            };
            loop {
                let mut out_r = [0u8; 16];
                let mut out_w = [0u8; 16];
                let mut ready = 0i64;
                for fd in 0..nfds {
                    let bit = 1u8 << (fd % 8);
                    let byte = (fd / 8) as usize;
                    let (readable, writable, err, hup) =
                        fd_readiness(fd).unwrap_or((false, false, true, true));
                    if want_r[byte] & bit != 0 && (readable || err || hup) {
                        out_r[byte] |= bit;
                        ready += 1;
                    }
                    if want_w[byte] & bit != 0 && (writable || err) {
                        out_w[byte] |= bit;
                        ready += 1;
                    }
                }
                if ready > 0 || ticks() >= deadline {
                    if b != 0 && !copy_to_user(b, &out_r) {
                        return ERR_EFAULT;
                    }
                    if c != 0 && !copy_to_user(c, &out_w) {
                        return ERR_EFAULT;
                    }
                    if d != 0 {
                        let zero = [0u8; 16];
                        let _ = copy_to_user(d, &zero);
                    }
                    return ready;
                }
                sleep_ms(10);
            }
        }
        24 => {
            yield_now();
            0
        } // sched_yield
        25 => ERR_ENOMEM, // mremap: not supported, malloc falls back
        28 => 0,          // madvise: hint only
        32 => sys_dup(a),                            // dup
        33 => sys_dup2(a, b),                        // dup2
        35 => {
            // nanosleep(req, rem)
            let mut raw = [0u8; 16];
            if !copy_from_user(&mut raw, a, 16) {
                return ERR_EFAULT;
            }
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
                return ERR_EINVAL;
            }
            // Chunked so a handler signal interrupts with EINTR
            // and the remaining time in `rem` (0.20.0). The old
            // 60 s cap is gone: the deadline is tick-based.
            let total_ms = (sec as u64) * 1000 + (nsec as u64) / 1_000_000;
            let deadline = ticks() + (total_ms + 9) / 10;
            loop {
                if sig_eintr_pending() {
                    if b != 0 {
                        let remain_ticks = deadline.saturating_sub(ticks());
                        let mut out = [0u8; 16];
                        out[0..8].copy_from_slice(
                            &((remain_ticks / 100) as i64).to_le_bytes(),
                        );
                        out[8..16].copy_from_slice(
                            &(((remain_ticks % 100) * 10_000_000) as i64)
                                .to_le_bytes(),
                        );
                        let _ = copy_to_user(b, &out);
                    }
                    return ERR_EINTR;
                }
                if ticks() >= deadline {
                    return 0;
                }
                sleep_ms(10);
            }
        }
        39 => current_tgid() as i64,                 // getpid (process)
        41 => sys_socket(a, b, c),                   // socket
        42 => sock_connect(a, b, c),                 // connect
        43 => sock_accept(a, b, c),                  // accept
        44 => sys_sendto(a, b, c, d, e, g),         // sendto
        45 => sys_recvfrom(a, b, c, d, e, g),       // recvfrom
        46 => sys_msg(a, b, c, true),                // sendmsg
        47 => sys_msg(a, b, c, false),               // recvmsg
        48 => match sock_id_of(a) {
            // shutdown
            Ok(id) => match crate::net::sock_shutdown(id, b) {
                Ok(()) => 0,
                Err(e) => -e,
            },
            Err(e) => e,
        },
        49 => {
            // bind
            let id = match sock_id_of(a) {
                Ok(i) => i,
                Err(e) => return e,
            };
            match parse_sockaddr(b, c) {
                Ok((ip, port)) => match crate::net::sock_bind(id, ip, port) {
                    Ok(()) => 0,
                    Err(e) => -e,
                },
                Err(e) => e,
            }
        }
        50 => match sock_id_of(a) {
            // listen
            Ok(id) => match crate::net::sock_listen(id, b as i64) {
                Ok(()) => 0,
                Err(e) => -e,
            },
            Err(e) => e,
        },
        51 => match sock_id_of(a) {
            // getsockname
            Ok(id) => match crate::net::sock_addrs(id) {
                Some((local, _)) => write_sockaddr(b, c, local.0, local.1),
                None => ERR_EBADF,
            },
            Err(e) => e,
        },
        52 => match sock_id_of(a) {
            // getpeername
            Ok(id) => match crate::net::sock_addrs(id) {
                Some((_, remote)) => {
                    if remote.1 == 0 {
                        -107 // ENOTCONN
                    } else {
                        write_sockaddr(b, c, remote.0, remote.1)
                    }
                }
                None => ERR_EBADF,
            },
            Err(e) => e,
        },
        53 => ERR_ENOSYS, // socketpair: not implemented (documented)
        54 => sys_setsockopt(a, b, c, d, e),         // setsockopt
        55 => sys_getsockopt(a, b, c, d, e),         // getsockopt
        56 => {
            // clone(flags, stack, parent_tid, child_tid, tls):
            // CLONE_THREAD makes a pthread sharing this process.
            // CLONE_VM|CLONE_VFORK|SIGCHLD is musl posix_spawn's
            // child: fork-copy with the prepared stack (see
            // sys_fork_rsp for the documented deviation).
            // The plain fork form (SIGCHLD, no stack) forks.
            const CLONE_THREAD: u64 = 0x0001_0000;
            const CLONE_VM: u64 = 0x0000_0100;
            const CLONE_VFORK: u64 = 0x0000_4000;
            if a & CLONE_THREAD != 0 {
                sys_clone_thread(f, a, b, c, d, e)
            } else if a & (CLONE_VM | CLONE_VFORK) == (CLONE_VM | CLONE_VFORK)
                && a & 0xFF == 17
            {
                if b == 0 || !validate_user_range(b, 8, true) {
                    ERR_EINVAL
                } else {
                    sys_fork_rsp(f, Some(b))
                }
            } else if a & 0xFF == 17 && b == 0 {
                sys_fork(f)
            } else {
                ERR_ENOSYS
            }
        }
        57 => sys_fork(f),                           // fork
        58 => sys_fork(f),                           // vfork == fork here
        59 => sys_exec(a, b, c, true),               // execve(path, argv, envp)
        60 => thread_terminate(a as i64, "exit", false), // exit: this thread
        231 => thread_terminate(a as i64, "exit_group", true),
        61 => {
            // wait4(pid, status, options, rusage): Linux status
            // encoding — exited: code<<8, signalled: sig,
            // stopped: (sig<<8)|0x7f, continued: 0xffff.
            // WNOHANG/WUNTRACED/WCONTINUED honoured, rusage
            // zeroed when requested, EINTR on handler signals.
            if d != 0 {
                let zero = [0u8; 144];
                if !copy_to_user(d, &zero) {
                    return ERR_EFAULT;
                }
            }
            loop {
                let (found_child, event) = match wait_scan(a as i64, c) {
                    Ok(r) => (true, r),
                    Err(_) => (false, None),
                };
                if let Some(ev) = event {
                    let (id, status) = match ev {
                        WaitEvent::Exited(id, code, sig) => {
                            if sig != 0 {
                                (id, sig as i32)
                            } else {
                                (id, ((code & 0xFF) as i32) << 8)
                            }
                        }
                        WaitEvent::Stopped(id, sig) => {
                            (id, ((sig as i32) << 8) | 0x7f)
                        }
                        WaitEvent::Continued(id) => (id, 0xffff),
                    };
                    if b != 0 && !copy_to_user(b, &status.to_le_bytes()) {
                        return ERR_EFAULT;
                    }
                    return id as i64;
                }
                if !found_child {
                    return ERR_ECHILD;
                }
                if c & WAIT_WNOHANG != 0 {
                    return 0;
                }
                if sig_eintr_pending() {
                    return ERR_EINTR;
                }
                sleep_ms(10);
            }
        }
        62 => linux_kill(a as i64, b), // kill(pid, sig)
        200 => {
            // tkill(tid, sig): thread-directed.
            let tid = a as usize;
            let flags = SCHED_LOCK.lock();
            let tgid = unsafe {
                if tid < MAX_TASKS {
                    match &(*ptr::addr_of!(TASKS))[tid] {
                        Some(t) if t.proc.is_some() => Some(t.tgid),
                        _ => None,
                    }
                } else {
                    None
                }
            };
            SCHED_LOCK.unlock(flags);
            match tgid {
                Some(g) => send_signal(g, b as u8, Some(tid), -6),
                None => ERR_ESRCH_SIG,
            }
        }
        234 => {
            // tgkill(tgid, tid, sig)
            if b as usize >= MAX_TASKS {
                ERR_ESRCH_SIG
            } else {
                send_signal(a as usize, c as u8, Some(b as usize), -6)
            }
        }
        37 => linux_alarm(a), // alarm(seconds)
        36 => linux_setitimer(a, 0, b), // getitimer
        38 => linux_setitimer(a, b, c), // setitimer
        34 => linux_pause(), // pause
        127 => linux_sigpending(a, b), // rt_sigpending
        128 => linux_sigtimedwait(a, b, c, d), // rt_sigtimedwait
        129 => {
            // rt_sigqueueinfo(pid, sig, info): queued value is
            // not carried (standard-signal coalescing); the
            // signal itself is delivered like kill.
            linux_kill(a as i64, b)
        }
        130 => linux_sigsuspend(a, b), // rt_sigsuspend
        131 => linux_sigaltstack(a, b), // sigaltstack (was below; kept here)
        63 => {
            // uname: struct utsname, 6 x 65-byte fields.
            let fields: [&str; 6] = [
                "MuseOS",
                "museos",
                "0.28.0",
                "MuseOS 0.28.0 ipv6 r8169-nic e1000e-nic realhw-hardening usb-hub+storage ahci+nvme tty+pty signals musl+net+smp+pthread+dynlink",
                "x86_64",
                "(none)",
            ];
            let mut buf = [0u8; 65 * 6];
            for (i, s) in fields.iter().enumerate() {
                buf[i * 65..i * 65 + s.len()].copy_from_slice(s.as_bytes());
            }
            if copy_to_user(a, &buf) {
                0
            } else {
                ERR_EFAULT
            }
        }
        72 => {
            // fcntl: F_GETFD/F_SETFD/F_GETFL/F_SETFL minimal.
            if current_fd(a).is_none() {
                return ERR_EBADF;
            }
            match b {
                1 => 0, // F_GETFD: no CLOEXEC tracking
                2 => 0, // F_SETFD
                3 => {
                    // F_GETFL: access mode + O_NONBLOCK.
                    let mut flags = 2i64; // O_RDWR default
                    match current_fd(a) {
                        Some(OpenFd::Socket(id)) => {
                            if crate::net::sock_nonblock(id) {
                                flags |= 0o4000;
                            }
                        }
                        Some(OpenFd::Tty {
                            readable,
                            writable,
                            nonblock,
                            ..
                        }) => {
                            flags = match (readable, writable) {
                                (true, true) => 2,
                                (true, false) => 0,
                                (false, true) => 1,
                                (false, false) => 2,
                            };
                            if nonblock {
                                flags |= 0o4000;
                            }
                        }
                        _ => {}
                    }
                    flags
                }
                4 => {
                    // F_SETFL: O_NONBLOCK honoured for sockets
                    // and ttys.
                    match current_fd(a) {
                        Some(OpenFd::Socket(id)) => {
                            crate::net::sock_set_nonblock(id, c & 0o4000 != 0);
                        }
                        Some(OpenFd::Tty { .. }) => {
                            if let Some(p) = current_proc() {
                                p.with(|d| {
                                    if let Some(OpenFd::Tty {
                                        nonblock, ..
                                    }) = &mut d.fds[a as usize]
                                    {
                                        *nonblock = c & 0o4000 != 0;
                                    }
                                });
                            }
                        }
                        _ => {}
                    }
                    0
                }
                _ => ERR_EINVAL,
            }
        }
        74 | 75 => {
            // fsync/fdatasync: fd writes are write-through, but
            // MAP_SHARED stores live in the page cache until a
            // writeback point — this is one.
            match current_fd(a) {
                None => ERR_EBADF,
                Some(OpenFd::File { handle, .. }) => {
                    if let Some(p) = current_proc() {
                        let (cr3, vmas) = p.with(|d| (d.cr3, d.vmas.clone()));
                        mark_shared_dirty(cr3, &vmas);
                    }
                    cache_writeback(Some(handle.ino()))
                }
                Some(_) => 0,
            }
        }
        77 => {
            // ftruncate(fd, len): only truncation to 0 via reopen
            // semantics is not safe here; support len==size no-op
            // and len==0 by truncating through fs_open flags is
            // not possible without the path. ENOSYS (documented).
            let _ = b;
            ERR_ENOSYS
        }
        79 => sys_getcwd(a, b, true),                // getcwd
        80 => sys_chdir(a),                          // chdir
        81 => sys_fchdir(a),                         // fchdir
        82 => linux_rename_at(AT_FDCWD, a, AT_FDCWD, b, 0), // rename
        83 => linux_mkdir_at(AT_FDCWD, a),           // mkdir
        84 => linux_unlink_at(AT_FDCWD, a, true),    // rmdir
        86 => -1, // link: no hard links on FAT (no link count) -> EPERM
        87 => linux_unlink_at(AT_FDCWD, a, false),   // unlink
        88 => linux_symlink_at(a, AT_FDCWD, b),      // symlink
        89 => linux_readlink_at(AT_FDCWD, a, b, c),  // readlink
        105 | 106 | 113 | 114 | 117 | 119 => 0, // setuid/setgid/setreuid/setregid/setresuid/setresgid: single user (uid 0)
        109 => linux_setpgid(a, b), // setpgid(pid, pgid)
        111 => current_proc().map(|p| p.with(|d| d.pgid as i64)).unwrap_or(0), // getpgrp
        112 => linux_setsid(), // setsid
        121 => {
            // getpgid(pid): 0 = caller
            let pid = if a == 0 { current_tgid() } else { a as usize };
            match sig_find_proc(pid) {
                Some(t) => t.pgid as i64,
                None => ERR_ESRCH_SIG,
            }
        }
        124 => {
            // getsid(pid): 0 = caller
            let pid = if a == 0 { current_tgid() } else { a as usize };
            match sig_find_proc(pid) {
                Some(t) => t.sid as i64,
                None => ERR_ESRCH_SIG,
            }
        }
        96 => {
            // gettimeofday(tv, tz)
            let (sec, nsec) = linux_realtime();
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&sec.to_le_bytes());
            buf[8..16].copy_from_slice(&(nsec / 1000).to_le_bytes());
            if a == 0 || copy_to_user(a, &buf) {
                0
            } else {
                ERR_EFAULT
            }
        }
        102 | 104 | 107 | 108 => 0, // getuid/getgid/geteuid/getegid
        110 => current_proc() // getppid
            .map(|p| p.with(|d| d.parent as i64))
            .unwrap_or(0),
        157 => 0, // prctl: name etc. accepted and ignored
        158 => {
            // arch_prctl(code, addr): ARCH_SET_FS / ARCH_GET_FS.
            const ARCH_SET_FS: u64 = 0x1002;
            const ARCH_GET_FS: u64 = 0x1003;
            match a {
                ARCH_SET_FS => {
                    if b >= USER_LIMIT {
                        return ERR_EINVAL;
                    }
                    let cur = current_task_id();
                    let flags = SCHED_LOCK.lock();
                    unsafe {
                        if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                            t.fs_base = b;
                        }
                    }
                    SCHED_LOCK.unlock(flags);
                    wrmsr(0xC000_0100, b);
                    0
                }
                ARCH_GET_FS => {
                    let fs = current_task_field(|t| t.fs_base).unwrap_or(0);
                    if copy_to_user(b, &fs.to_le_bytes()) {
                        0
                    } else {
                        ERR_EFAULT
                    }
                }
                _ => ERR_EINVAL,
            }
        }
        186 => current_task_id() as i64, // gettid
        201 => {
            // time(tloc)
            let (sec, _) = linux_realtime();
            if a != 0 && !copy_to_user(a, &sec.to_le_bytes()) {
                return ERR_EFAULT;
            }
            sec
        }
        202 => {
            // futex(uaddr, op, val, timeout, uaddr2, val3): real
            // wait queues keyed by (tgid, uaddr) — private futexes,
            // which is what musl pthread uses. WAIT timeout is
            // relative; WAIT_BITSET timeout is absolute (monotonic,
            // or realtime with FUTEX_CLOCK_REALTIME). REQUEUE /
            // CMP_REQUEUE move waiters (musl condvar). WAKE_OP and
            // PI futexes are ENOSYS (documented).
            let op = b & 0x7F;
            let realtime = b & 256 != 0;
            let read_timeout = |ptr: u64| -> Option<Option<(i64, i64)>> {
                if ptr == 0 {
                    return Some(None);
                }
                let mut raw = [0u8; 16];
                if !copy_from_user(&mut raw, ptr, 16) {
                    return None;
                }
                Some(Some((
                    i64::from_le_bytes(raw[0..8].try_into().unwrap()),
                    i64::from_le_bytes(raw[8..16].try_into().unwrap()),
                )))
            };
            match op {
                0 | 9 => {
                    // FUTEX_WAIT / FUTEX_WAIT_BITSET
                    let bitset = if op == 9 { g as u32 } else { u32::MAX };
                    if bitset == 0 {
                        return ERR_EINVAL;
                    }
                    let deadline = match read_timeout(d) {
                        None => return ERR_EFAULT,
                        Some(None) => u64::MAX,
                        Some(Some((sec, nsec))) => {
                            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                                return ERR_EINVAL;
                            }
                            let want_ns = sec as i128 * 1_000_000_000 + nsec as i128;
                            let rel_ns = if op == 0 {
                                want_ns
                            } else if realtime {
                                let (rsec, rnsec) = linux_realtime();
                                want_ns
                                    - (rsec as i128 * 1_000_000_000 + rnsec as i128)
                            } else {
                                want_ns - ticks() as i128 * 10_000_000
                            };
                            if rel_ns <= 0 {
                                ticks()
                            } else {
                                ticks() + ((rel_ns + 9_999_999) / 10_000_000) as u64
                            }
                        }
                    };
                    futex_wait(a, c as u32, deadline, bitset)
                }
                1 => futex_wake(current_tgid(), a, c as i64, u32::MAX), // FUTEX_WAKE
                10 => {
                    // FUTEX_WAKE_BITSET
                    if g as u32 == 0 {
                        ERR_EINVAL
                    } else {
                        futex_wake(current_tgid(), a, c as i64, g as u32)
                    }
                }
                3 | 4 => {
                    // FUTEX_REQUEUE / CMP_REQUEUE(uaddr, wake_n,
                    // val, timeout-as-move-count, uaddr2, val3):
                    // move up to `timeout` waiters to uaddr2.
                    if op == 4 {
                        let mut raw = [0u8; 4];
                        if !copy_from_user(&mut raw, a, 4) {
                            return ERR_EFAULT;
                        }
                        if u32::from_le_bytes(raw) != g as u32 {
                            return ERR_EAGAIN;
                        }
                    }
                    futex_requeue(a, c as i64, d as i64, e)
                }
                _ => ERR_ENOSYS,
            }
        }
        140 => linux_getpriority(a, b),             // getpriority
        141 => linux_setpriority(a, b, c as i64),   // setpriority
        142 => linux_sched_setscheduler(a, 0, b, false), // sched_setparam
        143 => linux_sched_getparam(a, b),          // sched_getparam
        144 => linux_sched_setscheduler(a, b, c, true), // sched_setscheduler
        145 => linux_sched_getscheduler(a),         // sched_getscheduler
        146 => match a {
            // sched_get_priority_max
            1 | 2 => 99,
            0 | 3 | 5 => 0,
            _ => ERR_EINVAL,
        },
        147 => match a {
            // sched_get_priority_min
            1 | 2 => 1,
            0 | 3 | 5 => 0,
            _ => ERR_EINVAL,
        },
        148 => {
            // sched_rr_get_interval(pid, timespec*): our RR quantum.
            let mut buf = [0u8; 16];
            buf[8..16].copy_from_slice(&((QUANTUM_TICKS * 10_000_000) as i64).to_le_bytes());
            if copy_to_user(b, &buf) {
                0
            } else {
                ERR_EFAULT
            }
        }
        203 => linux_sched_setaffinity(a, b, c),    // sched_setaffinity
        204 => linux_sched_getaffinity(a, b, c),    // sched_getaffinity
        314 => linux_sched_setattr(a, b, c),        // sched_setattr
        315 => linux_sched_getattr(a, b, c, d),     // sched_getattr
        217 => linux_getdents64(a, b, c),            // getdents64
        218 => {
            // set_tid_address(clear_tid): on thread exit the kernel
            // zeroes *clear_tid and futex-wakes it (musl's thread
            // list lock release for the main thread).
            let cur = current_task_id();
            let irq = SCHED_LOCK.lock();
            unsafe {
                if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                    t.clear_tid = a;
                }
            }
            SCHED_LOCK.unlock(irq);
            cur as i64
        }
        228 => linux_clock(a, b),                    // clock_gettime
        229 => {
            // clock_getres: 10 ms PIT granularity, honestly.
            let mut buf = [0u8; 16];
            buf[8..16].copy_from_slice(&10_000_000i64.to_le_bytes());
            if b == 0 || copy_to_user(b, &buf) {
                0
            } else {
                ERR_EFAULT
            }
        }
        257 => linux_open_at(a as i64, b, c),        // openat
        258 => linux_mkdir_at(a as i64, b),          // mkdirat
        262 => linux_stat_at(a as i64, b, c, d & 0x100 == 0), // newfstatat (AT_SYMLINK_NOFOLLOW)
        263 => linux_unlink_at(a as i64, b, c & 0x200 != 0), // unlinkat
        264 => linux_rename_at(a as i64, b, c as i64, d, 0), // renameat
        265 => -1, // linkat: no hard links on FAT -> EPERM
        266 => linux_symlink_at(a, b as i64, c),     // symlinkat
        316 => linux_rename_at(a as i64, b, c as i64, d, e), // renameat2
        267 => linux_readlink_at(a as i64, b, c, d), // readlinkat
        269 => linux_access_at(a as i64, b),         // faccessat
        273 => {
            // set_robust_list(head, len): stored per thread and
            // walked at thread exit (robust mutexes, 0.20.0).
            if b != 24 {
                ERR_EINVAL
            } else {
                let cur = current_task_id();
                let flags = SCHED_LOCK.lock();
                unsafe {
                    if let Some(t) = &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                        t.robust_list = a;
                    }
                }
                SCHED_LOCK.unlock(flags);
                0
            }
        }
        274 => {
            // get_robust_list(pid, &head, &len): musl probes this
            // in pthread_mutexattr_setrobust; report the stored
            // head (0 if none) and the 24-byte head size.
            let tid = if a == 0 { current_task_id() } else { a as usize };
            let head = {
                let flags = SCHED_LOCK.lock();
                let v = unsafe {
                    if tid < MAX_TASKS {
                        match &(*ptr::addr_of!(TASKS))[tid] {
                            Some(t) if t.proc.is_some() => Some(t.robust_list),
                            _ => None,
                        }
                    } else {
                        None
                    }
                };
                SCHED_LOCK.unlock(flags);
                v
            };
            match head {
                Some(h)
                    if copy_to_user(b, &h.to_le_bytes())
                        && copy_to_user(c, &24u64.to_le_bytes()) =>
                {
                    0
                }
                Some(_) => ERR_EFAULT,
                None => ERR_ESRCH_SIG,
            }
        }
        309 => {
            // getcpu(cpu*, node*, cache): musl sched_getcpu.
            if a != 0 && !copy_to_user(a, &(cpu_id() as u32).to_le_bytes()) {
                return ERR_EFAULT;
            }
            if b != 0 && !copy_to_user(b, &0u32.to_le_bytes()) {
                return ERR_EFAULT;
            }
            0
        }
        288 => {
            // accept4(fd, addr, len, flags): SOCK_NONBLOCK honoured
            // on the accepted socket.
            let child_fd = sock_accept(a, b, c);
            if child_fd >= 0 && d & 0o4000 != 0 {
                if let Ok(id) = sock_id_of(child_fd as u64) {
                    crate::net::sock_set_nonblock(id, true);
                }
            }
            child_fd
        }
        292 => {
            // dup3(old, new, flags)
            if a == b {
                ERR_EINVAL
            } else {
                sys_dup2(a, b)
            }
        }
        293 => sys_pipe(a), // pipe2 (flags ignored)
        302 => {
            // prlimit64(pid, resource, new, old)
            if d != 0 {
                let (cur_lim, max_lim): (u64, u64) = match b {
                    3 => (USER_STACK_PAGES * FRAME_SIZE, USER_STACK_PAGES * FRAME_SIZE), // RLIMIT_STACK
                    7 => (MAX_FDS as u64, MAX_FDS as u64), // RLIMIT_NOFILE
                    _ => (u64::MAX, u64::MAX),
                };
                let mut buf = [0u8; 16];
                buf[0..8].copy_from_slice(&cur_lim.to_le_bytes());
                buf[8..16].copy_from_slice(&max_lim.to_le_bytes());
                if !copy_to_user(d, &buf) {
                    return ERR_EFAULT;
                }
            }
            0
        }
        318 => {
            // getrandom(buf, len, flags): xorshift stream seeded
            // from TSC/ticks. Not cryptographic (documented).
            if b > 64 * 1024 {
                return ERR_EINVAL;
            }
            static RSEED: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
            let tsc: u64;
            unsafe {
                core::arch::asm!("rdtsc", out("rax") tsc, lateout("rdx") _,
                    options(nomem, nostack));
            }
            let mut x = RSEED.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
                ^ tsc
                ^ (ticks() << 17);
            let mut buf = alloc::vec![0u8; b as usize];
            for byte in buf.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *byte = (x >> 40) as u8;
            }
            if copy_to_user(a, &buf) {
                b as i64
            } else {
                ERR_EFAULT
            }
        }
        324 => {
            // membarrier(cmd, flags, cpu): QUERY (cmd 0) reports
            // no supported commands; ld-musl/dlopen then falls
            // back to plain atomics, which is correct here since
            // user page tables are only changed with TLB
            // shootdowns. Other commands are EINVAL.
            if a == 0 {
                0
            } else {
                ERR_EINVAL
            }
        }
        334 => ERR_ENOSYS, // rseq
        n => {
            crate::klog!("[linux] unknown syscall {} -> ENOSYS", n);
            ERR_ENOSYS
        }
    }
}

/// Signal checkpoint on syscall return (0.20.0): park while
/// stopped, run default actions, enter a pending handler by
/// rewriting the syscall frame (rcx = handler RIP, user_rsp =
/// signal frame, r11 = rflags).
fn sig_checkpoint_syscall(f: &mut SyscallFrame) {
    let mut regs = SigRegs {
        rax: f.rax,
        rbx: f.rbx,
        rcx: f.rcx,
        rdx: f.rdx,
        rsi: f.rsi,
        rdi: f.rdi,
        rbp: f.rbp,
        r8: f.r8,
        r9: f.r9,
        r10: f.r10,
        r11: f.r11,
        r12: f.r12,
        r13: f.r13,
        r14: f.r14,
        r15: f.r15,
        rip: f.rcx,
        rsp: f.user_rsp,
        rflags: f.r11,
    };
    sig_checkpoint(&mut regs);
    f.rax = regs.rax;
    f.rbx = regs.rbx;
    f.rcx = regs.rip;
    f.rdx = regs.rdx;
    f.rsi = regs.rsi;
    f.rdi = regs.rdi;
    f.rbp = regs.rbp;
    f.r8 = regs.r8;
    f.r9 = regs.r9;
    f.r10 = regs.r10;
    f.r11 = regs.rflags;
    f.r12 = regs.r12;
    f.r13 = regs.r13;
    f.r14 = regs.r14;
    f.r15 = regs.r15;
    f.user_rsp = regs.rsp;
}

#[no_mangle]
pub extern "C" fn muse_syscall_dispatch(frame: *mut SyscallFrame) {
    let f = unsafe { &mut *frame };
    if linux_abi_current() {
        f.rax = linux_dispatch(f) as u64;
        sig_checkpoint_syscall(f);
        return;
    }
    group_exit_checkpoint();
    let ret: i64 = match f.rax {
        SYS_WRITE => sys_write(f.rdi, f.rsi, f.rdx),
        SYS_OPEN => sys_open(f.rdi, f.rsi),
        SYS_READ => sys_read(f.rdi, f.rsi, f.rdx),
        SYS_CLOSE => sys_close(f.rdi),
        SYS_LSEEK => sys_lseek(f.rdi, f.rsi as i64, f.rdx),
        SYS_UNLINK => linux_unlink_at(AT_FDCWD, f.rdi, false),
        SYS_MKDIR => linux_mkdir_at(AT_FDCWD, f.rdi),
        SYS_RENAME => linux_rename_at(AT_FDCWD, f.rdi, AT_FDCWD, f.rsi, 0),
        SYS_SYMLINK => linux_symlink_at(f.rdi, AT_FDCWD, f.rsi),
        SYS_READLINK => linux_readlink_at(AT_FDCWD, f.rdi, f.rsi, f.rdx),
        SYS_SETPRIORITY => linux_setpriority(0, 0, f.rdi as i64),
        SYS_GETPRIORITY => current_task_field(|t| t.nice as i64).unwrap_or(0),
        SYS_CHDIR => sys_chdir(f.rdi),
        SYS_GETCWD => sys_getcwd(f.rdi, f.rsi, false),
        SYS_FCHDIR => sys_fchdir(f.rdi),
        SYS_STAT => match copy_path_from_user(f.rdi) {
            Ok(raw) => match resolve_cwd_path(&raw) {
                Ok(path) => match crate::storage::fs_stat(&path) {
                    Ok((size, is_dir, _ino)) => write_stat(f.rsi, size, is_dir),
                    Err(e) => e.errno(),
                },
                Err(e) => e,
            },
            Err(e) => e,
        },
        SYS_FSTAT => match current_fd(f.rdi) {
            None => ERR_EBADF,
            Some(OpenFd::File { handle, .. }) => {
                write_stat(f.rsi, handle.size, handle.is_dir)
            }
            Some(_) => write_stat(f.rsi, 0, false),
        },
        SYS_GETDENTS => sys_getdents(f.rdi, f.rsi, f.rdx),
        SYS_GETPID => current_tgid() as i64,
        SYS_YIELD => {
            yield_now();
            0
        }
        SYS_SLEEP_MS => {
            sleep_ms(f.rdi.min(60_000));
            0
        }
        SYS_EXIT => user_task_terminate(f.rdi as i64, "exit"),
        SYS_UPTIME => ticks() as i64,
        SYS_PROGRESS => task_progress_inc() as i64,
        SYS_BRK => sys_brk(f.rdi),
        SYS_MMAP => sys_mmap(f.rdi, f.rsi),
        SYS_MUNMAP => sys_munmap(f.rdi, f.rsi),
        SYS_FORK => sys_fork(f),
        SYS_EXECVE => sys_exec(f.rdi, f.rsi, 0, false),
        SYS_WAITPID => sys_waitpid(f.rdi as i64, f.rsi, f.rdx),
        SYS_PIPE => sys_pipe(f.rdi),
        SYS_DUP => sys_dup(f.rdi),
        SYS_DUP2 => sys_dup2(f.rdi, f.rsi),
        SYS_GETPPID => current_task_field(|t| t.parent as i64).unwrap_or(0),
        SYS_KILL => linux_kill(f.rdi as i64, f.rsi),
        SYS_SIGACTION => {
            // Muse ABI dispositions are DFL/IGN only (no
            // restorer trampoline in Rust userland); handlers
            // proper are a Linux-ABI feature.
            let sig = f.rdi;
            if sig == 0 || sig > 64 || sig_uncatchable(sig as u8) || f.rsi > 1 {
                ERR_EINVAL
            } else if let Some(p) = current_proc() {
                p.with(|d| {
                    d.sig_actions[(sig - 1) as usize] = SigAct {
                        handler: f.rsi,
                        ..SIG_ACT_DFL
                    };
                    if f.rsi == 1 {
                        d.sig_pending &= !sig_bit(sig as u8);
                    }
                });
                0
            } else {
                ERR_EINVAL
            }
        }
        SYS_SETPGID => linux_setpgid(f.rdi, f.rsi),
        SYS_GETPGID => {
            let pid = if f.rdi == 0 {
                current_tgid()
            } else {
                f.rdi as usize
            };
            match sig_find_proc(pid) {
                Some(t) => t.pgid as i64,
                None => ERR_ESRCH_SIG,
            }
        }
        SYS_TCGETPGRP => {
            // Foreground group of the caller's controlling tty
            // (console when none, for the kernel-spawned sh).
            let ctty = current_proc().map(|p| p.with(|d| d.ctty)).unwrap_or(0);
            let id = if ctty < 0 { 0 } else { ctty as u8 };
            tty_with(id, |t| t.fg_pgid) as i64
        }
        SYS_TCSETPGRP => {
            if f.rdi == 0 {
                ERR_EINVAL
            } else {
                let ctty =
                    current_proc().map(|p| p.with(|d| d.ctty)).unwrap_or(0);
                let id = if ctty < 0 { 0 } else { ctty as u8 };
                // Same SIGTTOU gate as the Linux ioctl: sh
                // ignores SIGTTOU and reclaims its tty this way.
                match tty_jobctl_gate(id, SIG_TTOU, true) {
                    Ok(()) => {
                        tty_with(id, |t| t.fg_pgid = f.rdi as usize);
                        0
                    }
                    Err(e) => e,
                }
            }
        }
        SYS_SOCKET => sys_socket(f.rdi, f.rsi, f.rdx),
        SYS_CONNECT => sock_connect(f.rdi, f.rsi, f.rdx),
        SYS_BIND => match sock_id_of(f.rdi) {
            Ok(id) => match parse_sockaddr(f.rsi, f.rdx) {
                Ok((ip, port)) => match crate::net::sock_bind(id, ip, port) {
                    Ok(()) => 0,
                    Err(e) => -e,
                },
                Err(e) => e,
            },
            Err(e) => e,
        },
        SYS_LISTEN => match sock_id_of(f.rdi) {
            Ok(id) => match crate::net::sock_listen(id, f.rsi as i64) {
                Ok(()) => 0,
                Err(e) => -e,
            },
            Err(e) => e,
        },
        SYS_ACCEPT => sock_accept(f.rdi, f.rsi, f.rdx),
        SYS_SEND => sys_sendto(f.rdi, f.rsi, f.rdx, 0, 0, 0),
        SYS_RECV => sys_recvfrom(f.rdi, f.rsi, f.rdx, 0, 0, 0),
        SYS_SENDTO => sys_sendto(f.rdi, f.rsi, f.rdx, 0, f.r10, f.r8),
        SYS_RECVFROM => sys_recvfrom(f.rdi, f.rsi, f.rdx, 0, f.r10, f.r8),
        SYS_SHUTDOWN => match sock_id_of(f.rdi) {
            Ok(id) => match crate::net::sock_shutdown(id, f.rsi) {
                Ok(()) => 0,
                Err(e) => -e,
            },
            Err(e) => e,
        },
        SYS_GETSOCKNAME => match sock_id_of(f.rdi) {
            Ok(id) => match crate::net::sock_addrs(id) {
                Some((local, _)) => write_sockaddr(f.rsi, f.rdx, local.0, local.1),
                None => ERR_EBADF,
            },
            Err(e) => e,
        },
        n => {
            crate::klog!("[user] unknown syscall {} -> ENOSYS", n);
            ERR_ENOSYS
        }
    };
    f.rax = ret as u64;
    sig_checkpoint_syscall(f);
}

/// Allocate one zeroed frame and record ownership in `frames`.
fn user_alloc_frame(frames: &mut alloc::vec::Vec<u64>) -> Option<u64> {
    let f = alloc_frame_ref()?;
    frames.push(f);
    Some(f)
}

/// Map one user page (va -> frame) with leaf `flags` (PTE_W/PTE_NX;
/// PTE_P|PTE_U are added) in the given PML4, creating intermediate
/// tables as needed. Every level gets U/S so ring 3 can walk it.
/// Fails if the leaf is already present (overlap) or out of frames.
/// Intermediate tables are recorded in `frames` for reaping.
fn map_user_page(
    pml4: u64,
    va: u64,
    frame: u64,
    flags: u64,
    frames: &mut alloc::vec::Vec<u64>,
) -> Option<()> {
    map_user_page_flags(pml4, va, frame, PTE_U | flags, frames)
}

/// map_user_page with explicit leaf flags (PTE_U/W/NX/COW as
/// given; PTE_P is added). Used by demand paging and fork COW.
fn map_user_page_flags(
    pml4: u64,
    va: u64,
    frame: u64,
    flags: u64,
    frames: &mut alloc::vec::Vec<u64>,
) -> Option<()> {
    if va < USER_BASE || va >= USER_LIMIT || va % FRAME_SIZE != 0 {
        return None;
    }
    let mut table = pml4;
    for level in 0..3 {
        let shift = 39 - level * 9;
        let idx = ((va >> shift) & 511) as usize;
        let entry = unsafe { &mut *(phys_to_virt(table) as *mut u64).add(idx) };
        if *entry & PTE_P == 0 {
            let child = user_alloc_frame(frames)?;
            *entry = child | PTE_P | PTE_W | PTE_U;
            table = child;
        } else {
            if *entry & PTE_PS != 0 || *entry & PTE_U == 0 {
                return None; // huge page or supervisor subtree: refuse
            }
            table = *entry & PTE_ADDR;
        }
    }
    let leaf = unsafe { &mut *(phys_to_virt(table) as *mut u64).add(((va >> 12) & 511) as usize) };
    if *leaf & PTE_P != 0 {
        return None; // already mapped
    }
    *leaf = (frame & PTE_ADDR) | PTE_P | flags;
    Some(())
}

/// Unmap one user page; returns its frame for freeing.
fn unmap_user_page(pml4: u64, va: u64) -> Option<u64> {
    let mut table = pml4;
    for level in 0..3 {
        let shift = 39 - level * 9;
        let idx = ((va >> shift) & 511) as usize;
        let entry = unsafe { *(phys_to_virt(table) as *const u64).add(idx) };
        if entry & PTE_P == 0 || entry & PTE_PS != 0 || entry & PTE_U == 0 {
            return None;
        }
        table = entry & PTE_ADDR;
    }
    let leaf = unsafe { &mut *(phys_to_virt(table) as *mut u64).add(((va >> 12) & 511) as usize) };
    if *leaf & PTE_P == 0 {
        return None;
    }
    let frame = *leaf & PTE_ADDR;
    *leaf = 0;
    // The caller runs with this PML4 in CR3 (syscall context): drop
    // the stale TLB entry before the frame is reused.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack));
    }
    Some(frame)
}

/// Fresh user PML4: the kernel half (direct map + image alias,
/// PML4[256..512]) is shared supervisor-only, the user half
/// starts empty and is created on demand by map_user_page. The
/// kernel half entries are copied, not shared as a table, so a
/// later kernel-table change (trampoline pages) does not appear
/// in existing user spaces — it does not need to: trampoline
/// pages are only for AP bring-up on the kernel CR3.
fn new_user_pml4(frames: &mut alloc::vec::Vec<u64>) -> Option<u64> {
    let kcr3 = kernel_cr3();
    if kcr3 == 0 {
        return None;
    }
    let pml4 = user_alloc_frame(frames)?;
    unsafe {
        // Copy only the kernel half; the frame starts zeroed, so
        // the user half (including PML4[1], the user window) is
        // empty. No identity mappings exist to clone any more.
        ptr::copy_nonoverlapping(
            (phys_to_virt(kcr3) as *const u64).add(256),
            (phys_to_virt(pml4) as *mut u64).add(256),
            256,
        );
    }
    Some(pml4)
}

/// The stack VMA: the whole reservation, grow-down checked.
fn stack_vma() -> Vma {
    Vma {
        start: USER_STACK_BASE,
        end: USER_STACK_TOP,
        prot: PROT_R | PROT_W,
        kind: VmaKind::Anon { shared: false },
        grow_down: true,
    }
}

/// Map the top USER_STACK_EAGER stack pages (RW, NX) eagerly —
/// argv/env/auxv live there; the rest of the reservation faults
/// in on growth. Returns the eager frames, lowest first.
fn map_user_stack(
    pml4: u64,
    frames: &mut alloc::vec::Vec<u64>,
) -> Option<[u64; USER_STACK_EAGER as usize]> {
    let mut stack = [0u64; USER_STACK_EAGER as usize];
    for (i, sf) in stack.iter_mut().enumerate() {
        *sf = user_alloc_frame(frames)?;
        let va = USER_STACK_TOP - USER_STACK_EAGER * FRAME_SIZE + i as u64 * FRAME_SIZE;
        map_user_page(pml4, va, *sf, PTE_W | PTE_NX, frames)?;
    }
    Some(stack)
}

/// Build a user address space around an embedded asm program blob
/// (single R-X code page, no heap: brk/mmap still work, brk has no
/// base so it reports failure; mmap region is available).
fn build_user_space(code: &[u8]) -> Option<UserSpace> {
    if code.len() as u64 > FRAME_SIZE {
        return None;
    }
    let mut frames = alloc::vec::Vec::new();
    let build = |frames: &mut alloc::vec::Vec<u64>| -> Option<UserSpace> {
        let pml4 = new_user_pml4(frames)?;
        let code_frame = user_alloc_frame(frames)?;
        map_user_page(pml4, USER_CODE_VA, code_frame, 0, frames)?; // R-X
        let stack = map_user_stack(pml4, frames)?;
        unsafe {
            ptr::copy_nonoverlapping(code.as_ptr(), phys_to_virt(code_frame) as *mut u8, code.len());
            // Sentinel return address at the very top of the stack:
            // a stray `ret` jumps to 0 and faults in ring 3.
            *(phys_to_virt(stack[USER_STACK_EAGER as usize - 1] + FRAME_SIZE - 8) as *mut u64) = 0;
        }
        Some(UserSpace {
            cr3: pml4,
            frames: core::mem::take(frames),
            entry: USER_CODE_VA,
            rsp: USER_STACK_TOP - 8,
            brk_base: 0,
            brk_cur: 0,
            brk_max: 0,
            mmap_next: USER_MMAP_BASE,
            parent: 0,
            fds: None,
            fork_regs: None,
            fs_base: 0,
            linux_abi: false,
            shared: None,
            settid_ptr: 0,
            clear_tid: 0,
            sigmask: 0,
            pgid: 0,
            sid: 0,
            ctty: 0,
            sig_actions: sig_actions_default(),
            cwd: alloc::string::String::from("/"),
            vmas: alloc::vec![
                Vma {
                    start: USER_CODE_VA,
                    end: USER_CODE_VA + FRAME_SIZE,
                    prot: PROT_R | PROT_X,
                    kind: VmaKind::Anon { shared: false },
                    grow_down: false,
                },
                stack_vma(),
            ],
        })
    };
    match build(&mut frames) {
        Some(u) => Some(u),
        None => {
            free_user_frames(&frames);
            None
        }
    }
}

/// Where an ELF image's bytes live for demand paging (0.19.0):
/// a FAT file (segment pages fault in through the page cache,
/// so re-exec of the same program hits the cache) or the
/// embedded kernel-image copy (faults copy out of the image).
enum ElfSource {
    Disk(crate::storage::FileHandle),
    Embedded(&'static [u8]),
}

const MAX_ELF_BYTES: u64 = 4 * 1024 * 1024;
/// Header bytes read up front for parsing (ELF header + phdrs +
/// PT_INTERP). Real linkers put these in the first page; 16 KiB
/// is generous. Read through the page cache for disk images.
const ELF_HEADER_BYTES: usize = 16 * 1024;

impl ElfSource {
    fn size(&self) -> u64 {
        match self {
            ElfSource::Disk(h) => h.size as u64,
            ElfSource::Embedded(b) => b.len() as u64,
        }
    }

    fn header(&self) -> Result<alloc::vec::Vec<u8>, &'static str> {
        let n = (self.size() as usize).min(ELF_HEADER_BYTES);
        let mut buf = alloc::vec![0u8; n];
        self.read_at(0, &mut buf)?;
        Ok(buf)
    }

    /// Read file bytes at `off` (short at EOF, zero-filled past
    /// it). Disk reads go through the page cache.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        match self {
            ElfSource::Embedded(b) => {
                let start = (off as usize).min(b.len());
                let n = buf.len().min(b.len() - start);
                buf[..n].copy_from_slice(&b[start..start + n]);
                Ok(())
            }
            ElfSource::Disk(handle) => {
                let mut done = 0usize;
                while done < buf.len() {
                    let pos = off + done as u64;
                    match cache_get(handle, pos / FRAME_SIZE) {
                        CacheGet::Page(frame) => {
                            let within = (pos % FRAME_SIZE) as usize;
                            let n = (FRAME_SIZE as usize - within).min(buf.len() - done);
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    (phys_to_virt(frame) as *const u8).add(within),
                                    buf.as_mut_ptr().add(done),
                                    n,
                                );
                            }
                            frame_ref_dec(frame);
                            done += n;
                        }
                        CacheGet::PastEof => break,
                        CacheGet::Err(_) => return Err("ELF read failed"),
                    }
                }
                Ok(())
            }
        }
    }

    /// VMA backing for one segment page range.
    fn segment_kind(&self, seg: &crate::elf::Segment, page_start: u64) -> VmaKind {
        let off = seg.offset - (seg.vaddr - page_start);
        match self {
            ElfSource::Disk(handle) => VmaKind::File {
                handle: handle.clone(),
                off,
                shared: false,
                elf_valid_end: seg.vaddr + seg.filesz,
            },
            ElfSource::Embedded(b) => VmaKind::Embedded {
                base: b.as_ptr() as u64,
                len: b.len() as u64,
                off,
                valid_end: seg.vaddr + seg.filesz,
            },
        }
    }
}

/// Open an ELF file on the FAT disk for demand-paged exec.
fn open_elf_disk(path: &str) -> Result<ElfSource, &'static str> {
    let handle = crate::storage::fs_open(
        path,
        crate::storage::OpenFlags {
            read: true,
            write: false,
            create: false,
            trunc: false,
            append: false,
            excl: false,
            nofollow: false,
        },
    )
    .map_err(|e| e.message())?;
    if handle.is_dir {
        return Err("is a directory");
    }
    if handle.size as u64 > MAX_ELF_BYTES {
        return Err("file too large");
    }
    Ok(ElfSource::Disk(handle))
}

/// Resolve a PT_INTERP path on the FAT disk. The path is tried
/// as-is first ("/lib/ld-musl-x86_64.so.1" -> LIB/ld-musl-...,
/// case-insensitive LFN match), then the basename under /lib and
/// at the root, so a disk with the interpreter in either place
/// boots dynamic programs.
fn open_interpreter(path: &str) -> Result<ElfSource, &'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let candidates = [
        alloc::string::String::from(path),
        alloc::format!("/lib/{}", base),
        alloc::string::String::from(base),
    ];
    for cand in candidates.iter() {
        if let Ok(src) = open_elf_disk(cand) {
            crate::klog!(
                "[elf] interpreter {} -> {} ({} bytes)",
                path,
                cand,
                src.size()
            );
            return Ok(src);
        }
    }
    crate::klog!("[elf] interpreter {} not found on disk", path);
    Err("interpreter not found")
}

/// Turn one validated ELF image's segments into VMAs appended to
/// `vmas`. Pages fault in on demand with the segment's W^X
/// permissions; bss reads as zero. The rare page shared by two
/// segments (same permissions, merged contents) is mapped
/// eagerly as an anonymous page and carved out of the segment
/// VMAs; a permission conflict on a shared page is rejected.
fn elf_segment_vmas(
    pml4: u64,
    frames: &mut alloc::vec::Vec<u64>,
    src: &ElfSource,
    img: &crate::elf::ElfImage,
    vmas: &mut alloc::vec::Vec<Vma>,
) -> Option<()> {
    // Segment VMAs first, in a scratch list.
    let mut segs: alloc::vec::Vec<Vma> = alloc::vec::Vec::new();
    for seg in img.segments[..img.count].iter() {
        let first_page = seg.vaddr & !(FRAME_SIZE - 1);
        let end_page = (seg.vaddr + seg.memsz + FRAME_SIZE - 1) & !(FRAME_SIZE - 1);
        // ELF p_flags are R=4,W=2,X=1; our PROT bits are
        // R=1,W=2,X=4 (only W coincides) — convert explicitly.
        let prot = (if seg.flags & 4 != 0 { PROT_R } else { 0 })
            | (if seg.flags & 2 != 0 { PROT_W } else { 0 })
            | (if seg.flags & 1 != 0 { PROT_X } else { 0 });
        if !vma_insert(
            &mut segs,
            Vma {
                start: first_page,
                end: end_page,
                prot,
                kind: src.segment_kind(seg, first_page),
                grow_down: false,
            },
        ) {
            // Overlap with an earlier segment: only the shared
            // page(s) may overlap; handle below by carving.
            // Insert the non-overlapping parts piece by piece.
            let mut cur = first_page;
            while cur < end_page {
                if vma_find(&segs, cur).is_some() {
                    // Shared page: permissions must agree.
                    let other = &segs[vma_find(&segs, cur).unwrap()];
                    if other.prot != prot {
                        return None;
                    }
                    cur += FRAME_SIZE;
                    continue;
                }
                let mut run_end = cur + FRAME_SIZE;
                while run_end < end_page && vma_find(&segs, run_end).is_none() {
                    run_end += FRAME_SIZE;
                }
                let mut kind = src.segment_kind(seg, first_page);
                match &mut kind {
                    VmaKind::File { off, .. } => *off += cur - first_page,
                    VmaKind::Embedded { off, .. } => *off += cur - first_page,
                    VmaKind::Anon { .. } => {}
                }
                if !vma_insert(
                    &mut segs,
                    Vma {
                        start: cur,
                        end: run_end,
                        prot,
                        kind,
                        grow_down: false,
                    },
                ) {
                    return None;
                }
                cur = run_end;
            }
        }
        crate::klog!(
            "[elf] segment {:#x}..{:#x} filesz={} flags={}{}{} (demand)",
            seg.vaddr,
            seg.vaddr + seg.memsz,
            seg.filesz,
            if seg.flags & 4 != 0 { "R" } else { "-" },
            if seg.flags & 2 != 0 { "W" } else { "-" },
            if seg.flags & 1 != 0 { "X" } else { "-" }
        );
    }
    // Pages claimed by two segments: the scratch list kept the
    // first segment's backing, which would lose the second
    // segment's bytes in that page. Detect them from the
    // segment list and eager-map merged contents instead.
    let mut conflict: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for i in 0..img.count {
        for j in i + 1..img.count {
            let (a, b) = (&img.segments[i], &img.segments[j]);
            let lo = (a.vaddr & !(FRAME_SIZE - 1)).max(b.vaddr & !(FRAME_SIZE - 1));
            let hi = ((a.vaddr + a.memsz + FRAME_SIZE - 1) & !(FRAME_SIZE - 1))
                .min((b.vaddr + b.memsz + FRAME_SIZE - 1) & !(FRAME_SIZE - 1));
            let mut va = lo;
            while va < hi {
                if !conflict.contains(&va) {
                    conflict.push(va);
                }
                va += FRAME_SIZE;
            }
        }
    }
    for va in conflict {
        let prot = segs[vma_find(&segs, va)?].prot;
        let frame = user_alloc_frame(frames)?;
        // Merge every segment's file bytes in this page.
        for seg in img.segments[..img.count].iter() {
            let copy_start = seg.vaddr.max(va);
            let copy_end = (seg.vaddr + seg.filesz).min(va + FRAME_SIZE);
            if copy_start < copy_end {
                let len = (copy_end - copy_start) as usize;
                let dst = unsafe {
                    core::slice::from_raw_parts_mut(
                        (phys_to_virt(frame) as *mut u8).add((copy_start - va) as usize),
                        len,
                    )
                };
                src.read_at(seg.offset + (copy_start - seg.vaddr), dst)
                    .ok()?;
            }
        }
        let mut flags = 0u64;
        if prot & PROT_W != 0 {
            flags |= PTE_W;
        }
        if prot & PROT_X == 0 {
            flags |= PTE_NX;
        }
        map_user_page(pml4, va, frame, flags, frames)?;
        let _ = vma_remove_range(&mut segs, va, va + FRAME_SIZE);
        if !vma_insert(
            &mut segs,
            Vma {
                start: va,
                end: va + FRAME_SIZE,
                prot,
                kind: VmaKind::Anon { shared: false },
                grow_down: false,
            },
        ) {
            return None;
        }
    }
    for vma in segs {
        if !vma_insert(vmas, vma) {
            return None;
        }
    }
    Some(())
}

/// Load a validated ELF image into a fresh user address space.
/// Segments become demand-paged VMAs (0.19.0): nothing is copied
/// at exec; text/data pages fault in through the page cache (or
/// out of the embedded image). With PT_INTERP (dynamic linking,
/// 0.15.0) the interpreter (ld-musl) is loaded as a second image
/// at INTERP_BASE and entered first, with AT_BASE/AT_ENTRY/
/// AT_PHDR describing the pair the way Linux does; ld-musl then
/// resolves DT_NEEDED libraries itself through file mmap. The
/// initial stack carries argc/argv/envp/auxv (System V style).
fn build_elf_space(
    src: &ElfSource,
    argv: &[&str],
    env_user: Option<&[alloc::string::String]>,
) -> Result<UserSpace, &'static str> {
    let header = src.header()?;
    let img = crate::elf::parse_with_size(
        &header,
        src.size(),
        USER_BASE,
        USER_STACK_GUARD,
        ELF_MAX_SPAN,
    )?;
    // The 8 MiB span cap keeps the main image below INTERP_BASE.
    let interp = match &img.interp {
        Some(interp) => {
            let isrc = open_interpreter(interp.as_str())?;
            let iheader = isrc.header()?;
            let iimg = crate::elf::parse_with_size(
                &iheader,
                isrc.size(),
                INTERP_BASE,
                USER_MMAP_BASE,
                ELF_MAX_SPAN,
            )?;
            if iimg.interp.is_some() {
                return Err("interpreter itself has PT_INTERP");
            }
            if !iimg.is_dyn || !iimg.has_dynamic {
                return Err("interpreter is not a dynamic PIE");
            }
            Some((isrc, iimg))
        }
        None => None,
    };
    let linux = (img.is_dyn && img.has_dynamic) || interp.is_some();
    let mut frames = alloc::vec::Vec::new();
    let build = |frames: &mut alloc::vec::Vec<u64>| -> Option<UserSpace> {
        let pml4 = new_user_pml4(frames)?;
        let mut vmas: alloc::vec::Vec<Vma> = alloc::vec::Vec::new();
        elf_segment_vmas(pml4, frames, src, &img, &mut vmas)?;
        if let Some((isrc, iimg)) = &interp {
            elf_segment_vmas(pml4, frames, isrc, iimg, &mut vmas)?;
        }
        if !vma_insert(&mut vmas, stack_vma()) {
            return None;
        }
        let stack = map_user_stack(pml4, frames)?;
        // Initial stack: argv/envp strings near the top, then the
        // argc/argv/envp/auxv block, 16-byte aligned. Strings may
        // span the top stack pages (execve caps argv+env at
        // 8 KiB); at least one page stays below the final rsp.
        // The auxv carries what a
        // musl static PIE needs to self-relocate and initialise
        // TLS, and what ld-musl needs for a dynamic program:
        // AT_PHDR/PHENT/PHNUM (main program), AT_BASE (interpreter
        // load base, 0 for static), AT_ENTRY (main entry),
        // AT_PAGESZ, AT_RANDOM (stack canary), AT_HWCAP,
        // AT_EXECFN, AT_SECURE=0, uid/gid (all zero; their mere
        // presence is what makes musl treat the process as
        // non-secure and honour LD_LIBRARY_PATH).
        // Environment merge rule (0.16.0): the caller's envp wins
        // per key; kernel defaults are appended only for keys the
        // caller did not set. An explicitly empty value counts as
        // set (LD_LIBRARY_PATH= makes ld-musl use its built-in
        // search path). No envp at all (kernel spawn, Muse ABI
        // execve) means defaults only for Linux programs, empty
        // for Muse ABI programs, as before.
        let mut env: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
        if let Some(user) = env_user {
            env.extend(user.iter().cloned());
        }
        if linux || env_user.is_some() {
            for default in [
                "HOME=/",
                "PATH=/",
                "MUSEOS=0.28",
                "LD_LIBRARY_PATH=/lib",
            ] {
                let key = default.split('=').next().unwrap_or(default);
                let present = env.iter().any(|e| {
                    e.split('=').next().unwrap_or(e) == key && e.contains('=')
                });
                if !present {
                    env.push(alloc::string::String::from(default));
                }
            }
        }
        // Write bytes into the mapped stack frames by VA.
        let stack_write = |va: u64, data: &[u8]| {
            let mut done = 0usize;
            while done < data.len() {
                let cur = va + done as u64;
                let frame = stack[((cur - (USER_STACK_TOP - USER_STACK_EAGER * FRAME_SIZE)) / FRAME_SIZE) as usize];
                let off = (cur % FRAME_SIZE) as usize;
                let n = (data.len() - done).min(FRAME_SIZE as usize - off);
                unsafe {
                    ptr::copy_nonoverlapping(
                        data.as_ptr().add(done),
                        (phys_to_virt(frame) as *mut u8).add(off),
                        n,
                    );
                }
                done += n;
            }
        };
        let mut cursor = USER_STACK_TOP;
        let put_str = |cursor: &mut u64, text: &str| -> Option<u64> {
            *cursor -= (text.len() + 1) as u64;
            if *cursor < USER_STACK_TOP - 3 * FRAME_SIZE {
                return None; // strings would eat the usable stack
            }
            stack_write(*cursor, text.as_bytes());
            stack_write(*cursor + text.len() as u64, &[0]);
            Some(*cursor)
        };
        // AT_RANDOM: 16 bytes from a xorshift seeded by the timer
        // and TSC. Not cryptographic; it only seeds the stack
        // canary and musl's arc4random key schedule.
        cursor -= 16;
        let random_va = cursor;
        {
            static SEED: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
            let tsc: u64;
            unsafe {
                core::arch::asm!("rdtsc", out("rax") tsc, lateout("rdx") _,
                    options(nomem, nostack));
            }
            let mut x = SEED
                .fetch_add(0x2545_F491_4F6C_DD1D, Ordering::Relaxed)
                ^ tsc
                ^ (ticks() << 32);
            let mut rnd = [0u8; 16];
            for i in 0..16 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                rnd[i] = (x >> 32) as u8;
            }
            stack_write(cursor, &rnd);
        }
        let mut env_vas: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        for e in env.iter().rev() {
            env_vas.push(put_str(&mut cursor, e.as_str())?);
        }
        env_vas.reverse();
        let mut str_vas: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        for arg in argv.iter().rev() {
            str_vas.push(put_str(&mut cursor, arg)?);
        }
        str_vas.reverse();
        // auxv pairs (type, value), terminated by AT_NULL.
        let hwcap = cpuid(1, 0).3 as u64; // leaf 1 EDX feature bits
        let (at_base, entry) = match &interp {
            Some((_, iimg)) => (iimg.load_base, iimg.entry),
            None => (0, img.entry), // static PIE: AT_BASE 0 = self
        };
        let execfn_va = str_vas.first().copied().unwrap_or(0);
        let auxv: [(u64, u64); 16] = [
            (3, img.phdr_va),        // AT_PHDR (main program)
            (4, img.phentsize),      // AT_PHENT
            (5, img.phnum),          // AT_PHNUM
            (6, FRAME_SIZE),         // AT_PAGESZ
            (7, at_base),            // AT_BASE (interpreter base)
            (8, 0),                  // AT_FLAGS
            (9, img.entry),          // AT_ENTRY (main entry)
            (11, 0),                 // AT_UID
            (12, 0),                 // AT_EUID
            (13, 0),                 // AT_GID
            (14, 0),                 // AT_EGID
            (16, hwcap),             // AT_HWCAP
            (17, 100),               // AT_CLKTCK
            (23, 0),                 // AT_SECURE
            (25, random_va),         // AT_RANDOM
            (31, execfn_va),         // AT_EXECFN
        ];
        // Slots: argc, argv[..], NULL, envp[..], NULL, auxv, AT_NULL.
        let n_slots = 1 + str_vas.len() + 1 + env_vas.len() + 1 + auxv.len() * 2 + 2;
        let rsp = (cursor - (n_slots as u64) * 8) & !15;
        if rsp < USER_STACK_TOP - USER_STACK_EAGER * FRAME_SIZE + FRAME_SIZE {
            return None;
        }
        let mut slots: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        slots.push(str_vas.len() as u64);
        slots.extend_from_slice(&str_vas);
        slots.push(0); // argv NULL
        slots.extend_from_slice(&env_vas);
        slots.push(0); // envp NULL
        for (k, v) in auxv.iter() {
            slots.push(*k);
            slots.push(*v);
        }
        slots.push(0); // AT_NULL
        slots.push(0);
        for (i, v) in slots.iter().enumerate() {
            stack_write(rsp + (i as u64) * 8, &v.to_le_bytes());
        }
        // brk grows after the main image, but never into the
        // interpreter image (dynamic) or the mmap region.
        let brk_ceiling = if interp.is_some() {
            INTERP_BASE
        } else {
            USER_MMAP_BASE
        };
        let brk_max = (img.brk_base + BRK_MAX_SIZE).min(brk_ceiling);
        crate::klog!(
            "[elf] loaded: entry={:#x} segments={} dyn={} interp={} brk={:#x}..{:#x} rsp={:#x}",
            entry,
            img.count,
            img.is_dyn,
            interp.is_some(),
            img.brk_base,
            brk_max,
            rsp
        );
        Some(UserSpace {
            cr3: pml4,
            frames: core::mem::take(frames),
            entry,
            rsp,
            brk_base: img.brk_base,
            brk_cur: img.brk_base,
            brk_max,
            mmap_next: USER_MMAP_BASE,
            parent: 0,
            fds: None,
            fork_regs: None,
            fs_base: 0,
            linux_abi: linux,
            shared: None,
            settid_ptr: 0,
            clear_tid: 0,
            sigmask: 0,
            pgid: 0,
            sid: 0,
            ctty: 0,
            sig_actions: sig_actions_default(),
            cwd: alloc::string::String::from("/"),
            vmas,
        })
    };
    match build(&mut frames) {
        Some(u) => Ok(u),
        None => {
            free_user_frames(&frames);
            Err("out of frames or conflicting segment pages")
        }
    }
}

/// brk syscall: query/grow/shrink the heap region after the ELF
/// image. Linux semantics: returns the new break, or the
/// unchanged break on failure. Growth only extends the brk VMA
/// (pages fault in zero-filled on first touch, 0.19.0);
/// shrinking removes the VMA tail and unmaps present pages.
fn sys_brk(new_brk: u64) -> i64 {
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    // Present pages to unmap on shrink, collected under the
    // process lock and released after it (shootdown + decref).
    let mut freed: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let result = proc.with(|d| {
        let (cr3, base, cur_brk, max) = (d.cr3, d.brk_base, d.brk_cur, d.brk_max);
        if base == 0 || cr3 == 0 {
            return ERR_EINVAL; // embedded blob: no heap region
        }
        if new_brk == 0 {
            return cur_brk as i64;
        }
        if new_brk < base || new_brk > max {
            return cur_brk as i64;
        }
        let align = |v: u64| (v + FRAME_SIZE - 1) & !(FRAME_SIZE - 1);
        let (old_top, new_top) = (align(cur_brk), align(new_brk));
        if new_top > old_top {
            // Grow the brk VMA [base, new_top). It merges with
            // the existing brk VMA when adjacent.
            if !vma_insert(
                &mut d.vmas,
                Vma {
                    start: old_top.max(base),
                    end: new_top,
                    prot: PROT_R | PROT_W,
                    kind: VmaKind::Anon { shared: false },
                    grow_down: false,
                },
            ) {
                return cur_brk as i64;
            }
            d.brk_cur = new_brk;
            crate::klog!(
                "[user] brk grow {:#x} -> {:#x} ({} pages, demand)",
                cur_brk,
                new_brk,
                (new_top - old_top) / FRAME_SIZE
            );
        } else if new_top < old_top {
            let _ = vma_remove_range(&mut d.vmas, new_top, old_top);
            let mut va = new_top;
            while va < old_top {
                if let Some(f) = unmap_user_page(cr3, va) {
                    freed.push(f);
                    remove_frame_ref(&mut d.frames, f);
                }
                va += FRAME_SIZE;
            }
            // Zero the tail of the retained last page so a
            // later regrow sees fresh zero bytes (Linux).
            if new_brk < new_top {
                if let Some(phys) = translate_cr3(cr3, new_brk, true) {
                    unsafe {
                        ptr::write_bytes(
                            phys_to_virt(phys) as *mut u8,
                            0,
                            (new_top - new_brk) as usize,
                        );
                    }
                }
            }
            d.brk_cur = new_brk;
            crate::klog!(
                "[user] brk shrink {:#x} -> {:#x} ({} pages freed)",
                cur_brk,
                new_brk,
                freed.len()
            );
        } else {
            d.brk_cur = new_brk;
        }
        new_brk as i64
    });
    if !freed.is_empty() {
        tlb_shootdown(u64::MAX);
        free_user_frames(&freed);
    }
    result
}

/// What backs an mmap range.
enum MmapBacking {
    Anon { shared: bool },
    File {
        handle: crate::storage::FileHandle,
        off: u64,
        shared: bool,
    },
}

/// mmap syscall (Muse ABI): anonymous private mapping from the
/// bump region below the stack guard. prot: 1=R, 2=W, 4=X
/// (0 = PROT_NONE reservation: any access faults until
/// mprotect raises it, which is how musl's mallocng reserves
/// groups); W+X rejected (W^X).
fn sys_mmap(len: u64, prot: u64) -> i64 {
    sys_mmap_at(0, len, prot, false, MmapBacking::Anon { shared: false })
}

/// mmap with an optional fixed address (Linux MAP_FIXED) and
/// file backing (0.19.0 demand paging): only a VMA is created;
/// pages fault in through the page cache on first touch.
/// MAP_PRIVATE file pages are COW, MAP_SHARED pages are the
/// cache frames themselves. MAP_FIXED replaces any existing
/// mapping in the range, like Linux; ld-musl relies on this to
/// remap each PT_LOAD segment over its initial whole-file
/// reservation. The VA range is reserved under the process
/// lock (bump advance is atomic across threads). A failed
/// MAP_FIXED does not restore the replaced mapping, and the
/// bump allocator never reuses VA space (documented).
fn sys_mmap_at(addr: u64, len: u64, prot: u64, fixed: bool, backing: MmapBacking) -> i64 {
    if len == 0 || len > MMAP_MAX_LEN || prot & !0b111 != 0 {
        return ERR_EINVAL;
    }
    if prot & 2 != 0 && prot & 4 != 0 {
        return ERR_EINVAL; // W+X
    }
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    let pages = (len + FRAME_SIZE - 1) / FRAME_SIZE;
    let kind = match backing {
        MmapBacking::Anon { shared } => VmaKind::Anon { shared },
        MmapBacking::File {
            handle,
            off,
            shared,
        } => VmaKind::File {
            handle,
            off,
            shared,
            elf_valid_end: u64::MAX,
        },
    };
    // Pages replaced by MAP_FIXED, released after the lock.
    let mut replaced: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut replaced_dirty: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    let result = proc.with(|d| {
        if d.cr3 == 0 {
            return ERR_ENOMEM;
        }
        let next = if fixed {
            if addr % FRAME_SIZE != 0 || addr < USER_MMAP_BASE {
                return ERR_EINVAL;
            }
            addr
        } else {
            d.mmap_next
        };
        let end = match next.checked_add(pages * FRAME_SIZE) {
            Some(e) if e <= USER_STACK_GUARD => e,
            _ => return ERR_ENOMEM,
        };
        if fixed {
            // Drop whatever was mapped in the range first
            // (ld-musl remaps segments over its reservation),
            // remembering shared pages with stores pending.
            let removed = vma_remove_range(&mut d.vmas, next, end);
            let mut va = next;
            while va < end {
                if let Some(pte) = leaf_pte(d.cr3, va) {
                    let entry = unsafe { *pte };
                    if entry & PTE_P != 0 && entry & PTE_DIRTY != 0 {
                        for vma in &removed {
                            if vma.contains(va) {
                                if let VmaKind::File {
                                    handle,
                                    shared: true,
                                    ..
                                } = &vma.kind
                                {
                                    replaced_dirty.push((
                                        handle.ino(),
                                        vma.file_off_at(va) / FRAME_SIZE,
                                    ));
                                }
                            }
                        }
                    }
                }
                if let Some(f) = unmap_user_page(d.cr3, va) {
                    replaced.push(f);
                    remove_frame_ref(&mut d.frames, f);
                }
                va += FRAME_SIZE;
            }
        }
        if !vma_insert(
            &mut d.vmas,
            Vma {
                start: next,
                end,
                prot: prot as u8,
                kind,
                grow_down: false,
            },
        ) {
            return ERR_ENOMEM;
        }
        if !fixed {
            d.mmap_next = end; // reserve atomically
        }
        crate::klog!(
            "[user] mmap {:#x} len={} prot={} ({} pages, demand)",
            next,
            len,
            prot,
            pages
        );
        next as i64
    });
    for (ino, index) in replaced_dirty {
        cache_mark_dirty(ino, index);
    }
    if !replaced.is_empty() {
        tlb_shootdown(u64::MAX);
        free_user_frames(&replaced);
    }
    result
}

/// Unmap present pages in [start, end) of the current process,
/// dirty-marking shared file pages first. Returns the frames
/// whose references the caller must drop after shootdown.
fn unmap_range(
    proc: &alloc::sync::Arc<ProcShared>,
    start: u64,
    end: u64,
) -> alloc::vec::Vec<u64> {
    let mut freed = alloc::vec::Vec::new();
    let mut dirty: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    proc.with(|d| {
        let removed = vma_remove_range(&mut d.vmas, start, end);
        let mut va = start;
        while va < end {
            if let Some(pte) = leaf_pte(d.cr3, va) {
                let entry = unsafe { *pte };
                if entry & PTE_P != 0 && entry & PTE_DIRTY != 0 {
                    for vma in &removed {
                        if vma.contains(va) {
                            if let VmaKind::File {
                                handle,
                                shared: true,
                                ..
                            } = &vma.kind
                            {
                                dirty.push((
                                    handle.ino(),
                                    vma.file_off_at(va) / FRAME_SIZE,
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(f) = unmap_user_page(d.cr3, va) {
                freed.push(f);
                remove_frame_ref(&mut d.frames, f);
            }
            va += FRAME_SIZE;
        }
    });
    for (ino, index) in dirty {
        cache_mark_dirty(ino, index);
    }
    freed
}

/// munmap syscall: only inside the mmap region, page granular.
/// Succeeds when the range is valid, mapped or not (Linux);
/// shared stores are marked for writeback.
fn sys_munmap(addr: u64, len: u64) -> i64 {
    if len == 0 || addr % FRAME_SIZE != 0 {
        return ERR_EINVAL;
    }
    let end = match addr.checked_add((len + FRAME_SIZE - 1) & !(FRAME_SIZE - 1)) {
        Some(e) => e,
        None => return ERR_EINVAL,
    };
    if addr < USER_MMAP_BASE || end > USER_STACK_GUARD {
        return ERR_EINVAL;
    }
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    if proc.with(|d| d.cr3) == 0 {
        return ERR_EINVAL;
    }
    let freed = unmap_range(&proc, addr, end);
    if !freed.is_empty() {
        tlb_shootdown(u64::MAX);
        free_user_frames(&freed);
    }
    crate::klog!(
        "[user] munmap {:#x} len={} ({} pages freed)",
        addr,
        len,
        freed.len()
    );
    0
}

/// mprotect: change VMA permissions (splitting at the range
/// boundaries) and update present PTEs to match. Raising write
/// on a private file page arms COW instead of making the cache
/// frame writable; PROT_NONE clears the user bit so accesses
/// fault. W+X rejected; a range not fully VMA-covered is
/// ENOMEM like Linux, and changes nothing.
fn sys_mprotect(addr: u64, len: u64, prot: u64) -> i64 {
    if len == 0 || prot & !0b111 != 0 {
        return ERR_EINVAL;
    }
    if prot & 2 != 0 && prot & 4 != 0 {
        return ERR_EINVAL; // W+X
    }
    let start = addr & !(FRAME_SIZE - 1);
    let end = match addr
        .checked_add(len)
        .map(|e| (e + FRAME_SIZE - 1) & !(FRAME_SIZE - 1))
    {
        Some(e) => e,
        None => return ERR_EINVAL,
    };
    if start < USER_BASE || end > USER_LIMIT {
        return ERR_EINVAL;
    }
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    let result = proc.with(|d| {
        if d.cr3 == 0 || !vma_covers(&d.vmas, start, end) {
            return ERR_ENOMEM;
        }
        vma_split(&mut d.vmas, start);
        vma_split(&mut d.vmas, end);
        for vma in d.vmas.iter_mut() {
            if vma.start >= start && vma.end <= end {
                vma.prot = prot as u8;
            }
        }
        // Update present PTEs in range.
        let mut va = start;
        while va < end {
            if let Some(pte) = leaf_pte(d.cr3, va) {
                let entry = unsafe { *pte };
                if entry & PTE_P != 0 {
                    let shared = vma_find(&d.vmas, va)
                        .map(|i| d.vmas[i].kind.shared())
                        .unwrap_or(false);
                    let private_file = matches!(
                        vma_find(&d.vmas, va).map(|i| &d.vmas[i].kind),
                        Some(VmaKind::File { shared: false, .. })
                    );
                    let mut new = entry & !(PTE_W | PTE_NX | PTE_U);
                    if prot != 0 {
                        new |= PTE_U;
                    }
                    if prot & 4 == 0 {
                        new |= PTE_NX;
                    }
                    if prot & 2 != 0 {
                        if shared {
                            new = (new | PTE_W) & !PTE_COW;
                        } else if entry & PTE_COW != 0 || private_file {
                            // Keep read-only + COW: the write
                            // fault materialises a private copy.
                            new |= PTE_COW;
                        } else {
                            new |= PTE_W;
                        }
                    }
                    unsafe { *pte = new };
                    invlpg(va);
                }
            }
            va += FRAME_SIZE;
        }
        0
    });
    if result == 0 {
        tlb_shootdown(u64::MAX);
    }
    result
}

/// msync: write back shared-mapping stores in [addr, addr+len).
/// Private mappings are a no-op. Always synchronous (MS_ASYNC
/// is accepted and treated as MS_SYNC, documented). A range
/// with no VMA coverage is ENOMEM.
fn sys_msync(addr: u64, len: u64) -> i64 {
    if addr % FRAME_SIZE != 0 {
        return ERR_EINVAL;
    }
    let end = match addr.checked_add((len + FRAME_SIZE - 1) & !(FRAME_SIZE - 1)) {
        Some(e) => e,
        None => return ERR_EINVAL,
    };
    let proc = match current_proc() {
        Some(p) => p,
        None => return ERR_EINVAL,
    };
    let (cr3, vmas) = proc.with(|d| (d.cr3, d.vmas.clone()));
    if cr3 == 0 || !vma_covers(&vmas, addr, end) {
        return ERR_ENOMEM;
    }
    mark_shared_dirty(cr3, &vmas);
    let mut inos: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for vma in &vmas {
        if vma.end <= addr || vma.start >= end {
            continue;
        }
        if let VmaKind::File {
            handle,
            shared: true,
            ..
        } = &vma.kind
        {
            if !inos.contains(&handle.ino()) {
                inos.push(handle.ino());
            }
        }
    }
    let mut result = 0;
    for ino in inos {
        let r = cache_writeback(Some(ino));
        if r != 0 && result == 0 {
            result = r;
        }
    }
    result
}

/// First run of a user task: still in ring 0 on its kernel stack
/// (CR3 already switched by the scheduler). Drop to ring 3.
fn user_task_entry(_arg: u64) {
    let cur = current_task_id();
    let (entry, rsp, fork_regs) = {
        let flags = SCHED_LOCK.lock();
        let out = unsafe {
            match &mut (*ptr::addr_of_mut!(TASKS))[cur] {
                Some(t) => (t.entry, t.user_rsp, t.fork_regs.take()),
                None => (USER_CODE_VA, USER_STACK_TOP - 8, None),
            }
        };
        SCHED_LOCK.unlock(flags);
        out
    };
    if let Some(regs) = fork_regs {
        crate::klog!(
            "[user] task {} fork child resuming in ring 3 at {:#x}, user stack {:#x}",
            cur, regs.rcx, regs.rsp
        );
        unsafe {
            muse_enter_user_regs(&regs);
        }
    }
    crate::klog!(
        "[user] task {} entering ring 3 at {:#x}, user stack {:#x}",
        cur, entry, rsp
    );
    unsafe {
        muse_enter_user(entry, rsp);
    }
    // iretq never returns here; the task ends via exit/fault/kill.
    loop {
        hlt();
    }
}

fn spawn_user_space(name: &'static str, space: UserSpace) -> Option<usize> {
    let cr3 = space.cr3;
    match spawn_inner(name, user_task_entry, 0, Some(space), -1, false) {
        Some(id) => {
            crate::klog!("[user] spawned ring-3 task {} ({}) cr3={:#x}", id, name, cr3);
            Some(id)
        }
        None => None, // spawn_inner freed the frames
    }
}

fn spawn_user_blob(name: &'static str, code: &[u8]) -> Option<usize> {
    if !user_mode_ready() {
        crate::klog!("[user] spawn refused: user mode not ready");
        return None;
    }
    reap_finished();
    let space = build_user_space(code)?;
    crate::klog!("[user] blob {} {} bytes", name, code.len());
    spawn_user_space(name, space)
}

/// The userland ELF, built by the Makefile (userland/hello) and
/// embedded into the kernel image at build time.
static HELLO_ELF: &[u8] = include_bytes!("../userland/hello.elf");

/// The userland shell, embedded like hello so `sh` works even
/// without a data disk (external commands then need the disk, or
/// the embedded hello/sh exec fallback).
static SH_ELF: &[u8] = include_bytes!("../userland/sh.elf");

/// `sh` command: run the embedded userland shell (fork/exec/pipe).
pub fn spawn_user_sh() -> Result<usize, &'static str> {
    if !user_mode_ready() {
        return Err("user mode not ready");
    }
    reap_finished();
    crate::klog!("[elf] loading embedded sh.elf ({} bytes)", SH_ELF.len());
    let space = build_elf_space(&ElfSource::Embedded(SH_ELF), &["sh"], None)?;
    spawn_user_space("sh", space).ok_or("task table full")
}

/// `elf` command: load and run the embedded ELF user program
/// (brk heap + mmap demo). Returns task id, or Err(reason).
pub fn spawn_user_elf() -> Result<usize, &'static str> {
    if !user_mode_ready() {
        return Err("user mode not ready");
    }
    reap_finished();
    crate::klog!("[elf] loading embedded hello.elf ({} bytes)", HELLO_ELF.len());
    let space = build_elf_space(&ElfSource::Embedded(HELLO_ELF), &["hello"], None)?;
    spawn_user_space("hello", space).ok_or("task table full")
}

/// `exec <file> [args...]`: read an ELF from the FAT disk and run it
/// as a ring-3 process. argv[0] is the file's base name.
pub fn exec_file(path: &str, args: &[&str]) -> Result<usize, &'static str> {
    if !user_mode_ready() {
        return Err("user mode not ready");
    }
    reap_finished();
    let source = open_elf_disk(path)?;
    crate::klog!("[exec] {} ({} bytes) from FAT disk", path, source.size());
    let base = path.rsplit('/').next().unwrap_or(path);
    let mut argv: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    argv.push(base);
    argv.extend_from_slice(args);
    let space = build_elf_space(&source, &argv, None)?;
    // Task names are &'static str; leak a short copy of the base
    // name (bounded, a few bytes per exec — acceptable for a shell).
    let short: alloc::string::String = base
        .chars()
        .take(10)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let name: &'static str = alloc::boxed::Box::leak(short.into_boxed_str());
    spawn_user_space(name, space).ok_or("task table full")
}

/// `elfbad` command: feed the loader corrupt images; every one must
/// be rejected cleanly. Returns the rejection reasons for display.
pub fn elf_reject_demo() -> [&'static str; 3] {
    // 1) Truncated file (header cut short).
    let truncated = &HELLO_ELF[..40];
    let r1 = crate::elf::parse(truncated, USER_BASE, USER_STACK_GUARD, ELF_MAX_SPAN)
        .err()
        .unwrap_or("ACCEPTED (BUG)");
    // 2) Bad magic.
    let mut bad_magic = alloc::vec::Vec::from(&HELLO_ELF[..512]);
    bad_magic[1] = b'X';
    let r2 = crate::elf::parse(&bad_magic, USER_BASE, USER_STACK_GUARD, ELF_MAX_SPAN)
        .err()
        .unwrap_or("ACCEPTED (BUG)");
    // 3) W+X segment: flip the first PT_LOAD flags to R+W+X.
    let mut wx = alloc::vec::Vec::from(HELLO_ELF);
    let phoff = u64::from_le_bytes(wx[32..40].try_into().unwrap()) as usize;
    // p_flags is at phdr+4; first phdr of our hello is the text LOAD.
    wx[phoff + 4] = 7; // R|W|X
    let r3 = crate::elf::parse(&wx, USER_BASE, USER_STACK_GUARD, ELF_MAX_SPAN)
        .err()
        .unwrap_or("ACCEPTED (BUG)");
    crate::klog!("[elf] corrupt tests rejected: {:?} / {:?} / {:?}", r1, r2, r3);
    [r1, r2, r3]
}

fn blob(start: *const u8, end: *const u8) -> &'static [u8] {
    unsafe {
        let len = (end as usize).saturating_sub(start as usize);
        core::slice::from_raw_parts(start, len)
    }
}

/// `user` command: hello program (write/getpid/uptime/sleep/exit,
/// plus bad-pointer and unknown-syscall error checks).
pub fn spawn_user_hello() -> Option<usize> {
    spawn_user_blob("uhello", blob(
        ptr::addr_of!(muse_user_hello_start),
        ptr::addr_of!(muse_user_hello_end),
    ))
}

/// `userbad` command: tries to read kernel memory from ring 3.
pub fn spawn_user_bad() -> Option<usize> {
    spawn_user_blob("ubad", blob(
        ptr::addr_of!(muse_user_bad_start),
        ptr::addr_of!(muse_user_bad_end),
    ))
}

/// `userbusy` command: busy loop that never yields (preemption proof).
pub fn spawn_user_busy() -> Option<usize> {
    spawn_user_blob("ubusy", blob(
        ptr::addr_of!(muse_user_busy_start),
        ptr::addr_of!(muse_user_busy_end),
    ))
}

/// Ring-3 exception: a fatal fault in any thread kills the whole
/// process (Linux fatal-signal-to-group semantics; there is no
/// signal handler to run), but the kernel and shell keep running.
/// Called from the IRQ dispatcher.
/// Synchronous fault signal for an exception vector / legacy
/// fault code (0.20.0): #PF is SIGSEGV (legacy code 142 kept),
/// past-EOF file pages SIGBUS (135), #DE SIGFPE, #UD SIGILL,
/// #BP SIGTRAP, #GP SIGSEGV.
fn fault_signal(vector: u64, code: i64) -> u8 {
    if code == 128 + SIG_BUS as i64 {
        return SIG_BUS;
    }
    match vector {
        0 => SIG_FPE,
        3 => SIG_TRAP,
        6 => SIG_ILL,
        _ => SIG_SEGV,
    }
}

fn handle_user_fault(frame: &mut InterruptFrame) {
    // Legacy code 128+vector (selftest collects 142 for #PF);
    // the wait4 signal is fault_signal's, recorded separately.
    let code = if frame.vector == 14 {
        128 + 14
    } else {
        128 + frame.vector as i64
    };
    handle_user_fault_code(frame, code, "killed by fault");
}

/// Fatal ring-3 fault: deliver SIGSEGV/SIGBUS/... to a handler
/// when one is installed and unblocked (0.20.0); otherwise kill
/// the process with the legacy exit code (142 #PF, 135 SIGBUS)
/// and term_signal set so wait4 reports WIFSIGNALED.
fn handle_user_fault_code(frame: &mut InterruptFrame, code: i64, why: &str) {
    let cr2: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
    }
    let cur = current_task_id();
    let sig = fault_signal(frame.vector, code);
    // Handler delivery attempt.
    if let Some(proc) = current_proc() {
        let act = proc.with(|d| d.sig_actions[(sig - 1) as usize]);
        let mask = current_task_field(|t| t.sigmask).unwrap_or(0);
        if act.handler > 1 && act.restorer != 0 && mask & sig_bit(sig) == 0 {
            let mut regs = SigRegs {
                rax: frame.rax,
                rbx: frame.rbx,
                rcx: frame.rcx,
                rdx: frame.rdx,
                rsi: frame.rsi,
                rdi: frame.rdi,
                rbp: frame.rbp,
                r8: frame.r8,
                r9: frame.r9,
                r10: frame.r10,
                r11: frame.r11,
                r12: frame.r12,
                r13: frame.r13,
                r14: frame.r14,
                r15: frame.r15,
                rip: frame.rip,
                rsp: frame.rsp,
                rflags: frame.rflags,
            };
            // si_code: SEGV_MAPERR(1) / BUS_ADRERR(2) approx.
            let si_code = if sig == SIG_BUS { 2 } else { 1 };
            if sig_build_frame(&mut regs, sig, &act, mask, si_code, cr2, 0, 0) {
                crate::klog!(
                    "[sig] task {} fault signal {} delivered to handler {:#x} (rip={:#x} cr2={:#x})",
                    cur, sig, act.handler, frame.rip, cr2
                );
                frame.rax = regs.rax;
                frame.rbx = regs.rbx;
                frame.rcx = regs.rcx;
                frame.rdx = regs.rdx;
                frame.rsi = regs.rsi;
                frame.rdi = regs.rdi;
                frame.rbp = regs.rbp;
                frame.r8 = regs.r8;
                frame.r9 = regs.r9;
                frame.r10 = regs.r10;
                frame.r11 = regs.r11;
                frame.r12 = regs.r12;
                frame.r13 = regs.r13;
                frame.r14 = regs.r14;
                frame.r15 = regs.r15;
                frame.rip = regs.rip;
                frame.rsp = regs.rsp;
                frame.rflags = regs.rflags;
                return;
            }
        }
        proc.with(|d| {
            if d.term_signal == 0 {
                d.term_signal = sig;
            }
        });
    }
    crate::klog!(
        "[user] task {} fault in ring 3: {} vector={} error={:#x} rip={:#x} cr2={:#x} ({}) - killing process, exit {}",
        cur,
        exception_name(frame.vector),
        frame.vector,
        frame.error_code,
        frame.rip,
        cr2,
        why,
        code
    );
    crate::user_fault_notice(cur, exception_name(frame.vector), cr2);
    thread_terminate(code, "killed by fault", true);
}

// Embedded ring-3 programs. Position-independent hand-written asm;
// they run from the user code page and may only use syscalls.
// Register convention inside the blobs: rbx/r12-r15 survive syscalls
// (the kernel stub preserves everything except rax).
global_asm!(
    r#"
    .section .text

    // ---- shared helpers (inlined into each blob via macros) ----
    .macro USER_WRITE label, len_label
        mov eax, 0
        mov edi, 1
        lea rsi, [rip + \label]
        lea rdx, [rip + \len_label]
        sub rdx, rsi
        syscall
    .endm

    // print_u64: value in rax; clobbers rax,rcx,rdx,rsi,rdi,r8
    .macro USER_PRINT_U64
        lea rsi, [rsp - 32]
        mov byte ptr [rsi + 31], 0
        lea r8, [rsi + 31]
        mov ecx, 10
    1:
        xor edx, edx
        div rcx
        add dl, 48
        dec r8
        mov [r8], dl
        test rax, rax
        jnz 1b
        lea rdx, [rsi + 31]
        sub rdx, r8
        mov rsi, r8
        mov edi, 1
        xor eax, eax
        syscall
    .endm

    // print_i64: value in rax (small negatives only, for -errno)
    .macro USER_PRINT_I64
        test rax, rax
        jns 2f
        push rax
        USER_WRITE .Lminus, .Lminus_end
        pop rax
        neg rax
    2:
        USER_PRINT_U64
    .endm

    .global muse_user_hello_start
    .global muse_user_hello_end
    muse_user_hello_start:
        USER_WRITE .Lh_hello, .Lh_hello_end
        mov eax, 1
        syscall
        USER_PRINT_U64
        USER_WRITE .Lh_nl, .Lh_nl_end
        USER_WRITE .Lh_uptime, .Lh_uptime_end
        mov eax, 5
        syscall
        USER_PRINT_U64
        USER_WRITE .Lh_ticks, .Lh_ticks_end
        // write(1, kernel_address, 4) must fail with -EFAULT (-14)
        USER_WRITE .Lh_badptr, .Lh_badptr_end
        xor eax, eax
        mov edi, 1
        mov esi, 0x100000
        mov edx, 4
        syscall
        USER_PRINT_I64
        USER_WRITE .Lh_nl, .Lh_nl_end
        // unknown syscall 999 must fail with -ENOSYS (-38)
        USER_WRITE .Lh_badsys, .Lh_badsys_end
        mov eax, 999
        syscall
        USER_PRINT_I64
        USER_WRITE .Lh_nl, .Lh_nl_end
        xor ebx, ebx
    .Lh_loop:
        inc ebx
        USER_WRITE .Lh_tick, .Lh_tick_end
        mov eax, ebx
        USER_PRINT_U64
        USER_WRITE .Lh_nl, .Lh_nl_end
        mov eax, 6
        syscall
        mov eax, 3
        mov edi, 400
        syscall
        cmp ebx, 5
        jl .Lh_loop
        USER_WRITE .Lh_exit, .Lh_exit_end
        mov eax, 4
        mov edi, 42
        syscall
    .Lh_hang:
        jmp .Lh_hang
    .Lh_hello: .ascii "[user] hello from ring 3! pid="
    .Lh_hello_end:
    .Lh_uptime: .ascii "[user] uptime_ticks="
    .Lh_uptime_end:
    .Lh_ticks: .ascii " ticks\n"
    .Lh_ticks_end:
    .Lh_badptr: .ascii "[user] write(kernel ptr) errno="
    .Lh_badptr_end:
    .Lh_badsys: .ascii "[user] syscall(999) errno="
    .Lh_badsys_end:
    .Lh_tick: .ascii "[user] tick "
    .Lh_tick_end:
    .Lh_exit: .ascii "[user] exiting with code 42\n"
    .Lh_exit_end:
    .Lh_nl: .ascii "\n"
    .Lh_nl_end:
    .Lminus: .ascii "-"
    .Lminus_end:
    muse_user_hello_end:

    .global muse_user_bad_start
    .global muse_user_bad_end
    muse_user_bad_start:
        USER_WRITE .Lb_msg, .Lb_msg_end
        mov rax, [0x100000]
        // Never reached: the load above faults in ring 3.
        USER_WRITE .Lb_never, .Lb_never_end
        mov eax, 4
        xor edi, edi
        syscall
    .Lb_hang:
        jmp .Lb_hang
    .Lb_msg: .ascii "[userbad] reading kernel memory at 0x100000...\n"
    .Lb_msg_end:
    .Lb_never: .ascii "[userbad] ERROR: kernel memory readable!\n"
    .Lb_never_end:
    muse_user_bad_end:

    .global muse_user_busy_start
    .global muse_user_busy_end
    muse_user_busy_start:
        USER_WRITE .Lbusy_msg, .Lbusy_msg_end
        xor ebx, ebx
    .Lbusy_loop:
        inc rbx
        cmp rbx, 2000000
        jl .Lbusy_loop
        xor ebx, ebx
        mov eax, 6
        syscall
        jmp .Lbusy_loop
    .Lbusy_msg: .ascii "[userbusy] busy loop in ring 3, never yields\n"
    .Lbusy_msg_end:
    muse_user_busy_end:
    "#
);

// ---------------------------------------------------------------------------
// Kernel initialisation (called after ExitBootServices, interrupts off)
// ---------------------------------------------------------------------------

/// Kernel entry, called once from efi_main after
/// ExitBootServices, still executing at the firmware load address
/// on the firmware stack. Sets up the frame allocator, builds the
/// higher-half page tables, re-applies the PE relocations with
/// the alias delta and jumps to kernel_init_high at the high
/// image alias on a fresh kernel stack. Never returns: the
/// loader stack and its low return addresses are abandoned (the
/// shell loop lives in crate::shell_main, reached from
/// kernel_init_high). If the transition is impossible (malformed
/// image, 5-level paging), kernel_init_high runs directly at the
/// load address on firmware tables, as before 0.18.0.
pub fn init(info: BootInfo) -> ! {
    cli();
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

    init_frame_allocator(info);
    crate::klog!(
        "[kernel] frame allocator: {} free / {} usable frames (4 KiB)",
        free_frames(),
        total_frames()
    );

    match prepare_transition(info) {
        Some(trans) => {
            // From apply_relocations on, every absolute pointer
            // in the image points at the high alias. Nothing
            // between here and the jump may dereference one:
            // only stack locals and RIP-relative statics.
            let applied = unsafe { apply_relocations(&trans.image, trans.delta) };
            let applied = match applied {
                Some(n) => n,
                None => {
                    // The directory was validated up front, so
                    // this is unreachable in practice; there is
                    // no safe way back (some pointers may already
                    // be shifted), so stop loudly on serial.
                    serial_write_str("[kernel] FATAL: relocation pass failed mid-transition\n");
                    loop {
                        hlt();
                    }
                }
            };
            TRANSITION_RELOCS.store(applied, Ordering::Relaxed);
            PHYS_OFFSET_ACTIVE.store(true, Ordering::Relaxed);
            let target = (kernel_init_high as *const () as u64).wrapping_add(trans.delta);
            let stack_top =
                (ptr::addr_of!(KERNEL_STACK) as u64).wrapping_add(trans.delta) + KERNEL_STACK_SIZE as u64;
            // Switch to the high kernel stack and call the high
            // alias of kernel_init_high. The pushed return
            // address is never used (it does not return).
            unsafe {
                core::arch::asm!(
                    "mov rsp, {stack}",
                    "call {target}",
                    "cli",
                    "2: hlt",
                    "jmp 2b",
                    stack = in(reg) stack_top,
                    target = in(reg) target,
                    options(noreturn)
                );
            }
        }
        None => kernel_init_high(),
    }
}

/// Second half of kernel bring-up. Normally entered at the high
/// image alias (higher_half() true, identity mapping still
/// present); in the firmware-tables fallback it runs at the load
/// address instead. Either way it finishes bring-up and enters
/// the shell; never returns.
fn kernel_init_high() -> ! {
    if higher_half() {
        // The framebuffer pointer was captured by the loader
        // phase as a physical address; move it into the direct
        // map before anything draws (including fatal_screen).
        crate::relocate_framebuffer();
    }
    init_gdt(0);
    crate::klog!("[kernel] GDT loaded (kcode=0x08 kdata=0x10 udata=0x18 ucode=0x20 TSS=0x28, IST1 for #DF)");

    init_idt();
    crate::klog!("[kernel] IDT loaded (exceptions + IRQ 32..47)");

    if higher_half() {
        // GDT/IDT now point at high addresses, so the identity
        // half can go. From here every kernel VA is high.
        drop_identity_mapping();
    }

    if init_heap() {
        crate::klog!(
            "[kernel] heap: {} KiB free-list allocator, alloc enabled",
            HEAP_FRAMES * 4
        );
    } else {
        crate::klog!("[kernel] WARNING: heap allocation failed");
    }

    let info = boot_info();
    // ACPI MADT: enumerate CPUs / LAPIC / IOAPIC. On failure the
    // kernel stays in the pre-0.13 PIC+PIT single-CPU mode.
    let have_apic = acpi_parse_madt(info.rsdp);

    init_syscall_cpu(0);

    pic_remap();
    pit_init(TIMER_HZ as u32);
    crate::klog!("[kernel] PIC remapped to 32/40, PIT timer {} Hz (IRQ0)", TIMER_HZ);

    ps2_init();
    crate::klog!("[kernel] PS/2 keyboard ready (IRQ1, scancode set 1)");

    ps2_mouse_init();

    // USB first (0.24.0): synchronous xHCI bring-up + full
    // enumeration (hubs included) so USB mass storage is a
    // mount candidate in init_storage, on equal footing with
    // virtio/AHCI/NVMe. usbd takes over hotplug afterwards.
    crate::usb::init_usb();

    crate::storage::init_storage();

    crate::net::init_net();

    if have_apic {
        // Calibrate the APIC timer against the PIT while the
        // scheduler is still off (tick handler only counts), then
        // move keyboard/mouse to the IOAPIC and switch modes with
        // interrupts off so EOI selection is unambiguous.
        lapic_enable();
        lapic_timer_calibrate();
        let ioapic_ok = madt().map_or(false, ioapic_init);
        cli();
        IOAPIC_MODE.store(ioapic_ok, Ordering::SeqCst);
        APIC_MODE.store(true, Ordering::SeqCst);
        lapic_timer_start();
        // PIT no longer ticks the scheduler in APIC mode.
        unsafe {
            let mask = inb(PIC1_DATA);
            outb(PIC1_DATA, mask | 0x01);
        }
        crate::klog!(
            "[kernel] APIC mode: LAPIC timer {} Hz (vec {}), keyboard/mouse via {}, PIC {}",
            TIMER_HZ,
            VEC_APIC_TIMER,
            if ioapic_ok { "IOAPIC" } else { "PIC (no IOAPIC)" },
            if ioapic_ok { "masked off" } else { "kept for IRQ1/12" }
        );
    } else {
        // Calibrate TSC against PIT ticks for vruntime charging.
        let start = ticks();
        let tsc_start = rdtsc();
        sti();
        let calib_deadline = deadline_ms(500);
        while ticks() < start + 5 {
            if deadline_passed(calib_deadline) {
                break;
            }
            core::hint::spin_loop();
        }
        cli();
        let elapsed = rdtsc().wrapping_sub(tsc_start);
        if ticks() >= start + 5 && elapsed > 0 {
            TSC_PER_TICK.store((elapsed / 5).max(1), Ordering::Relaxed);
        }
        crate::klog!(
            "[kernel] no usable MADT/LAPIC: PIC+PIT single-CPU fallback"
        );
    }

    init_scheduler();

    if have_apic {
        start_aps();
    }

    crate::net::start_netd();

    crate::usb::start_usbd();

    sti();
    crate::klog!(
        "[kernel] interrupts enabled (sti) - kernel is live on {} CPU(s)",
        online_cpus()
    );

    crate::shell_main()
}
