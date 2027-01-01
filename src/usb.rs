//! USB host stack: an xHCI driver (polling, no interrupts) with
//! HID boot-protocol keyboard/mouse (0.22.0), external hubs and
//! BOT mass storage (0.24.0).
//!
//! Design notes (honest scope):
//! - One xHCI controller (the first PCI class 0x0C0330 device),
//!   MMIO BAR reached through the direct map. The event ring is
//!   polled by a kernel thread (`usbd`, 10 ms cadence like netd);
//!   no MSI/MSI-X/INTx is ever enabled.
//! - Bring-up + first enumeration run synchronously at boot
//!   (before storage mount, with busy-wait delays since the
//!   scheduler does not exist yet) so USB disks compete in the
//!   normal mount selection. Afterwards `usbd` owns hotplug.
//! - All driver state lives behind one spinlock. `usbd` takes it
//!   per poll iteration; a storage read/write takes it for the
//!   whole BOT transfer and pumps the event ring itself from the
//!   caller's context (like the AHCI/NVMe polling drivers), so
//!   no request queue or sleeping-under-DISK_LOCK is needed.
//!   HID reports arriving during a disk transfer are still
//!   dispatched by that pump. Lock order: DISK -> USB -> tty.
//! - External USB 2.0 hubs: route strings, per-port power/reset,
//!   TT info for full/low-speed devices behind a high-speed hub,
//!   nesting to depth 5 (route-string limit). Hub port status is
//!   polled with GET_PORT_STATUS on the scan cadence; the hub
//!   status-change interrupt endpoint is not used. SuperSpeed
//!   hubs (descriptor type 0x2A) are not supported.
//! - Mass storage: Bulk-Only Transport + SCSI (INQUIRY, TEST
//!   UNIT READY, READ CAPACITY 10/16, READ/WRITE 10/16,
//!   SYNCHRONIZE CACHE), one LUN (the first), 512-byte blocks
//!   only. Stall and BOT reset recovery are implemented.
//!   Removing the mounted stick makes later I/O fail with an
//!   error, never a panic; plugging one in later mounts it if
//!   nothing else is mounted yet.
//! - HID boot protocol only (keyboard + mouse). Other classes
//!   (audio, report-protocol-only HID, ...) are logged and left
//!   alone. At most 16 USB devices at once (hubs included).
//! - Keyboard reports are decoded (modifiers, caps lock with LED
//!   output report, host-side typematic repeat) into the same
//!   byte stream the PS/2 driver feeds tty0, so ISIG characters
//!   (Ctrl-C/Z/\) behave identically. Mouse reports go into the
//!   same event ring the PS/2 mouse uses, so window dragging
//!   works with either device. PS/2 and USB input can coexist.
//! - Everything the device returns (descriptors, reports,
//!   completion codes) is treated as hostile: lengths are
//!   bounded, descriptor walks are capped, and a misbehaving
//!   device gets its slot disabled, never a kernel panic.
//! - Without an xHCI controller the stack stays disabled and
//!   the rest of the system is unaffected.

use crate::kernel::{
    alloc_frames, cli, console_input, free_frames_at, hlt, map_mmio, mouse_push_external,
    phys_to_virt, sched_started, sleep_ms, sti, ticks, MouseEvent, SpinLock,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// PCI probe (mechanism #1, same as storage/net)
// ---------------------------------------------------------------------------

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let v: u32;
    core::arch::asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack));
    v
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    core::arch::asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack));
}

fn pci_addr(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    0x8000_0000
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC)
}

fn pci_read32(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    unsafe {
        outl(0xCF8, pci_addr(bus, dev, func, off));
        inl(0xCFC)
    }
}

fn pci_write32(bus: u8, dev: u8, func: u8, off: u8, val: u32) {
    unsafe {
        outl(0xCF8, pci_addr(bus, dev, func, off));
        outl(0xCFC, val);
    }
}

/// Probe result recorded at boot. Since 0.24.0 bring-up and the
/// first enumeration also run synchronously in init_usb (before
/// storage mount); usbd only handles hotplug afterwards.
static XHCI_PRESENT: AtomicBool = AtomicBool::new(false);
static XHCI_BDF: AtomicU32 = AtomicU32::new(0); // bus<<16 | dev<<8 | func
static XHCI_BAR: AtomicU64 = AtomicU64::new(0);

/// Scan PCI for an xHCI controller (class 0x0C, subclass 0x03,
/// prog-if 0x30), bring it up and enumerate everything attached
/// (hubs recursively). Called during kernel bring-up, before
/// init_storage, so USB disks are mount candidates.
fn probe_xhci() -> Option<u64> {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            let id0 = pci_read32(bus, dev, 0, 0);
            if id0 == 0xFFFF_FFFF {
                continue;
            }
            let header_type = (pci_read32(bus, dev, 0, 0x0C) >> 16) as u8;
            let funcs = if header_type & 0x80 != 0 { 8 } else { 1 };
            for func in 0..funcs {
                let id = pci_read32(bus, dev, func, 0);
                if id == 0xFFFF_FFFF {
                    continue;
                }
                let class_reg = pci_read32(bus, dev, func, 0x08);
                let prog_if = (class_reg >> 8) as u8;
                let subclass = (class_reg >> 16) as u8;
                let class = (class_reg >> 24) as u8;
                if class != 0x0C || subclass != 0x03 || prog_if != 0x30 {
                    continue;
                }
                let bar0 = pci_read32(bus, dev, func, 0x10);
                if bar0 & 1 != 0 {
                    crate::klog!("[usb] xHCI at {:02x}:{:02x}.{} has I/O BAR, unsupported", bus, dev, func);
                    return None;
                }
                let mut bar = (bar0 & !0xF) as u64;
                if bar0 & 0x6 == 0x4 {
                    // 64-bit BAR: high half in BAR1.
                    bar |= (pci_read32(bus, dev, func, 0x14) as u64) << 32;
                }
                if bar == 0 {
                    crate::klog!("[usb] xHCI at {:02x}:{:02x}.{} has unassigned BAR", bus, dev, func);
                    return None;
                }
                // Memory decode + bus mastering on, INTx off
                // (we poll the event ring).
                let cmd = pci_read32(bus, dev, func, 0x04);
                pci_write32(bus, dev, func, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));
                XHCI_BDF.store(((bus as u32) << 16) | ((dev as u32) << 8) | func as u32, Ordering::Relaxed);
                XHCI_BAR.store(bar, Ordering::Relaxed);
                XHCI_PRESENT.store(true, Ordering::Relaxed);
                crate::klog!(
                    "[pci] found xHCI at {:02x}:{:02x}.{} (vendor {:04x} device {:04x}, BAR {:#x})",
                    bus, dev, func, id as u16, (id >> 16) as u16, bar
                );
                return Some(bar);
            }
        }
    }
    crate::klog!("[usb] no xHCI controller on PCI bus; USB disabled");
    None
}

/// Synchronous bring-up + first enumeration (0.24.0). Runs before
/// init_storage and before the scheduler: delays busy-wait on
/// PIT ticks with interrupts briefly enabled (the timer handler
/// is a no-op for scheduling until SCHED_STARTED).
pub fn init_usb() {
    let bar = match probe_xhci() {
        Some(b) => b,
        None => return,
    };
    // Firmware may place the 64-bit BAR far above the boot-time
    // direct map (QEMU: 768 GiB); map the register window
    // sparsely at its direct-map VA before touching it.
    if !map_mmio(bar, 0x10000) {
        crate::klog!("[usb] could not map xHCI BAR {:#x}; USB disabled", bar);
        return;
    }
    let flags = USB_LOCK.lock();
    let state = unsafe { &mut *ptr::addr_of_mut!(USB_STATE) };
    if !xhci_init(bar, state) {
        crate::klog!("[usb] xHCI bring-up failed; USB disabled");
        USB_LOCK.unlock(flags);
        return;
    }
    crate::klog!(
        "[usb] xHCI {}.{} running: {} ports, {} slots, context {}B, polling (usbd)",
        state.version >> 8,
        (state.version >> 4) & 0xF,
        state.max_ports,
        state.max_slots,
        state.ctx_size
    );
    // Enumerate everything attached now (hubs recursively) so
    // USB disks are storage mount candidates.
    let _ = state.scan_all();
    publish_snapshot(&state.snapshot());
    USB_READY.store(true, Ordering::Relaxed);
    USB_LOCK.unlock(flags);
}

/// Spawn the usbd polling thread if a controller was found.
/// Called after the scheduler exists (like start_netd).
pub fn start_usbd() {
    if !XHCI_PRESENT.load(Ordering::Relaxed) {
        return;
    }
    match crate::kernel::spawn("usbd", usbd_entry, 0) {
        Some(id) => crate::klog!("[usb] usbd polling thread task {}", id),
        None => crate::klog!("[usb] WARNING: usbd spawn failed; USB input will not progress"),
    }
}

// ---------------------------------------------------------------------------
// Snapshot for the shell `usb` command (updated by usbd under a
// leaf lock; the driver state itself is usbd-thread-only)
// ---------------------------------------------------------------------------

pub const USB_KIND_OTHER: u8 = 0;
pub const USB_KIND_KEYBOARD: u8 = 1;
pub const USB_KIND_MOUSE: u8 = 2;
pub const USB_KIND_HUB: u8 = 3;
pub const USB_KIND_STORAGE: u8 = 4;

#[derive(Clone, Copy)]
pub struct UsbDevInfo {
    pub active: bool,
    pub slot: u8,
    pub port: u8, // 1-based root hub port the tree hangs off
    pub speed: u8, // xHCI speed id: 1 full, 2 low, 3 high, 4 super
    pub kind: u8,
    pub vid: u16,
    pub pid: u16,
    pub reports: u64,
    pub depth: u8,      // 0 = root port, 1 = behind one hub, ...
    pub parent_port: u8, // 1-based port on the parent hub (0 at root)
    pub route: u32,     // xHCI route string
    pub hub_ports: u8,  // downstream ports (hubs only)
    pub capacity_mib: u64, // storage only
}

impl UsbDevInfo {
    const fn empty() -> Self {
        UsbDevInfo {
            active: false,
            slot: 0,
            port: 0,
            speed: 0,
            kind: 0,
            vid: 0,
            pid: 0,
            reports: 0,
            depth: 0,
            parent_port: 0,
            route: 0,
            hub_ports: 0,
            capacity_mib: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct UsbInfo {
    pub present: bool,
    pub running: bool,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub version: u16, // BCD, e.g. 0x0110 = xHCI 1.1
    pub ports: u8,
    pub slots: u8,
    pub devices: [UsbDevInfo; MAX_DEVICES],
    pub kbd_reports: u64,
    pub mouse_reports: u64,
    pub key_bytes: u64,
    pub events: u64,
    pub errors: u64,
    pub connects: u64,
    pub disconnects: u64,
}

impl UsbInfo {
    const fn empty() -> Self {
        UsbInfo {
            present: false,
            running: false,
            bus: 0,
            dev: 0,
            func: 0,
            version: 0,
            ports: 0,
            slots: 0,
            devices: [UsbDevInfo::empty(); MAX_DEVICES],
            kbd_reports: 0,
            mouse_reports: 0,
            key_bytes: 0,
            events: 0,
            errors: 0,
            connects: 0,
            disconnects: 0,
        }
    }
}

static SNAPSHOT_LOCK: SpinLock = SpinLock::new();
static mut SNAPSHOT: UsbInfo = UsbInfo::empty();

fn publish_snapshot(info: &UsbInfo) {
    let flags = SNAPSHOT_LOCK.lock();
    unsafe {
        *ptr::addr_of_mut!(SNAPSHOT) = *info;
    }
    SNAPSHOT_LOCK.unlock(flags);
}

/// Current USB state for the shell. `present` reflects the PCI
/// probe even before usbd finishes bring-up.
pub fn usb_info() -> UsbInfo {
    let flags = SNAPSHOT_LOCK.lock();
    let mut info = unsafe { *ptr::addr_of!(SNAPSHOT) };
    SNAPSHOT_LOCK.unlock(flags);
    if XHCI_PRESENT.load(Ordering::Relaxed) {
        info.present = true;
        let bdf = XHCI_BDF.load(Ordering::Relaxed);
        info.bus = (bdf >> 16) as u8;
        info.dev = (bdf >> 8) as u8;
        info.func = bdf as u8;
    }
    info
}

// ---------------------------------------------------------------------------
// Global driver state (0.24.0): one lock for everything. usbd
// takes it per poll iteration; storage I/O takes it for a whole
// BOT transfer and pumps events itself. Enumeration (boot or
// hotplug) also runs under it. Lock order: DISK -> USB -> tty.
// ---------------------------------------------------------------------------

static USB_LOCK: SpinLock = SpinLock::new();
/// The driver state lives in BSS: at ~12 KiB (16 devices with hub
/// port tables) it must never be built on a stack.
static mut USB_STATE: UsbState = UsbState::blank();
static USB_READY: AtomicBool = AtomicBool::new(false);

fn with_usb<R>(f: impl FnOnce(&mut UsbState) -> R) -> Option<R> {
    if !USB_READY.load(Ordering::Relaxed) {
        return None;
    }
    let flags = USB_LOCK.lock();
    let out = f(unsafe { &mut *ptr::addr_of_mut!(USB_STATE) });
    USB_LOCK.unlock(flags);
    Some(out)
}

/// Delay usable in every context the driver runs in:
/// - before the scheduler exists (boot enumeration): busy-wait
///   on PIT ticks with interrupts briefly on (tick handler does
///   not schedule yet), restoring interrupts-off afterwards;
/// - in a storage caller (spin_waits, DISK_LOCK held): the
///   caller spins pumping events instead, so this is a no-op
///   tick of the spin loop;
/// - otherwise (usbd): a real sleep.
fn usb_delay_ms(state: &UsbState, ms: u64) {
    if state.spin_waits {
        core::hint::spin_loop();
        return;
    }
    if sched_started() {
        sleep_ms(ms);
        return;
    }
    let deadline = ticks() + ms.div_ceil(10);
    // TSC bound as well (0.25.0): if PIT IRQ0 never delivers on
    // real hardware (legacy-free board, PIC masked by firmware
    // state), ticks() stalls and a bare hlt loop would hang
    // boot forever inside xHCI bring-up.
    let tsc_deadline = crate::kernel::deadline_ms(ms.max(10) * 4);
    sti();
    while ticks() < deadline && !crate::kernel::deadline_passed(tsc_deadline) {
        hlt();
    }
    cli();
}

// ---------------------------------------------------------------------------
// xHCI register / TRB constants
// ---------------------------------------------------------------------------

const MAX_DEVICES: usize = 16;
const MAX_PORTS: usize = 32;
const MAX_HUB_PORTS: usize = 16;
const MAX_DEPTH: u8 = 5; // route string holds 5 nibbles
const RING_TRBS: usize = 256; // one frame of 16-byte TRBs
const INTR_BUFS: usize = 4; // interrupt-IN buffers posted per device
const INTR_BUF_STRIDE: usize = 64;
const INTR_REQ_LEN: u32 = 16;
const CTRL_BUF_OFF: usize = 1024; // control data buffer in device frame
const CTRL_BUF_LEN: usize = 1024;
const CBW_OFF: usize = 512; // BOT command block wrapper in device frame
const CSW_OFF: usize = 576; // BOT command status wrapper
const BOUNCE_FRAMES: usize = 8; // 32 KiB storage DMA bounce buffer
const MAX_SECTORS_PER_REQ: usize = 64;

// Capability registers (from MMIO base)
const CAP_CAPLENGTH: u64 = 0x00;
const CAP_HCSPARAMS1: u64 = 0x04;
const CAP_HCSPARAMS2: u64 = 0x08;
const CAP_HCCPARAMS1: u64 = 0x10;
const CAP_DBOFF: u64 = 0x14;
const CAP_RTSOFF: u64 = 0x18;

// Operational registers (from base + CAPLENGTH)
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400;

const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_CNR: u32 = 1 << 11;

// PORTSC bits
const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_CSC: u32 = 1 << 17;
const PORTSC_PEC: u32 = 1 << 18;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_OCC: u32 = 1 << 20;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_PLC: u32 = 1 << 22;
const PORTSC_CEC: u32 = 1 << 23;
const PORTSC_WPR: u32 = 1 << 31;
const PORTSC_CHANGE_MASK: u32 =
    PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;
// Bits we preserve when writing PORTSC (power, indicators, wake
// enables). Everything else we write as 0 except the action /
// change-clear bits we explicitly set: PED must be written 0 or
// the port gets disabled, change bits are RW1C.
const PORTSC_PRESERVE: u32 = PORTSC_PP | (0x3 << 14) | (0x7 << 25);

// TRB types
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_EP: u32 = 12;
const TRB_EVALUATE_CTX: u32 = 13;
const TRB_RESET_EP: u32 = 14;
const TRB_SET_DEQUEUE: u32 = 16;

const EV_TRANSFER: u32 = 32;
const EV_CMD_COMPLETE: u32 = 33;
const EV_PORT_CHANGE: u32 = 34;
const EV_HOST_CONTROLLER: u32 = 37;

const CC_SUCCESS: u32 = 1;
const CC_STALL: u32 = 6;
const CC_SHORT_PACKET: u32 = 13;

// ---------------------------------------------------------------------------
// Transfer ring (command / EP0 / interrupt-IN share the shape)
// ---------------------------------------------------------------------------

struct Ring {
    phys: u64,
    idx: usize, // enqueue index, 0..RING_TRBS-1 (last is Link)
    cycle: bool,
}

fn zero_frame(phys: u64) {
    unsafe {
        ptr::write_bytes(phys_to_virt(phys) as *mut u8, 0, 4096);
    }
}

fn write_trb(phys: u64, param: u64, status: u32, control: u32) {
    let va = phys_to_virt(phys) as *mut u32;
    unsafe {
        // Parameter first, control (with cycle bit) last: the
        // controller must never see a fresh cycle bit on a
        // half-written TRB.
        ptr::write_volatile(va, param as u32);
        ptr::write_volatile(va.add(1), (param >> 32) as u32);
        ptr::write_volatile(va.add(2), status);
        fence(Ordering::SeqCst);
        ptr::write_volatile(va.add(3), control);
    }
}

fn read_trb(phys: u64) -> (u64, u32, u32) {
    let va = phys_to_virt(phys) as *const u32;
    unsafe {
        let lo = ptr::read_volatile(va) as u64;
        let hi = ptr::read_volatile(va.add(1)) as u64;
        let status = ptr::read_volatile(va.add(2));
        let control = ptr::read_volatile(va.add(3));
        (lo | (hi << 32), status, control)
    }
}

impl Ring {
    fn new() -> Option<Ring> {
        let phys = alloc_frames(1)?;
        zero_frame(phys);
        // Link TRB at the end, cycle bit clear until first wrap.
        write_trb(
            phys + (RING_TRBS as u64 - 1) * 16,
            phys,
            0,
            (TRB_LINK << 10) | (1 << 1), // TC: toggle cycle
        );
        Some(Ring { phys, idx: 0, cycle: true })
    }

    /// Enqueue one TRB; returns its physical address.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        let addr = self.phys + self.idx as u64 * 16;
        write_trb(addr, param, status, control | self.cycle as u32);
        self.idx += 1;
        if self.idx == RING_TRBS - 1 {
            // Refresh the Link TRB with the cycle the controller
            // is currently consuming, then flip ours.
            write_trb(
                self.phys + (RING_TRBS as u64 - 1) * 16,
                self.phys,
                0,
                (TRB_LINK << 10) | (1 << 1) | self.cycle as u32,
            );
            self.cycle = !self.cycle;
            self.idx = 0;
        }
        addr
    }

    /// Dequeue pointer value for context / Set Dequeue commands:
    /// next enqueue position with its cycle state. Only valid
    /// when the ring is drained (endpoint halted/stopped), which
    /// is exactly when we call it.
    fn dequeue_ptr(&self) -> u64 {
        (self.phys + self.idx as u64 * 16) | self.cycle as u64
    }
}

// ---------------------------------------------------------------------------
// Device state (usbd thread only)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum PortState {
    Empty,
    Active(usize), // index into devices
    /// Non-HID or failed enumeration: ignore until disconnect.
    Ignored,
}

struct UsbDevice {
    active: bool,
    slot: u8,
    port: u8, // 0-based root hub port the tree hangs off
    speed: u8,
    kind: u8,
    vid: u16,
    pid: u16,
    iface: u8,
    intr_dci: u8,
    dev_ctx: u64,   // frame: device context (HC-owned)
    input_ctx: u64, // frame: input context (reused per command)
    ep0_ring: Ring,
    intr_ring: Ring,
    buf: u64, // frame: interrupt buffers + CBW/CSW + control data
    reports: u64,
    // Topology (0.24.0 hubs): parent device index (-1 = root
    // port), 1-based port on the parent hub, route string,
    // depth (0 = root). generation distinguishes a replugged
    // device reusing this table slot from its predecessor, so a
    // mounted USB disk can tell it was removed.
    parent: i16,
    parent_port: u8,
    route: u32,
    depth: u8,
    generation: u32,
    // TT info for full/low-speed devices behind a high-speed
    // hub (slot context dword 2); tt_hub_slot 0 = none.
    tt_hub_slot: u8,
    tt_port: u8,
    ttt: u8,
    ctx_entries: u8,
    // Hub state.
    hub_nports: u8,
    hub_pwr_delay_ms: u32,
    hub_tt_think: u8,
    hub_mtt: bool,
    hub_port_state: [PortState; MAX_HUB_PORTS],
    // Mass storage state.
    bulk_in_dci: u8,
    bulk_out_dci: u8,
    bulk_in_addr: u8,
    bulk_out_addr: u8,
    bulk_in_ring: Ring,
    bulk_out_ring: Ring,
    bounce: u64, // BOUNCE_FRAMES contiguous DMA buffer, 0 if none
    capacity_sectors: u64,
    model: String,
    cbw_tag: u32,
    // Bulk transfer completion tracking (event dispatch). BOT is
    // strictly sequential, so one outstanding bulk TRB suffices.
    bulk_trb: u64,
    bulk_done: Option<(u32, u32)>, // (completion code, residual)
    // Control transfer completion tracking (event dispatch).
    ep0_data_trb: u64,
    ep0_status_trb: u64,
    ep0_data_residual: Option<u32>,
    ep0_done: Option<u32>, // completion code
    // Deferred work for the main loop (never run control
    // transfers from inside event dispatch).
    led_pending: Option<u8>,
    ep_reset_pending: bool,
    // Keyboard state.
    prev_keys: [u8; 6],
    prev_mods: u8,
    caps_lock: bool,
    num_lock: bool,
    scroll_lock: bool,
    repeat_key: u8,    // HID usage currently repeating, 0 = none
    repeat_byte: u8,   // byte it emits
    repeat_at: u64,    // tick of next repeat
}

impl UsbDevice {
    const fn placeholder() -> UsbDevice {
        // Rings with phys 0 are never used while active == false.
        UsbDevice {
            active: false,
            slot: 0,
            port: 0,
            speed: 0,
            kind: 0,
            vid: 0,
            pid: 0,
            iface: 0,
            intr_dci: 0,
            dev_ctx: 0,
            input_ctx: 0,
            ep0_ring: Ring { phys: 0, idx: 0, cycle: true },
            intr_ring: Ring { phys: 0, idx: 0, cycle: true },
            buf: 0,
            reports: 0,
            parent: -1,
            parent_port: 0,
            route: 0,
            depth: 0,
            generation: 0,
            tt_hub_slot: 0,
            tt_port: 0,
            ttt: 0,
            ctx_entries: 1,
            hub_nports: 0,
            hub_pwr_delay_ms: 0,
            hub_tt_think: 0,
            hub_mtt: false,
            hub_port_state: [PortState::Empty; MAX_HUB_PORTS],
            bulk_in_dci: 0,
            bulk_out_dci: 0,
            bulk_in_addr: 0,
            bulk_out_addr: 0,
            bulk_in_ring: Ring { phys: 0, idx: 0, cycle: true },
            bulk_out_ring: Ring { phys: 0, idx: 0, cycle: true },
            bounce: 0,
            capacity_sectors: 0,
            model: String::new(),
            cbw_tag: 0,
            bulk_trb: 0,
            bulk_done: None,
            ep0_data_trb: 0,
            ep0_status_trb: 0,
            ep0_data_residual: None,
            ep0_done: None,
            led_pending: None,
            ep_reset_pending: false,
            prev_keys: [0; 6],
            prev_mods: 0,
            caps_lock: false,
            num_lock: false,
            scroll_lock: false,
            repeat_key: 0,
            repeat_byte: 0,
            repeat_at: 0,
        }
    }

    fn free_frames(&mut self) {
        for f in [
            self.dev_ctx,
            self.input_ctx,
            self.ep0_ring.phys,
            self.intr_ring.phys,
            self.bulk_in_ring.phys,
            self.bulk_out_ring.phys,
            self.buf,
        ] {
            if f != 0 {
                let _ = free_frames_at(f, 1);
            }
        }
        if self.bounce != 0 {
            let _ = free_frames_at(self.bounce, BOUNCE_FRAMES);
        }
        self.dev_ctx = 0;
        self.input_ctx = 0;
        self.buf = 0;
        self.bounce = 0;
        self.ep0_ring.phys = 0;
        self.intr_ring.phys = 0;
        self.bulk_in_ring.phys = 0;
        self.bulk_out_ring.phys = 0;
    }
}

struct UsbState {
    mmio: u64, // BAR physical; CPU via phys_to_virt
    op: u64,   // operational register offset
    rt: u64,   // runtime register offset
    db: u64,   // doorbell array offset
    version: u16,
    max_slots: u8,
    max_ports: u8,
    ctx_size: usize, // 32 or 64
    dcbaa: u64,
    cmd_ring: Ring,
    event_ring: u64, // frame
    event_idx: usize,
    event_cycle: bool,
    cmd_done: Option<(u64, u32, u32)>, // (trb phys, code, slot)
    devices: [UsbDevice; MAX_DEVICES],
    ports: [PortState; MAX_PORTS],
    /// True while a storage caller (holding DISK_LOCK, interrupts
    /// off) is running a BOT transfer: wait loops must spin-pump
    /// instead of sleeping.
    spin_waits: bool,
    next_generation: u32,
    // Counters (mirrored into the snapshot).
    kbd_reports: u64,
    mouse_reports: u64,
    key_bytes: u64,
    events: u64,
    errors: u64,
    connects: u64,
    disconnects: u64,
}

impl UsbState {
    fn reg(&self, off: u64) -> u32 {
        unsafe { ptr::read_volatile(phys_to_virt(self.mmio + off) as *const u32) }
    }
    fn set_reg(&self, off: u64, val: u32) {
        unsafe { ptr::write_volatile(phys_to_virt(self.mmio + off) as *mut u32, val) }
    }
    fn set_reg64(&self, off: u64, val: u64) {
        self.set_reg(off, val as u32);
        self.set_reg(off + 4, (val >> 32) as u32);
    }
    fn portsc(&self, port: u8) -> u32 {
        self.reg(self.op + OP_PORTS + port as u64 * 0x10)
    }
    fn set_portsc(&self, port: u8, val: u32) {
        self.set_reg(self.op + OP_PORTS + port as u64 * 0x10, val);
    }
    fn doorbell(&self, slot: u8, target: u32) {
        fence(Ordering::SeqCst);
        self.set_reg(self.db + slot as u64 * 4, target);
    }

    /// Context dword access. `frame` is the context frame,
    /// `index` the context index (input: 0=ICC, 1=slot, 1+DCI;
    /// device: 0=slot, DCI), `dword` 0..8.
    fn ctx_write(&self, frame: u64, index: usize, dword: usize, val: u32) {
        let va = phys_to_virt(frame) as *mut u32;
        unsafe {
            ptr::write_volatile(va.add(index * self.ctx_size / 4 + dword), val);
        }
    }
    fn ctx_zero(&self, frame: u64) {
        zero_frame(frame);
    }

    fn snapshot(&self) -> UsbInfo {
        let mut info = UsbInfo::empty();
        info.present = true;
        info.running = true;
        info.version = self.version;
        info.ports = self.max_ports;
        info.slots = self.max_slots;
        for (i, d) in self.devices.iter().enumerate() {
            if d.active {
                info.devices[i] = UsbDevInfo {
                    active: true,
                    slot: d.slot,
                    port: d.port + 1,
                    speed: d.speed,
                    kind: d.kind,
                    vid: d.vid,
                    pid: d.pid,
                    reports: d.reports,
                    depth: d.depth,
                    parent_port: d.parent_port,
                    route: d.route,
                    hub_ports: d.hub_nports,
                    capacity_mib: d.capacity_sectors * 512 / (1024 * 1024),
                };
            }
        }
        info.kbd_reports = self.kbd_reports;
        info.mouse_reports = self.mouse_reports;
        info.key_bytes = self.key_bytes;
        info.events = self.events;
        info.errors = self.errors;
        info.connects = self.connects;
        info.disconnects = self.disconnects;
        info
    }
}

// ---------------------------------------------------------------------------
// Controller bring-up
// ---------------------------------------------------------------------------

fn usbd_entry(_arg: u64) {
    // Bring-up + first enumeration already ran synchronously in
    // init_usb; usbd owns hotplug from here. Each iteration takes
    // the USB lock; newly enumerated storage devices are handed
    // to the storage layer after the lock is dropped (mounting
    // does I/O, which takes DISK_LOCK then USB_LOCK).
    let mut last_scan = 0u64;
    loop {
        let mut arrived: Vec<(usize, u32)> = Vec::new();
        let alive = with_usb(|state| {
            state.pump_events();
            state.service_deferred();
            state.typematic();
            if ticks() - last_scan >= 20 {
                last_scan = ticks();
                arrived = state.scan_all();
            }
            publish_snapshot(&state.snapshot());
        });
        if alive.is_none() {
            return; // controller never came up
        }
        for (idx, generation) in arrived {
            crate::storage::usb_disk_arrived(idx, generation);
        }
        sleep_ms(10);
    }
}

impl UsbState {
    const fn blank() -> UsbState {
        UsbState {
            mmio: 0,
            op: 0,
            rt: 0,
            db: 0,
            version: 0,
            max_slots: 0,
            max_ports: 0,
            ctx_size: 32,
            dcbaa: 0,
            cmd_ring: Ring { phys: 0, idx: 0, cycle: true },
            event_ring: 0,
            event_idx: 0,
            event_cycle: true,
            cmd_done: None,
            devices: [const { UsbDevice::placeholder() }; MAX_DEVICES],
            ports: [PortState::Empty; MAX_PORTS],
            spin_waits: false,
            next_generation: 1,
            kbd_reports: 0,
            mouse_reports: 0,
            key_bytes: 0,
            events: 0,
            errors: 0,
            connects: 0,
            disconnects: 0,
        }
    }
}

fn xhci_init(bar: u64, st: &mut UsbState) -> bool {
    st.mmio = bar;

    let caplength = (st.reg(CAP_CAPLENGTH) & 0xFF) as u64;
    st.version = (st.reg(CAP_CAPLENGTH) >> 16) as u16;
    if caplength < 0x20 {
        crate::klog!("[usb] bogus CAPLENGTH {}", caplength);
        return false;
    }
    st.op = caplength;
    let hcs1 = st.reg(CAP_HCSPARAMS1);
    st.max_slots = (hcs1 & 0xFF) as u8;
    st.max_ports = ((hcs1 >> 24) & 0xFF) as u8;
    let hcs2 = st.reg(CAP_HCSPARAMS2);
    let scratchpads = (((hcs2 >> 21) & 0x1F) << 5) | ((hcs2 >> 27) & 0x1F);
    let hcc1 = st.reg(CAP_HCCPARAMS1);
    st.ctx_size = if hcc1 & (1 << 2) != 0 { 64 } else { 32 };
    st.db = (st.reg(CAP_DBOFF) & !0x3) as u64;
    st.rt = (st.reg(CAP_RTSOFF) & !0x1F) as u64;
    if st.max_slots == 0 || st.max_ports == 0 {
        crate::klog!("[usb] xHCI reports {} slots / {} ports", st.max_slots, st.max_ports);
        return false;
    }
    if st.max_ports as usize > MAX_PORTS {
        st.max_ports = MAX_PORTS as u8;
    }
    // The initial map_mmio covered 64 KiB; doorbell/runtime/port
    // registers can sit beyond it on real controllers (0.25.0).
    let need = (st.db + (st.max_slots as u64 + 1) * 4)
        .max(st.rt + 0x20 + 0x20)
        .max(st.op + OP_PORTS + st.max_ports as u64 * 0x10);
    if need > 0x1_0000 && !map_mmio(bar, need) {
        crate::klog!("[usb] cannot map xHCI registers up to {:#x}", need);
        return false;
    }

    claim_ownership(st, hcc1);

    // Stop, then reset. Bounded waits: a wedged controller must
    // not hang the thread forever (it just disables USB).
    st.set_reg(st.op + OP_USBCMD, 0);
    if !wait_reg(st, st.op + OP_USBSTS, USBSTS_HCH, USBSTS_HCH, 200) {
        crate::klog!("[usb] xHCI did not halt");
        return false;
    }
    st.set_reg(st.op + OP_USBCMD, USBCMD_HCRST);
    if !wait_reg(st, st.op + OP_USBCMD, USBCMD_HCRST, 0, 200) {
        crate::klog!("[usb] xHCI reset did not complete");
        return false;
    }
    if !wait_reg(st, st.op + OP_USBSTS, USBSTS_CNR, 0, 200) {
        crate::klog!("[usb] xHCI stuck in Controller Not Ready");
        return false;
    }

    // Device context base address array (+ scratchpad buffers).
    let dcbaa = match alloc_frames(1) { Some(f) => f, None => return false };
    zero_frame(dcbaa);
    st.dcbaa = dcbaa;
    if scratchpads > 0 {
        let array = match alloc_frames(1) { Some(f) => f, None => return false };
        zero_frame(array);
        for i in 0..scratchpads as usize {
            let buf = match alloc_frames(1) { Some(f) => f, None => return false };
            zero_frame(buf);
            unsafe {
                ptr::write_volatile((phys_to_virt(array) as *mut u64).add(i), buf);
            }
        }
        unsafe {
            ptr::write_volatile(phys_to_virt(dcbaa) as *mut u64, array);
        }
        crate::klog!("[usb] xHCI scratchpad buffers: {}", scratchpads);
    }
    st.set_reg64(st.op + OP_DCBAAP, dcbaa);

    // Command ring.
    st.cmd_ring = match Ring::new() { Some(r) => r, None => return false };
    st.set_reg64(st.op + OP_CRCR, st.cmd_ring.phys | 1); // RCS = 1

    // Event ring: one segment, interrupter 0, interrupts off
    // (IMAN.IE = 0; we poll and clear IP when seen).
    let erst = match alloc_frames(1) { Some(f) => f, None => return false };
    zero_frame(erst);
    let event_ring = match alloc_frames(1) { Some(f) => f, None => return false };
    zero_frame(event_ring);
    st.event_ring = event_ring;
    unsafe {
        let e = phys_to_virt(erst) as *mut u32;
        ptr::write_volatile(e, event_ring as u32);
        ptr::write_volatile(e.add(1), (event_ring >> 32) as u32);
        ptr::write_volatile(e.add(2), RING_TRBS as u32);
        ptr::write_volatile(e.add(3), 0);
    }
    let ir0 = st.rt + 0x20;
    st.set_reg(ir0 + 0x08, 1); // ERSTSZ
    st.set_reg64(ir0 + 0x10, erst); // ERSTBA
    st.set_reg64(ir0 + 0x18, event_ring | 8); // ERDP, clear EHB
    st.set_reg(ir0 + 0x00, 0); // IMAN: IP clear, IE off

    // Enable slots (cap at 16; we track at most MAX_DEVICES).
    let slots_en = st.max_slots.min(16);
    st.set_reg(st.op + OP_CONFIG, slots_en as u32);
    st.max_slots = slots_en;

    // Run.
    st.set_reg(st.op + OP_USBCMD, USBCMD_RS);
    if !wait_reg(st, st.op + OP_USBSTS, USBSTS_HCH, 0, 100) {
        crate::klog!("[usb] xHCI did not start");
        return false;
    }
    true
}

/// Wait until (reg & mask) == want, sleeping 10 ms per check.
fn wait_reg(st: &UsbState, off: u64, mask: u32, want: u32, tries: u32) -> bool {
    for _ in 0..tries {
        if st.reg(off) & mask == want {
            return true;
        }
        usb_delay_ms(st, 10);
    }
    st.reg(off) & mask == want
}

/// xECP walk for the USB Legacy Support capability: claim OS
/// ownership from firmware so BIOS SMM stops touching the
/// controller. Best-effort and bounded.
fn claim_ownership(st: &UsbState, hcc1: u32) {
    let mut off = ((hcc1 >> 16) & 0xFFFF) as u64 * 4;
    for _ in 0..32 {
        if off == 0 {
            return;
        }
        let cap = st.reg(off);
        let id = cap & 0xFF;
        let next = ((cap >> 8) & 0xFF) as u64 * 4;
        if id == 1 {
            // USBLEGSUP: BIOS owned bit16, OS owned bit24.
            if cap & (1 << 16) != 0 {
                st.set_reg(off, cap | (1 << 24));
                let mut waited = 0;
                while st.reg(off) & (1 << 16) != 0 && waited < 100 {
                    usb_delay_ms(st, 10);
                    waited += 1;
                }
                crate::klog!(
                    "[usb] xHCI legacy ownership claimed (BIOS released: {})",
                    st.reg(off) & (1 << 16) == 0
                );
            } else {
                st.set_reg(off, cap | (1 << 24));
            }
            // USBLEGCTLSTS: SMI enables off, status bits cleared.
            st.set_reg(off + 4, 0xE000_0000);
            return;
        }
        off = if next == 0 { 0 } else { off + next };
    }
}

// ---------------------------------------------------------------------------
// Event dispatch + command/control completion plumbing
// ---------------------------------------------------------------------------

impl UsbState {
    /// Drain the event ring, dispatching every event. Called
    /// from the main loop and from wait loops (so HID reports
    /// keep flowing during enumeration).
    fn pump_events(&mut self) {
        loop {
            let addr = self.event_ring + self.event_idx as u64 * 16;
            let (param, status, control) = read_trb(addr);
            if (control & 1) != self.event_cycle as u32 {
                break;
            }
            self.event_idx += 1;
            if self.event_idx == RING_TRBS {
                self.event_idx = 0;
                self.event_cycle = !self.event_cycle;
            }
            self.events += 1;
            let ev_type = (control >> 10) & 0x3F;
            let code = status >> 24;
            match ev_type {
                EV_TRANSFER => self.on_transfer_event(param, status, control),
                EV_CMD_COMPLETE => {
                    let slot = (control >> 24) & 0xFF;
                    self.cmd_done = Some((param, code, slot));
                }
                EV_PORT_CHANGE => {
                    // scan_ports() (500 ms cadence) picks the
                    // change up and clears the PORTSC change
                    // bits; nothing to do here.
                }
                EV_HOST_CONTROLLER => {
                    crate::klog!("[usb] host controller event, code {}", code);
                    self.errors += 1;
                }
                _ => {
                    crate::klog!("[usb] unknown event type {} code {}", ev_type, code);
                }
            }
        }
        // Advance ERDP and clear the interrupter pending bit.
        let erdp = self.event_ring + self.event_idx as u64 * 16;
        self.set_reg64(self.rt + 0x20 + 0x18, erdp | 8);
        let iman = self.reg(self.rt + 0x20);
        if iman & 1 != 0 {
            self.set_reg(self.rt + 0x20, iman | 1);
        }
    }

    fn on_transfer_event(&mut self, param: u64, status: u32, control: u32) {
        let code = status >> 24;
        let residual = status & 0x00FF_FFFF;
        let dci = ((control >> 16) & 0x1F) as u8;
        let slot = (control >> 24) as u8;
        let idx = match self.devices.iter().position(|d| d.active && d.slot == slot) {
            Some(i) => i,
            None => return, // stale event for a removed device
        };
        if dci == 1 {
            // EP0 control transfer stage completion.
            let dev = &mut self.devices[idx];
            if param == dev.ep0_data_trb {
                dev.ep0_data_residual = Some(residual);
                if code != CC_SUCCESS && code != CC_SHORT_PACKET {
                    dev.ep0_done = Some(code);
                }
            } else if param == dev.ep0_status_trb {
                dev.ep0_done = Some(code);
            }
            return;
        }
        if dci == self.devices[idx].bulk_in_dci || dci == self.devices[idx].bulk_out_dci {
            // Bulk transfer completion (BOT is sequential: one
            // outstanding TRB, matched by address).
            let dev = &mut self.devices[idx];
            if param == dev.bulk_trb {
                dev.bulk_done = Some((code, residual));
            }
            return;
        }
        // Interrupt-IN report.
        if dci != self.devices[idx].intr_dci {
            return;
        }
        // The completed TRB's parameter is the report buffer.
        let (buf_phys, _, _) = read_trb(param);
        let dev_buf = self.devices[idx].buf;
        if buf_phys < dev_buf || buf_phys >= dev_buf + (INTR_BUFS * INTR_BUF_STRIDE) as u64 {
            self.errors += 1;
            return;
        }
        if code == CC_SUCCESS || code == CC_SHORT_PACKET {
            let len = INTR_REQ_LEN.saturating_sub(residual) as usize;
            let len = len.min(INTR_BUF_STRIDE);
            let mut report = [0u8; 16];
            let n = len.min(report.len());
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(buf_phys) as *const u8,
                    report.as_mut_ptr(),
                    n,
                );
            }
            self.devices[idx].reports += 1;
            self.on_hid_report(idx, &report[..n]);
            // Repost the same buffer.
            let dev = &mut self.devices[idx];
            dev.intr_ring.push(buf_phys, INTR_REQ_LEN, (TRB_NORMAL << 10) | (1 << 5) | (1 << 2));
            let (slot, dci) = (dev.slot, dev.intr_dci);
            self.doorbell(slot, dci as u32);
        } else {
            // Stall / transaction error: endpoint is halted.
            // Defer Reset Endpoint to the main loop.
            self.errors += 1;
            self.devices[idx].ep_reset_pending = true;
            crate::klog!(
                "[usb] slot {} interrupt EP error code {}; will reset endpoint",
                slot, code
            );
        }
    }

    /// Issue a command TRB and wait for its completion.
    /// Returns (completion code, slot id from the event).
    fn command(&mut self, param: u64, status: u32, control: u32) -> (u32, u32) {
        self.cmd_done = None;
        let trb = self.cmd_ring.push(param, status, control);
        self.doorbell(0, 0);
        let deadline = ticks() + 100; // 1 s
        let mut spins = 0u64;
        loop {
            self.pump_events();
            if let Some((done_trb, code, slot)) = self.cmd_done {
                if done_trb == trb {
                    return (code, slot);
                }
                self.cmd_done = None; // stale; keep waiting
            }
            spins += 1;
            if ticks() >= deadline || spins > 50_000_000 {
                self.errors += 1;
                crate::klog!("[usb] command type {} timed out", (control >> 10) & 0x3F);
                return (0, 0);
            }
            usb_delay_ms(self, 10);
        }
    }

    /// Control transfer on EP0. `setup` is the 8-byte setup
    /// packet; data (if any) moves through the device control
    /// buffer. Returns bytes transferred or Err(completion code).
    fn control(
        &mut self,
        idx: usize,
        setup: [u8; 8],
        data_len: usize,
        dir_in: bool,
    ) -> Result<usize, u32> {
        if data_len > CTRL_BUF_LEN {
            return Err(0);
        }
        let (slot, buf) = (self.devices[idx].slot, self.devices[idx].buf);
        let trt: u32 = if data_len == 0 {
            0
        } else if dir_in {
            3
        } else {
            2
        };
        let dev = &mut self.devices[idx];
        dev.ep0_data_trb = 0;
        dev.ep0_status_trb = 0;
        dev.ep0_data_residual = None;
        dev.ep0_done = None;
        dev.ep0_ring.push(
            u64::from_le_bytes(setup),
            8,
            (TRB_SETUP << 10) | (1 << 6) | (trt << 16), // IDT
        );
        if data_len > 0 {
            let data_trb = dev.ep0_ring.push(
                buf + CTRL_BUF_OFF as u64,
                data_len as u32,
                (TRB_DATA << 10) | (1 << 2) | if dir_in { 1 << 16 } else { 0 }, // ISP
            );
            dev.ep0_data_trb = data_trb;
        }
        // Status stage direction is opposite the data stage
        // (IN when there is no data stage).
        let status_dir_in = data_len == 0 || !dir_in;
        let status_trb = dev.ep0_ring.push(
            0,
            0,
            (TRB_STATUS << 10) | (1 << 5) | if status_dir_in { 1 << 16 } else { 0 }, // IOC
        );
        dev.ep0_status_trb = status_trb;
        self.doorbell(slot, 1);

        let deadline = ticks() + 100; // 1 s
        let mut spins = 0u64;
        let code = loop {
            self.pump_events();
            if let Some(code) = self.devices[idx].ep0_done {
                break code;
            }
            spins += 1;
            if ticks() >= deadline || spins > 50_000_000 {
                self.errors += 1;
                crate::klog!("[usb] slot {} control transfer timed out", slot);
                self.reset_endpoint(idx, 1);
                return Err(0);
            }
            usb_delay_ms(self, 10);
        };
        if code == CC_SUCCESS || code == CC_SHORT_PACKET {
            let residual = self.devices[idx].ep0_data_residual.unwrap_or(0) as usize;
            Ok(data_len.saturating_sub(residual))
        } else {
            if code == CC_STALL {
                // Halted control endpoint: reset + set dequeue
                // so the next setup packet can run.
                self.reset_endpoint(idx, 1);
            } else {
                self.errors += 1;
            }
            Err(code)
        }
    }

    /// Reset a halted endpoint and point the controller at our
    /// current enqueue position (ring is drained by then).
    fn reset_endpoint(&mut self, idx: usize, dci: u8) {
        let slot = self.devices[idx].slot;
        let (code, _) = self.command(0, 0, (TRB_RESET_EP << 10) | ((dci as u32) << 16) | ((slot as u32) << 24));
        if code != CC_SUCCESS {
            crate::klog!("[usb] reset endpoint slot {} dci {} code {}", slot, dci, code);
            return;
        }
        let dev = &self.devices[idx];
        let dequeue = if dci == 1 {
            dev.ep0_ring.dequeue_ptr()
        } else if dci == dev.bulk_in_dci {
            dev.bulk_in_ring.dequeue_ptr()
        } else if dci == dev.bulk_out_dci {
            dev.bulk_out_ring.dequeue_ptr()
        } else {
            dev.intr_ring.dequeue_ptr()
        };
        let (code, _) = self.command(
            dequeue,
            0,
            (TRB_SET_DEQUEUE << 10) | ((dci as u32) << 16) | ((slot as u32) << 24),
        );
        if code != CC_SUCCESS {
            crate::klog!("[usb] set dequeue slot {} dci {} code {}", slot, dci, code);
        }
    }

    /// Deferred work that needs control transfers / commands and
    /// therefore cannot run inside event dispatch.
    fn service_deferred(&mut self) {
        for idx in 0..MAX_DEVICES {
            if !self.devices[idx].active {
                continue;
            }
            if let Some(led) = self.devices[idx].led_pending.take() {
                let iface = self.devices[idx].iface;
                let buf = self.devices[idx].buf;
                unsafe {
                    ptr::write_volatile(phys_to_virt(buf + CTRL_BUF_OFF as u64) as *mut u8, led);
                }
                // SET_REPORT (output, report id 0): LED state.
                let setup = [0x21, 0x09, 0x00, 0x02, iface, 0x00, 0x01, 0x00];
                match self.control(idx, setup, 1, false) {
                    Ok(_) => crate::klog!("[usb] keyboard LED set (caps={})", led & 0x02 != 0),
                    Err(code) => crate::klog!("[usb] keyboard LED set failed code {}", code),
                }
            }
            if self.devices[idx].ep_reset_pending {
                self.devices[idx].ep_reset_pending = false;
                let dci = self.devices[idx].intr_dci;
                self.reset_endpoint(idx, dci);
                // Repost all interrupt buffers; the ring was
                // drained by the halt, dequeue == enqueue.
                let buf = self.devices[idx].buf;
                for i in 0..INTR_BUFS {
                    self.devices[idx].intr_ring.push(
                        buf + (i * INTR_BUF_STRIDE) as u64,
                        INTR_REQ_LEN,
                        (TRB_NORMAL << 10) | (1 << 5) | (1 << 2),
                    );
                }
                let slot = self.devices[idx].slot;
                self.doorbell(slot, dci as u32);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Enumeration / hotplug (root ports + external hubs, 0.24.0)
// ---------------------------------------------------------------------------

/// How a device is attached: root port or a hub port.
#[derive(Clone, Copy)]
struct Attach {
    parent: i16, // device index of the hub, -1 for a root port
    parent_port: u8, // 1-based port on the parent hub (0 at root)
    root_port: u8, // 0-based root hub port
    speed: u8,
    route: u32,
    depth: u8,
}

impl UsbState {
    /// Scan root ports and every hub's ports once. Returns newly
    /// enumerated storage devices as (index, generation) so the
    /// caller can offer them to the storage layer after dropping
    /// the USB lock.
    fn scan_all(&mut self) -> Vec<(usize, u32)> {
        let mut arrived = Vec::new();
        self.scan_root_ports(&mut arrived);
        let hubs: Vec<usize> = self
            .devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.active && d.kind == USB_KIND_HUB)
            .map(|(i, _)| i)
            .collect();
        for hub in hubs {
            if self.devices[hub].active && self.devices[hub].kind == USB_KIND_HUB {
                self.scan_hub_ports(hub, &mut arrived);
            }
        }
        arrived
    }

    fn scan_root_ports(&mut self, arrived: &mut Vec<(usize, u32)>) {
        for port in 0..self.max_ports {
            let sc = self.portsc(port);
            // Clear change bits (RW1C) so PSC events don't pile
            // up; preserve power/indicators/wake enables.
            if sc & PORTSC_CHANGE_MASK != 0 {
                self.set_portsc(port, (sc & PORTSC_PRESERVE) | (sc & PORTSC_CHANGE_MASK));
            }
            let connected = sc & PORTSC_CCS != 0;
            match self.ports[port as usize] {
                PortState::Empty => {
                    if connected {
                        if sc & PORTSC_PP == 0 {
                            // Power the port; enumerate next scan.
                            self.set_portsc(port, (sc & PORTSC_PRESERVE) | PORTSC_PP);
                        } else if let Some(speed) = self.reset_root_port(port) {
                            let attach = Attach {
                                parent: -1,
                                parent_port: 0,
                                root_port: port,
                                speed,
                                route: 0,
                                depth: 0,
                            };
                            self.finish_enumerate(attach, arrived);
                        } else {
                            self.ports[port as usize] = PortState::Ignored;
                        }
                    }
                }
                PortState::Active(idx) => {
                    if !connected {
                        self.disconnect_device(idx);
                    }
                }
                PortState::Ignored => {
                    if !connected {
                        self.ports[port as usize] = PortState::Empty;
                    }
                }
            }
        }
    }

    /// Reset a root port; returns the negotiated speed id.
    fn reset_root_port(&mut self, port: u8) -> Option<u8> {
        let mut sc = self.portsc(port);
        let mut speed = ((sc >> 10) & 0xF) as u8;
        if sc & PORTSC_PED == 0 {
            let reset_bit = if speed >= 4 { PORTSC_WPR } else { PORTSC_PR };
            self.set_portsc(port, (sc & PORTSC_PRESERVE) | reset_bit);
            let deadline = ticks() + 50; // 500 ms
            let mut spins = 0u64;
            loop {
                sc = self.portsc(port);
                if sc & PORTSC_PED != 0 || ticks() >= deadline || spins > 50_000_000 {
                    break;
                }
                spins += 1;
                self.pump_events();
                usb_delay_ms(self, 10);
            }
            // Clear reset/change bits.
            self.set_portsc(port, (sc & PORTSC_PRESERVE) | (sc & PORTSC_CHANGE_MASK));
            sc = self.portsc(port);
            speed = ((sc >> 10) & 0xF) as u8;
        }
        if sc & PORTSC_CCS == 0 || sc & PORTSC_PED == 0 {
            crate::klog!(
                "[usb] port {} reset failed (PORTSC {:#010x}); ignoring until replug",
                port + 1,
                sc
            );
            self.errors += 1;
            return None;
        }
        crate::klog!(
            "[usb] device connected on root port {} ({} speed)",
            port + 1,
            speed_name(speed)
        );
        Some(speed)
    }

    /// Enumerate and record the outcome in the parent port state.
    fn finish_enumerate(&mut self, attach: Attach, arrived: &mut Vec<(usize, u32)>) {
        match self.enumerate_device(attach, arrived) {
            Ok(idx) => {
                self.set_port_state(attach, PortState::Active(idx));
                self.connects += 1;
                if self.devices[idx].kind == USB_KIND_STORAGE {
                    arrived.push((idx, self.devices[idx].generation));
                }
            }
            Err(why) => {
                crate::klog!(
                    "[usb] enumeration failed ({}): {}; ignoring until replug",
                    attach_desc(attach),
                    why
                );
                self.set_port_state(attach, PortState::Ignored);
                self.errors += 1;
            }
        }
    }

    fn set_port_state(&mut self, attach: Attach, state: PortState) {
        if attach.parent >= 0 {
            let hub = attach.parent as usize;
            if self.devices[hub].active && attach.parent_port >= 1 {
                self.devices[hub].hub_port_state[(attach.parent_port - 1) as usize] = state;
            }
        } else {
            self.ports[attach.root_port as usize] = state;
        }
    }

    /// Disconnect a device and (for hubs) everything behind it.
    fn disconnect_device(&mut self, idx: usize) {
        if !self.devices[idx].active {
            return;
        }
        let children: Vec<usize> = self
            .devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.active && d.parent == idx as i16)
            .map(|(i, _)| i)
            .collect();
        for child in children {
            self.disconnect_device(child);
        }
        let (slot, kind, parent, parent_port, root_port) = {
            let d = &self.devices[idx];
            (d.slot, d.kind, d.parent, d.parent_port, d.port)
        };
        crate::klog!(
            "[usb] {} disconnected ({}, slot {})",
            kind_name(kind),
            if parent >= 0 {
                alloc::format!("hub port {}, root port {}", parent_port, root_port + 1)
            } else {
                alloc::format!("root port {}", root_port + 1)
            },
            slot
        );
        if parent >= 0 {
            let hub = parent as usize;
            if self.devices[hub].active && parent_port >= 1 {
                self.devices[hub].hub_port_state[(parent_port - 1) as usize] =
                    PortState::Empty;
            }
        } else {
            self.ports[root_port as usize] = PortState::Empty;
        }
        let (code, _) = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
        if code != CC_SUCCESS {
            crate::klog!("[usb] disable slot {} code {}", slot, code);
        }
        unsafe {
            ptr::write_volatile((phys_to_virt(self.dcbaa) as *mut u64).add(slot as usize), 0);
        }
        self.devices[idx].active = false;
        self.devices[idx].free_frames();
        self.disconnects += 1;
    }

    /// Enable a slot, address the device, classify it and run
    /// the per-kind setup (HID / hub / storage).
    fn enumerate_device(
        &mut self,
        attach: Attach,
        arrived: &mut Vec<(usize, u32)>,
    ) -> Result<usize, &'static str> {
        let (code, slot) = self.command(0, 0, TRB_ENABLE_SLOT << 10);
        if code != CC_SUCCESS || slot == 0 || slot > 255 {
            return Err("enable slot failed");
        }
        let slot = slot as u8;
        let idx = match self.devices.iter().position(|d| !d.active) {
            Some(i) => i,
            None => {
                let _ = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                return Err("device table full");
            }
        };

        let alloc = (|| -> Option<(u64, u64, Ring, Ring, Ring, Ring, u64)> {
            let dev_ctx = alloc_frames(1)?;
            let input_ctx = alloc_frames(1)?;
            let ep0_ring = Ring::new()?;
            let intr_ring = Ring::new()?;
            let bulk_in_ring = Ring::new()?;
            let bulk_out_ring = Ring::new()?;
            let buf = alloc_frames(1)?;
            zero_frame(dev_ctx);
            zero_frame(input_ctx);
            zero_frame(buf);
            Some((dev_ctx, input_ctx, ep0_ring, intr_ring, bulk_in_ring, bulk_out_ring, buf))
        })();
        let (dev_ctx, input_ctx, ep0_ring, intr_ring, bulk_in_ring, bulk_out_ring, buf) =
            match alloc {
                Some(a) => a,
                None => {
                    let _ =
                        self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                    return Err("out of frames");
                }
            };
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        // TT info: full/low-speed child of a high-speed hub.
        let (tt_hub_slot, tt_port, ttt) = if attach.parent >= 0 {
            let hub = &self.devices[attach.parent as usize];
            if hub.speed == 3 && attach.speed <= 2 {
                (hub.slot, attach.parent_port, hub.hub_tt_think)
            } else {
                (0, 0, 0)
            }
        } else {
            (0, 0, 0)
        };
        self.devices[idx] = UsbDevice {
            active: true,
            slot,
            port: attach.root_port,
            speed: attach.speed,
            parent: attach.parent,
            parent_port: attach.parent_port,
            route: attach.route,
            depth: attach.depth,
            generation,
            tt_hub_slot,
            tt_port,
            ttt,
            ctx_entries: 1,
            dev_ctx,
            input_ctx,
            ep0_ring,
            intr_ring,
            bulk_in_ring,
            bulk_out_ring,
            buf,
            ..UsbDevice::placeholder()
        };
        // Struct update syntax took the placeholder's topology
        // fields for the rest; restore ours (placeholder parent
        // is -1, generation 0).
        {
            let d = &mut self.devices[idx];
            d.active = true;
            d.slot = slot;
            d.port = attach.root_port;
            d.speed = attach.speed;
            d.parent = attach.parent;
            d.parent_port = attach.parent_port;
            d.route = attach.route;
            d.depth = attach.depth;
            d.generation = generation;
            d.tt_hub_slot = tt_hub_slot;
            d.tt_port = tt_port;
            d.ttt = ttt;
            d.ctx_entries = 1;
        }

        match self.address_and_probe(idx, arrived) {
            Ok(()) => {
                let d = &self.devices[idx];
                crate::klog!(
                    "[usb] {} {:04x}:{:04x} ready ({}, slot {}, {} speed, route {:#x})",
                    kind_name(d.kind),
                    d.vid,
                    d.pid,
                    attach_desc(attach),
                    slot,
                    speed_name(attach.speed),
                    attach.route
                );
                Ok(idx)
            }
            Err(why) => {
                let _ = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                unsafe {
                    ptr::write_volatile(
                        (phys_to_virt(self.dcbaa) as *mut u64).add(slot as usize),
                        0,
                    );
                }
                self.devices[idx].active = false;
                self.devices[idx].free_frames();
                Err(why)
            }
        }
    }

    /// Address Device, read descriptors, classify the interface
    /// and run the per-kind setup.
    fn address_and_probe(
        &mut self,
        idx: usize,
        arrived: &mut Vec<(usize, u32)>,
    ) -> Result<(), &'static str> {
        let (slot, speed) = (self.devices[idx].slot, self.devices[idx].speed);
        let input_ctx = self.devices[idx].input_ctx;
        let ep0_mps: u32 = match speed {
            3 => 64,
            4..=7 => 512,
            _ => 8,
        };

        // Input context: slot + EP0.
        self.ctx_zero(input_ctx);
        self.ctx_write(input_ctx, 0, 1, 0b11); // Add A0 (slot) + A1 (EP0)
        self.write_slot_ctx(input_ctx, 1, idx);
        self.write_ep_ctx(input_ctx, 2, 4, ep0_mps, 0, 8, self.devices[idx].ep0_ring.dequeue_ptr());
        unsafe {
            ptr::write_volatile(
                (phys_to_virt(self.dcbaa) as *mut u64).add(slot as usize),
                self.devices[idx].dev_ctx,
            );
        }
        fence(Ordering::SeqCst);
        let (code, _) = self.command(
            input_ctx,
            0,
            (TRB_ADDRESS_DEVICE << 10) | ((slot as u32) << 24),
        );
        if code != CC_SUCCESS {
            return Err("address device command failed");
        }

        // Device descriptor (18 bytes).
        let desc = self.get_descriptor(idx, 0x80, 0x0100, 18)?;
        if desc.len() < 18 || desc[1] != 1 {
            return Err("bad device descriptor");
        }
        self.devices[idx].vid = u16::from_le_bytes([desc[8], desc[9]]);
        self.devices[idx].pid = u16::from_le_bytes([desc[10], desc[11]]);
        let mps0 = if speed >= 4 {
            1u32 << desc[7].min(9)
        } else {
            desc[7] as u32
        };
        if mps0 != 0 && mps0 != ep0_mps && speed < 4 {
            // EP0 max packet size differs from the speed default:
            // update it with Evaluate Context before going on.
            self.ctx_zero(input_ctx);
            self.ctx_write(input_ctx, 0, 1, 0b11);
            self.write_slot_ctx(input_ctx, 1, idx);
            self.write_ep_ctx(input_ctx, 2, 4, mps0, 0, 8, self.devices[idx].ep0_ring.dequeue_ptr());
            fence(Ordering::SeqCst);
            let (code, _) = self.command(
                input_ctx,
                0,
                (TRB_EVALUATE_CTX << 10) | ((slot as u32) << 24),
            );
            if code != CC_SUCCESS {
                return Err("evaluate context (EP0 MPS) failed");
            }
        }

        // Configuration descriptor: header first for total length.
        let head = self.get_descriptor(idx, 0x80, 0x0200, 9)?;
        if head.len() < 9 || head[1] != 2 {
            return Err("bad configuration descriptor");
        }
        let total = u16::from_le_bytes([head[2], head[3]]) as usize;
        let config_value = head[5];
        if total < 9 || total > CTRL_BUF_LEN {
            return Err("configuration descriptor too large");
        }
        let cfg_buf = self.get_descriptor(idx, 0x80, 0x0200, total)?;
        if cfg_buf.len() < total {
            return Err("short configuration descriptor");
        }
        let cfg = &cfg_buf[..total];
        let found = classify_config(cfg);
        match found {
            Found::Hid { kind, iface, ep_addr, mps, interval } => {
                self.setup_hid(idx, kind, iface, ep_addr, mps, interval, config_value)
            }
            Found::Hub { iface, proto } => {
                self.setup_hub(idx, iface, proto, config_value, arrived)
            }
            Found::Storage { iface, in_addr, in_mps, out_addr, out_mps } => {
                self.setup_storage(idx, iface, in_addr, in_mps, out_addr, out_mps, config_value)
            }
            Found::None => {
                crate::klog!(
                    "[usb] {:04x}:{:04x} is not HID boot / hub / BOT storage; ignoring",
                    self.devices[idx].vid,
                    self.devices[idx].pid
                );
                Err("unsupported device class")
            }
        }
    }

    fn setup_hid(
        &mut self,
        idx: usize,
        kind: u8,
        iface: u8,
        ep_addr: u8,
        intr_mps: u16,
        b_interval: u8,
        config_value: u8,
    ) -> Result<(), &'static str> {
        let (slot, speed) = (self.devices[idx].slot, self.devices[idx].speed);
        self.devices[idx].kind = kind;
        self.devices[idx].iface = iface;
        let dci = (ep_addr & 0x0F) * 2 + 1; // IN endpoint
        self.devices[idx].intr_dci = dci;

        // SET_CONFIGURATION, SET_PROTOCOL(boot), SET_IDLE(0).
        self.control(idx, [0x00, 0x09, config_value, 0, 0, 0, 0, 0], 0, false)
            .map_err(|_| "set configuration failed")?;
        if let Err(code) = self.control(idx, [0x21, 0x0B, 0x00, 0x00, iface, 0x00, 0x00, 0x00], 0, false) {
            crate::klog!("[usb] set boot protocol failed code {} (continuing)", code);
        }
        if let Err(code) = self.control(idx, [0x21, 0x0A, 0x00, 0x00, iface, 0x00, 0x00, 0x00], 0, false) {
            crate::klog!("[usb] set idle failed code {} (continuing)", code);
        }

        // Configure the interrupt-IN endpoint.
        let interval = xhci_interval(speed, b_interval);
        self.configure_eps(idx, &[(dci, 7, intr_mps as u32, interval, 8, EpRing::Intr)])?;

        // Post the interrupt-IN buffers and ring the doorbell.
        let buf = self.devices[idx].buf;
        for i in 0..INTR_BUFS {
            self.devices[idx].intr_ring.push(
                buf + (i * INTR_BUF_STRIDE) as u64,
                INTR_REQ_LEN,
                (TRB_NORMAL << 10) | (1 << 5) | (1 << 2), // IOC + ISP
            );
        }
        self.doorbell(slot, dci as u32);
        Ok(())
    }

    /// Configure Endpoint command for a set of endpoints.
    /// Each entry: (dci, ep_type, mps, interval, avg_trb_len,
    /// is_intr_ring) — the dequeue pointer comes from the ring
    /// matching the endpoint role.
    fn configure_eps(
        &mut self,
        idx: usize,
        eps: &[(u8, u32, u32, u32, u32, EpRing)],
    ) -> Result<(), &'static str> {
        let (slot, input_ctx) = (self.devices[idx].slot, self.devices[idx].input_ctx);
        let max_dci = eps.iter().map(|e| e.0).max().unwrap_or(1);
        self.devices[idx].ctx_entries = self.devices[idx].ctx_entries.max(max_dci);
        self.ctx_zero(input_ctx);
        let mut add = 1u32; // slot context
        for e in eps {
            add |= 1u32 << e.0;
        }
        self.ctx_write(input_ctx, 0, 1, add);
        self.write_slot_ctx(input_ctx, 1, idx);
        for &(dci, ep_type, mps, interval, avg, ring) in eps {
            let dequeue = match ring {
                EpRing::Intr => self.devices[idx].intr_ring.dequeue_ptr(),
                EpRing::BulkIn => self.devices[idx].bulk_in_ring.dequeue_ptr(),
                EpRing::BulkOut => self.devices[idx].bulk_out_ring.dequeue_ptr(),
            };
            self.write_ep_ctx(input_ctx, 1 + dci as usize, ep_type, mps, interval, avg, dequeue);
        }
        fence(Ordering::SeqCst);
        let (code, _) = self.command(
            input_ctx,
            0,
            (TRB_CONFIGURE_EP << 10) | ((slot as u32) << 24),
        );
        if code != CC_SUCCESS {
            return Err("configure endpoint failed");
        }
        Ok(())
    }

    /// Slot context from the device record (route, speed, root
    /// port, TT, hub bits, context entries).
    fn write_slot_ctx(&self, frame: u64, index: usize, idx: usize) {
        let d = &self.devices[idx];
        let mut dw0 = (d.route & 0xF_FFFF)
            | ((d.speed as u32) << 20)
            | ((d.ctx_entries as u32) << 27);
        if d.kind == USB_KIND_HUB {
            dw0 |= 1 << 26; // Hub
            if d.hub_mtt {
                dw0 |= 1 << 25; // MTT
            }
        }
        self.ctx_write(frame, index, 0, dw0);
        // Root hub port number (1-based); hub: number of ports.
        let dw1 = ((d.port as u32 + 1) << 16)
            | if d.kind == USB_KIND_HUB {
                (d.hub_nports as u32) << 24
            } else {
                0
            };
        self.ctx_write(frame, index, 1, dw1);
        // TT hub slot / TT port / TTT for FS/LS behind a HS hub.
        let dw2 = (d.tt_hub_slot as u32)
            | ((d.tt_port as u32) << 8)
            | ((d.ttt as u32) << 16);
        self.ctx_write(frame, index, 2, dw2);
        self.ctx_write(frame, index, 3, 0);
    }

    fn write_ep_ctx(
        &self,
        frame: u64,
        index: usize,
        ep_type: u32,
        mps: u32,
        interval: u32,
        avg_trb_len: u32,
        dequeue: u64,
    ) {
        self.ctx_write(frame, index, 0, interval << 16);
        // CErr=3, EP type, max packet size.
        self.ctx_write(frame, index, 1, (3 << 1) | (ep_type << 3) | (mps << 16));
        self.ctx_write(frame, index, 2, dequeue as u32);
        self.ctx_write(frame, index, 3, (dequeue >> 32) as u32);
        // Average TRB length, max ESIT payload = MPS.
        self.ctx_write(frame, index, 4, avg_trb_len | (mps << 16));
    }

    /// GET_DESCRIPTOR into a heap copy (bounded; descriptor
    /// parsing recurses through hubs, so keep it off the stack).
    fn get_descriptor(
        &mut self,
        idx: usize,
        bm_request_type: u8,
        w_value: u16,
        len: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let setup = [
            bm_request_type,
            0x06,
            (w_value & 0xFF) as u8,
            (w_value >> 8) as u8,
            0x00,
            0x00,
            (len & 0xFF) as u8,
            (len >> 8) as u8,
        ];
        let got = self
            .control(idx, setup, len, true)
            .map_err(|_| "get descriptor failed")?;
        let n = got.min(CTRL_BUF_LEN);
        let mut out = alloc::vec![0u8; n];
        let buf = self.devices[idx].buf;
        unsafe {
            ptr::copy_nonoverlapping(
                phys_to_virt(buf + CTRL_BUF_OFF as u64) as *const u8,
                out.as_mut_ptr(),
                n,
            );
        }
        Ok(out)
    }

    // -----------------------------------------------------------------
    // Hub class
    // -----------------------------------------------------------------

    fn setup_hub(
        &mut self,
        idx: usize,
        iface: u8,
        proto: u8,
        config_value: u8,
        arrived: &mut Vec<(usize, u32)>,
    ) -> Result<(), &'static str> {
        if self.devices[idx].speed >= 4 {
            return Err("superspeed hub unsupported");
        }
        self.devices[idx].kind = USB_KIND_HUB;
        self.devices[idx].iface = iface;
        self.control(idx, [0x00, 0x09, config_value, 0, 0, 0, 0, 0], 0, false)
            .map_err(|_| "set configuration failed")?;

        // Hub descriptor (class-specific, type 0x29).
        let desc = self.get_descriptor(idx, 0xA0, 0x2900, 16)?;
        if desc.len() < 7 || desc[1] != 0x29 {
            return Err("bad hub descriptor");
        }
        let nports = (desc[2] as usize).min(MAX_HUB_PORTS) as u8;
        if nports == 0 {
            return Err("hub with no ports");
        }
        let chars = u16::from_le_bytes([desc[3], desc[4]]);
        {
            let d = &mut self.devices[idx];
            d.hub_nports = nports;
            d.hub_pwr_delay_ms = desc[5] as u32 * 2;
            d.hub_tt_think = ((chars >> 5) & 0x3) as u8;
            d.hub_mtt = proto == 2;
        }
        crate::klog!(
            "[usb] hub {:04x}:{:04x}: {} ports, power delay {} ms, TT think {}, {} TT",
            self.devices[idx].vid,
            self.devices[idx].pid,
            nports,
            self.devices[idx].hub_pwr_delay_ms,
            self.devices[idx].hub_tt_think,
            if self.devices[idx].hub_mtt { "multiple" } else { "single" }
        );

        // Tell the controller this slot is a hub (Evaluate
        // Context with the updated slot context).
        let (slot, input_ctx) = (self.devices[idx].slot, self.devices[idx].input_ctx);
        self.ctx_zero(input_ctx);
        self.ctx_write(input_ctx, 0, 1, 0b01);
        self.write_slot_ctx(input_ctx, 1, idx);
        fence(Ordering::SeqCst);
        let (code, _) = self.command(
            input_ctx,
            0,
            (TRB_EVALUATE_CTX << 10) | ((slot as u32) << 24),
        );
        if code != CC_SUCCESS {
            return Err("evaluate context (hub) failed");
        }

        // Power every downstream port, wait for power-good,
        // then enumerate whatever is attached.
        for p in 1..=nports {
            let _ = self.hub_set_feature(idx, p, HUB_FEAT_PORT_POWER);
        }
        let delay = self.devices[idx].hub_pwr_delay_ms.max(20);
        usb_delay_ms(self, delay as u64);
        self.scan_hub_ports(idx, arrived);
        Ok(())
    }

    fn hub_set_feature(&mut self, hub: usize, port: u8, feature: u16) -> Result<(), u32> {
        // SET_FEATURE, class, other (port).
        self.control(
            hub,
            [0x23, 0x03, feature as u8, (feature >> 8) as u8, port, 0, 0, 0],
            0,
            false,
        )
        .map(|_| ())
    }

    fn hub_clear_feature(&mut self, hub: usize, port: u8, feature: u16) -> Result<(), u32> {
        self.control(
            hub,
            [0x23, 0x01, feature as u8, (feature >> 8) as u8, port, 0, 0, 0],
            0,
            false,
        )
        .map(|_| ())
    }

    /// (wPortStatus, wPortChange) or None on error.
    fn hub_port_status(&mut self, hub: usize, port: u8) -> Option<(u16, u16)> {
        let got = self
            .control(hub, [0xA3, 0x00, 0, 0, port, 0, 4, 0], 4, true)
            .ok()?;
        if got < 4 {
            return None;
        }
        let buf = self.devices[hub].buf;
        let mut raw = [0u8; 4];
        unsafe {
            ptr::copy_nonoverlapping(
                phys_to_virt(buf + CTRL_BUF_OFF as u64) as *const u8,
                raw.as_mut_ptr(),
                4,
            );
        }
        Some((
            u16::from_le_bytes([raw[0], raw[1]]),
            u16::from_le_bytes([raw[2], raw[3]]),
        ))
    }

    fn scan_hub_ports(&mut self, hub: usize, arrived: &mut Vec<(usize, u32)>) {
        if !self.devices[hub].active || self.devices[hub].kind != USB_KIND_HUB {
            return;
        }
        let nports = self.devices[hub].hub_nports;
        for p in 1..=nports {
            if !self.devices[hub].active {
                return; // hub vanished mid-scan
            }
            let (status, change) = match self.hub_port_status(hub, p) {
                Some(s) => s,
                None => continue,
            };
            let connected = status & HUB_PORT_CONNECTION != 0;
            let state = self.devices[hub].hub_port_state[(p - 1) as usize];
            match state {
                PortState::Empty => {
                    if connected {
                        if status & HUB_PORT_POWER == 0 {
                            let _ = self.hub_set_feature(hub, p, HUB_FEAT_PORT_POWER);
                            let delay = self.devices[hub].hub_pwr_delay_ms.max(20);
                            usb_delay_ms(self, delay as u64);
                        } else {
                            self.enumerate_hub_child(hub, p, arrived);
                        }
                    }
                }
                PortState::Active(child) => {
                    if !connected {
                        self.disconnect_device(child);
                    }
                }
                PortState::Ignored => {
                    if !connected {
                        self.devices[hub].hub_port_state[(p - 1) as usize] =
                            PortState::Empty;
                    }
                }
            }
            // Clear change latches we have now observed.
            if change & HUB_PORT_CONNECTION != 0 {
                let _ = self.hub_clear_feature(hub, p, HUB_FEAT_C_PORT_CONNECTION);
            }
            if change & HUB_PORT_ENABLE != 0 {
                let _ = self.hub_clear_feature(hub, p, HUB_FEAT_C_PORT_ENABLE);
            }
            if change & HUB_PORT_RESET != 0 {
                let _ = self.hub_clear_feature(hub, p, HUB_FEAT_C_PORT_RESET);
            }
        }
    }

    /// Reset a hub port and enumerate the child behind it.
    fn enumerate_hub_child(&mut self, hub: usize, p: u8, arrived: &mut Vec<(usize, u32)>) {
        let (hub_depth, hub_route, root_port) = {
            let d = &self.devices[hub];
            (d.depth, d.route, d.port)
        };
        if hub_depth + 1 > MAX_DEPTH || p > 15 {
            crate::klog!(
                "[usb] hub port {} too deep / route overflow; ignoring",
                p
            );
            self.devices[hub].hub_port_state[(p - 1) as usize] = PortState::Ignored;
            return;
        }
        if self.hub_set_feature(hub, p, HUB_FEAT_PORT_RESET).is_err() {
            self.devices[hub].hub_port_state[(p - 1) as usize] = PortState::Ignored;
            self.errors += 1;
            return;
        }
        // Wait for reset to complete and the port to enable.
        let deadline = ticks() + 50; // 500 ms
        let mut spins = 0u64;
        let speed = loop {
            match self.hub_port_status(hub, p) {
                Some((status, _)) => {
                    if status & HUB_PORT_CONNECTION == 0 {
                        break None;
                    }
                    if status & HUB_PORT_RESET == 0 && status & HUB_PORT_ENABLE != 0 {
                        break Some(if status & HUB_PORT_LOW_SPEED != 0 {
                            2
                        } else if status & HUB_PORT_HIGH_SPEED != 0 {
                            3
                        } else {
                            1
                        });
                    }
                }
                None => break None,
            }
            spins += 1;
            if ticks() >= deadline || spins > 50_000_000 {
                break None;
            }
            usb_delay_ms(self, 10);
        };
        let _ = self.hub_clear_feature(hub, p, HUB_FEAT_C_PORT_RESET);
        let speed = match speed {
            Some(s) => s,
            None => {
                crate::klog!("[usb] hub port {} reset failed; ignoring until replug", p);
                self.devices[hub].hub_port_state[(p - 1) as usize] = PortState::Ignored;
                self.errors += 1;
                return;
            }
        };
        // Reset recovery time before the first setup packet.
        usb_delay_ms(self, 10);
        let route = hub_route | ((p as u32) << (hub_depth as u32 * 4));
        crate::klog!(
            "[usb] device connected on hub port {} ({} speed, route {:#x})",
            p,
            speed_name(speed),
            route
        );
        let attach = Attach {
            parent: hub as i16,
            parent_port: p,
            root_port,
            speed,
            route,
            depth: hub_depth + 1,
        };
        self.finish_enumerate(attach, arrived);
    }
}

#[derive(Clone, Copy)]
enum EpRing {
    Intr,
    BulkIn,
    BulkOut,
}

// Hub port feature selectors / status bits (USB 2.0 spec 11.24).
const HUB_FEAT_PORT_RESET: u16 = 4;
const HUB_FEAT_PORT_POWER: u16 = 8;
const HUB_FEAT_C_PORT_CONNECTION: u16 = 16;
const HUB_FEAT_C_PORT_ENABLE: u16 = 17;
const HUB_FEAT_C_PORT_RESET: u16 = 20;
const HUB_PORT_CONNECTION: u16 = 1 << 0;
const HUB_PORT_ENABLE: u16 = 1 << 1;
const HUB_PORT_RESET: u16 = 1 << 4;
const HUB_PORT_POWER: u16 = 1 << 8;
const HUB_PORT_LOW_SPEED: u16 = 1 << 9;
const HUB_PORT_HIGH_SPEED: u16 = 1 << 10;

fn attach_desc(attach: Attach) -> String {
    if attach.parent >= 0 {
        alloc::format!(
            "hub port {}, depth {}, root port {}",
            attach.parent_port,
            attach.depth,
            attach.root_port + 1
        )
    } else {
        alloc::format!("root port {}", attach.root_port + 1)
    }
}

/// What a configuration descriptor offers us.
enum Found {
    Hid { kind: u8, iface: u8, ep_addr: u8, mps: u16, interval: u8 },
    Hub { iface: u8, proto: u8 },
    Storage { iface: u8, in_addr: u8, in_mps: u16, out_addr: u8, out_mps: u16 },
    None,
}

/// Bounded walk over untrusted descriptor lengths. Preference:
/// hub, then BOT storage, then HID boot (composite devices get
/// one function; that is the honest scope).
fn classify_config(cfg: &[u8]) -> Found {
    #[derive(Clone, Copy)]
    struct Iface {
        num: u8,
        class: u8,
        sub: u8,
        proto: u8,
        intr_in: Option<(u8, u16, u8)>, // addr, mps, interval
        bulk_in: Option<(u8, u16)>,
        bulk_out: Option<(u8, u16)>,
    }
    let mut ifaces: [Option<Iface>; 8] = [None; 8];
    let mut n_ifaces = 0usize;
    let mut cur: Option<usize> = None;
    let mut off = 0usize;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let dtype = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            break;
        }
        let d = &cfg[off..off + len];
        match dtype {
            4 if len >= 9 => {
                // Interface, alternate setting 0 only.
                if d[3] == 0 && n_ifaces < ifaces.len() {
                    ifaces[n_ifaces] = Some(Iface {
                        num: d[2],
                        class: d[5],
                        sub: d[6],
                        proto: d[7],
                        intr_in: None,
                        bulk_in: None,
                        bulk_out: None,
                    });
                    cur = Some(n_ifaces);
                    n_ifaces += 1;
                } else {
                    cur = None;
                }
            }
            5 if len >= 7 => {
                if let Some(ci) = cur {
                    if let Some(iface) = &mut ifaces[ci] {
                        let addr = d[2];
                        let xfer = d[3] & 0x03;
                        let mps = (u16::from_le_bytes([d[4], d[5]]) & 0x07FF).max(8);
                        match (xfer, addr & 0x80 != 0) {
                            (3, true) => {
                                if iface.intr_in.is_none() {
                                    iface.intr_in = Some((addr, mps, d[6]));
                                }
                            }
                            (2, true) => {
                                if iface.bulk_in.is_none() {
                                    iface.bulk_in = Some((addr, mps));
                                }
                            }
                            (2, false) => {
                                if iface.bulk_out.is_none() {
                                    iface.bulk_out = Some((addr, mps));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    let list = &ifaces[..n_ifaces];
    for iface in list.iter().flatten() {
        if iface.class == 9 {
            return Found::Hub { iface: iface.num, proto: iface.proto };
        }
    }
    for iface in list.iter().flatten() {
        // Mass storage, SCSI transparent command set, BOT.
        if iface.class == 8 && iface.sub == 6 && iface.proto == 0x50 {
            if let (Some((in_addr, in_mps)), Some((out_addr, out_mps))) =
                (iface.bulk_in, iface.bulk_out)
            {
                return Found::Storage {
                    iface: iface.num,
                    in_addr,
                    in_mps,
                    out_addr,
                    out_mps,
                };
            }
        }
    }
    for iface in list.iter().flatten() {
        if iface.class == 3 && iface.sub == 1 {
            let kind = match iface.proto {
                1 => USB_KIND_KEYBOARD,
                2 => USB_KIND_MOUSE,
                _ => continue,
            };
            if let Some((ep_addr, mps, interval)) = iface.intr_in {
                return Found::Hid { kind, iface: iface.num, ep_addr, mps, interval };
            }
        }
    }
    Found::None
}

fn kind_name(kind: u8) -> &'static str {
    match kind {
        USB_KIND_KEYBOARD => "USB keyboard",
        USB_KIND_MOUSE => "USB mouse",
        USB_KIND_HUB => "USB hub",
        USB_KIND_STORAGE => "USB storage",
        _ => "USB device",
    }
}

fn speed_name(speed: u8) -> &'static str {
    match speed {
        1 => "full",
        2 => "low",
        3 => "high",
        4 => "super",
        5 => "super+",
        _ => "unknown",
    }
}

/// Endpoint bInterval -> xHCI Interval field (period =
/// 2^Interval * 125 us).
fn xhci_interval(speed: u8, b_interval: u8) -> u32 {
    if speed >= 3 {
        // High/super: bInterval is already an exponent
        // (period = 2^(bInterval-1) microframes).
        (b_interval.saturating_sub(1) as u32).min(15)
    } else {
        // Full/low: bInterval is milliseconds.
        let period_units = (b_interval.max(1) as u32) * 8; // in 125 us units
        let mut i = 0u32;
        while (1u32 << i) < period_units && i < 11 {
            i += 1;
        }
        i.max(3)
    }
}

// ---------------------------------------------------------------------------
// Mass storage: Bulk-Only Transport + SCSI (0.24.0)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum BotDir {
    None,
    In,
    Out,
}

impl UsbState {
    fn setup_storage(
        &mut self,
        idx: usize,
        iface: u8,
        in_addr: u8,
        in_mps: u16,
        out_addr: u8,
        out_mps: u16,
        config_value: u8,
    ) -> Result<(), &'static str> {
        self.devices[idx].kind = USB_KIND_STORAGE;
        self.devices[idx].iface = iface;
        self.devices[idx].bulk_in_addr = in_addr;
        self.devices[idx].bulk_out_addr = out_addr;
        self.devices[idx].bulk_in_dci = (in_addr & 0x0F) * 2 + 1;
        self.devices[idx].bulk_out_dci = (out_addr & 0x0F) * 2;
        self.control(idx, [0x00, 0x09, config_value, 0, 0, 0, 0, 0], 0, false)
            .map_err(|_| "set configuration failed")?;

        let bounce = alloc_frames(BOUNCE_FRAMES).ok_or("out of frames for bounce buffer")?;
        for i in 0..BOUNCE_FRAMES {
            zero_frame(bounce + i as u64 * 4096);
        }
        self.devices[idx].bounce = bounce;
        self.devices[idx].cbw_tag = 1;

        let (in_dci, out_dci) = (self.devices[idx].bulk_in_dci, self.devices[idx].bulk_out_dci);
        self.configure_eps(
            idx,
            &[
                (out_dci, 2, out_mps as u32, 0, 512, EpRing::BulkOut),
                (in_dci, 6, in_mps as u32, 0, 512, EpRing::BulkIn),
            ],
        )?;

        // GET_MAX_LUN: a stall means LUN 0 only (we always use
        // LUN 0; extra LUNs are an honest non-goal).
        match self.control(idx, [0xA1, 0xFE, 0, 0, iface, 0, 1, 0], 1, true) {
            Ok(got) if got >= 1 => {
                let buf = self.devices[idx].buf;
                let max_lun = unsafe {
                    ptr::read_volatile(phys_to_virt(buf + CTRL_BUF_OFF as u64) as *const u8)
                };
                if max_lun > 0 {
                    crate::klog!(
                        "[usb] storage has {} LUNs; using LUN 0 only",
                        max_lun as u32 + 1
                    );
                }
            }
            _ => {}
        }

        // TEST UNIT READY, clearing unit-attention / not-ready
        // with REQUEST SENSE between tries.
        let mut ready = false;
        for _ in 0..10 {
            match self.bot_command(idx, &[0x00, 0, 0, 0, 0, 0], BotDir::None, 0, 0) {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(_) => {
                    let _ = self.scsi_request_sense(idx);
                    usb_delay_ms(self, 100);
                }
            }
        }
        if !ready {
            return Err("storage unit not ready");
        }

        // INQUIRY: vendor + product for the model string.
        let bounce = self.devices[idx].bounce;
        let got = self
            .bot_command(idx, &[0x12, 0, 0, 0, 36, 0], BotDir::In, bounce, 36)
            .map_err(|_| "inquiry failed")?;
        if got >= 36 {
            let mut raw = [0u8; 28];
            unsafe {
                ptr::copy_nonoverlapping(
                    (phys_to_virt(bounce) as *const u8).add(8),
                    raw.as_mut_ptr(),
                    28,
                );
            }
            self.devices[idx].model = trim_ascii(&raw);
        }
        if self.devices[idx].model.is_empty() {
            self.devices[idx].model = String::from("USB mass storage");
        }

        // READ CAPACITY(10), with (16) when the disk reports the
        // 0xFFFFFFFF sentinel.
        let got = self
            .bot_command(idx, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], BotDir::In, bounce, 8)
            .map_err(|_| "read capacity failed")?;
        if got < 8 {
            return Err("short read capacity");
        }
        let mut raw = [0u8; 8];
        unsafe {
            ptr::copy_nonoverlapping(phys_to_virt(bounce) as *const u8, raw.as_mut_ptr(), 8);
        }
        let last_lba32 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let block_size = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let capacity = if last_lba32 == 0xFFFF_FFFF {
            let cdb = [0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0];
            let got = self
                .bot_command(idx, &cdb, BotDir::In, bounce, 32)
                .map_err(|_| "read capacity(16) failed")?;
            if got < 12 {
                return Err("short read capacity(16)");
            }
            let mut raw16 = [0u8; 12];
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(bounce) as *const u8,
                    raw16.as_mut_ptr(),
                    12,
                );
            }
            let last = u64::from_be_bytes(raw16[0..8].try_into().unwrap());
            let bs = u32::from_be_bytes(raw16[8..12].try_into().unwrap());
            if bs != 512 {
                crate::klog!("[usb] storage block size {} unsupported (512 only)", bs);
                return Err("unsupported block size");
            }
            last + 1
        } else {
            if block_size != 512 {
                crate::klog!(
                    "[usb] storage block size {} unsupported (512 only)",
                    block_size
                );
                return Err("unsupported block size");
            }
            last_lba32 as u64 + 1
        };
        if capacity == 0 {
            return Err("storage capacity is zero");
        }
        self.devices[idx].capacity_sectors = capacity;
        crate::klog!(
            "[usb] storage '{}' {} sectors ({} MiB) via BOT/SCSI",
            self.devices[idx].model,
            capacity,
            capacity * 512 / (1024 * 1024)
        );
        Ok(())
    }

    /// One bulk transfer. Returns (bytes transferred, completion
    /// code); code is CC_SUCCESS/CC_SHORT_PACKET on success.
    fn bulk_transfer(
        &mut self,
        idx: usize,
        dir_in: bool,
        phys: u64,
        len: usize,
    ) -> (usize, u32) {
        let (slot, dci) = {
            let d = &self.devices[idx];
            (d.slot, if dir_in { d.bulk_in_dci } else { d.bulk_out_dci })
        };
        let dev = &mut self.devices[idx];
        dev.bulk_done = None;
        let ring = if dir_in { &mut dev.bulk_in_ring } else { &mut dev.bulk_out_ring };
        let trb = ring.push(
            phys,
            len as u32,
            (TRB_NORMAL << 10) | (1 << 5) | (1 << 2), // IOC + ISP
        );
        dev.bulk_trb = trb;
        self.doorbell(slot, dci as u32);
        let deadline = ticks() + 500; // 5 s
        let mut spins = 0u64;
        loop {
            self.pump_events();
            if let Some((code, residual)) = self.devices[idx].bulk_done {
                let transferred = len.saturating_sub(residual as usize);
                return (transferred, code);
            }
            spins += 1;
            if ticks() >= deadline || spins > 200_000_000 {
                self.errors += 1;
                crate::klog!(
                    "[usb] slot {} bulk {} timed out ({} bytes)",
                    slot,
                    if dir_in { "IN" } else { "OUT" },
                    len
                );
                self.reset_endpoint(idx, dci);
                return (0, 0);
            }
            usb_delay_ms(self, 10);
        }
    }

    /// Stall recovery for one bulk endpoint: xHCI Reset Endpoint
    /// + Set Dequeue, then CLEAR_FEATURE(ENDPOINT_HALT).
    fn clear_bulk_halt(&mut self, idx: usize, dir_in: bool) {
        let (dci, ep_addr) = {
            let d = &self.devices[idx];
            if dir_in {
                (d.bulk_in_dci, d.bulk_in_addr)
            } else {
                (d.bulk_out_dci, d.bulk_out_addr)
            }
        };
        self.reset_endpoint(idx, dci);
        let _ = self.control(idx, [0x02, 0x01, 0x00, 0x00, ep_addr, 0, 0, 0], 0, false);
    }

    /// BOT reset recovery: mass-storage reset + clear both halts.
    fn bot_reset_recovery(&mut self, idx: usize) {
        let iface = self.devices[idx].iface;
        crate::klog!("[usb] BOT reset recovery on slot {}", self.devices[idx].slot);
        let _ = self.control(idx, [0x21, 0xFF, 0, 0, iface, 0, 0, 0], 0, false);
        self.clear_bulk_halt(idx, true);
        self.clear_bulk_halt(idx, false);
        self.errors += 1;
    }

    /// One BOT command: CBW, optional data phase, CSW.
    /// Returns bytes transferred in the data phase.
    fn bot_command(
        &mut self,
        idx: usize,
        cdb: &[u8],
        dir: BotDir,
        data_phys: u64,
        data_len: usize,
    ) -> Result<usize, &'static str> {
        let buf = self.devices[idx].buf;
        let tag = self.devices[idx].cbw_tag;
        self.devices[idx].cbw_tag = tag.wrapping_add(1).max(1);
        // Build the CBW (31 bytes) in the device frame.
        unsafe {
            let cbw = phys_to_virt(buf + CBW_OFF as u64) as *mut u8;
            ptr::write_bytes(cbw, 0, 31);
            ptr::write_unaligned(cbw as *mut u32, 0x4342_5355); // 'USBC'
            ptr::write_unaligned(cbw.add(4) as *mut u32, tag);
            ptr::write_unaligned(cbw.add(8) as *mut u32, data_len as u32);
            *cbw.add(12) = if dir == BotDir::In { 0x80 } else { 0x00 };
            *cbw.add(13) = 0; // LUN 0
            *cbw.add(14) = cdb.len().min(16) as u8;
            ptr::copy_nonoverlapping(cdb.as_ptr(), cbw.add(15), cdb.len().min(16));
        }
        fence(Ordering::SeqCst);
        let (_, code) = self.bulk_transfer(idx, false, buf + CBW_OFF as u64, 31);
        if code != CC_SUCCESS && code != CC_SHORT_PACKET {
            self.bot_reset_recovery(idx);
            return Err("CBW transfer failed");
        }

        let mut transferred = 0usize;
        if data_len > 0 && dir != BotDir::None {
            let (n, code) = self.bulk_transfer(idx, dir == BotDir::In, data_phys, data_len);
            transferred = n;
            if code == CC_STALL {
                // Data-phase stall: clear the halt, then read the
                // CSW for the real status (BOT spec 6.7).
                self.clear_bulk_halt(idx, dir == BotDir::In);
            } else if code != CC_SUCCESS && code != CC_SHORT_PACKET {
                self.bot_reset_recovery(idx);
                return Err("BOT data transfer failed");
            }
        }

        // CSW (13 bytes); one retry after clearing a stall.
        let mut csw_code = 0;
        for attempt in 0..2 {
            let (n, code) = self.bulk_transfer(idx, true, buf + CSW_OFF as u64, 13);
            csw_code = code;
            if (code == CC_SUCCESS || code == CC_SHORT_PACKET) && n >= 13 {
                break;
            }
            if code == CC_STALL && attempt == 0 {
                self.clear_bulk_halt(idx, true);
                continue;
            }
            self.bot_reset_recovery(idx);
            return Err("CSW transfer failed");
        }
        let _ = csw_code;
        let mut csw = [0u8; 13];
        unsafe {
            ptr::copy_nonoverlapping(
                phys_to_virt(buf + CSW_OFF as u64) as *const u8,
                csw.as_mut_ptr(),
                13,
            );
        }
        let sig = u32::from_le_bytes(csw[0..4].try_into().unwrap());
        let csw_tag = u32::from_le_bytes(csw[4..8].try_into().unwrap());
        let residue = u32::from_le_bytes(csw[8..12].try_into().unwrap()) as usize;
        let status = csw[12];
        if sig != 0x5342_5355 || csw_tag != tag {
            self.bot_reset_recovery(idx);
            return Err("bad CSW signature/tag");
        }
        if status == 2 {
            self.bot_reset_recovery(idx);
            return Err("BOT phase error");
        }
        if status != 0 {
            return Err("SCSI check condition");
        }
        let by_residue = data_len.saturating_sub(residue);
        Ok(transferred.min(by_residue))
    }

    fn scsi_request_sense(&mut self, idx: usize) -> Result<(), &'static str> {
        let bounce = self.devices[idx].bounce;
        let got = self.bot_command(idx, &[0x03, 0, 0, 0, 18, 0], BotDir::In, bounce, 18)?;
        if got >= 14 {
            let mut raw = [0u8; 18];
            unsafe {
                ptr::copy_nonoverlapping(phys_to_virt(bounce) as *const u8, raw.as_mut_ptr(), 18);
            }
            crate::klog!(
                "[usb] SCSI sense: key={:#x} asc={:#04x} ascq={:#04x}",
                raw[2] & 0x0F,
                raw[12],
                raw[13]
            );
        }
        Ok(())
    }

    fn scsi_read_write(
        &mut self,
        idx: usize,
        write: bool,
        lba: u64,
        count: usize,
    ) -> Result<(), &'static str> {
        // Data moves through the bounce buffer; caller copies.
        let bounce = self.devices[idx].bounce;
        let bytes = count * 512;
        let dir = if write { BotDir::Out } else { BotDir::In };
        let got = if lba <= u32::MAX as u64 {
            let cdb = [
                if write { 0x2A } else { 0x28 }, // WRITE(10) / READ(10)
                0,
                (lba >> 24) as u8,
                (lba >> 16) as u8,
                (lba >> 8) as u8,
                lba as u8,
                0,
                (count >> 8) as u8,
                count as u8,
                0,
            ];
            self.bot_command(idx, &cdb, dir, bounce, bytes)?
        } else {
            let mut cdb = [0u8; 16];
            cdb[0] = if write { 0x8A } else { 0x88 }; // WRITE(16) / READ(16)
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&(count as u32).to_be_bytes());
            self.bot_command(idx, &cdb, dir, bounce, bytes)?
        };
        if got < bytes {
            return Err("short USB storage transfer");
        }
        Ok(())
    }
}

fn trim_ascii(raw: &[u8]) -> String {
    let mut s = String::new();
    for &b in raw {
        s.push(if (0x20..0x7F).contains(&b) { b as char } else { ' ' });
    }
    // Collapse runs of spaces and trim.
    let mut out = String::new();
    let mut last_space = true;
    for c in s.chars() {
        if c == ' ' {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Storage-facing API (called from storage.rs; DISK_LOCK may be
// held by the caller, so transfers spin-pump — see spin_waits)
// ---------------------------------------------------------------------------

pub struct UsbStorageInfo {
    pub idx: usize,
    pub generation: u32,
    pub model: String,
    pub capacity_sectors: u64,
}

pub fn usb_storage_candidates() -> Vec<UsbStorageInfo> {
    with_usb(|state| {
        state
            .devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.active && d.kind == USB_KIND_STORAGE)
            .map(|(idx, d)| UsbStorageInfo {
                idx,
                generation: d.generation,
                model: d.model.clone(),
                capacity_sectors: d.capacity_sectors,
            })
            .collect()
    })
    .unwrap_or_default()
}

fn usb_disk_valid(state: &UsbState, idx: usize, generation: u32) -> bool {
    idx < MAX_DEVICES
        && state.devices[idx].active
        && state.devices[idx].kind == USB_KIND_STORAGE
        && state.devices[idx].generation == generation
}

pub fn usb_storage_read(
    idx: usize,
    generation: u32,
    lba: u64,
    count: usize,
    buf: &mut [u8],
) -> Result<(), &'static str> {
    if count == 0 || buf.len() < count * 512 {
        return Err("bad read size");
    }
    with_usb(|state| {
        if !usb_disk_valid(state, idx, generation) {
            return Err("usb disk removed");
        }
        if lba
            .checked_add(count as u64)
            .map_or(true, |end| end > state.devices[idx].capacity_sectors)
        {
            return Err("read past end of usb disk");
        }
        state.spin_waits = true;
        let mut done = 0usize;
        let mut result = Ok(());
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            match state.scsi_read_write(idx, false, lba + done as u64, chunk) {
                Ok(()) => {
                    let bounce = state.devices[idx].bounce;
                    unsafe {
                        ptr::copy_nonoverlapping(
                            phys_to_virt(bounce) as *const u8,
                            buf.as_mut_ptr().add(done * 512),
                            chunk * 512,
                        );
                    }
                    done += chunk;
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        state.spin_waits = false;
        result
    })
    .unwrap_or(Err("no usb controller"))
}

pub fn usb_storage_write(
    idx: usize,
    generation: u32,
    lba: u64,
    buf: &[u8],
) -> Result<(), &'static str> {
    if buf.is_empty() || buf.len() % 512 != 0 {
        return Err("bad write size");
    }
    let count = buf.len() / 512;
    with_usb(|state| {
        if !usb_disk_valid(state, idx, generation) {
            return Err("usb disk removed");
        }
        if lba
            .checked_add(count as u64)
            .map_or(true, |end| end > state.devices[idx].capacity_sectors)
        {
            return Err("write past end of usb disk");
        }
        state.spin_waits = true;
        let mut done = 0usize;
        let mut result = Ok(());
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            let bounce = state.devices[idx].bounce;
            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(done * 512),
                    phys_to_virt(bounce) as *mut u8,
                    chunk * 512,
                );
            }
            match state.scsi_read_write(idx, true, lba + done as u64, chunk) {
                Ok(()) => done += chunk,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        state.spin_waits = false;
        result
    })
    .unwrap_or(Err("no usb controller"))
}

pub fn usb_storage_flush(idx: usize, generation: u32) -> Result<(), &'static str> {
    with_usb(|state| {
        if !usb_disk_valid(state, idx, generation) {
            return Err("usb disk removed");
        }
        state.spin_waits = true;
        // SYNCHRONIZE CACHE(10), whole disk.
        let result = state
            .bot_command(idx, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], BotDir::None, 0, 0)
            .map(|_| ());
        state.spin_waits = false;
        result
    })
    .unwrap_or(Err("no usb controller"))
}

// ---------------------------------------------------------------------------
// HID report decoding
// ---------------------------------------------------------------------------

impl UsbState {
    fn on_hid_report(&mut self, idx: usize, report: &[u8]) {
        match self.devices[idx].kind {
            USB_KIND_KEYBOARD => {
                self.kbd_reports += 1;
                self.on_keyboard_report(idx, report);
            }
            USB_KIND_MOUSE => {
                self.mouse_reports += 1;
                if report.len() >= 3 {
                    let buttons = report[0] & 0x07;
                    let dx = report[1] as i8 as i32;
                    let dy = report[2] as i8 as i32; // USB +y is down
                    let wheel = if report.len() >= 4 {
                        report[3] as i8 as i32
                    } else {
                        0
                    };
                    mouse_push_external(MouseEvent { dx, dy, buttons, wheel });
                }
            }
            _ => {}
        }
    }

    fn on_keyboard_report(&mut self, idx: usize, report: &[u8]) {
        if report.len() < 8 {
            return;
        }
        let mods = report[0];
        let keys: [u8; 6] = [report[2], report[3], report[4], report[5], report[6], report[7]];
        // Rollover error state (all 0x01): ignore.
        if keys.iter().all(|&k| k == 0x01) {
            return;
        }
        let prev = self.devices[idx].prev_keys;
        self.devices[idx].prev_mods = mods;
        self.devices[idx].prev_keys = keys;

        // Released repeat key?
        if self.devices[idx].repeat_key != 0 && !keys.contains(&self.devices[idx].repeat_key) {
            self.devices[idx].repeat_key = 0;
        }

        for &key in keys.iter() {
            if key == 0 || prev.contains(&key) {
                continue;
            }
            // Newly pressed.
            match key {
                0x39 => {
                    // Caps Lock toggle + LED output report.
                    let dev = &mut self.devices[idx];
                    dev.caps_lock = !dev.caps_lock;
                    dev.led_pending = Some(led_bits(dev));
                    continue;
                }
                0x53 => {
                    let dev = &mut self.devices[idx];
                    dev.num_lock = !dev.num_lock;
                    dev.led_pending = Some(led_bits(dev));
                    continue;
                }
                0x47 => {
                    let dev = &mut self.devices[idx];
                    dev.scroll_lock = !dev.scroll_lock;
                    dev.led_pending = Some(led_bits(dev));
                    continue;
                }
                _ => {}
            }
            if let Some(byte) = hid_key_byte(key, mods, self.devices[idx].caps_lock) {
                console_input(&[byte]);
                self.key_bytes += 1;
                // Arm typematic repeat (500 ms delay, then the
                // main loop repeats every 50 ms while held).
                // Control bytes and Enter/Backspace repeat too,
                // like a real keyboard; Esc does not.
                if byte != 27 {
                    let dev = &mut self.devices[idx];
                    dev.repeat_key = key;
                    dev.repeat_byte = byte;
                    dev.repeat_at = ticks() + 50;
                }
            }
        }
    }

    /// Host-side key repeat, checked on the usbd cadence.
    fn typematic(&mut self) {
        let now = ticks();
        for idx in 0..MAX_DEVICES {
            let dev = &mut self.devices[idx];
            if !dev.active || dev.kind != USB_KIND_KEYBOARD || dev.repeat_key == 0 {
                continue;
            }
            if now >= dev.repeat_at {
                let byte = dev.repeat_byte;
                dev.repeat_at = now + 5; // 50 ms
                console_input(&[byte]);
                self.key_bytes += 1;
            }
        }
    }
}

fn led_bits(dev: &UsbDevice) -> u8 {
    (dev.num_lock as u8) | ((dev.caps_lock as u8) << 1) | ((dev.scroll_lock as u8) << 2)
}

/// HID usage -> byte, mirroring the PS/2 translation (Ctrl+key
/// is the control byte; the tty0 line discipline decides what
/// it means). None for keys we do not map (arrows, F-keys...),
/// same as the PS/2 path.
fn hid_key_byte(key: u8, mods: u8, caps: bool) -> Option<u8> {
    let shift = mods & 0x22 != 0; // either Shift
    let ctrl = mods & 0x11 != 0; // either Ctrl
    let base = hid_base_byte(key, shift, caps)?;
    if ctrl {
        let upper = base.to_ascii_uppercase();
        return match upper {
            b'A'..=b'Z' => Some(upper - b'A' + 1),
            b'[' => Some(27),
            0x5C => Some(28),
            b']' => Some(29),
            b'^' => Some(30),
            b'_' => Some(31),
            b' ' => Some(0),
            b'?' => Some(0x7F),
            _ => Some(base),
        };
    }
    Some(base)
}

fn hid_base_byte(key: u8, shift: bool, caps: bool) -> Option<u8> {
    let b = match key {
        0x04..=0x1D => b'a' + (key - 0x04),
        0x1E..=0x26 => b'1' + (key - 0x1E),
        0x27 => b'0',
        0x28 => return Some(b'\n'), // Enter
        0x29 => return Some(27),    // Esc
        0x2A => return Some(8),     // Backspace (same as PS/2)
        0x2B => return Some(9),     // Tab
        0x2C => return Some(b' '),
        0x2D => b'-',
        0x2E => b'=',
        0x2F => b'[',
        0x30 => b']',
        0x31 => b'\\',
        0x33 => b';',
        0x34 => b'\'',
        0x35 => b'`',
        0x36 => b',',
        0x37 => b'.',
        0x38 => b'/',
        // Numpad (digits regardless of NumLock, like PS/2 set 1
        // translation in this kernel).
        0x54 => return Some(b'/'),
        0x55 => return Some(b'*'),
        0x56 => return Some(b'-'),
        0x57 => return Some(b'+'),
        0x58 => return Some(b'\n'),
        0x59..=0x61 => return Some(b'1' + (key - 0x59)),
        0x62 => return Some(b'0'),
        0x63 => return Some(b'.'),
        _ => return None,
    };
    if b.is_ascii_lowercase() {
        if shift ^ caps {
            return Some(b.to_ascii_uppercase());
        }
        return Some(b);
    }
    if shift {
        let shifted = match b {
            b'1' => b'!',
            b'2' => b'@',
            b'3' => b'#',
            b'4' => b'$',
            b'5' => b'%',
            b'6' => b'^',
            b'7' => b'&',
            b'8' => b'*',
            b'9' => b'(',
            b'0' => b')',
            b'-' => b'_',
            b'=' => b'+',
            b'[' => b'{',
            b']' => b'}',
            b'\\' => b'|',
            b';' => b':',
            b'\'' => b'"',
            b'`' => b'~',
            b',' => b'<',
            b'.' => b'>',
            b'/' => b'?',
            _ => b,
        };
        return Some(shifted);
    }
    Some(b)
}
