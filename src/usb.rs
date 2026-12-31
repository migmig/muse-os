//! USB host stack: an xHCI driver (polling, no interrupts) plus
//! HID boot-protocol keyboard/mouse support (0.22.0).
//!
//! Design notes (honest scope):
//! - One xHCI controller (the first PCI class 0x0C0330 device),
//!   MMIO BAR reached through the direct map. The event ring is
//!   polled by a kernel thread (`usbd`, 10 ms cadence like netd);
//!   no MSI/MSI-X/INTx is ever enabled.
//! - Root-hub ports only: no external hubs, so devices behind a
//!   hub are invisible. Hotplug works at the root ports (connect
//!   enumerates, disconnect disables the slot and frees frames).
//! - HID boot protocol only (keyboard + mouse). Other classes
//!   (storage, audio, report-protocol-only HID, ...) are logged
//!   and left alone. At most 8 HID devices at once.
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
    alloc_frames, console_input, free_frames_at, map_mmio, mouse_push_external, phys_to_virt,
    sleep_ms, ticks, MouseEvent, SpinLock,
};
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

/// Probe result recorded at boot (before the scheduler exists);
/// the usbd thread does the real bring-up once ticks/sleep work.
static XHCI_PRESENT: AtomicBool = AtomicBool::new(false);
static XHCI_BDF: AtomicU32 = AtomicU32::new(0); // bus<<16 | dev<<8 | func
static XHCI_BAR: AtomicU64 = AtomicU64::new(0);

/// Scan PCI for an xHCI controller (class 0x0C, subclass 0x03,
/// prog-if 0x30). Called during kernel bring-up; only records
/// where the controller is.
pub fn init_usb() {
    for bus in 0..=7u8 {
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
                    return;
                }
                let mut bar = (bar0 & !0xF) as u64;
                if bar0 & 0x6 == 0x4 {
                    // 64-bit BAR: high half in BAR1.
                    bar |= (pci_read32(bus, dev, func, 0x14) as u64) << 32;
                }
                if bar == 0 {
                    crate::klog!("[usb] xHCI at {:02x}:{:02x}.{} has unassigned BAR", bus, dev, func);
                    return;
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
                return;
            }
        }
    }
    crate::klog!("[usb] no xHCI controller on PCI bus; USB input disabled");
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

#[derive(Clone, Copy)]
pub struct UsbDevInfo {
    pub active: bool,
    pub slot: u8,
    pub port: u8, // 1-based root port
    pub speed: u8, // xHCI speed id: 1 full, 2 low, 3 high, 4 super
    pub kind: u8,
    pub vid: u16,
    pub pid: u16,
    pub reports: u64,
}

impl UsbDevInfo {
    const fn empty() -> Self {
        UsbDevInfo { active: false, slot: 0, port: 0, speed: 0, kind: 0, vid: 0, pid: 0, reports: 0 }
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
// xHCI register / TRB constants
// ---------------------------------------------------------------------------

const MAX_DEVICES: usize = 8;
const MAX_PORTS: usize = 32;
const RING_TRBS: usize = 256; // one frame of 16-byte TRBs
const INTR_BUFS: usize = 4; // interrupt-IN buffers posted per device
const INTR_BUF_STRIDE: usize = 64;
const INTR_REQ_LEN: u32 = 16;
const CTRL_BUF_OFF: usize = 1024; // control data buffer in device frame
const CTRL_BUF_LEN: usize = 1024;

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
    port: u8, // 0-based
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
    buf: u64, // frame: interrupt buffers + control data buffer
    reports: u64,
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
        for f in [self.dev_ctx, self.input_ctx, self.ep0_ring.phys, self.intr_ring.phys, self.buf] {
            if f != 0 {
                let _ = free_frames_at(f, 1);
            }
        }
        self.dev_ctx = 0;
        self.input_ctx = 0;
        self.buf = 0;
        self.ep0_ring.phys = 0;
        self.intr_ring.phys = 0;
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
    let bar = XHCI_BAR.load(Ordering::Relaxed);
    // Firmware may place the 64-bit BAR far above the boot-time
    // direct map (QEMU: 768 GiB); map the register window
    // sparsely at its direct-map VA before touching it.
    if !map_mmio(bar, 0x10000) {
        crate::klog!("[usb] could not map xHCI BAR {:#x}; USB input disabled", bar);
        return;
    }
    let mut state = match xhci_init(bar) {
        Some(s) => s,
        None => {
            crate::klog!("[usb] xHCI bring-up failed; USB input disabled");
            return;
        }
    };
    crate::klog!(
        "[usb] xHCI {}.{} running: {} ports, {} slots, context {}B, polling (usbd)",
        state.version >> 8,
        (state.version >> 4) & 0xF,
        state.max_ports,
        state.max_slots,
        state.ctx_size
    );
    publish_snapshot(&state.snapshot());

    let mut last_scan = 0u64;
    loop {
        state.pump_events();
        state.service_deferred();
        state.typematic();
        if ticks() - last_scan >= 20 {
            last_scan = ticks();
            state.scan_ports();
        }
        publish_snapshot(&state.snapshot());
        sleep_ms(10);
    }
}

fn xhci_init(bar: u64) -> Option<UsbState> {
    // Provisional state for register access during bring-up.
    let mut st = UsbState {
        mmio: bar,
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
        kbd_reports: 0,
        mouse_reports: 0,
        key_bytes: 0,
        events: 0,
        errors: 0,
        connects: 0,
        disconnects: 0,
    };

    let caplength = (st.reg(CAP_CAPLENGTH) & 0xFF) as u64;
    st.version = (st.reg(CAP_CAPLENGTH) >> 16) as u16;
    if caplength < 0x20 {
        crate::klog!("[usb] bogus CAPLENGTH {}", caplength);
        return None;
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
        return None;
    }
    if st.max_ports as usize > MAX_PORTS {
        st.max_ports = MAX_PORTS as u8;
    }

    claim_ownership(&st, hcc1);

    // Stop, then reset. Bounded waits: a wedged controller must
    // not hang the thread forever (it just disables USB).
    st.set_reg(st.op + OP_USBCMD, 0);
    if !wait_reg(&st, st.op + OP_USBSTS, USBSTS_HCH, USBSTS_HCH, 100) {
        crate::klog!("[usb] xHCI did not halt");
        return None;
    }
    st.set_reg(st.op + OP_USBCMD, USBCMD_HCRST);
    if !wait_reg(&st, st.op + OP_USBCMD, USBCMD_HCRST, 0, 100) {
        crate::klog!("[usb] xHCI reset did not complete");
        return None;
    }
    if !wait_reg(&st, st.op + OP_USBSTS, USBSTS_CNR, 0, 100) {
        crate::klog!("[usb] xHCI stuck in Controller Not Ready");
        return None;
    }

    // Device context base address array (+ scratchpad buffers).
    let dcbaa = alloc_frames(1)?;
    zero_frame(dcbaa);
    st.dcbaa = dcbaa;
    if scratchpads > 0 {
        let array = alloc_frames(1)?;
        zero_frame(array);
        for i in 0..scratchpads as usize {
            let buf = alloc_frames(1)?;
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
    st.cmd_ring = Ring::new()?;
    st.set_reg64(st.op + OP_CRCR, st.cmd_ring.phys | 1); // RCS = 1

    // Event ring: one segment, interrupter 0, interrupts off
    // (IMAN.IE = 0; we poll and clear IP when seen).
    let erst = alloc_frames(1)?;
    zero_frame(erst);
    let event_ring = alloc_frames(1)?;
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
    if !wait_reg(&st, st.op + OP_USBSTS, USBSTS_HCH, 0, 100) {
        crate::klog!("[usb] xHCI did not start");
        return None;
    }
    Some(st)
}

/// Wait until (reg & mask) == want, sleeping 10 ms per check.
fn wait_reg(st: &UsbState, off: u64, mask: u32, want: u32, tries: u32) -> bool {
    for _ in 0..tries {
        if st.reg(off) & mask == want {
            return true;
        }
        sleep_ms(10);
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
                    sleep_ms(10);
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
        loop {
            self.pump_events();
            if let Some((done_trb, code, slot)) = self.cmd_done {
                if done_trb == trb {
                    return (code, slot);
                }
                self.cmd_done = None; // stale; keep waiting
            }
            if ticks() >= deadline {
                self.errors += 1;
                crate::klog!("[usb] command type {} timed out", (control >> 10) & 0x3F);
                return (0, 0);
            }
            sleep_ms(10);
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
        let code = loop {
            self.pump_events();
            if let Some(code) = self.devices[idx].ep0_done {
                break code;
            }
            if ticks() >= deadline {
                self.errors += 1;
                crate::klog!("[usb] slot {} control transfer timed out", slot);
                self.reset_endpoint(idx, 1);
                return Err(0);
            }
            sleep_ms(10);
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
        let dequeue = if dci == 1 {
            self.devices[idx].ep0_ring.dequeue_ptr()
        } else {
            self.devices[idx].intr_ring.dequeue_ptr()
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
// Enumeration / hotplug
// ---------------------------------------------------------------------------

impl UsbState {
    fn scan_ports(&mut self) {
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
                        } else {
                            self.enumerate_port(port);
                        }
                    }
                }
                PortState::Active(idx) => {
                    if !connected {
                        self.disconnect(port, idx);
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

    fn disconnect(&mut self, port: u8, idx: usize) {
        let (slot, kind) = (self.devices[idx].slot, self.devices[idx].kind);
        crate::klog!(
            "[usb] {} disconnected from port {} (slot {})",
            kind_name(kind),
            port + 1,
            slot
        );
        let (code, _) = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
        if code != CC_SUCCESS {
            crate::klog!("[usb] disable slot {} code {}", slot, code);
        }
        unsafe {
            ptr::write_volatile(
                (phys_to_virt(self.dcbaa) as *mut u64).add(slot as usize),
                0,
            );
        }
        self.devices[idx].active = false;
        self.devices[idx].free_frames();
        self.ports[port as usize] = PortState::Empty;
        self.disconnects += 1;
    }

    fn enumerate_port(&mut self, port: u8) {
        // Reset the port (USB2) or warm-reset (USB3 without PED).
        let mut sc = self.portsc(port);
        let mut speed = ((sc >> 10) & 0xF) as u8;
        if sc & PORTSC_PED == 0 {
            let reset_bit = if speed >= 4 { PORTSC_WPR } else { PORTSC_PR };
            self.set_portsc(port, (sc & PORTSC_PRESERVE) | reset_bit);
            let deadline = ticks() + 50; // 500 ms
            loop {
                sc = self.portsc(port);
                if sc & PORTSC_PED != 0 || ticks() >= deadline {
                    break;
                }
                self.pump_events();
                sleep_ms(10);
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
            self.ports[port as usize] = PortState::Ignored;
            self.errors += 1;
            return;
        }
        crate::klog!("[usb] device connected on port {} ({} speed)", port + 1, speed_name(speed));

        // Enable a slot.
        let (code, slot) = self.command(0, 0, TRB_ENABLE_SLOT << 10);
        if code != CC_SUCCESS || slot == 0 || slot > 255 {
            crate::klog!("[usb] enable slot failed code {}", code);
            self.ports[port as usize] = PortState::Ignored;
            self.errors += 1;
            return;
        }
        let slot = slot as u8;
        let idx = match self.devices.iter().position(|d| !d.active) {
            Some(i) => i,
            None => {
                crate::klog!("[usb] device table full; ignoring port {}", port + 1);
                let _ = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                self.ports[port as usize] = PortState::Ignored;
                return;
            }
        };

        // Allocate contexts/rings/buffer.
        let alloc = (|| -> Option<(u64, u64, Ring, Ring, u64)> {
            let dev_ctx = alloc_frames(1)?;
            let input_ctx = alloc_frames(1)?;
            let ep0_ring = Ring::new()?;
            let intr_ring = Ring::new()?;
            let buf = alloc_frames(1)?;
            zero_frame(dev_ctx);
            zero_frame(input_ctx);
            zero_frame(buf);
            Some((dev_ctx, input_ctx, ep0_ring, intr_ring, buf))
        })();
        let (dev_ctx, input_ctx, ep0_ring, intr_ring, buf) = match alloc {
            Some(a) => a,
            None => {
                crate::klog!("[usb] out of frames enumerating port {}", port + 1);
                let _ = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                self.ports[port as usize] = PortState::Ignored;
                return;
            }
        };
        self.devices[idx] = UsbDevice {
            active: true,
            slot,
            port,
            speed,
            dev_ctx,
            input_ctx,
            ep0_ring,
            intr_ring,
            buf,
            ..UsbDevice::placeholder()
        };
        self.devices[idx].active = true;
        self.devices[idx].slot = slot;
        self.devices[idx].port = port;
        self.devices[idx].speed = speed;

        match self.address_and_probe(idx) {
            Ok(()) => {
                self.ports[port as usize] = PortState::Active(idx);
                self.connects += 1;
                let d = &self.devices[idx];
                crate::klog!(
                    "[usb] {} {:04x}:{:04x} ready on port {} slot {} ({} speed, interrupt EP dci {})",
                    kind_name(d.kind),
                    d.vid,
                    d.pid,
                    port + 1,
                    slot,
                    speed_name(speed),
                    d.intr_dci
                );
            }
            Err(why) => {
                crate::klog!("[usb] port {} enumeration failed: {}; ignoring until replug", port + 1, why);
                let _ = self.command(0, 0, (TRB_DISABLE_SLOT << 10) | ((slot as u32) << 24));
                unsafe {
                    ptr::write_volatile((phys_to_virt(self.dcbaa) as *mut u64).add(slot as usize), 0);
                }
                self.devices[idx].active = false;
                self.devices[idx].free_frames();
                self.ports[port as usize] = PortState::Ignored;
                self.errors += 1;
            }
        }
    }

    /// Address Device, read descriptors, pick the HID boot
    /// interface, configure it and start interrupt-IN reports.
    fn address_and_probe(&mut self, idx: usize) -> Result<(), &'static str> {
        let (slot, port, speed) = {
            let d = &self.devices[idx];
            (d.slot, d.port, d.speed)
        };
        let input_ctx = self.devices[idx].input_ctx;
        let ep0_mps: u32 = match speed {
            3 => 64,
            4..=7 => 512,
            _ => 8,
        };

        // Input context: slot + EP0.
        self.ctx_zero(input_ctx);
        self.ctx_write(input_ctx, 0, 1, 0b11); // Add A0 (slot) + A1 (EP0)
        self.write_slot_ctx(input_ctx, 1, port, speed, 1);
        self.write_ep_ctx(input_ctx, 2, 4, ep0_mps, 0, self.devices[idx].ep0_ring.dequeue_ptr());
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
        let (desc, desc_len) = self.get_descriptor(idx, 0x0100, 18)?;
        if desc_len < 18 || desc[1] != 1 {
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
            self.write_slot_ctx(input_ctx, 1, port, speed, 1);
            self.write_ep_ctx(input_ctx, 2, 4, mps0, 0, self.devices[idx].ep0_ring.dequeue_ptr());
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
        let (head, head_len) = self.get_descriptor(idx, 0x0200, 9)?;
        if head_len < 9 || head[1] != 2 {
            return Err("bad configuration descriptor");
        }
        let total = u16::from_le_bytes([head[2], head[3]]) as usize;
        let config_value = head[5];
        if total < 9 || total > CTRL_BUF_LEN {
            return Err("configuration descriptor too large");
        }
        let (cfg_buf, cfg_len) = self.get_descriptor(idx, 0x0200, total)?;
        if cfg_len < total {
            return Err("short configuration descriptor");
        }
        let cfg = &cfg_buf[..total];

        // Walk interfaces/endpoints for a HID boot keyboard or
        // mouse with an interrupt-IN endpoint. Bounded walk over
        // untrusted lengths.
        let mut found: Option<(u8, u8, u8, u16, u8)> = None; // kind, iface, ep addr, mps, interval
        let mut cur_iface: Option<(u8, u8)> = None; // (number, kind)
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
                    // Interface: alt 0, class HID(3), subclass
                    // boot(1), protocol 1=keyboard 2=mouse.
                    cur_iface = if d[3] == 0 && d[5] == 3 && d[6] == 1 {
                        match d[7] {
                            1 => Some((d[2], USB_KIND_KEYBOARD)),
                            2 => Some((d[2], USB_KIND_MOUSE)),
                            _ => None,
                        }
                    } else {
                        None
                    };
                }
                5 if len >= 7 => {
                    // Endpoint: interrupt IN.
                    if let Some((iface, kind)) = cur_iface {
                        if found.is_none() && d[2] & 0x80 != 0 && d[3] & 0x03 == 0x03 {
                            let mps = u16::from_le_bytes([d[4], d[5]]) & 0x07FF;
                            found = Some((kind, iface, d[2], mps.max(8), d[6]));
                        }
                    }
                }
                _ => {}
            }
            off += len;
        }
        let (kind, iface, ep_addr, intr_mps, b_interval) = match found {
            Some(f) => f,
            None => {
                crate::klog!(
                    "[usb] {:04x}:{:04x} on port {} is not a HID boot keyboard/mouse; ignoring",
                    self.devices[idx].vid,
                    self.devices[idx].pid,
                    port + 1
                );
                return Err("not a HID boot device");
            }
        };
        self.devices[idx].kind = kind;
        self.devices[idx].iface = iface;
        let ep_num = ep_addr & 0x0F;
        let dci = ep_num * 2 + 1; // IN endpoint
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
        self.ctx_zero(input_ctx);
        self.ctx_write(input_ctx, 0, 1, (1u32 << 0) | (1u32 << dci));
        self.write_slot_ctx(input_ctx, 1, port, speed, dci);
        self.write_ep_ctx(
            input_ctx,
            1 + dci as usize,
            7, // Interrupt IN
            intr_mps as u32,
            interval,
            self.devices[idx].intr_ring.dequeue_ptr(),
        );
        fence(Ordering::SeqCst);
        let (code, _) = self.command(
            input_ctx,
            0,
            (TRB_CONFIGURE_EP << 10) | ((slot as u32) << 24),
        );
        if code != CC_SUCCESS {
            return Err("configure endpoint failed");
        }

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

    fn write_slot_ctx(&self, frame: u64, index: usize, port: u8, speed: u8, context_entries: u8) {
        // Route string 0 (root port), speed, context entries.
        self.ctx_write(
            frame,
            index,
            0,
            ((speed as u32) << 20) | ((context_entries as u32) << 27),
        );
        // Root hub port number (1-based).
        self.ctx_write(frame, index, 1, ((port as u32 + 1) << 16) & 0x00FF_0000);
        self.ctx_write(frame, index, 2, 0);
        self.ctx_write(frame, index, 3, 0);
    }

    fn write_ep_ctx(
        &self,
        frame: u64,
        index: usize,
        ep_type: u32,
        mps: u32,
        interval: u32,
        dequeue: u64,
    ) {
        self.ctx_write(frame, index, 0, interval << 16);
        // CErr=3, EP type, max packet size.
        self.ctx_write(frame, index, 1, (3 << 1) | (ep_type << 3) | (mps << 16));
        self.ctx_write(frame, index, 2, dequeue as u32);
        self.ctx_write(frame, index, 3, (dequeue >> 32) as u32);
        // Average TRB length 8, max ESIT payload = MPS.
        self.ctx_write(frame, index, 4, 8 | (mps << 16));
    }

    /// GET_DESCRIPTOR into a stack copy (bounded). Returns the
    /// buffer and the byte count actually transferred; bytes
    /// past the count are zeroed.
    fn get_descriptor(
        &mut self,
        idx: usize,
        w_value: u16,
        len: usize,
    ) -> Result<([u8; CTRL_BUF_LEN], usize), &'static str> {
        let setup = [
            0x80,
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
        let mut out = [0u8; CTRL_BUF_LEN];
        let buf = self.devices[idx].buf;
        unsafe {
            ptr::copy_nonoverlapping(
                phys_to_virt(buf + CTRL_BUF_OFF as u64) as *const u8,
                out.as_mut_ptr(),
                got.min(CTRL_BUF_LEN),
            );
        }
        Ok((out, got.min(CTRL_BUF_LEN)))
    }
}

fn kind_name(kind: u8) -> &'static str {
    match kind {
        USB_KIND_KEYBOARD => "USB keyboard",
        USB_KIND_MOUSE => "USB mouse",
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
