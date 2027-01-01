//! Storage stack: PCI enumeration, block drivers (legacy
//! virtio-blk, AHCI/SATA, NVMe, USB BOT mass storage; all
//! polling, read + write + flush) behind a common BlockDev
//! interface, and a FAT12/16/32
//! parser with write support (create/truncate/grow/delete/mkdir)
//! mounted from a superfloppy, MBR or GPT partition.
//!
//! DMA buffers are frames from the frame allocator: descriptors
//! carry their physical addresses, while the CPU reaches them
//! through the direct map (phys_to_virt, 0.18.0). virtio-blk is
//! legacy I/O-BAR; AHCI/NVMe BARs go through map_mmio when the
//! firmware placed them above the boot-time direct map.
//!
//! Everything on disk is treated as hostile: BPB fields, cluster
//! chains and directory entries are validated before use, chain
//! walks are bounded, and a corrupt filesystem produces an error,
//! never a panic or a hang.

use crate::kernel::{alloc_frames, inb, inw, outb, outw, phys_to_virt, SpinLock};
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{fence, Ordering};

// ---------------------------------------------------------------------------
// Port I/O (32-bit) + PCI config space (mechanism #1: 0xCF8/0xCFC)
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

// ---------------------------------------------------------------------------
// Legacy virtio-blk (transitional device, I/O BAR, split virtqueue)
// ---------------------------------------------------------------------------

const VIRTIO_VENDOR: u16 = 0x1AF4;
const VIRTIO_BLK_LEGACY: u16 = 0x1001;
const VIRTIO_BLK_MODERN: u16 = 0x1042;

const VIRTIO_STATUS_ACK: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FAILED: u8 = 128;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

/// Max sectors per request (DMA bounce buffer is 64 sectors = 32 KiB).
const MAX_SECTORS_PER_REQ: usize = 64;

struct VirtioBlk {
    io_base: u16,
    capacity_sectors: u64,
    flush_supported: bool,
    queue_size: u16,
    desc: u64,  // descriptor table (physical; CPU via direct map)
    avail: u64, // available ring
    used: u64,  // used ring
    avail_idx: u16,
    used_idx: u16,
    req_frame: u64,  // request header (0..16) + status byte (512)
    data_frames: u64, // DMA bounce buffer, MAX_SECTORS_PER_REQ * 512
}

/// Guards the whole storage state (virtio-blk + FAT). Taken with
/// local interrupts off (SpinLock); holders poll the device but
/// never sleep, so the hold time is bounded.
static DISK_LOCK: SpinLock = SpinLock::new();

impl VirtioBlk {
    fn reg8(&self, off: u16) -> u8 {
        unsafe { inb(self.io_base + off) }
    }
    fn set_reg8(&self, off: u16, v: u8) {
        unsafe { outb(self.io_base + off, v) }
    }
    fn reg16(&self, off: u16) -> u16 {
        unsafe { inw(self.io_base + off) }
    }
    fn set_reg16(&self, off: u16, v: u16) {
        unsafe { outw(self.io_base + off, v) }
    }
    fn reg32(&self, off: u16) -> u32 {
        unsafe { inl(self.io_base + off) }
    }
    fn set_reg32(&self, off: u16, v: u32) {
        unsafe { outl(self.io_base + off, v) }
    }

    /// Read `count` 512-byte sectors starting at `lba` into `buf`
    /// (buf.len() must be >= count*512). Polling completion.
    fn read_sectors(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
        if count == 0 || buf.len() < count * 512 {
            return Err("bad read size");
        }
        if lba.checked_add(count as u64).map_or(true, |end| end > self.capacity_sectors) {
            return Err("read past end of disk");
        }
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            self.request_chunk(0, lba + done as u64, chunk, true)?; // T_IN
            let bytes = chunk * 512;
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(self.data_frames) as *const u8,
                    buf.as_mut_ptr().add(done * 512),
                    bytes,
                );
            }
            done += chunk;
        }
        Ok(())
    }

    /// Write `buf` (a whole number of 512-byte sectors) at `lba`.
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        if buf.is_empty() || buf.len() % 512 != 0 {
            return Err("bad write size");
        }
        let count = buf.len() / 512;
        if lba.checked_add(count as u64).map_or(true, |end| end > self.capacity_sectors) {
            return Err("write past end of disk");
        }
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            let bytes = chunk * 512;
            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(done * 512),
                    phys_to_virt(self.data_frames) as *mut u8,
                    bytes,
                );
            }
            self.request_chunk(1, lba + done as u64, chunk, false)?; // T_OUT
            done += chunk;
        }
        Ok(())
    }

    /// Flush the device write cache (VIRTIO_BLK_T_FLUSH), if the
    /// device offered the feature. No-op otherwise: QEMU's default
    /// cache mode still persists writes to the image file.
    fn flush(&mut self) -> Result<(), &'static str> {
        if !self.flush_supported {
            return Ok(());
        }
        self.request_chunk(4, 0, 0, false) // T_FLUSH, no data descriptor payload
    }

    /// One virtio-blk request. `count` sectors of data move through
    /// the DMA bounce buffer; `device_writes` sets VRING_DESC_F_WRITE
    /// on the data descriptor (reads). count=0 is flush (no data).
    fn request_chunk(
        &mut self,
        req_type: u32,
        lba: u64,
        count: usize,
        device_writes: bool,
    ) -> Result<(), &'static str> {
        // Request header: type, reserved, sector. Status byte
        // starts at 0xFF so a device that never writes it is caught.
        unsafe {
            let hdr = phys_to_virt(self.req_frame) as *mut u8;
            ptr::write_bytes(hdr, 0, 512);
            ptr::write_unaligned(hdr as *mut u32, req_type);
            ptr::write_unaligned(hdr.add(8) as *mut u64, lba);
            *hdr.add(512) = 0xFF;
            // Descriptors: 0=header (device reads), 1=data, 2=status
            // (device writes).
            let desc = phys_to_virt(self.desc) as *mut u8;
            let put_desc = |i: usize, addr: u64, len: u32, flags: u16, next: u16| {
                let d = desc.add(i * 16);
                ptr::write_unaligned(d as *mut u64, addr);
                ptr::write_unaligned(d.add(8) as *mut u32, len);
                ptr::write_unaligned(d.add(12) as *mut u16, flags);
                ptr::write_unaligned(d.add(14) as *mut u16, next);
            };
            if count == 0 {
                // Flush: header + status only, no data descriptor
                // (a zero-length data segment never completes on QEMU).
                put_desc(0, self.req_frame, 16, VRING_DESC_F_NEXT, 1);
                put_desc(1, self.req_frame + 512, 1, VRING_DESC_F_WRITE, 0);
            } else {
                put_desc(0, self.req_frame, 16, VRING_DESC_F_NEXT, 1);
                let data_flags = VRING_DESC_F_NEXT
                    | if device_writes { VRING_DESC_F_WRITE } else { 0 };
                put_desc(1, self.data_frames, (count * 512) as u32, data_flags, 2);
                put_desc(2, self.req_frame + 512, 1, VRING_DESC_F_WRITE, 0);
            }
            // Available ring: flags=1 (no interrupts), idx, ring[].
            let avail = phys_to_virt(self.avail) as *mut u8;
            ptr::write_unaligned(avail as *mut u16, 1);
            let slot = (self.avail_idx % self.queue_size) as usize;
            ptr::write_unaligned(avail.add(4 + slot * 2) as *mut u16, 0);
            fence(Ordering::SeqCst);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            ptr::write_unaligned(avail.add(2) as *mut u16, self.avail_idx);
            fence(Ordering::SeqCst);
        }
        self.set_reg16(0x10, 0); // QUEUE_NOTIFY, queue 0

        // Poll the used ring (wall-clock bounded, 0.25.0).
        let deadline = crate::kernel::deadline_ms(5_000);
        loop {
            let used_idx = unsafe { ptr::read_volatile(phys_to_virt(self.used + 2) as *const u16) };
            if used_idx != self.used_idx {
                self.used_idx = used_idx;
                break;
            }
            if crate::kernel::deadline_passed(deadline) {
                return Err("virtio-blk timeout");
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        let _ = self.reg8(0x13); // read ISR to clear any interrupt
        let status = unsafe { ptr::read_volatile(phys_to_virt(self.req_frame + 512) as *const u8) };
        if status != 0 {
            return Err("virtio-blk I/O error");
        }
        Ok(())
    }
}

fn virtio_blk_init(bus: u8, dev: u8, func: u8) -> Result<VirtioBlk, &'static str> {
    let bar0 = pci_read32(bus, dev, func, 0x10);
    if bar0 & 1 == 0 {
        return Err("virtio BAR0 is not I/O space");
    }
    let io_base = (bar0 & 0xFFFC) as u16;
    if io_base == 0 {
        return Err("virtio BAR0 unassigned");
    }
    // Enable I/O space + bus mastering (DMA), keep INTx disabled:
    // this driver polls.
    let cmd = pci_read32(bus, dev, func, 0x04);
    pci_write32(bus, dev, func, 0x04, cmd | (1 << 0) | (1 << 2) | (1 << 10));

    let mut blk = VirtioBlk {
        io_base,
        capacity_sectors: 0,
        flush_supported: false,
        queue_size: 0,
        desc: 0,
        avail: 0,
        used: 0,
        avail_idx: 0,
        used_idx: 0,
        req_frame: 0,
        data_frames: 0,
    };

    // Reset, then ACK + DRIVER.
    blk.set_reg8(0x12, 0);
    let mut spins = 0;
    while blk.reg8(0x12) != 0 {
        spins += 1;
        if spins > 1_000_000 {
            return Err("virtio reset timeout");
        }
        core::hint::spin_loop();
    }
    blk.set_reg8(0x12, VIRTIO_STATUS_ACK);
    blk.set_reg8(0x12, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);

    // Feature negotiation: accept only VIRTIO_BLK_F_FLUSH (bit 9)
    // when offered, so writes can be flushed to the image; every
    // other optional feature stays off (polling, no interrupts).
    let host_features = blk.reg32(0x00);
    let guest_features = host_features & (1 << 9);
    blk.flush_supported = guest_features != 0;
    blk.set_reg32(0x04, guest_features);
    crate::klog!(
        "[virtio] blk at {:02x}:{:02x}.{} io={:#x} host_features={:#x} flush={}",
        bus, dev, func, io_base, host_features, blk.flush_supported
    );

    // Virtqueue 0 layout (legacy: used ring page-aligned).
    blk.set_reg16(0x0E, 0); // QUEUE_SEL
    let qsize = blk.reg16(0x0C); // QUEUE_NUM
    if qsize == 0 || qsize > 1024 || !qsize.is_power_of_two() {
        blk.set_reg8(0x12, VIRTIO_STATUS_FAILED);
        return Err("bad virtqueue size");
    }
    let desc_bytes = 16 * qsize as u64;
    let avail_bytes = 6 + 2 * qsize as u64;
    let used_off = (desc_bytes + avail_bytes + 4095) & !4095;
    let used_bytes = 6 + 8 * qsize as u64;
    let vring_pages = ((used_off + used_bytes + 4095) / 4096) as usize;
    let vring = alloc_frames(vring_pages).ok_or("out of frames for virtqueue")?;
    let req_frame = alloc_frames(1).ok_or("out of frames for request")?;
    let data_frames =
        alloc_frames(MAX_SECTORS_PER_REQ * 512 / 4096).ok_or("out of frames for DMA buffer")?;
    unsafe {
        ptr::write_bytes(phys_to_virt(vring) as *mut u8, 0, vring_pages * 4096);
        ptr::write_bytes(phys_to_virt(req_frame) as *mut u8, 0, 4096);
    }
    blk.queue_size = qsize;
    blk.desc = vring;
    blk.avail = vring + desc_bytes;
    blk.used = vring + used_off;
    blk.req_frame = req_frame;
    blk.data_frames = data_frames;
    blk.set_reg32(0x08, (vring >> 12) as u32); // QUEUE_PFN

    blk.set_reg8(
        0x12,
        VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );

    // Device config: capacity (u64 sectors) is the first field.
    // It lives at BAR+0x14; the MSI-X config registers only take
    // that space once MSI-X is enabled, which this polling driver
    // never does (verified on QEMU transitional virtio-blk).
    let cfg_off: u16 = 0x14;
    let cap_lo = blk.reg32(cfg_off) as u64;
    let cap_hi = blk.reg32(cfg_off + 4) as u64;
    blk.capacity_sectors = cap_lo | (cap_hi << 32);
    if blk.capacity_sectors == 0 {
        return Err("virtio-blk reports zero capacity");
    }
    crate::klog!(
        "[virtio] queue size {}, capacity {} sectors ({} MiB), config offset {:#x}",
        qsize,
        blk.capacity_sectors,
        blk.capacity_sectors * 512 / (1024 * 1024),
        cfg_off
    );
    Ok(blk)
}

/// Scan PCI for a legacy virtio-blk device.
fn find_virtio_blk() -> Option<VirtioBlk> {
    let mut modern_seen = false;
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
                let vendor = id as u16;
                let device = (id >> 16) as u16;
                if vendor != VIRTIO_VENDOR {
                    continue;
                }
                if device == VIRTIO_BLK_MODERN {
                    modern_seen = true;
                    continue;
                }
                if device != VIRTIO_BLK_LEGACY {
                    continue;
                }
                crate::klog!(
                    "[pci] found virtio-blk (legacy) at {:02x}:{:02x}.{}",
                    bus, dev, func
                );
                match virtio_blk_init(bus, dev, func) {
                    Ok(blk) => return Some(blk),
                    Err(why) => {
                        crate::klog!("[virtio] init failed: {}", why);
                        return None;
                    }
                }
            }
        }
    }
    if modern_seen {
        crate::klog!(
            "[virtio] only modern (1.0) virtio-blk found; use -device virtio-blk-pci,disable-modern=on"
        );
    } else {
        crate::klog!("[virtio] no virtio-blk device on PCI bus");
    }
    None
}

// ---------------------------------------------------------------------------
// Block device abstraction (0.23.0)
//
// The FAT layer and page cache talk to `BlockDev` only; which
// driver sits underneath (legacy virtio-blk, AHCI, NVMe) is
// decided once at probe time. All drivers are polling, use a
// 32 KiB DMA bounce buffer, and speak 512-byte sectors. Disk
// selection (several disks present) is documented at
// `init_storage`.
// ---------------------------------------------------------------------------

enum BlockDev {
    Virtio(VirtioBlk),
    Ahci(AhciDisk),
    Nvme(NvmeDisk),
    Usb(UsbDisk),
}

/// A USB mass-storage device (0.24.0). The BOT/SCSI engine lives
/// in usb.rs behind the USB lock; this handle is just identity
/// (table index + generation, so a removed/replugged stick is
/// detected) plus cached model/capacity. I/O spin-pumps the xHCI
/// event ring from the caller's context, like AHCI/NVMe polling.
struct UsbDisk {
    idx: usize,
    generation: u32,
    model: String,
    capacity_sectors: u64,
}

impl UsbDisk {
    fn read_sectors(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
        crate::usb::usb_storage_read(self.idx, self.generation, lba, count, buf)
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        crate::usb::usb_storage_write(self.idx, self.generation, lba, buf)
    }
    fn flush(&mut self) -> Result<(), &'static str> {
        crate::usb::usb_storage_flush(self.idx, self.generation)
    }
}

impl BlockDev {
    pub fn driver_name(&self) -> &'static str {
        match self {
            BlockDev::Virtio(_) => "virtio-blk",
            BlockDev::Ahci(_) => "ahci",
            BlockDev::Nvme(_) => "nvme",
            BlockDev::Usb(_) => "usb-storage",
        }
    }
    pub fn model(&self) -> &str {
        match self {
            BlockDev::Virtio(_) => "virtio-blk (legacy)",
            BlockDev::Ahci(d) => &d.model,
            BlockDev::Nvme(d) => &d.model,
            BlockDev::Usb(d) => &d.model,
        }
    }
    pub fn capacity_sectors(&self) -> u64 {
        match self {
            BlockDev::Virtio(d) => d.capacity_sectors,
            BlockDev::Ahci(d) => d.capacity_sectors,
            BlockDev::Nvme(d) => d.capacity_sectors,
            BlockDev::Usb(d) => d.capacity_sectors,
        }
    }
    fn read_sectors(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
        match self {
            BlockDev::Virtio(d) => d.read_sectors(lba, count, buf),
            BlockDev::Ahci(d) => d.read_sectors(lba, count, buf),
            BlockDev::Nvme(d) => d.read_sectors(lba, count, buf),
            BlockDev::Usb(d) => d.read_sectors(lba, count, buf),
        }
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        match self {
            BlockDev::Virtio(d) => d.write_sectors(lba, buf),
            BlockDev::Ahci(d) => d.write_sectors(lba, buf),
            BlockDev::Nvme(d) => d.write_sectors(lba, buf),
            BlockDev::Usb(d) => d.write_sectors(lba, buf),
        }
    }
    fn flush(&mut self) -> Result<(), &'static str> {
        match self {
            BlockDev::Virtio(d) => d.flush(),
            BlockDev::Ahci(d) => d.flush(),
            BlockDev::Nvme(d) => d.flush(),
            BlockDev::Usb(d) => d.flush(),
        }
    }
}

/// Bounds check shared by the AHCI/NVMe chunk loops (the virtio
/// driver has its own copy from before the abstraction).
fn check_range(lba: u64, count: usize, capacity: u64) -> Result<(), &'static str> {
    if count == 0 {
        return Err("bad sector count");
    }
    if lba.checked_add(count as u64).map_or(true, |end| end > capacity) {
        return Err("sector range past end of disk");
    }
    Ok(())
}

/// Trim an ATA/NVMe model string: printable ASCII, no trailing
/// spaces or NULs.
fn trim_model(raw: &[u8]) -> String {
    let mut s = String::new();
    for &b in raw {
        if b == 0 {
            break;
        }
        s.push(if (0x20..0x7F).contains(&b) { b as char } else { '?' });
    }
    while s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push_str("(unknown model)");
    }
    s
}

/// Visit every PCI function (all 256 buses, multifunction
/// aware; 0.25.0 — real machines assign bridge bus numbers
/// well above 7, and CF8 config access reaches them all).
fn pci_scan(mut f: impl FnMut(u8, u8, u8, u32)) {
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
                let class = pci_read32(bus, dev, func, 0x08) >> 8;
                f(bus, dev, func, class);
            }
        }
    }
}

/// Memory BAR (32- or 64-bit) at config offset `off`, masked.
fn pci_bar_mem(bus: u8, dev: u8, func: u8, off: u8) -> Option<u64> {
    let lo = pci_read32(bus, dev, func, off);
    if lo & 1 != 0 {
        return None; // I/O BAR
    }
    let base = (lo & 0xFFFF_FFF0) as u64;
    match (lo >> 1) & 3 {
        0 => Some(base),
        2 => {
            let hi = pci_read32(bus, dev, func, off + 4) as u64;
            Some(base | (hi << 32))
        }
        _ => None,
    }
}

/// Enable memory space + bus mastering, disable INTx (polling).
fn pci_enable_mmio_dma(bus: u8, dev: u8, func: u8) {
    let cmd = pci_read32(bus, dev, func, 0x04);
    pci_write32(bus, dev, func, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));
}

/// Volatile MMIO accessors over the direct map. The BAR range
/// must have been passed to `map_mmio` first when it sits above
/// the boot-time direct map.
struct Mmio {
    base: u64, // physical
}

impl Mmio {
    fn r32(&self, off: u64) -> u32 {
        unsafe { ptr::read_volatile(phys_to_virt(self.base + off) as *const u32) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { ptr::write_volatile(phys_to_virt(self.base + off) as *mut u32, v) }
    }
    fn r64(&self, off: u64) -> u64 {
        let lo = self.r32(off) as u64;
        let hi = self.r32(off + 4) as u64;
        lo | (hi << 32)
    }
    fn w64(&self, off: u64, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
}

/// Bounded spin wait; false on timeout. Wall-clock based
/// (0.25.0, TSC deadline): a spin count that is generous under
/// TCG can be under a second on a fast real CPU — too short
/// for link training or a spinning disk — while the same count
/// under TCG stalls boot. Default budget is 5 s, which covers
/// AHCI COMRESET/link-up and NVMe enable on real hardware and
/// still errors out instead of hanging on a wedged device.
fn spin_until(cond: impl FnMut() -> bool) -> bool {
    spin_until_ms(5_000, cond)
}

fn spin_until_ms(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = crate::kernel::deadline_ms(ms);
    loop {
        if cond() {
            return true;
        }
        if crate::kernel::deadline_passed(deadline) {
            return cond();
        }
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// AHCI (SATA) — polling, one command slot, DMA EXT commands
// ---------------------------------------------------------------------------

struct AhciDisk {
    abar: Mmio,
    port: u32,
    capacity_sectors: u64,
    model: String,
    cmd_list: u64,  // 1 KiB, physical
    _fis: u64,      // 256 B received FIS area, physical (kept allocated)
    cmd_table: u64, // command table frame, physical
    data_frames: u64, // DMA bounce buffer, 32 KiB
}

impl AhciDisk {
    fn preg(&self, off: u64) -> u64 {
        0x100 + self.port as u64 * 0x80 + off
    }
    fn pr32(&self, off: u64) -> u32 {
        self.abar.r32(self.preg(off))
    }
    fn pw32(&self, off: u64, v: u32) {
        self.abar.w32(self.preg(off), v)
    }

    /// Issue one ATA command through slot 0 and poll for
    /// completion. `data_bytes` move through the bounce buffer
    /// (0 = no data, e.g. FLUSH). Errors surface as Err, never
    /// a hang: PxCI must clear and PxTFD must show no ERR.
    fn command(
        &mut self,
        ata_cmd: u8,
        lba: u64,
        count: u16,
        write: bool,
        data_bytes: usize,
    ) -> Result<(), &'static str> {
        // Wait for the port to be idle (BSY/DRQ clear).
        if !spin_until(|| self.pr32(0x20) & 0x88 == 0) {
            return Err("ahci port busy timeout");
        }
        self.pw32(0x10, 0xFFFF_FFFF); // clear PxIS
        unsafe {
            // Command header (slot 0): CFL=5 dwords, W bit for
            // host-to-device data, one PRDT entry.
            let hdr = phys_to_virt(self.cmd_list) as *mut u8;
            ptr::write_bytes(hdr, 0, 32);
            let dw0: u32 = 5
                | if write { 1 << 6 } else { 0 }
                | if data_bytes > 0 { 1 << 16 } else { 0 };
            ptr::write_unaligned(hdr as *mut u32, dw0);
            ptr::write_unaligned(hdr.add(8) as *mut u64, self.cmd_table);
            // Command table: H2D register FIS + PRDT at 0x80.
            let tbl = phys_to_virt(self.cmd_table) as *mut u8;
            ptr::write_bytes(tbl, 0, 0x80 + 16);
            *tbl = 0x27; // FIS type: register host-to-device
            *tbl.add(1) = 0x80; // C bit: this is a command
            *tbl.add(2) = ata_cmd;
            *tbl.add(3) = 0; // features (low)
            *tbl.add(4) = lba as u8;
            *tbl.add(5) = (lba >> 8) as u8;
            *tbl.add(6) = (lba >> 16) as u8;
            *tbl.add(7) = 0x40; // device: LBA mode
            *tbl.add(8) = (lba >> 24) as u8;
            *tbl.add(9) = (lba >> 32) as u8;
            *tbl.add(10) = (lba >> 40) as u8;
            *tbl.add(11) = 0; // features (high)
            *tbl.add(12) = count as u8;
            *tbl.add(13) = (count >> 8) as u8;
            if data_bytes > 0 {
                let prdt = tbl.add(0x80);
                ptr::write_unaligned(prdt as *mut u64, self.data_frames);
                ptr::write_unaligned(
                    prdt.add(12) as *mut u32,
                    (data_bytes as u32 - 1) & 0x3F_FFFF,
                );
            }
            fence(Ordering::SeqCst);
        }
        self.pw32(0x38, 1); // PxCI: issue slot 0
        if !spin_until(|| self.pr32(0x38) & 1 == 0) {
            crate::klog!("[ahci] cmd {:#04x} lba {} timeout, recovering port", ata_cmd, lba);
            self.recover();
            return Err("ahci command timeout");
        }
        fence(Ordering::SeqCst);
        let is = self.pr32(0x10);
        let tfd = self.pr32(0x20);
        self.pw32(0x10, is); // clear what we saw
        if is & (1 << 30) != 0 || tfd & 1 != 0 {
            crate::klog!(
                "[ahci] cmd {:#04x} lba {} failed: PxIS={:#x} PxTFD={:#x}, recovering port",
                ata_cmd, lba, is, tfd
            );
            self.recover();
            return Err("ahci I/O error");
        }
        Ok(())
    }

    /// Port recovery after a timeout/error (0.25.0): stop the
    /// engine, COMRESET the link (PxSCTL.DET=1 for ~1 ms),
    /// clear errors, restart. Without this a single wedged
    /// command leaves PxCI/PxTFD stuck and every later I/O
    /// fails the same way on real hardware. Best-effort: the
    /// caller already returns the original error either way.
    fn recover(&mut self) {
        if !ahci_port_stop(&self.abar, self.port) {
            return;
        }
        self.pw32(0x2C, 1); // PxSCTL: DET=1 (COMRESET)
        let deadline = crate::kernel::deadline_ms(2);
        while !crate::kernel::deadline_passed(deadline) {
            core::hint::spin_loop();
        }
        self.pw32(0x2C, 0); // DET=0: link re-init
        let _ = spin_until_ms(2_000, || self.pr32(0x28) & 0xF == 3); // PxSSTS DET=3
        self.pw32(0x30, 0xFFFF_FFFF); // PxSERR clear
        self.pw32(0x10, 0xFFFF_FFFF); // PxIS clear
        let mut cmd = self.pr32(0x18);
        cmd |= (1 << 1) | (1 << 2) | (1 << 4); // SUD | POD | FRE
        self.pw32(0x18, cmd);
        cmd |= 1; // ST
        self.pw32(0x18, cmd);
        let _ = spin_until_ms(2_000, || self.pr32(0x20) & 0x88 == 0);
    }

    fn read_sectors(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() < count * 512 {
            return Err("bad read size");
        }
        check_range(lba, count, self.capacity_sectors)?;
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            self.command(0x25, lba + done as u64, chunk as u16, false, chunk * 512)?; // READ DMA EXT
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(self.data_frames) as *const u8,
                    buf.as_mut_ptr().add(done * 512),
                    chunk * 512,
                );
            }
            done += chunk;
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        if buf.is_empty() || buf.len() % 512 != 0 {
            return Err("bad write size");
        }
        let count = buf.len() / 512;
        check_range(lba, count, self.capacity_sectors)?;
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(done * 512),
                    phys_to_virt(self.data_frames) as *mut u8,
                    chunk * 512,
                );
            }
            self.command(0x35, lba + done as u64, chunk as u16, true, chunk * 512)?; // WRITE DMA EXT
            done += chunk;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), &'static str> {
        self.command(0xEA, 0, 0, false, 0) // FLUSH CACHE EXT
    }
}

/// Stop a port's command engine (ST/FRE clear, CR/FR drained).
fn ahci_port_stop(abar: &Mmio, port: u32) -> bool {
    let base = 0x100 + port as u64 * 0x80;
    let mut cmd = abar.r32(base + 0x18);
    cmd &= !1; // ST
    abar.w32(base + 0x18, cmd);
    if !spin_until(|| abar.r32(base + 0x18) & (1 << 15) == 0) {
        return false; // CR still running
    }
    cmd = abar.r32(base + 0x18);
    cmd &= !(1 << 4); // FRE
    abar.w32(base + 0x18, cmd);
    spin_until(|| abar.r32(base + 0x18) & (1 << 14) == 0) // FR
}

/// Probe one AHCI controller; returns every SATA disk found on
/// its implemented ports (ATAPI and empty ports skipped).
fn ahci_probe(bus: u8, dev: u8, func: u8) -> Vec<BlockDev> {
    let mut out = Vec::new();
    let abar_phys = match pci_bar_mem(bus, dev, func, 0x24) {
        Some(b) if b != 0 => b,
        _ => {
            crate::klog!("[ahci] {:02x}:{:02x}.{} no ABAR", bus, dev, func);
            return out;
        }
    };
    pci_enable_mmio_dma(bus, dev, func);
    if !crate::kernel::map_mmio(abar_phys, 0x2000) {
        crate::klog!("[ahci] cannot map ABAR {:#x}", abar_phys);
        return out;
    }
    let abar = Mmio { base: abar_phys };
    // BIOS/OS handoff when the controller supports it.
    let cap2 = abar.r32(0x24);
    if cap2 & 1 != 0 {
        let bohc = abar.r32(0x28);
        abar.w32(0x28, bohc | (1 << 1)); // OOS: OS wants ownership
        let _ = spin_until(|| abar.r32(0x28) & 1 == 0); // BOS clear
    }
    // Enable AHCI mode, reset the HBA, re-enable. Interrupts
    // stay off (GHC.IE = 0): this driver polls.
    abar.w32(0x04, abar.r32(0x04) | (1 << 31));
    abar.w32(0x04, abar.r32(0x04) | 1); // HR
    if !spin_until(|| abar.r32(0x04) & 1 == 0) {
        crate::klog!("[ahci] HBA reset timeout");
        return out;
    }
    abar.w32(0x04, 1 << 31); // AE, IE off
    abar.w32(0x08, 0xFFFF_FFFF); // clear global IS
    let cap = abar.r32(0x00);
    let pi = abar.r32(0x0C);
    crate::klog!(
        "[ahci] controller {:02x}:{:02x}.{} abar={:#x} cap={:#x} ports_impl={:#x}",
        bus, dev, func, abar_phys, cap, pi
    );
    for port in 0..32u32 {
        if pi & (1 << port) == 0 {
            continue;
        }
        let base = 0x100 + port as u64 * 0x80;
        let mut ssts = abar.r32(base + 0x28);
        if ssts & 0xF != 3 {
            // 0.25.0: a drive that spun down or a link the
            // firmware left in a partial/slumber state may need
            // a COMRESET before DET reports communication.
            // Only when something is detected (DET=1) — an
            // empty port (DET=0) stays skipped, no 2 s stalls
            // per empty port at boot.
            if ssts & 0xF == 1 {
                abar.w32(base + 0x2C, 1);
                let deadline = crate::kernel::deadline_ms(2);
                while !crate::kernel::deadline_passed(deadline) {
                    core::hint::spin_loop();
                }
                abar.w32(base + 0x2C, 0);
                let _ = spin_until_ms(2_000, || abar.r32(base + 0x28) & 0xF == 3);
                abar.w32(base + 0x30, 0xFFFF_FFFF);
                ssts = abar.r32(base + 0x28);
            }
            if ssts & 0xF != 3 {
                continue; // no device / no PHY communication
            }
        }
        if !ahci_port_stop(&abar, port) {
            crate::klog!("[ahci] port {} stop timeout", port);
            continue;
        }
        let cmd_list = match alloc_frames(1) {
            Some(f) => f,
            None => continue,
        };
        let fis = match alloc_frames(1) {
            Some(f) => f,
            None => continue,
        };
        let cmd_table = match alloc_frames(1) {
            Some(f) => f,
            None => continue,
        };
        let data_frames = match alloc_frames(MAX_SECTORS_PER_REQ * 512 / 4096) {
            Some(f) => f,
            None => continue,
        };
        unsafe {
            ptr::write_bytes(phys_to_virt(cmd_list) as *mut u8, 0, 4096);
            ptr::write_bytes(phys_to_virt(fis) as *mut u8, 0, 4096);
            ptr::write_bytes(phys_to_virt(cmd_table) as *mut u8, 0, 4096);
        }
        abar.w32(base + 0x30, 0xFFFF_FFFF); // PxSERR clear
        abar.w32(base + 0x10, 0xFFFF_FFFF); // PxIS clear
        abar.w64(base + 0x00, cmd_list); // PxCLB
        abar.w64(base + 0x08, fis); // PxFB
        // Spin up + power on + FIS receive, then start engine.
        let mut cmd = abar.r32(base + 0x18);
        cmd |= (1 << 1) | (1 << 2) | (1 << 4); // SUD | POD | FRE
        abar.w32(base + 0x18, cmd);
        cmd |= 1; // ST
        abar.w32(base + 0x18, cmd);
        if !spin_until(|| abar.r32(base + 0x20) & 0x88 == 0) {
            crate::klog!("[ahci] port {} not ready (PxTFD={:#x})", port, abar.r32(base + 0x20));
            continue;
        }
        let sig = abar.r32(base + 0x24);
        if sig != 0x0000_0101 {
            crate::klog!("[ahci] port {} signature {:#010x} not a SATA disk, skipped", port, sig);
            continue;
        }
        let mut disk = AhciDisk {
            abar: Mmio { base: abar_phys },
            port,
            capacity_sectors: 0,
            model: String::new(),
            cmd_list,
            _fis: fis,
            cmd_table,
            data_frames,
        };
        // IDENTIFY DEVICE: model (words 27..47, byte-swapped),
        // LBA48 capacity (words 100..104), logical sector size
        // (word 106 bit 12 + words 117..119 when valid).
        if disk.command(0xEC, 0, 0, false, 512).is_err() {
            crate::klog!("[ahci] port {} IDENTIFY failed", port);
            continue;
        }
        let mut id = [0u8; 512];
        unsafe {
            ptr::copy_nonoverlapping(phys_to_virt(data_frames) as *const u8, id.as_mut_ptr(), 512);
        }
        let word = |i: usize| rd16(&id, i * 2) as u64;
        let mut model_raw = [0u8; 40];
        for i in 0..20 {
            let w = word(27 + i) as u16;
            model_raw[i * 2] = (w >> 8) as u8;
            model_raw[i * 2 + 1] = w as u8;
        }
        disk.model = trim_model(&model_raw);
        disk.capacity_sectors =
            word(100) | (word(101) << 16) | (word(102) << 32) | (word(103) << 48);
        if disk.capacity_sectors == 0 {
            // Fall back to the 28-bit capacity (words 60..62).
            disk.capacity_sectors = word(60) | (word(61) << 16);
        }
        let w106 = word(106);
        if w106 & 0xC000 == 0x4000 && w106 & (1 << 12) != 0 {
            let logical = (word(117) | (word(118) << 16)) as u32 * 2;
            if logical != 512 {
                crate::klog!(
                    "[ahci] port {} logical sector {} bytes, only 512 supported, skipped",
                    port, logical
                );
                continue;
            }
        }
        if disk.capacity_sectors == 0 {
            crate::klog!("[ahci] port {} reports zero capacity", port);
            continue;
        }
        crate::klog!(
            "[ahci] port {} disk '{}' {} sectors ({} MiB)",
            port,
            disk.model,
            disk.capacity_sectors,
            disk.capacity_sectors * 512 / (1024 * 1024)
        );
        out.push(BlockDev::Ahci(disk));
    }
    out
}

fn find_ahci_disks() -> Vec<BlockDev> {
    let mut out = Vec::new();
    pci_scan(|bus, dev, func, class| {
        if class == 0x010601 {
            out.extend(ahci_probe(bus, dev, func));
        }
    });
    out
}

// ---------------------------------------------------------------------------
// NVMe — polling, one IO queue pair, PRP data transfer
// ---------------------------------------------------------------------------

const NVME_QUEUE_ENTRIES: u32 = 64; // cap; smaller MQES adapts (0.25.0)

struct NvmeQueue {
    sq: u64, // submission queue frame (physical)
    cq: u64, // completion queue frame (physical)
    sq_tail: u32,
    cq_head: u32,
    cq_phase: u32,
    qid: u32,
    entries: u32, // min(MQES, NVME_QUEUE_ENTRIES)
}

struct NvmeDisk {
    bar: Mmio,
    doorbell_stride: u64, // bytes between doorbell registers
    admin: NvmeQueue,
    io: NvmeQueue,
    nsid: u32,
    capacity_sectors: u64,
    model: String,
    cid: u16,
    data_frames: u64, // DMA bounce buffer, 32 KiB
    prp_list: u64,    // PRP list frame for >8 KiB transfers
}

impl NvmeDisk {
    fn doorbell(&self, qid: u32, is_cq: bool) -> u64 {
        0x1000 + (2 * qid as u64 + is_cq as u64) * self.doorbell_stride
    }

    /// Submit one 64-byte command on `queue` (admin or IO) and
    /// poll its completion. Returns the completion DW0.
    /// `cmd` is filled by the caller except CID, which is
    /// stamped here. Non-zero status is an error, never a hang.
    fn submit(&mut self, io_queue: bool, cmd: &mut [u8; 64]) -> Result<u32, &'static str> {
        self.cid = self.cid.wrapping_add(1);
        let cid = self.cid;
        cmd[2..4].copy_from_slice(&cid.to_le_bytes());
        let (sq, cq, tail, qid) = {
            let q = if io_queue { &mut self.io } else { &mut self.admin };
            let slot = q.sq_tail;
            unsafe {
                ptr::copy_nonoverlapping(
                    cmd.as_ptr(),
                    (phys_to_virt(q.sq) as *mut u8).add(slot as usize * 64),
                    64,
                );
            }
            q.sq_tail = (q.sq_tail + 1) % q.entries;
            (q.sq, q.cq, q.sq_tail, q.qid)
        };
        let _ = sq;
        fence(Ordering::SeqCst);
        self.bar.w32(self.doorbell(qid, false), tail);
        // Poll the completion entry's phase bit.
        let mut result = 0u32;
        let mut status = 0u32;
        let mut done_cid = 0xFFFFu16;
        let completed = spin_until(|| {
            let q = if io_queue { &self.io } else { &self.admin };
            let entry = phys_to_virt(cq) as *const u8;
            let dw3 = unsafe {
                ptr::read_volatile(entry.add(q.cq_head as usize * 16 + 12) as *const u32)
            };
            if (dw3 >> 16) & 1 != q.cq_phase {
                return false;
            }
            result = unsafe {
                ptr::read_volatile(entry.add(q.cq_head as usize * 16) as *const u32)
            };
            done_cid = dw3 as u16;
            status = dw3 >> 17;
            true
        });
        if !completed {
            return Err("nvme command timeout");
        }
        fence(Ordering::SeqCst);
        {
            let q = if io_queue { &mut self.io } else { &mut self.admin };
            q.cq_head += 1;
            if q.cq_head == q.entries {
                q.cq_head = 0;
                q.cq_phase ^= 1;
            }
            let head = q.cq_head;
            self.bar.w32(self.doorbell(qid, true), head);
        }
        if done_cid != cid {
            crate::klog!("[nvme] completion cid {} != submitted {}", done_cid, cid);
            return Err("nvme completion mismatch");
        }
        if status != 0 {
            crate::klog!(
                "[nvme] opcode {:#04x} failed status={:#x} (sct={} sc={})",
                cmd[0],
                status,
                (status >> 8) & 7,
                status & 0xFF
            );
            return Err("nvme I/O error");
        }
        Ok(result)
    }

    fn admin_cmd(&mut self, opcode: u8, nsid: u32, prp1: u64, dw10: u32, dw11: u32) -> Result<u32, &'static str> {
        let mut cmd = [0u8; 64];
        cmd[0] = opcode;
        cmd[4..8].copy_from_slice(&nsid.to_le_bytes());
        cmd[24..32].copy_from_slice(&prp1.to_le_bytes());
        cmd[40..44].copy_from_slice(&dw10.to_le_bytes());
        cmd[44..48].copy_from_slice(&dw11.to_le_bytes());
        self.submit(false, &mut cmd)
    }

    /// One IO read/write/flush chunk through the bounce buffer.
    /// PRP1 is the first page; PRP2 is the second page or a PRP
    /// list covering the rest (bounce buffer is contiguous
    /// frames, so list entries are just consecutive pages).
    fn io_cmd(&mut self, opcode: u8, lba: u64, count: usize) -> Result<(), &'static str> {
        let mut cmd = [0u8; 64];
        cmd[0] = opcode;
        cmd[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        if count > 0 {
            let bytes = count * 512;
            let pages = bytes.div_ceil(4096);
            cmd[24..32].copy_from_slice(&self.data_frames.to_le_bytes()); // PRP1
            let prp2 = if pages == 1 {
                0
            } else if pages == 2 {
                self.data_frames + 4096
            } else {
                unsafe {
                    let list = phys_to_virt(self.prp_list) as *mut u64;
                    for i in 0..pages - 1 {
                        ptr::write_unaligned(
                            list.add(i),
                            self.data_frames + (i as u64 + 1) * 4096,
                        );
                    }
                }
                self.prp_list
            };
            cmd[32..40].copy_from_slice(&prp2.to_le_bytes()); // PRP2
            cmd[40..48].copy_from_slice(&lba.to_le_bytes()); // SLBA
            cmd[48..52].copy_from_slice(&((count as u32 - 1) & 0xFFFF).to_le_bytes()); // NLB
        }
        self.submit(true, &mut cmd)?;
        Ok(())
    }

    fn read_sectors(&mut self, lba: u64, count: usize, buf: &mut [u8]) -> Result<(), &'static str> {
        if buf.len() < count * 512 {
            return Err("bad read size");
        }
        check_range(lba, count, self.capacity_sectors)?;
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            self.io_cmd(0x02, lba + done as u64, chunk)?; // Read
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_virt(self.data_frames) as *const u8,
                    buf.as_mut_ptr().add(done * 512),
                    chunk * 512,
                );
            }
            done += chunk;
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        if buf.is_empty() || buf.len() % 512 != 0 {
            return Err("bad write size");
        }
        let count = buf.len() / 512;
        check_range(lba, count, self.capacity_sectors)?;
        let mut done = 0usize;
        while done < count {
            let chunk = (count - done).min(MAX_SECTORS_PER_REQ);
            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(done * 512),
                    phys_to_virt(self.data_frames) as *mut u8,
                    chunk * 512,
                );
            }
            self.io_cmd(0x01, lba + done as u64, chunk)?; // Write
            done += chunk;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), &'static str> {
        self.io_cmd(0x00, 0, 0) // Flush
    }
}

/// Probe one NVMe controller; returns namespace 1 as a disk
/// when it exists and uses 512-byte logical blocks.
fn nvme_probe(bus: u8, dev: u8, func: u8) -> Option<BlockDev> {
    let bar_phys = match pci_bar_mem(bus, dev, func, 0x10) {
        Some(b) if b != 0 => b,
        _ => {
            crate::klog!("[nvme] {:02x}:{:02x}.{} no BAR0", bus, dev, func);
            return None;
        }
    };
    pci_enable_mmio_dma(bus, dev, func);
    if !crate::kernel::map_mmio(bar_phys, 0x4000) {
        crate::klog!("[nvme] cannot map BAR {:#x}", bar_phys);
        return None;
    }
    let bar = Mmio { base: bar_phys };
    let cap = bar.r64(0x00);
    let mqes = (cap & 0xFFFF) as u32 + 1;
    let dstrd = ((cap >> 32) & 0xF) as u64;
    // CAP.TO (bits 31:24): controller timeout in 500 ms units
    // for RDY transitions; CAP.MPSMIN (bits 51:48): minimum
    // memory page size is 2^(12+MPSMIN). We program MPS=0
    // (4 KiB PRPs), so a controller demanding more is skipped
    // honestly instead of misbehaving (0.25.0).
    let cap_to_ms = (((cap >> 24) & 0xFF) as u64 + 1) * 500;
    let mpsmin = ((cap >> 48) & 0xF) as u32;
    if mpsmin > 0 {
        crate::klog!("[nvme] MPSMIN {} (page >4 KiB) unsupported, skipped", mpsmin);
        return None;
    }
    let entries = mqes.min(NVME_QUEUE_ENTRIES);
    if entries < 2 {
        crate::klog!("[nvme] MQES {} too small", mqes);
        return None;
    }
    // Doorbells for admin+IO queues must be inside the mapping
    // even with a large DSTRD stride (0.25.0).
    let db_end = 0x1000 + 4 * (4u64 << dstrd);
    if db_end > 0x4000 && !crate::kernel::map_mmio(bar_phys, db_end) {
        crate::klog!("[nvme] cannot map doorbells at {:#x}", bar_phys);
        return None;
    }
    crate::klog!(
        "[nvme] controller {:02x}:{:02x}.{} bar={:#x} cap={:#x} mqes={} dstrd={}",
        bus, dev, func, bar_phys, cap, mqes, dstrd
    );
    // Disable, wait for RDY=0, set up admin queues, enable.
    bar.w32(0x14, 0); // CC.EN=0
    if !spin_until_ms(cap_to_ms, || bar.r32(0x1C) & 1 == 0) {
        crate::klog!("[nvme] disable timeout");
        return None;
    }
    let admin_sq = alloc_frames(1)?;
    let admin_cq = alloc_frames(1)?;
    let io_sq = alloc_frames(1)?;
    let io_cq = alloc_frames(1)?;
    let data_frames = alloc_frames(MAX_SECTORS_PER_REQ * 512 / 4096)?;
    let prp_list = alloc_frames(1)?;
    for f in [admin_sq, admin_cq, io_sq, io_cq, prp_list] {
        unsafe { ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, 4096) };
    }
    let qsize0 = entries - 1;
    bar.w32(0x24, qsize0 | (qsize0 << 16)); // AQA: ACQS | ASQS
    bar.w64(0x28, admin_sq); // ASQ
    bar.w64(0x30, admin_cq); // ACQ
    // CC: EN=1, CSS=0 (NVM), MPS=0 (4 KiB), IOSQES=6 (64 B),
    // IOCQES=4 (16 B).
    bar.w32(0x14, 1 | (6 << 16) | (4 << 20));
    if !spin_until_ms(cap_to_ms, || bar.r32(0x1C) & 1 == 1) {
        crate::klog!("[nvme] enable timeout (CSTS={:#x})", bar.r32(0x1C));
        return None;
    }
    let mut disk = NvmeDisk {
        bar: Mmio { base: bar_phys },
        doorbell_stride: 4u64 << dstrd,
        admin: NvmeQueue { sq: admin_sq, cq: admin_cq, sq_tail: 0, cq_head: 0, cq_phase: 1, qid: 0, entries },
        io: NvmeQueue { sq: io_sq, cq: io_cq, sq_tail: 0, cq_head: 0, cq_phase: 1, qid: 1, entries },
        nsid: 1,
        capacity_sectors: 0,
        model: String::new(),
        cid: 0,
        data_frames,
        prp_list,
    };
    // Identify Controller (CNS=1): model number at bytes 24..64.
    // The identify buffer reuses the bounce buffer's first page.
    if let Err(e) = disk.admin_cmd(0x06, 0, data_frames, 1, 0) {
        crate::klog!("[nvme] identify controller failed: {}", e);
        return None;
    }
    let mut id = [0u8; 512];
    unsafe {
        ptr::copy_nonoverlapping(phys_to_virt(data_frames) as *const u8, id.as_mut_ptr(), 512);
    }
    disk.model = trim_model(&id[24..64]);
    // One IO queue pair: Set Features (Number of Queues = 1/1),
    // then Create IO CQ, then Create IO SQ.
    if let Err(e) = disk.admin_cmd(0x09, 0, 0, 7, 0) {
        crate::klog!("[nvme] set number of queues failed: {}", e);
        return None;
    }
    // Create IO CQ: QID=1, QSIZE, PC=1, IEN=0 (polling).
    if let Err(e) = disk.admin_cmd(0x05, 0, io_cq, 1 | (qsize0 << 16), 1) {
        crate::klog!("[nvme] create IO CQ failed: {}", e);
        return None;
    }
    // Create IO SQ: QID=1, QSIZE, PC=1, CQID=1.
    if let Err(e) = disk.admin_cmd(0x01, 0, io_sq, 1 | (qsize0 << 16), 1 | (1 << 16)) {
        crate::klog!("[nvme] create IO SQ failed: {}", e);
        return None;
    }
    // Identify Namespace 1 (CNS=0): NSZE at 0, FLBAS at 26,
    // LBAF entries at 128 (MS u16, LBADS u8, RP u8).
    if let Err(e) = disk.admin_cmd(0x06, 1, data_frames, 0, 0) {
        crate::klog!("[nvme] identify namespace 1 failed: {}", e);
        return None;
    }
    unsafe {
        ptr::copy_nonoverlapping(phys_to_virt(data_frames) as *const u8, id.as_mut_ptr(), 512);
    }
    let nsze = u64::from_le_bytes(id[0..8].try_into().unwrap());
    let flbas = id[26] & 0xF;
    let lbaf_off = 128 + flbas as usize * 4;
    let lbads = id[lbaf_off + 2];
    if nsze == 0 {
        crate::klog!("[nvme] namespace 1 has zero size");
        return None;
    }
    if lbads != 9 {
        crate::klog!(
            "[nvme] namespace logical block 2^{} bytes, only 512 supported, skipped",
            lbads
        );
        return None;
    }
    disk.capacity_sectors = nsze;
    crate::klog!(
        "[nvme] ns1 '{}' {} sectors ({} MiB)",
        disk.model,
        disk.capacity_sectors,
        disk.capacity_sectors * 512 / (1024 * 1024)
    );
    Some(BlockDev::Nvme(disk))
}

fn find_nvme_disks() -> Vec<BlockDev> {
    let mut out = Vec::new();
    pci_scan(|bus, dev, func, class| {
        if class == 0x010802 {
            if let Some(d) = nvme_probe(bus, dev, func) {
                out.push(d);
            }
        }
    });
    out
}

// ---------------------------------------------------------------------------
// FAT12/16/32 parser + writer
// ---------------------------------------------------------------------------

/// Filesystem error, mapped to errno by the syscall layer and to a
/// message by the shell. On-disk corruption is `Corrupt`, device
/// failure is `Io`; neither ever panics the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    IsDir,
    NotDir,
    NotEmpty,
    NoSpace,
    Exists,
    Invalid,
    Loop,
    TooLarge,
    Io,
    Corrupt(&'static str),
}

impl FsError {
    pub fn message(self) -> &'static str {
        match self {
            FsError::NotFound => "no such file or directory",
            FsError::IsDir => "is a directory",
            FsError::NotDir => "not a directory",
            FsError::NotEmpty => "directory not empty",
            FsError::NoSpace => "no space left on device",
            FsError::Exists => "file exists",
            FsError::Invalid => "invalid argument (names must be 8.3 for create)",
            FsError::Loop => "too many levels of symbolic links",
            FsError::TooLarge => "file too large",
            FsError::Io => "disk I/O error",
            FsError::Corrupt(why) => why,
        }
    }
    /// Negative errno for the syscall ABI.
    pub fn errno(self) -> i64 {
        match self {
            FsError::NotFound => -2,   // ENOENT
            FsError::Io | FsError::Corrupt(_) => -5, // EIO
            FsError::Exists => -17,    // EEXIST
            FsError::NotDir => -20,    // ENOTDIR
            FsError::IsDir => -21,     // EISDIR
            FsError::NotEmpty => -39,  // ENOTEMPTY
            FsError::Invalid => -22,   // EINVAL
            FsError::Loop => -40,      // ELOOP
            FsError::TooLarge => -27,  // EFBIG
            FsError::NoSpace => -28,   // ENOSPC
        }
    }
}

type FsResult<T> = Result<T, FsError>;

/// Symlink storage (0.17.0). FAT has no native symlinks, so a
/// MuseOS symlink is a regular file carrying the hidden (0x02)
/// and system (0x04) attributes — a combination nothing else in
/// MuseOS creates — whose content is SYMLINK_MAGIC followed by
/// the target path. On another OS the disk shows a hidden system
/// file containing that text; it is not a Windows shortcut or a
/// POSIX symlink there (documented interop limit). A file that
/// has both attributes but no magic is treated as corrupt.
pub const SYMLINK_MAGIC: &[u8] = b"MUSELNK1\n";
const SYMLINK_ATTR_MASK: u8 = 0x02 | 0x04;
const SYMLINK_ATTR: u8 = 0x20 | SYMLINK_ATTR_MASK; // archive+hidden+system
const MAX_SYMLINK_DEPTH: usize = 8;

fn io_err(_: &'static str) -> FsError {
    FsError::Io
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

impl FatKind {
    fn name(self) -> &'static str {
        match self {
            FatKind::Fat12 => "FAT12",
            FatKind::Fat16 => "FAT16",
            FatKind::Fat32 => "FAT32",
        }
    }
    fn eoc(self) -> u32 {
        match self {
            FatKind::Fat12 => 0x0FF8,
            FatKind::Fat16 => 0xFFF8,
            FatKind::Fat32 => 0x0FFF_FFF8,
        }
    }
}

#[derive(Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    /// MuseOS symlink (0.17.0): a regular file with the
    /// hidden+system attributes whose content is
    /// "MUSELNK1\n<target>". See SYMLINK_MAGIC below.
    pub is_symlink: bool,
    pub attr: u8,
    pub size: u32,
    first_cluster: u32,
    /// Cluster of the containing directory (0 = root region / FAT32
    /// root cluster), and byte offsets of this entry and of its LFN
    /// entry run within that directory's raw bytes. The write path
    /// uses these to update/delete the entry in place.
    dir_cluster: u32,
    entry_off: usize,
    lfn_off: usize,
}

struct Fat {
    kind: FatKind,
    part_lba: u64,
    sec_per_clus: u32,
    nfats: u64,
    fat_size: u64, // sectors per FAT copy
    fat_start: u64,  // LBA of first FAT (absolute)
    root_start: u64, // LBA of root dir region (FAT12/16)
    root_sectors: u64,
    root_cluster: u32, // FAT32
    data_start: u64,   // LBA of cluster 2
    clusters: u32,
}

fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

impl Fat {
    /// Parse a BPB in `bs` (sector at absolute LBA `part_lba`).
    fn parse_bpb(bs: &[u8], part_lba: u64) -> Result<Fat, &'static str> {
        if bs.len() < 512 || bs[510] != 0x55 || bs[511] != 0xAA {
            return Err("no boot sector signature");
        }
        let bytes_per_sector = rd16(bs, 11) as u32;
        if bytes_per_sector != 512 {
            return Err("only 512-byte sectors supported");
        }
        let sec_per_clus = bs[13] as u32;
        if sec_per_clus == 0 || sec_per_clus > 128 || !sec_per_clus.is_power_of_two() {
            return Err("bad sectors-per-cluster");
        }
        let reserved = rd16(bs, 14) as u64;
        let nfats = bs[16] as u64;
        let root_entries = rd16(bs, 17) as u64;
        let total16 = rd16(bs, 19) as u64;
        let fat_size16 = rd16(bs, 22) as u64;
        let total32 = rd32(bs, 32) as u64;
        let fat_size32 = rd32(bs, 36) as u64;
        if reserved == 0 || nfats == 0 || nfats > 4 {
            return Err("bad reserved/FAT count");
        }
        let total_sectors = if total16 != 0 { total16 } else { total32 };
        let fat_size = if fat_size16 != 0 { fat_size16 } else { fat_size32 };
        if total_sectors == 0 || fat_size == 0 {
            return Err("zero total sectors or FAT size");
        }
        let root_sectors = (root_entries * 32).div_ceil(512);
        let fat_start = part_lba + reserved;
        let root_start = fat_start + nfats * fat_size;
        let data_start = root_start + root_sectors;
        let data_sectors = total_sectors
            .checked_sub(reserved + nfats * fat_size + root_sectors)
            .ok_or("BPB layout exceeds volume")?;
        let clusters = (data_sectors / sec_per_clus as u64) as u32;
        let kind = if clusters < 4085 {
            FatKind::Fat12
        } else if clusters < 65525 {
            FatKind::Fat16
        } else {
            FatKind::Fat32
        };
        let root_cluster = if kind == FatKind::Fat32 {
            let rc = rd32(bs, 44);
            if rc < 2 || rc >= clusters + 2 {
                return Err("bad FAT32 root cluster");
            }
            rc
        } else {
            if root_entries == 0 {
                return Err("FAT12/16 with no root directory");
            }
            0
        };
        Ok(Fat {
            kind,
            part_lba,
            sec_per_clus,
            nfats,
            fat_size,
            fat_start,
            root_start,
            root_sectors,
            root_cluster,
            data_start,
            clusters,
        })
    }

    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.data_start + (cluster as u64 - 2) * self.sec_per_clus as u64
    }

    fn valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster < self.clusters + 2
    }

    /// Next cluster in the chain, reading the FAT from disk.
    fn next_cluster(&self, blk: &mut BlockDev, cluster: u32) -> FsResult<u32> {
        let mut sector = [0u8; 512];
        match self.kind {
            FatKind::Fat12 => {
                let off = cluster as u64 + cluster as u64 / 2;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector).map_err(io_err)?;
                let mut val = rd16(&sector, (off % 512) as usize) as u32;
                if off % 512 == 511 {
                    // Entry straddles the sector boundary.
                    let mut next = [0u8; 512];
                    blk.read_sectors(self.fat_start + off / 512 + 1, 1, &mut next).map_err(io_err)?;
                    val = (val & 0xFF) | ((next[0] as u32) << 8);
                }
                Ok(if cluster & 1 != 0 { val >> 4 } else { val & 0x0FFF })
            }
            FatKind::Fat16 => {
                let off = cluster as u64 * 2;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector).map_err(io_err)?;
                Ok(rd16(&sector, (off % 512) as usize) as u32)
            }
            FatKind::Fat32 => {
                let off = cluster as u64 * 4;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector).map_err(io_err)?;
                Ok(rd32(&sector, (off % 512) as usize) & 0x0FFF_FFFF)
            }
        }
    }

    /// Read a whole cluster chain into memory (bounded by `max`).
    fn read_chain(
        &self,
        blk: &mut BlockDev,
        first: u32,
        max: usize,
    ) -> FsResult<Vec<u8>> {
        let mut out = Vec::new();
        let clus_bytes = self.sec_per_clus as usize * 512;
        let mut cluster = first;
        let mut hops = 0u32;
        while self.valid_cluster(cluster) {
            hops += 1;
            if hops > self.clusters + 2 {
                return Err(FsError::Corrupt("cluster chain loops"));
            }
            if out.len() + clus_bytes > max {
                return Err(FsError::TooLarge);
            }
            let start = out.len();
            out.resize(start + clus_bytes, 0);
            blk.read_sectors(
                self.cluster_lba(cluster),
                self.sec_per_clus as usize,
                &mut out[start..],
            )
            .map_err(io_err)?;
            let next = self.next_cluster(blk, cluster)?;
            if next >= self.kind.eoc() {
                return Ok(out);
            }
            if next < 2 {
                return Err(FsError::Corrupt("cluster chain hits free/reserved cluster"));
            }
            cluster = next;
        }
        Err(FsError::Corrupt("cluster out of range"))
    }


    /// Raw directory bytes for root (cluster 0) or a subdirectory.
    fn read_dir_raw(
        &self,
        blk: &mut BlockDev,
        first_cluster: u32,
    ) -> FsResult<Vec<u8>> {
        const MAX_DIR_BYTES: usize = 1024 * 1024;
        if first_cluster == 0 {
            if self.kind == FatKind::Fat32 {
                return self.read_chain(blk, self.root_cluster, MAX_DIR_BYTES);
            }
            let sectors = self.root_sectors as usize;
            let mut out = alloc::vec![0u8; sectors * 512];
            // Chunked: read_sectors handles the bounce-buffer limit.
            blk.read_sectors(self.root_start, sectors, &mut out).map_err(io_err)?;
            Ok(out)
        } else {
            self.read_chain(blk, first_cluster, MAX_DIR_BYTES)
        }
    }

    fn list_dir(
        &self,
        blk: &mut BlockDev,
        first_cluster: u32,
    ) -> FsResult<Vec<DirEntry>> {
        let raw = self.read_dir_raw(blk, first_cluster)?;
        let mut entries = Vec::new();
        let mut lfn: Vec<u16> = Vec::new();
        let mut lfn_expected: u8 = 0;
        let mut lfn_off = usize::MAX;
        for (idx, chunk) in raw.chunks_exact(32).enumerate() {
            let entry_off = idx * 32;
            let first = chunk[0];
            if first == 0x00 {
                break; // end of directory
            }
            if first == 0xE5 {
                lfn.clear();
                lfn_expected = 0;
                lfn_off = usize::MAX;
                continue; // deleted
            }
            let attr = chunk[11];
            if attr == 0x0F {
                // Long-file-name entry.
                let seq = first & 0x1F;
                let is_last = first & 0x40 != 0;
                if is_last {
                    lfn.clear();
                    lfn_expected = seq;
                    lfn_off = entry_off;
                }
                if seq == 0 || seq != lfn_expected || seq > 20 {
                    lfn.clear();
                    lfn_expected = 0;
                    lfn_off = usize::MAX;
                    continue;
                }
                lfn_expected = seq - 1;
                // Chars live at 1..11, 14..26, 28..32 (UTF-16LE).
                let mut chars: Vec<u16> = Vec::new();
                for &(a, b) in &[(1usize, 11usize), (14, 26), (28, 32)] {
                    let mut i = a;
                    while i < b {
                        chars.push(rd16(chunk, i));
                        i += 2;
                    }
                }
                // Entries arrive last-part-first; prepend this part.
                let pos = (seq as usize - 1) * 13;
                if lfn.len() < pos + chars.len() {
                    lfn.resize(pos + chars.len(), 0);
                }
                lfn[pos..pos + chars.len()].copy_from_slice(&chars);
                continue;
            }
            if attr & 0x08 != 0 {
                lfn.clear();
                lfn_expected = 0;
                lfn_off = usize::MAX;
                continue; // volume label
            }
            let name = if !lfn.is_empty() && lfn_expected == 0 {
                let mut s = String::new();
                for &c in &lfn {
                    if c == 0 || c == 0xFFFF {
                        break;
                    }
                    s.push(if (0x20..0x7F).contains(&c) {
                        c as u8 as char
                    } else {
                        '?'
                    });
                }
                s
            } else {
                format_83(chunk)
            };
            let this_lfn_off = if lfn_off == usize::MAX { entry_off } else { lfn_off };
            lfn.clear();
            lfn_expected = 0;
            lfn_off = usize::MAX;
            if name.is_empty() {
                continue;
            }
            let cluster_hi = if self.kind == FatKind::Fat32 {
                (rd16(chunk, 20) as u32) << 16
            } else {
                0
            };
            entries.push(DirEntry {
                name,
                is_dir: attr & 0x10 != 0,
                is_symlink: attr & 0x10 == 0 && attr & SYMLINK_ATTR_MASK == SYMLINK_ATTR_MASK,
                attr,
                size: rd32(chunk, 28),
                first_cluster: cluster_hi | rd16(chunk, 26) as u32,
                dir_cluster: first_cluster,
                entry_off,
                lfn_off: this_lfn_off,
            });
        }
        Ok(entries)
    }

    /// Read a symlink entry's target. The on-disk format is a
    /// regular file with hidden+system attributes containing
    /// SYMLINK_MAGIC + the target path (no NUL). A file with the
    /// attributes but no magic is corrupt, not a plain file:
    /// silently treating it as data would hide the damage.
    fn read_link_target(&self, blk: &mut BlockDev, entry: &DirEntry) -> FsResult<String> {
        if entry.size as usize <= SYMLINK_MAGIC.len() || entry.size > 1024 {
            return Err(FsError::Corrupt("symlink file has bad size"));
        }
        if !self.valid_cluster(entry.first_cluster) {
            return Err(FsError::Corrupt("symlink has invalid first cluster"));
        }
        let mut data = self.read_chain(blk, entry.first_cluster, 2048)?;
        data.truncate(entry.size as usize);
        if !data.starts_with(SYMLINK_MAGIC) {
            return Err(FsError::Corrupt("symlink file missing MUSELNK1 magic"));
        }
        let target = &data[SYMLINK_MAGIC.len()..];
        match core::str::from_utf8(target) {
            Ok(t) if !t.is_empty() && !t.contains('\0') => Ok(String::from(t)),
            _ => Err(FsError::Corrupt("symlink target is not valid UTF-8")),
        }
    }

    /// Resolve `path` following symlinks in every component,
    /// including the final one. Root is a synthetic dir entry
    /// with first_cluster 0.
    fn resolve(&self, blk: &mut BlockDev, path: &str) -> FsResult<DirEntry> {
        self.resolve_mode(blk, path, true)
    }

    /// Resolve `path` following symlinks in parent components
    /// only; the final component is returned as-is (lstat,
    /// readlink, unlink, rename semantics).
    fn resolve_nofollow(&self, blk: &mut BlockDev, path: &str) -> FsResult<DirEntry> {
        self.resolve_mode(blk, path, false)
    }

    fn resolve_mode(
        &self,
        blk: &mut BlockDev,
        path: &str,
        follow_final: bool,
    ) -> FsResult<DirEntry> {
        Ok(self.resolve_mode_path(blk, path, follow_final)?.0)
    }

    /// Like resolve_mode, plus the canonical absolute path of
    /// the resolved entry (symlinks expanded, caller's
    /// spelling per component). Open handles remember this so dirfd/fchdir
    /// through a symlinked directory land in the real place.
    fn resolve_mode_path(
        &self,
        blk: &mut BlockDev,
        path: &str,
        follow_final: bool,
    ) -> FsResult<(DirEntry, String)> {
        // Component stack, rewritten in place when a symlink is
        // followed: the target's components replace the link
        // component and resolution restarts from the root (for
        // absolute targets) or from the link's parent directory
        // path (relative targets). ".." is handled lexically
        // against the accumulated path, clamped at the root;
        // the on-disk "." / ".." entries are never consulted,
        // which keeps symlink + ".." semantics physical enough
        // for a single-volume FAT (documented).
        let mut comps: Vec<String> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
        let mut links_followed = 0usize;
        'restart: loop {
            let mut current = DirEntry {
                name: String::from("/"),
                is_dir: true,
                is_symlink: false,
                attr: 0x10,
                size: 0,
                first_cluster: 0,
                dir_cluster: 0,
                entry_off: usize::MAX,
                lfn_off: usize::MAX,
            };
            // Canonical path of `current` (for relative targets).
            let mut cur_path: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < comps.len() {
                let part = comps[i].clone();
                if part == "." {
                    i += 1;
                    continue;
                }
                if part == ".." {
                    cur_path.pop();
                    // Re-resolve the shortened path from scratch;
                    // it contains no ".." and any symlinks in it
                    // were already followed to get here, but a
                    // fresh walk is simpler and always correct.
                    let mut rest: Vec<String> = cur_path.clone();
                    rest.extend_from_slice(&comps[i + 1..]);
                    comps = rest;
                    continue 'restart;
                }
                if !current.is_dir {
                    return Err(FsError::NotDir);
                }
                let entries = self.list_dir(blk, current.first_cluster)?;
                let found = entries
                    .into_iter()
                    .find(|e| e.name.eq_ignore_ascii_case(&part));
                let entry = match found {
                    Some(e) => e,
                    None => return Err(FsError::NotFound),
                };
                let is_final = comps[i + 1..].iter().all(|c| c == ".");
                if entry.is_symlink && (!is_final || follow_final) {
                    links_followed += 1;
                    if links_followed > MAX_SYMLINK_DEPTH {
                        return Err(FsError::Loop);
                    }
                    let target = self.read_link_target(blk, &entry)?;
                    let mut rest: Vec<String> = Vec::new();
                    if !target.starts_with('/') {
                        rest.extend(cur_path.iter().cloned());
                    }
                    rest.extend(
                        target
                            .split('/')
                            .filter(|p| !p.is_empty())
                            .map(String::from),
                    );
                    rest.extend_from_slice(&comps[i + 1..]);
                    comps = rest;
                    continue 'restart;
                }
                // Keep the caller's spelling (FAT lookup is
                // case-insensitive; cwd echoes input, so
                // chdir("/lib") reports "/lib", not "/LIB").
                // Symlink-target components keep target spelling.
                cur_path.push(part.clone());
                current = entry;
                i += 1;
            }
            let canon = alloc::format!("/{}", cur_path.join("/"));
            return Ok((current, canon));
        }
    }
    // -----------------------------------------------------------------
    // Write path. Strategy: load the whole FAT into memory, mutate
    // it there, write data clusters first, then store every FAT copy,
    // then update the directory entry, then flush. No journaling: a
    // crash mid-write can corrupt the volume (documented limit), but
    // every structure is validated so a corrupt volume errors out
    // instead of panicking.
    // -----------------------------------------------------------------

    fn cluster_bytes(&self) -> usize {
        self.sec_per_clus as usize * 512
    }

    fn load_fat(&self, blk: &mut BlockDev) -> FsResult<Vec<u8>> {
        if self.fat_size > 16384 {
            return Err(FsError::Corrupt("FAT too large to load"));
        }
        let mut bytes = alloc::vec![0u8; self.fat_size as usize * 512];
        blk.read_sectors(self.fat_start, self.fat_size as usize, &mut bytes)
            .map_err(io_err)?;
        Ok(bytes)
    }

    fn store_fat(&self, blk: &mut BlockDev, bytes: &[u8]) -> FsResult<()> {
        for copy in 0..self.nfats {
            blk.write_sectors(self.fat_start + copy * self.fat_size, bytes)
                .map_err(io_err)?;
        }
        blk.flush().map_err(io_err)
    }

    fn fat_get(&self, fat: &[u8], cluster: u32) -> u32 {
        match self.kind {
            FatKind::Fat12 => {
                let off = cluster as usize + cluster as usize / 2;
                if off + 1 >= fat.len() {
                    return 0x0FFF;
                }
                let v = rd16(fat, off) as u32;
                if cluster & 1 != 0 { v >> 4 } else { v & 0x0FFF }
            }
            FatKind::Fat16 => {
                let off = cluster as usize * 2;
                if off + 1 >= fat.len() {
                    return 0xFFFF;
                }
                rd16(fat, off) as u32
            }
            FatKind::Fat32 => {
                let off = cluster as usize * 4;
                if off + 3 >= fat.len() {
                    return 0x0FFF_FFFF;
                }
                rd32(fat, off) & 0x0FFF_FFFF
            }
        }
    }

    fn fat_set(&self, fat: &mut [u8], cluster: u32, val: u32) {
        match self.kind {
            FatKind::Fat12 => {
                let off = cluster as usize + cluster as usize / 2;
                if off + 1 >= fat.len() {
                    return;
                }
                let cur = rd16(fat, off);
                let new = if cluster & 1 != 0 {
                    (cur & 0x000F) | ((val as u16 & 0x0FFF) << 4)
                } else {
                    (cur & 0xF000) | (val as u16 & 0x0FFF)
                };
                fat[off..off + 2].copy_from_slice(&new.to_le_bytes());
            }
            FatKind::Fat16 => {
                let off = cluster as usize * 2;
                if off + 1 < fat.len() {
                    fat[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes());
                }
            }
            FatKind::Fat32 => {
                let off = cluster as usize * 4;
                if off + 3 < fat.len() {
                    let cur = rd32(fat, off);
                    let new = (cur & 0xF000_0000) | (val & 0x0FFF_FFFF);
                    fat[off..off + 4].copy_from_slice(&new.to_le_bytes());
                }
            }
        }
    }

    fn eoc_value(&self) -> u32 {
        match self.kind {
            FatKind::Fat12 => 0x0FFF,
            FatKind::Fat16 => 0xFFFF,
            FatKind::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// Cluster chain from an in-memory FAT (bounded, validated).
    fn chain_from_fat(&self, fat: &[u8], first: u32) -> FsResult<Vec<u32>> {
        let mut chain = Vec::new();
        let mut cluster = first;
        while self.valid_cluster(cluster) {
            chain.push(cluster);
            if chain.len() as u32 > self.clusters + 2 {
                return Err(FsError::Corrupt("cluster chain loops"));
            }
            let next = self.fat_get(fat, cluster);
            if next >= self.kind.eoc() {
                return Ok(chain);
            }
            if next < 2 {
                return Err(FsError::Corrupt("cluster chain hits free cluster"));
            }
            cluster = next;
        }
        if first == 0 {
            return Ok(chain);
        }
        Err(FsError::Corrupt("cluster out of range"))
    }

    /// Allocate one free cluster: mark EOC in `fat`, zero its data.
    fn alloc_cluster(&self, blk: &mut BlockDev, fat: &mut [u8]) -> FsResult<u32> {
        for cluster in 2..self.clusters + 2 {
            if self.fat_get(fat, cluster) == 0 {
                self.fat_set(fat, cluster, self.eoc_value());
                let zeros = alloc::vec![0u8; self.cluster_bytes()];
                blk.write_sectors(self.cluster_lba(cluster), &zeros)
                    .map_err(io_err)?;
                return Ok(cluster);
            }
        }
        Err(FsError::NoSpace)
    }

    fn free_chain(&self, fat: &mut [u8], first: u32) {
        let mut cluster = first;
        let mut hops = 0u32;
        while self.valid_cluster(cluster) {
            hops += 1;
            if hops > self.clusters + 2 {
                break;
            }
            let next = self.fat_get(fat, cluster);
            self.fat_set(fat, cluster, 0);
            if next >= self.kind.eoc() || next < 2 {
                break;
            }
            cluster = next;
        }
    }

    /// Write raw directory bytes back (root region or subdir chain).
    fn write_dir_raw(
        &self,
        blk: &mut BlockDev,
        dir_cluster: u32,
        raw: &[u8],
    ) -> FsResult<()> {
        if dir_cluster == 0 && self.kind != FatKind::Fat32 {
            if raw.len() != self.root_sectors as usize * 512 {
                return Err(FsError::Corrupt("root dir size mismatch"));
            }
            blk.write_sectors(self.root_start, raw).map_err(io_err)?;
        } else {
            let first = if dir_cluster == 0 {
                self.root_cluster
            } else {
                dir_cluster
            };
            let fat = self.load_fat(blk)?;
            let chain = self.chain_from_fat(&fat, first)?;
            let cb = self.cluster_bytes();
            if raw.len() > chain.len() * cb {
                return Err(FsError::Corrupt("dir raw larger than chain"));
            }
            for (i, &cluster) in chain.iter().enumerate() {
                let start = i * cb;
                if start >= raw.len() {
                    break;
                }
                let end = (start + cb).min(raw.len());
                // Partial last cluster: pad to a full cluster write
                // with what is already on disk beyond raw.len().
                if end - start == cb {
                    blk.write_sectors(self.cluster_lba(cluster), &raw[start..end])
                        .map_err(io_err)?;
                } else {
                    let mut buf = alloc::vec![0u8; cb];
                    blk.read_sectors(
                        self.cluster_lba(cluster),
                        self.sec_per_clus as usize,
                        &mut buf,
                    )
                    .map_err(io_err)?;
                    buf[..end - start].copy_from_slice(&raw[start..end]);
                    blk.write_sectors(self.cluster_lba(cluster), &buf)
                        .map_err(io_err)?;
                }
            }
        }
        blk.flush().map_err(io_err)
    }

    /// DOS date/time from the RTC, clamped to the FAT range.
    fn dos_timestamp() -> (u16, u16) {
        let (y, mo, d, h, mi, sec) = crate::kernel::rtc_time();
        let year = y.clamp(1980, 2107);
        let date = (((year - 1980) as u16) << 9)
            | ((mo.clamp(1, 12) as u16) << 5)
            | (d.clamp(1, 31) as u16);
        let time = ((h.min(23) as u16) << 11)
            | ((mi.min(59) as u16) << 5)
            | ((sec.min(59) / 2) as u16);
        (date, time)
    }

    fn stamp_entry(entry: &mut [u8]) {
        let (date, time) = Self::dos_timestamp();
        entry[14..16].copy_from_slice(&time.to_le_bytes()); // create time
        entry[16..18].copy_from_slice(&date.to_le_bytes()); // create date
        entry[18..20].copy_from_slice(&date.to_le_bytes()); // access date
        entry[22..24].copy_from_slice(&time.to_le_bytes()); // write time
        entry[24..26].copy_from_slice(&date.to_le_bytes()); // write date
    }

    /// Re-read a file's directory entry (size/cluster may have moved
    /// under us if another fd wrote the same file).
    fn refresh_entry(
        &self,
        blk: &mut BlockDev,
        dir_cluster: u32,
        entry_off: usize,
    ) -> FsResult<(u32, u32, bool)> {
        let raw = self.read_dir_raw(blk, dir_cluster)?;
        let chunk = raw
            .get(entry_off..entry_off + 32)
            .ok_or(FsError::Corrupt("dir entry offset out of range"))?;
        if chunk[0] == 0xE5 || chunk[0] == 0x00 {
            return Err(FsError::NotFound);
        }
        let hi = if self.kind == FatKind::Fat32 {
            (rd16(chunk, 20) as u32) << 16
        } else {
            0
        };
        Ok((
            hi | rd16(chunk, 26) as u32,
            rd32(chunk, 28),
            chunk[11] & 0x10 != 0,
        ))
    }

    /// Patch first-cluster + size (+ write timestamp) in place.
    fn update_entry(
        &self,
        blk: &mut BlockDev,
        dir_cluster: u32,
        entry_off: usize,
        first_cluster: u32,
        size: u32,
    ) -> FsResult<()> {
        let mut raw = self.read_dir_raw(blk, dir_cluster)?;
        let chunk = raw
            .get_mut(entry_off..entry_off + 32)
            .ok_or(FsError::Corrupt("dir entry offset out of range"))?;
        if chunk[0] == 0xE5 || chunk[0] == 0x00 {
            return Err(FsError::NotFound);
        }
        chunk[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        chunk[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        chunk[28..32].copy_from_slice(&size.to_le_bytes());
        let (date, time) = Self::dos_timestamp();
        chunk[22..24].copy_from_slice(&time.to_le_bytes());
        chunk[24..26].copy_from_slice(&date.to_le_bytes());
        self.write_dir_raw(blk, dir_cluster, &raw)
    }

    /// Create a directory entry in `parent` (8.3 name only). Grows a
    /// subdirectory chain when full; the FAT12/16 root region is
    /// fixed-size and reports NoSpace. Returns entry offset.
    fn create_entry(
        &self,
        blk: &mut BlockDev,
        parent: &DirEntry,
        name11: &[u8; 11],
        attr: u8,
        first_cluster: u32,
        size: u32,
    ) -> FsResult<usize> {
        let dir_cluster = parent.first_cluster;
        let mut raw = self.read_dir_raw(blk, dir_cluster)?;
        let mut slot = None;
        for (idx, chunk) in raw.chunks_exact(32).enumerate() {
            if chunk[0] == 0x00 || chunk[0] == 0xE5 {
                slot = Some(idx * 32);
                break;
            }
        }
        let slot = match slot {
            Some(s) => s,
            None => {
                if dir_cluster == 0 && self.kind != FatKind::Fat32 {
                    return Err(FsError::NoSpace); // fixed root region full
                }
                // Grow the directory by one cluster.
                let first = if dir_cluster == 0 {
                    self.root_cluster
                } else {
                    dir_cluster
                };
                let mut fat = self.load_fat(blk)?;
                let chain = self.chain_from_fat(&fat, first)?;
                let new_cluster = self.alloc_cluster(blk, &mut fat)?;
                if let Some(&last) = chain.last() {
                    self.fat_set(&mut fat, last, new_cluster);
                }
                self.store_fat(blk, &fat)?;
                let old_len = raw.len();
                raw.resize(old_len + self.cluster_bytes(), 0);
                old_len
            }
        };
        let entry = &mut raw[slot..slot + 32];
        for b in entry.iter_mut() {
            *b = 0;
        }
        entry[0..11].copy_from_slice(name11);
        entry[11] = attr;
        entry[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        Self::stamp_entry(entry);
        self.write_dir_raw(blk, dir_cluster, &raw)?;
        Ok(slot)
    }

    /// Mark an entry (and its LFN run) deleted in its directory.
    /// Does not free the cluster chain; callers decide.
    fn delete_entry(&self, blk: &mut BlockDev, entry: &DirEntry) -> FsResult<()> {
        let mut raw = self.read_dir_raw(blk, entry.dir_cluster)?;
        let start = entry.lfn_off.min(entry.entry_off);
        let mut off = start;
        while off <= entry.entry_off && off + 32 <= raw.len() {
            raw[off] = 0xE5;
            off += 32;
        }
        self.write_dir_raw(blk, entry.dir_cluster, &raw)
    }

    /// Split "a/b/c.txt" into ("a/b", "c.txt"); "/" alone is Invalid.
    fn split_parent(path: &str) -> FsResult<(&str, &str)> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(FsError::Invalid);
        }
        match trimmed.rfind('/') {
            Some(i) => Ok((&trimmed[..i], &trimmed[i + 1..])),
            None => Ok(("", trimmed)),
        }
    }

    fn resolve_parent<'a>(
        &self,
        blk: &mut BlockDev,
        path: &'a str,
    ) -> FsResult<(DirEntry, &'a str)> {
        let (parent_path, name) = Self::split_parent(path)?;
        if name.is_empty() || name == "." || name == ".." {
            return Err(FsError::Invalid);
        }
        let parent = self.resolve(blk, if parent_path.is_empty() { "/" } else { parent_path })?;
        if !parent.is_dir {
            return Err(FsError::NotDir);
        }
        Ok((parent, name))
    }
}

fn format_83(entry: &[u8]) -> String {
    let mut name = String::new();
    for &b in &entry[0..8] {
        if b == b' ' {
            break;
        }
        name.push(if b == 0x05 { 0xE5 as char } else { b as char });
    }
    let ext: String = entry[8..11]
        .iter()
        .take_while(|&&b| b != b' ')
        .map(|&b| b as char)
        .collect();
    if !ext.is_empty() {
        name.push('.');
        name.push_str(&ext);
    }
    name
}

// ---------------------------------------------------------------------------
// Global storage state + shell-facing API
// ---------------------------------------------------------------------------

struct Storage {
    blk: BlockDev,
    fat: Fat,
}

static mut STORAGE: Option<Storage> = None;

/// One probed disk, for the shell `disks` command. Kept even
/// when the disk was not chosen for mounting.
#[derive(Clone)]
pub struct DiskInfo {
    pub driver: &'static str,
    pub model: String,
    pub capacity_mib: u64,
    /// Volume description ("FAT16 at LBA 2048 (GPT)") or why
    /// nothing mountable was found.
    pub volume: String,
    pub mounted: bool,
}

static mut DISK_LIST: Vec<DiskInfo> = Vec::new();

pub fn disk_list() -> Vec<DiskInfo> {
    let flags = DISK_LOCK.lock();
    let out = unsafe { (*ptr::addr_of!(DISK_LIST)).clone() };
    DISK_LOCK.unlock(flags);
    out
}

pub struct StorageInfo {
    pub driver: &'static str,
    pub model: String,
    pub capacity_mib: u64,
    pub fat_name: &'static str,
    pub clusters: u32,
    pub part_lba: u64,
}

pub fn storage_info() -> Option<StorageInfo> {
    let flags = DISK_LOCK.lock();
    let out = unsafe {
        (*ptr::addr_of!(STORAGE)).as_ref().map(|s| StorageInfo {
            driver: s.blk.driver_name(),
            model: String::from(s.blk.model()),
            capacity_mib: s.blk.capacity_sectors() * 512 / (1024 * 1024),
            fat_name: s.fat.kind.name(),
            clusters: s.fat.clusters,
            part_lba: s.fat.part_lba,
        })
    };
    DISK_LOCK.unlock(flags);
    out
}

/// Probe every storage driver and mount one FAT volume.
///
/// Disk selection rule (0.23.0, deterministic): candidates are
/// probed in the order virtio-blk, NVMe, AHCI, USB storage
/// (0.24.0; USB enumeration already ran in init_usb). On each disk,
/// every FAT volume found (superfloppy BPB at LBA 0, MBR
/// partitions, GPT partitions) is scored by its root
/// directory: +60 for SH.ELF, +40 for README.TXT, -40 for an
/// EFI directory, and GPT EFI System Partitions are never
/// mounted. The highest-scoring volume overall wins, ties go
/// to the earlier-probed disk; a volume scoring below zero
/// (an ESP lookalike with nothing else) is not mounted at
/// all. This keeps the UEFI boot ESP — which is itself a FAT
/// volume, often on the same AHCI controller as the data
/// disk — from shadowing the MuseOS data disk, while a plain
/// FAT data disk with no markers still mounts (score 0).
/// Losing disks stay initialized but unused; `disks` lists
/// everything that was found.
pub fn init_storage() {
    let mut candidates: Vec<BlockDev> = Vec::new();
    if let Some(blk) = find_virtio_blk() {
        candidates.push(BlockDev::Virtio(blk));
    }
    candidates.extend(find_nvme_disks());
    candidates.extend(find_ahci_disks());
    for cand in crate::usb::usb_storage_candidates() {
        candidates.push(BlockDev::Usb(UsbDisk {
            idx: cand.idx,
            generation: cand.generation,
            model: cand.model,
            capacity_sectors: cand.capacity_sectors,
        }));
    }
    if candidates.is_empty() {
        crate::klog!(
            "[storage] no disk; ls/cat/exec unavailable (attach virtio-blk, AHCI, NVMe or USB storage)"
        );
        return;
    }
    let mut infos: Vec<DiskInfo> = Vec::new();
    let mut best: Option<(i32, usize, Fat)> = None;
    for (i, blk) in candidates.iter_mut().enumerate() {
        let found = find_volume(blk);
        let volume = match &found {
            Some((fat, score, desc)) => {
                crate::klog!(
                    "[storage] {} '{}' {} MiB: {} {} at LBA {} score {}",
                    blk.driver_name(),
                    blk.model(),
                    blk.capacity_sectors() * 512 / (1024 * 1024),
                    desc,
                    fat.kind.name(),
                    fat.part_lba,
                    score
                );
                alloc::format!("{} at LBA {} ({})", fat.kind.name(), fat.part_lba, desc)
            }
            None => {
                crate::klog!(
                    "[storage] {} '{}' {} MiB: no mountable FAT volume",
                    blk.driver_name(),
                    blk.model(),
                    blk.capacity_sectors() * 512 / (1024 * 1024)
                );
                String::from("no FAT volume")
            }
        };
        infos.push(DiskInfo {
            driver: blk.driver_name(),
            model: String::from(blk.model()),
            capacity_mib: blk.capacity_sectors() * 512 / (1024 * 1024),
            volume,
            mounted: false,
        });
        if let Some((fat, score, _)) = found {
            if score >= 0 && best.as_ref().map_or(true, |(bs, _, _)| score > *bs) {
                best = Some((score, i, fat));
            }
        }
    }
    match best {
        Some((score, i, fat)) => {
            infos[i].mounted = true;
            crate::klog!(
                "[fat] mounted {} on {} '{}' at LBA {} (score {}): {} clusters, {} sectors/cluster, data LBA {}",
                fat.kind.name(),
                candidates[i].driver_name(),
                candidates[i].model(),
                fat.part_lba,
                score,
                fat.clusters,
                fat.sec_per_clus,
                fat.data_start
            );
            let blk = candidates.swap_remove(i);
            unsafe {
                *ptr::addr_of_mut!(STORAGE) = Some(Storage { blk, fat });
                *ptr::addr_of_mut!(DISK_LIST) = infos;
            }
        }
        None => {
            crate::klog!("[fat] no mountable FAT volume on any disk");
            unsafe {
                *ptr::addr_of_mut!(DISK_LIST) = infos;
            }
        }
    }
}

/// A USB storage device was enumerated after boot (hotplug,
/// 0.24.0). Probe its FAT volume and mount it when nothing is
/// mounted, or when the mounted volume is a different (removed)
/// USB stick. A mounted virtio/AHCI/NVMe volume is never
/// displaced. Called by usbd without the USB lock held.
pub fn usb_disk_arrived(idx: usize, generation: u32) {
    let cand = crate::usb::usb_storage_candidates()
        .into_iter()
        .find(|c| c.idx == idx && c.generation == generation);
    let cand = match cand {
        Some(c) => c,
        None => return,
    };
    let mut blk = BlockDev::Usb(UsbDisk {
        idx: cand.idx,
        generation: cand.generation,
        model: cand.model,
        capacity_sectors: cand.capacity_sectors,
    });

    // Probe + decide under DISK_LOCK (I/O spin-pumps USB).
    let flags = DISK_LOCK.lock();
    let found = find_volume(&mut blk);
    let (volume, mountable) = match &found {
        Some((fat, score, desc)) => (
            alloc::format!("{} at LBA {} ({})", fat.kind.name(), fat.part_lba, desc),
            *score >= 0,
        ),
        None => (String::from("no FAT volume"), false),
    };
    let replacing = unsafe {
        match &*ptr::addr_of!(STORAGE) {
            None => true,
            Some(s) => match &s.blk {
                BlockDev::Usb(d) => d.idx != idx || d.generation != generation,
                _ => false,
            },
        }
    };
    let had_mount = unsafe { (*ptr::addr_of!(STORAGE)).is_some() };
    DISK_LOCK.unlock(flags);

    if mountable && replacing && had_mount {
        // Cached pages belong to the removed volume. Must not
        // hold DISK_LOCK here (lock order CACHE -> DISK).
        crate::kernel::cache_invalidate_all();
    }

    let model = String::from(blk.model());
    let capacity_mib = blk.capacity_sectors() * 512 / (1024 * 1024);
    let flags = DISK_LOCK.lock();
    let mut mounted = false;
    if mountable && replacing {
        if let Some((fat, score, _)) = found {
            crate::klog!(
                "[fat] mounted {} on usb-storage '{}' at LBA {} (score {}, hotplug)",
                fat.kind.name(),
                model,
                fat.part_lba,
                score
            );
            unsafe {
                *ptr::addr_of_mut!(STORAGE) = Some(Storage { blk, fat });
                for info in (*ptr::addr_of_mut!(DISK_LIST)).iter_mut() {
                    info.mounted = false;
                }
            }
            mounted = true;
        }
    }
    if !mounted {
        crate::klog!(
            "[storage] usb-storage '{}' {} MiB: {} (not mounted)",
            model,
            capacity_mib,
            volume
        );
    }
    let info = DiskInfo {
        driver: "usb-storage",
        model,
        capacity_mib,
        volume,
        mounted,
    };
    unsafe {
        (*ptr::addr_of_mut!(DISK_LIST)).push(info);
    }
    DISK_LOCK.unlock(flags);
}

/// Score a parsed volume by its root directory markers.
fn volume_score(blk: &mut BlockDev, fat: &Fat) -> i32 {
    let entries = match fat.list_dir(blk, 0) {
        Ok(e) => e,
        Err(_) => return -50,
    };
    let mut score = 0i32;
    for e in &entries {
        if e.name.eq_ignore_ascii_case("SH.ELF") {
            score += 60;
        } else if e.name.eq_ignore_ascii_case("README.TXT") {
            score += 40;
        } else if e.is_dir && e.name.eq_ignore_ascii_case("EFI") {
            score -= 40;
        }
    }
    score
}

/// GPT EFI System Partition type GUID, on-disk byte order.
const ESP_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Best FAT volume on one disk: (fat, score, how found).
/// Tries GPT partitions (when a GPT header is present),
/// a superfloppy BPB at LBA 0, and MBR partitions; every
/// candidate's BPB is fully validated before scoring, and
/// all on-disk lengths/offsets are bounded against the
/// device capacity (hostile-disk rule).
fn find_volume(blk: &mut BlockDev) -> Option<(Fat, i32, &'static str)> {
    let capacity = blk.capacity_sectors();
    let mut candidates: Vec<(u64, &'static str)> = Vec::new();
    let mut sector = [0u8; 512];
    if blk.read_sectors(0, 1, &mut sector).is_err() {
        return None;
    }
    // GPT? Header at LBA 1.
    let mut gpt = false;
    if capacity > 2 {
        let mut hdr = [0u8; 512];
        if blk.read_sectors(1, 1, &mut hdr).is_ok() && &hdr[0..8] == b"EFI PART" {
            gpt = true;
            let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
            let num_entries = rd32(&hdr, 80);
            let entry_size = rd32(&hdr, 84);
            if (128..=512).contains(&entry_size)
                && num_entries > 0
                && num_entries <= 256
                && entry_lba >= 2
                && entry_lba < capacity
            {
                let total_bytes = num_entries as u64 * entry_size as u64;
                let sectors = total_bytes.div_ceil(512) as usize;
                if entry_lba + sectors as u64 <= capacity && sectors <= 64 {
                    let mut raw = alloc::vec![0u8; sectors * 512];
                    if blk.read_sectors(entry_lba, sectors, &mut raw).is_ok() {
                        for i in 0..num_entries as usize {
                            let off = i * entry_size as usize;
                            let entry = &raw[off..off + 128];
                            if entry[0..16].iter().all(|&b| b == 0) {
                                continue; // unused
                            }
                            if entry[0..16] == ESP_GUID {
                                crate::klog!("[fat] GPT partition {} is the ESP, skipped", i);
                                continue;
                            }
                            let first = u64::from_le_bytes(entry[32..40].try_into().unwrap());
                            let last = u64::from_le_bytes(entry[40..48].try_into().unwrap());
                            if first == 0 || last < first || last >= capacity {
                                continue;
                            }
                            candidates.push((first, "GPT partition"));
                        }
                    }
                }
            } else {
                crate::klog!("[fat] GPT header present but entry table out of bounds");
            }
        }
    }
    if !gpt {
        // Superfloppy (BPB at LBA 0, what mkdisk.py writes).
        candidates.push((0, "superfloppy"));
        // MBR partition table.
        if sector[510] == 0x55 && sector[511] == 0xAA {
            for i in 0..4 {
                let off = 446 + i * 16;
                let ptype = sector[off + 4];
                let lba = rd32(&sector, off + 8) as u64;
                let count = rd32(&sector, off + 12) as u64;
                if ptype == 0 || ptype == 0xEE || lba == 0 || count == 0 {
                    continue;
                }
                if lba.checked_add(count).map_or(true, |end| end > capacity) {
                    continue;
                }
                candidates.push((lba, "MBR partition"));
            }
        }
    }
    let mut best: Option<(Fat, i32, &'static str)> = None;
    for (lba, desc) in candidates {
        let mut bs = [0u8; 512];
        if blk.read_sectors(lba, 1, &mut bs).is_err() {
            continue;
        }
        let fat = match Fat::parse_bpb(&bs, lba) {
            Ok(f) => f,
            Err(_) => continue,
        };
        // The volume must fit on the device.
        if fat.data_start >= capacity {
            continue;
        }
        let score = volume_score(blk, &fat);
        crate::klog!(
            "[fat] candidate {} {} at LBA {} score {}",
            desc,
            fat.kind.name(),
            lba,
            score
        );
        if best.as_ref().map_or(true, |(_, bs, _)| score > *bs) {
            best = Some((fat, score, desc));
        }
    }
    best
}

fn with_storage<T>(
    f: impl FnOnce(&mut BlockDev, &Fat) -> FsResult<T>,
) -> FsResult<T> {
    let flags = DISK_LOCK.lock();
    let result = unsafe {
        match (*ptr::addr_of_mut!(STORAGE)).as_mut() {
            Some(s) => f(&mut s.blk, &s.fat),
            None => Err(FsError::Io),
        }
    };
    DISK_LOCK.unlock(flags);
    result
}

pub fn list_dir(path: &str) -> Result<Vec<DirEntry>, &'static str> {
    with_storage(|blk, fat| {
        let entry = fat.resolve(blk, path)?;
        if !entry.is_dir {
            return Err(FsError::NotDir);
        }
        fat.list_dir(blk, entry.first_cluster)
    })
    .map_err(|e| e.message())
}

/// Read a whole file (at most `max` bytes) from the FAT volume.
pub fn read_file(path: &str, max: usize) -> Result<Vec<u8>, &'static str> {
    with_storage(|blk, fat| {
        let entry = fat.resolve(blk, path)?;
        if entry.is_dir {
            return Err(FsError::IsDir);
        }
        if entry.size as usize > max {
            return Err(FsError::TooLarge);
        }
        if entry.size == 0 {
            return Ok(Vec::new());
        }
        if !fat.valid_cluster(entry.first_cluster) {
            return Err(FsError::Corrupt("file has invalid first cluster"));
        }
        let mut data = fat.read_chain(blk, entry.first_cluster, max + 512 * 128)?;
        data.truncate(entry.size as usize);
        crate::klog!(
            "[fat] read {} ({} bytes, first cluster {})",
            path, entry.size, entry.first_cluster
        );
        Ok(data)
    })
    .map_err(|e| e.message())
}

// ---------------------------------------------------------------------------
// File API for the syscall layer (open/read/write/unlink/mkdir/stat)
// ---------------------------------------------------------------------------

/// Convert a name to an 8.3 directory name. Created files are 8.3
/// only (no LFN creation); lowercase is folded to uppercase, the
/// usual DOS way. Anything needing LFN is Invalid.
fn name_to_83(name: &str) -> FsResult<[u8; 11]> {
    fn valid(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'$' | b'%' | b'\'' | b'-' | b'_' | b'@' | b'~' | b'`' | b'!'
                    | b'(' | b')' | b'{' | b'}' | b'^' | b'#' | b'&'
            )
    }
    let (stem, ext) = match name.split_once('.') {
        Some((a, b)) => (a, b),
        None => (name, ""),
    };
    if stem.is_empty()
        || stem.len() > 8
        || ext.len() > 3
        || ext.contains('.')
        || !stem.bytes().all(valid)
        || !ext.bytes().all(valid)
    {
        return Err(FsError::Invalid);
    }
    let mut out = [b' '; 11];
    for (i, b) in stem.bytes().enumerate() {
        out[i] = b.to_ascii_uppercase();
    }
    for (i, b) in ext.bytes().enumerate() {
        out[8 + i] = b.to_ascii_uppercase();
    }
    Ok(out)
}

#[derive(Clone, Copy, Default)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub trunc: bool,
    pub append: bool,
    pub excl: bool,
    /// O_NOFOLLOW: refuse to open a final-component symlink
    /// (ELOOP), as on Linux.
    pub nofollow: bool,
}

/// An open file (or directory) on the FAT volume. The directory
/// entry location is remembered so size/cluster updates land in
/// place; there is no inode cache, so two handles to one file see
/// each other's size changes on the next operation (refresh), but
/// unlinking a file that is still open makes later ops fail with
/// NotFound instead of POSIX keep-alive semantics.
#[derive(Clone)]
pub struct FileHandle {
    pub is_dir: bool,
    pub size: u32,
    pub readable: bool,
    pub writable: bool,
    pub append: bool,
    /// Canonical absolute path the handle was opened with (the
    /// syscall layer normalises against cwd/dirfd before calling
    /// fs_open). This is what dirfd-relative opens and fchdir
    /// resolve against (0.16.0); if the file is later renamed or
    /// unlinked the stored path goes stale, exactly like a
    /// path-based lookup would (documented).
    pub path: String,
    first_cluster: u32,
    dir_cluster: u32,
    entry_off: usize,
}

/// Page-cache identity of a directory entry: same formula as
/// FileHandle::ino, so cache hooks in unlink/rename agree with
/// the handles mappers hold.
fn entry_ino(entry: &DirEntry) -> u64 {
    let off = (entry.entry_off as u64) & 0xFFFF_FFFF;
    ((entry.dir_cluster as u64) << 32) | off.wrapping_add(1)
}

impl FileHandle {
    /// Stable-ish inode number for struct stat: the directory
    /// entry location. ld-musl compares (st_dev, st_ino) to tell
    /// already-loaded libraries apart, so distinct files must not
    /// share an ino. A deleted+recreated file in the same slot
    /// reuses the number (documented approximation).
    pub fn ino(&self) -> u64 {
        // entry_off is usize::MAX for the synthetic root entry.
        let off = (self.entry_off as u64) & 0xFFFF_FFFF;
        ((self.dir_cluster as u64) << 32) | off.wrapping_add(1)
    }
}

/// Largest file the write path will grow (keeps a runaway writer
/// from eating the whole disk in one syscall loop).
const MAX_FILE_SIZE: u64 = 32 * 1024 * 1024;

pub fn fs_open(path: &str, flags: OpenFlags) -> FsResult<FileHandle> {
    let trunc = flags.trunc && flags.write;
    let handle = fs_open_depth(path, flags, 0)?;
    if trunc {
        // Truncation invalidates cached pages (dirty shared
        // stores past the new EOF are discarded, documented).
        crate::kernel::cache_invalidate_ino(handle.ino());
    }
    Ok(handle)
}

fn fs_open_depth(path: &str, flags: OpenFlags, depth: usize) -> FsResult<FileHandle> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(FsError::Loop);
    }
    // Final-component symlink rules first (Linux): O_CREAT|O_EXCL
    // on any symlink is EEXIST, O_NOFOLLOW is ELOOP, and a plain
    // open follows the link — including creating the target of a
    // dangling link when O_CREAT is set.
    let dangling_target = with_storage(|blk, fat| {
        match fat.resolve_nofollow(blk, path) {
            Ok(entry) if entry.is_symlink => {
                if flags.create && flags.excl {
                    return Err(FsError::Exists);
                }
                if flags.nofollow {
                    return Err(FsError::Loop);
                }
                // Only the dangling+create case needs the target
                // path here; a live target resolves below.
                match fat.resolve(blk, path) {
                    Ok(_) => Ok(None),
                    Err(FsError::NotFound) if flags.create => {
                        let target = fat.read_link_target(blk, &entry)?;
                        let (parent_path, _) = Fat::split_parent(path)?;
                        Ok(Some(normalize_lexical(parent_path, &target)))
                    }
                    Err(e) => Err(e),
                }
            }
            Ok(_) => {
                if flags.create && flags.excl {
                    Err(FsError::Exists)
                } else {
                    Ok(None)
                }
            }
            Err(FsError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    })?;
    if let Some(target) = dangling_target {
        let mut f = flags;
        f.excl = false; // the link itself was the excl check
        return fs_open_depth(&target, f, depth + 1);
    }
    with_storage(|blk, fat| {
        match fat.resolve_mode_path(blk, path, true) {
            Ok((entry, canon)) => {
                if entry.is_dir {
                    if flags.write || flags.trunc {
                        return Err(FsError::IsDir);
                    }
                    return Ok(FileHandle {
                        is_dir: true,
                        size: 0,
                        readable: flags.read,
                        writable: false,
                        append: false,
                        path: canon,
                        first_cluster: entry.first_cluster,
                        dir_cluster: entry.dir_cluster,
                        entry_off: entry.entry_off,
                    });
                }
                let mut handle = FileHandle {
                    is_dir: false,
                    size: entry.size,
                    readable: flags.read,
                    writable: flags.write,
                    append: flags.append,
                    path: canon,
                    first_cluster: entry.first_cluster,
                    dir_cluster: entry.dir_cluster,
                    entry_off: entry.entry_off,
                };
                if flags.trunc && flags.write && (handle.size > 0 || handle.first_cluster != 0) {
                    let mut fat_bytes = fat.load_fat(blk)?;
                    fat.free_chain(&mut fat_bytes, handle.first_cluster);
                    fat.store_fat(blk, &fat_bytes)?;
                    fat.update_entry(blk, handle.dir_cluster, handle.entry_off, 0, 0)?;
                    crate::klog!("[fat] truncate {} (was {} bytes)", path, handle.size);
                    handle.size = 0;
                    handle.first_cluster = 0;
                }
                Ok(handle)
            }
            Err(FsError::NotFound) => {
                if !flags.create {
                    return Err(FsError::NotFound);
                }
                let (parent, name) = fat.resolve_parent(blk, path)?;
                let name11 = name_to_83(name)?;
                let entry_off = fat.create_entry(blk, &parent, &name11, 0x20, 0, 0)?;
                crate::klog!("[fat] create {} in dir cluster {}", path, parent.first_cluster);
                Ok(FileHandle {
                    is_dir: false,
                    size: 0,
                    readable: flags.read,
                    writable: flags.write,
                    append: flags.append,
                    path: String::from(path),
                    first_cluster: 0,
                    dir_cluster: parent.first_cluster,
                    entry_off,
                })
            }
            Err(e) => Err(e),
        }
    })
}

/// Lexical path normalisation for symlink targets (storage-local
/// twin of the kernel's normalize_path): relative targets resolve
/// against the link's parent, ".." clamps at the root.
fn normalize_lexical(base: &str, path: &str) -> String {
    let mut comps: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        comps.extend(base.split('/').filter(|c| !c.is_empty()));
    }
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                comps.pop();
            }
            c => comps.push(c),
        }
    }
    alloc::format!("/{}", comps.join("/"))
}

/// Refresh a handle's cached size/first-cluster from its directory
/// entry (another thread/process may have grown the file).
pub fn fs_refresh(handle: &mut FileHandle) -> FsResult<()> {
    with_storage(|blk, fat| {
        let (first, size, is_dir) =
            fat.refresh_entry(blk, handle.dir_cluster, handle.entry_off)?;
        handle.first_cluster = first;
        handle.size = size;
        handle.is_dir = is_dir;
        Ok(())
    })
}

pub fn fs_read(handle: &mut FileHandle, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
    if handle.is_dir {
        return Err(FsError::IsDir);
    }
    with_storage(|blk, fat| {
        let (first, size, is_dir) =
            fat.refresh_entry(blk, handle.dir_cluster, handle.entry_off)?;
        if is_dir {
            return Err(FsError::IsDir);
        }
        handle.first_cluster = first;
        handle.size = size;
        if offset >= size as u64 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((size as u64 - offset) as usize);
        let cb = fat.cluster_bytes();
        let fat_bytes = fat.load_fat(blk)?;
        let chain = fat.chain_from_fat(&fat_bytes, first)?;
        let mut done = 0usize;
        while done < want {
            let pos = offset as usize + done;
            let idx = pos / cb;
            let within = pos % cb;
            let cluster = *chain
                .get(idx)
                .ok_or(FsError::Corrupt("file chain shorter than size"))?;
            let mut cluster_buf = alloc::vec![0u8; cb];
            blk.read_sectors(
                fat.cluster_lba(cluster),
                fat.sec_per_clus as usize,
                &mut cluster_buf,
            )
            .map_err(io_err)?;
            let n = (cb - within).min(want - done);
            buf[done..done + n].copy_from_slice(&cluster_buf[within..within + n]);
            done += n;
        }
        Ok(done)
    })
}

pub fn fs_write(handle: &mut FileHandle, offset: u64, data: &[u8]) -> FsResult<usize> {
    if handle.is_dir {
        return Err(FsError::IsDir);
    }
    if data.is_empty() {
        return Ok(0);
    }
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(FsError::TooLarge)?;
    if end > MAX_FILE_SIZE {
        return Err(FsError::TooLarge);
    }
    with_storage(|blk, fat| {
        let (first, size, is_dir) =
            fat.refresh_entry(blk, handle.dir_cluster, handle.entry_off)?;
        if is_dir {
            return Err(FsError::IsDir);
        }
        let cb = fat.cluster_bytes();
        let mut fat_bytes = fat.load_fat(blk)?;
        let mut chain = if first == 0 {
            Vec::new()
        } else {
            fat.chain_from_fat(&fat_bytes, first)?
        };
        // Grow the chain to cover [0, end).
        let needed = (end as usize).div_ceil(cb);
        let old_chain_len = chain.len();
        while chain.len() < needed {
            let cluster = fat.alloc_cluster(blk, &mut fat_bytes)?;
            if let Some(&last) = chain.last() {
                fat.fat_set(&mut fat_bytes, last, cluster);
            }
            chain.push(cluster);
        }
        // Write the covered clusters (read-modify-write for partial
        // clusters; zero the gap between old EOF and offset).
        let start_idx = offset as usize / cb;
        for idx in start_idx..needed {
            let cluster_start = idx * cb;
            let mut cluster_buf = if idx < old_chain_len {
                let mut b = alloc::vec![0u8; cb];
                blk.read_sectors(
                    fat.cluster_lba(chain[idx]),
                    fat.sec_per_clus as usize,
                    &mut b,
                )
                .map_err(io_err)?;
                b
            } else {
                alloc::vec![0u8; cb] // freshly allocated: already zeroed
            };
            // Zero [size, offset) inside this cluster (sparse gap).
            let gap_lo = (size as usize).max(cluster_start);
            let gap_hi = (offset as usize).min(cluster_start + cb);
            if gap_lo < gap_hi {
                for b in &mut cluster_buf[gap_lo - cluster_start..gap_hi - cluster_start] {
                    *b = 0;
                }
            }
            let data_lo = (offset as usize).max(cluster_start);
            let data_hi = (end as usize).min(cluster_start + cb);
            if data_lo < data_hi {
                cluster_buf[data_lo - cluster_start..data_hi - cluster_start]
                    .copy_from_slice(&data[data_lo - offset as usize..data_hi - offset as usize]);
            }
            blk.write_sectors(fat.cluster_lba(chain[idx]), &cluster_buf)
                .map_err(io_err)?;
        }
        // Data first, then FAT copies, then the directory entry.
        fat.store_fat(blk, &fat_bytes)?;
        let new_size = (size as u64).max(end) as u32;
        let new_first = chain.first().copied().unwrap_or(0);
        fat.update_entry(
            blk,
            handle.dir_cluster,
            handle.entry_off,
            new_first,
            new_size,
        )?;
        blk.flush().map_err(io_err)?;
        handle.first_cluster = new_first;
        handle.size = new_size;
        crate::klog!(
            "[fat] write {} bytes at {} -> size {} ({} clusters)",
            data.len(),
            offset,
            new_size,
            chain.len()
        );
        Ok(data.len())
    })
}

pub fn fs_unlink(path: &str) -> FsResult<()> {
    let ino = with_storage(|blk, fat| {
        // Final component not followed: unlinking a symlink
        // removes the link, never its target (Linux).
        let entry = fat.resolve_nofollow(blk, path)?;
        if entry.is_dir {
            return Err(FsError::IsDir);
        }
        if entry.entry_off == usize::MAX {
            return Err(FsError::Invalid);
        }
        fat.delete_entry(blk, &entry)?;
        let mut fat_bytes = fat.load_fat(blk)?;
        fat.free_chain(&mut fat_bytes, entry.first_cluster);
        fat.store_fat(blk, &fat_bytes)?;
        blk.flush().map_err(io_err)?;
        crate::klog!("[fat] unlink {} ({} bytes freed)", path, entry.size);
        Ok(entry_ino(&entry))
    })?;
    // Cached pages of the unlinked file are dropped (dirty
    // shared stores not yet written back are discarded).
    crate::kernel::cache_invalidate_ino(ino);
    Ok(())
}

/// Remove an empty directory (rmdir / unlinkat AT_REMOVEDIR).
/// The root and non-empty directories are refused; "." and ".."
/// entries do not count as content.
pub fn fs_rmdir(path: &str) -> FsResult<()> {
    with_storage(|blk, fat| {
        // Not followed: rmdir on a symlink-to-dir is ENOTDIR.
        let entry = fat.resolve_nofollow(blk, path)?;
        if !entry.is_dir {
            return Err(FsError::NotDir);
        }
        if entry.entry_off == usize::MAX {
            return Err(FsError::Invalid); // the root
        }
        let children = fat.list_dir(blk, entry.first_cluster)?;
        if children
            .iter()
            .any(|e| e.name != "." && e.name != "..")
        {
            return Err(FsError::NotEmpty);
        }
        fat.delete_entry(blk, &entry)?;
        let mut fat_bytes = fat.load_fat(blk)?;
        fat.free_chain(&mut fat_bytes, entry.first_cluster);
        fat.store_fat(blk, &fat_bytes)?;
        blk.flush().map_err(io_err)?;
        crate::klog!("[fat] rmdir {}", path);
        Ok(())
    })
}

pub fn fs_mkdir(path: &str) -> FsResult<()> {
    with_storage(|blk, fat| {
        match fat.resolve_nofollow(blk, path) {
            Ok(_) => return Err(FsError::Exists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let (parent, name) = fat.resolve_parent(blk, path)?;
        let name11 = name_to_83(name)?;
        // Allocate + initialise the directory cluster first so a
        // failure below can roll the allocation back.
        let mut fat_bytes = fat.load_fat(blk)?;
        let cluster = fat.alloc_cluster(blk, &mut fat_bytes)?;
        let cb = fat.cluster_bytes();
        let mut raw = alloc::vec![0u8; cb];
        let dot = |raw: &mut [u8], off: usize, name: &[u8; 11], clus: u32| {
            raw[off..off + 11].copy_from_slice(name);
            raw[off + 11] = 0x10;
            raw[off + 20..off + 22]
                .copy_from_slice(&((clus >> 16) as u16).to_le_bytes());
            raw[off + 26..off + 28].copy_from_slice(&(clus as u16).to_le_bytes());
            Fat::stamp_entry(&mut raw[off..off + 32]);
        };
        dot(&mut raw, 0, b".          ", cluster);
        // ".." cluster 0 means root in our resolver (also on FAT32).
        dot(&mut raw, 32, b"..         ", parent.first_cluster);
        let init = blk
            .write_sectors(fat.cluster_lba(cluster), &raw)
            .map_err(io_err)
            .and_then(|_| fat.store_fat(blk, &fat_bytes));
        if let Err(e) = init {
            fat.free_chain(&mut fat_bytes, cluster);
            let _ = fat.store_fat(blk, &fat_bytes);
            return Err(e);
        }
        match fat.create_entry(blk, &parent, &name11, 0x10, cluster, 0) {
            Ok(_) => {
                crate::klog!("[fat] mkdir {} (cluster {})", path, cluster);
                Ok(())
            }
            Err(e) => {
                let mut fat_bytes = fat.load_fat(blk)?;
                fat.free_chain(&mut fat_bytes, cluster);
                let _ = fat.store_fat(blk, &fat_bytes);
                Err(e)
            }
        }
    })
}

/// (size, is_dir, ino) for stat. ino matches FileHandle::ino for
/// the same directory entry.
pub fn fs_stat(path: &str) -> FsResult<(u32, bool, u64)> {
    with_storage(|blk, fat| {
        let entry = fat.resolve(blk, path)?;
        let off = (entry.entry_off as u64) & 0xFFFF_FFFF;
        let ino = ((entry.dir_cluster as u64) << 32) | off.wrapping_add(1);
        Ok((entry.size, entry.is_dir, ino))
    })
}

/// (size, is_dir, is_symlink, ino) for lstat: the final
/// component is not followed, and a symlink's size is its
/// target length, as on Linux.
pub fn fs_lstat(path: &str) -> FsResult<(u32, bool, bool, u64)> {
    with_storage(|blk, fat| {
        let entry = fat.resolve_nofollow(blk, path)?;
        let off = (entry.entry_off as u64) & 0xFFFF_FFFF;
        let ino = ((entry.dir_cluster as u64) << 32) | off.wrapping_add(1);
        let size = if entry.is_symlink {
            entry.size.saturating_sub(SYMLINK_MAGIC.len() as u32)
        } else {
            entry.size
        };
        Ok((size, entry.is_dir, entry.is_symlink, ino))
    })
}

/// readlink: the target string of a symlink. A non-symlink is
/// EINVAL, a missing path ENOENT (Linux).
pub fn fs_readlink(path: &str) -> FsResult<String> {
    with_storage(|blk, fat| {
        let entry = fat.resolve_nofollow(blk, path)?;
        if !entry.is_symlink {
            return Err(FsError::Invalid);
        }
        fat.read_link_target(blk, &entry)
    })
}

/// symlink(target, linkpath): create a MuseOS symlink file
/// (hidden+system attrs, MUSELNK1 magic + target). The link
/// name must be 8.3 (created names always are) and must not
/// exist in any form, dangling links included.
pub fn fs_symlink(target: &str, linkpath: &str) -> FsResult<()> {
    if target.is_empty() || target.len() > 240 {
        return Err(FsError::Invalid);
    }
    with_storage(|blk, fat| {
        match fat.resolve_nofollow(blk, linkpath) {
            Ok(_) => return Err(FsError::Exists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let (parent, name) = fat.resolve_parent(blk, linkpath)?;
        let name11 = name_to_83(name)?;
        let mut content = Vec::with_capacity(SYMLINK_MAGIC.len() + target.len());
        content.extend_from_slice(SYMLINK_MAGIC);
        content.extend_from_slice(target.as_bytes());
        // Data cluster first, then FAT, then the entry (the
        // write-path order used everywhere here).
        let mut fat_bytes = fat.load_fat(blk)?;
        let cluster = fat.alloc_cluster(blk, &mut fat_bytes)?;
        let cb = fat.cluster_bytes();
        let mut buf = alloc::vec![0u8; cb];
        buf[..content.len()].copy_from_slice(&content);
        let init = blk
            .write_sectors(fat.cluster_lba(cluster), &buf)
            .map_err(io_err)
            .and_then(|_| fat.store_fat(blk, &fat_bytes));
        if let Err(e) = init {
            fat.free_chain(&mut fat_bytes, cluster);
            let _ = fat.store_fat(blk, &fat_bytes);
            return Err(e);
        }
        match fat.create_entry(
            blk,
            &parent,
            &name11,
            SYMLINK_ATTR,
            cluster,
            content.len() as u32,
        ) {
            Ok(_) => {
                crate::klog!("[fat] symlink {} -> {}", linkpath, target);
                Ok(())
            }
            Err(e) => {
                let mut fat_bytes = fat.load_fat(blk)?;
                fat.free_chain(&mut fat_bytes, cluster);
                let _ = fat.store_fat(blk, &fat_bytes);
                Err(e)
            }
        }
    })
}

/// rename(old, new) / renameat / renameat2(RENAME_NOREPLACE).
/// Both final components are not followed: renaming a symlink
/// moves the link, renaming onto a symlink replaces the link.
/// Same-directory renames rewrite the name in the existing
/// slot, so an already-open handle keeps working (its
/// dir_cluster/entry_off still identify the file); a
/// cross-directory rename creates a fresh entry and deletes
/// the old one, after which open handles to the file fail
/// NotFound on their next op — the same documented limit as
/// unlink-while-open (no inode cache). Directory moves update
/// the ".." entry. Overwriting a non-empty directory is
/// ENOTEMPTY, a directory onto a file ENOTDIR, a file onto a
/// directory EISDIR, moving a directory into itself EINVAL.
/// The new name must be 8.3; renaming an LFN file drops its
/// LFN entries (the file keeps its data under the new name).
pub fn fs_rename(old: &str, new: &str, noreplace: bool) -> FsResult<()> {
    let (old_ino, dest_ino, is_dir) = with_storage(|blk, fat| {
        let old_entry = fat.resolve_nofollow(blk, old)?;
        if old_entry.entry_off == usize::MAX {
            return Err(FsError::Invalid); // the root
        }
        let (new_parent, new_name) = fat.resolve_parent(blk, new)?;
        let name11 = name_to_83(new_name)?;
        // Moving a directory into its own subtree. Compared on
        // canonical paths (symlinks expanded) so a link into
        // the subtree cannot smuggle the move past the check.
        if old_entry.is_dir {
            let (_, old_canon) = fat.resolve_mode_path(blk, old, false)?;
            let parent_path = {
                let (pp, _) = Fat::split_parent(new)?;
                if pp.is_empty() { "/" } else { pp }
            };
            let (_, parent_canon) = fat.resolve_mode_path(blk, parent_path, true)?;
            let prefix = alloc::format!("{}/", old_canon);
            let parent_slash = alloc::format!("{}/", parent_canon);
            if parent_slash
                .to_ascii_uppercase()
                .starts_with(&prefix.to_ascii_uppercase())
            {
                return Err(FsError::Invalid);
            }
        }
        // Destination, if any.
        let dest = match fat.resolve_nofollow(blk, new) {
            Ok(e) => Some(e),
            Err(FsError::NotFound) => None,
            Err(e) => return Err(e),
        };
        if let Some(dest) = &dest {
            let same = dest.dir_cluster == old_entry.dir_cluster
                && dest.entry_off == old_entry.entry_off;
            if same {
                return if noreplace {
                    Err(FsError::Exists)
                } else {
                    // rename onto itself: no-op success
                    Ok((entry_ino(&old_entry), None, old_entry.is_dir))
                };
            }
            if noreplace {
                return Err(FsError::Exists);
            }
            match (old_entry.is_dir, dest.is_dir) {
                (true, false) => return Err(FsError::NotDir),
                (false, true) => return Err(FsError::IsDir),
                (true, true) => {
                    let children = fat.list_dir(blk, dest.first_cluster)?;
                    if children.iter().any(|e| e.name != "." && e.name != "..") {
                        return Err(FsError::NotEmpty);
                    }
                }
                (false, false) => {}
            }
            // Remove the destination (entry + chain) before
            // creating the new entry under its name.
            fat.delete_entry(blk, dest)?;
            let mut fat_bytes = fat.load_fat(blk)?;
            fat.free_chain(&mut fat_bytes, dest.first_cluster);
            fat.store_fat(blk, &fat_bytes)?;
        }
        if new_parent.first_cluster == old_entry.dir_cluster {
            // Same directory: rewrite the name in place. Open
            // handles keep working; LFN run is dropped.
            let mut raw = fat.read_dir_raw(blk, old_entry.dir_cluster)?;
            let mut off = old_entry.lfn_off.min(old_entry.entry_off);
            while off < old_entry.entry_off && off + 32 <= raw.len() {
                raw[off] = 0xE5;
                off += 32;
            }
            let chunk = raw
                .get_mut(old_entry.entry_off..old_entry.entry_off + 32)
                .ok_or(FsError::Corrupt("dir entry offset out of range"))?;
            chunk[0..11].copy_from_slice(&name11);
            fat.write_dir_raw(blk, old_entry.dir_cluster, &raw)?;
            blk.flush().map_err(io_err)?;
            crate::klog!("[fat] rename {} -> {} (in place)", old, new);
            return Ok((
                entry_ino(&old_entry),
                dest.as_ref().map(entry_ino),
                old_entry.is_dir,
            ));
        }
        // Cross-directory: fresh entry in the new parent, then
        // delete the old entry (chain ownership moves with the
        // new entry; nothing is freed).
        fat.create_entry(
            blk,
            &new_parent,
            &name11,
            old_entry.attr,
            old_entry.first_cluster,
            old_entry.size,
        )?;
        fat.delete_entry(blk, &old_entry)?;
        if old_entry.is_dir {
            // Point ".." at the new parent (0 = root).
            let mut raw = fat.read_dir_raw(blk, old_entry.first_cluster)?;
            if raw.len() >= 64 {
                let pc = new_parent.first_cluster;
                raw[32 + 20..32 + 22]
                    .copy_from_slice(&((pc >> 16) as u16).to_le_bytes());
                raw[32 + 26..32 + 28]
                    .copy_from_slice(&(pc as u16).to_le_bytes());
                fat.write_dir_raw(blk, old_entry.first_cluster, &raw)?;
            }
        }
        blk.flush().map_err(io_err)?;
        crate::klog!("[fat] rename {} -> {}", old, new);
        Ok((
            entry_ino(&old_entry),
            dest.as_ref().map(entry_ino),
            old_entry.is_dir,
        ))
    })?;
    // Page-cache identity follows the file: the overwritten
    // destination's pages are dropped, the moved file's pages
    // are rekeyed to its new directory-entry identity.
    if let Some(dest) = dest_ino {
        if dest != old_ino {
            crate::kernel::cache_invalidate_ino(dest);
        }
    }
    if !is_dir {
        if let Ok(handle) = fs_open(
            new,
            OpenFlags {
                read: true,
                write: false,
                create: false,
                trunc: false,
                append: false,
                excl: false,
                nofollow: true,
            },
        ) {
            crate::kernel::cache_rename_ino(old_ino, handle.ino(), &handle);
        }
    }
    Ok(())
}

/// Directory entries for getdents on an open directory handle.
pub fn fs_list_handle(handle: &FileHandle) -> FsResult<Vec<DirEntry>> {
    if !handle.is_dir {
        return Err(FsError::NotDir);
    }
    with_storage(|blk, fat| fat.list_dir(blk, handle.first_cluster))
}

pub fn fs_sync() -> FsResult<()> {
    with_storage(|blk, _fat| blk.flush().map_err(io_err))
}

// Shell-facing wrappers (message errors).
pub fn remove_file(path: &str) -> Result<(), &'static str> {
    fs_unlink(path).map_err(|e| e.message())
}

pub fn make_dir(path: &str) -> Result<(), &'static str> {
    fs_mkdir(path).map_err(|e| e.message())
}

pub fn sync_disk() -> Result<(), &'static str> {
    fs_sync().map_err(|e| e.message())
}


