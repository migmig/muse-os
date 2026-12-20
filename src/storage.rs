//! Storage stack: PCI enumeration, a legacy virtio-blk driver
//! (polling, no interrupts), and a read-only FAT12/16/32 parser.
//!
//! The kernel is identity-mapped in the low 4 GiB, so physical
//! addresses from the frame allocator can be handed to the device
//! for DMA directly and BAR MMIO/IO is reachable as-is.
//!
//! Everything on disk is treated as hostile: BPB fields, cluster
//! chains and directory entries are validated before use, chain
//! walks are bounded, and a corrupt filesystem produces an error,
//! never a panic or a hang.

use crate::kernel::{alloc_frames, inb, inw, outb, outw};
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{fence, AtomicBool, Ordering};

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
    queue_size: u16,
    desc: u64,  // descriptor table (phys = virt, identity mapped)
    avail: u64, // available ring
    used: u64,  // used ring
    avail_idx: u16,
    used_idx: u16,
    req_frame: u64,  // request header (0..16) + status byte (512)
    data_frames: u64, // DMA bounce buffer, MAX_SECTORS_PER_REQ * 512
}

static DISK_LOCK: AtomicBool = AtomicBool::new(false);

fn disk_lock() {
    while DISK_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn disk_unlock() {
    DISK_LOCK.store(false, Ordering::Release);
}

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
            self.read_chunk(lba + done as u64, chunk)?;
            let bytes = chunk * 512;
            unsafe {
                ptr::copy_nonoverlapping(
                    self.data_frames as *const u8,
                    buf.as_mut_ptr().add(done * 512),
                    bytes,
                );
            }
            done += chunk;
        }
        Ok(())
    }

    fn read_chunk(&mut self, lba: u64, count: usize) -> Result<(), &'static str> {
        // Request header: type(0=IN), reserved, sector. Status byte
        // starts at 0xFF so a device that never writes it is caught.
        unsafe {
            let hdr = self.req_frame as *mut u8;
            ptr::write_bytes(hdr, 0, 512);
            ptr::write_unaligned(hdr as *mut u32, 0); // VIRTIO_BLK_T_IN
            ptr::write_unaligned(hdr.add(8) as *mut u64, lba);
            *hdr.add(512) = 0xFF;
            // Descriptors: 0=header (device reads), 1=data (device
            // writes), 2=status (device writes).
            let desc = self.desc as *mut u8;
            let put_desc = |i: usize, addr: u64, len: u32, flags: u16, next: u16| {
                let d = desc.add(i * 16);
                ptr::write_unaligned(d as *mut u64, addr);
                ptr::write_unaligned(d.add(8) as *mut u32, len);
                ptr::write_unaligned(d.add(12) as *mut u16, flags);
                ptr::write_unaligned(d.add(14) as *mut u16, next);
            };
            put_desc(0, self.req_frame, 16, VRING_DESC_F_NEXT, 1);
            put_desc(
                1,
                self.data_frames,
                (count * 512) as u32,
                VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                2,
            );
            put_desc(2, self.req_frame + 512, 1, VRING_DESC_F_WRITE, 0);
            // Available ring: flags=1 (no interrupts), idx, ring[].
            let avail = self.avail as *mut u8;
            ptr::write_unaligned(avail as *mut u16, 1);
            let slot = (self.avail_idx % self.queue_size) as usize;
            ptr::write_unaligned(avail.add(4 + slot * 2) as *mut u16, 0);
            fence(Ordering::SeqCst);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            ptr::write_unaligned(avail.add(2) as *mut u16, self.avail_idx);
            fence(Ordering::SeqCst);
        }
        self.set_reg16(0x10, 0); // QUEUE_NOTIFY, queue 0

        // Poll the used ring (bounded: a wedged device errors out).
        let mut spins = 0u64;
        loop {
            let used_idx = unsafe { ptr::read_volatile((self.used + 2) as *const u16) };
            if used_idx != self.used_idx {
                self.used_idx = used_idx;
                break;
            }
            spins += 1;
            if spins > 200_000_000 {
                return Err("virtio-blk timeout");
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        let _ = self.reg8(0x13); // read ISR to clear any interrupt
        let status = unsafe { ptr::read_volatile((self.req_frame + 512) as *const u8) };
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

    // Feature negotiation: accept nothing optional. Read-only reads
    // work with a zero feature set on every QEMU version.
    let host_features = blk.reg32(0x00);
    blk.set_reg32(0x04, 0);
    crate::klog!(
        "[virtio] blk at {:02x}:{:02x}.{} io={:#x} host_features={:#x}",
        bus, dev, func, io_base, host_features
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
        ptr::write_bytes(vring as *mut u8, 0, vring_pages * 4096);
        ptr::write_bytes(req_frame as *mut u8, 0, 4096);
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
// FAT12/16/32 read-only parser
// ---------------------------------------------------------------------------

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
    pub size: u32,
    first_cluster: u32,
}

struct Fat {
    kind: FatKind,
    part_lba: u64,
    sec_per_clus: u32,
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
    fn next_cluster(&self, blk: &mut VirtioBlk, cluster: u32) -> Result<u32, &'static str> {
        let mut sector = [0u8; 512];
        match self.kind {
            FatKind::Fat12 => {
                let off = cluster as u64 + cluster as u64 / 2;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector)?;
                let mut val = rd16(&sector, (off % 512) as usize) as u32;
                if off % 512 == 511 {
                    // Entry straddles the sector boundary.
                    let mut next = [0u8; 512];
                    blk.read_sectors(self.fat_start + off / 512 + 1, 1, &mut next)?;
                    val = (val & 0xFF) | ((next[0] as u32) << 8);
                }
                Ok(if cluster & 1 != 0 { val >> 4 } else { val & 0x0FFF })
            }
            FatKind::Fat16 => {
                let off = cluster as u64 * 2;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector)?;
                Ok(rd16(&sector, (off % 512) as usize) as u32)
            }
            FatKind::Fat32 => {
                let off = cluster as u64 * 4;
                blk.read_sectors(self.fat_start + off / 512, 1, &mut sector)?;
                Ok(rd32(&sector, (off % 512) as usize) & 0x0FFF_FFFF)
            }
        }
    }

    /// Read a whole cluster chain into memory (bounded by `max`).
    fn read_chain(
        &self,
        blk: &mut VirtioBlk,
        first: u32,
        max: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        let clus_bytes = self.sec_per_clus as usize * 512;
        let mut cluster = first;
        let mut hops = 0u32;
        while self.valid_cluster(cluster) {
            hops += 1;
            if hops > self.clusters + 2 {
                return Err("cluster chain loops");
            }
            if out.len() + clus_bytes > max {
                return Err("file too large");
            }
            let start = out.len();
            out.resize(start + clus_bytes, 0);
            blk.read_sectors(
                self.cluster_lba(cluster),
                self.sec_per_clus as usize,
                &mut out[start..],
            )?;
            let next = self.next_cluster(blk, cluster)?;
            if next >= self.kind.eoc() {
                return Ok(out);
            }
            if next < 2 {
                return Err("cluster chain hits free/reserved cluster");
            }
            cluster = next;
        }
        Err("cluster out of range")
    }

    /// Raw directory bytes for root (cluster 0) or a subdirectory.
    fn read_dir_raw(
        &self,
        blk: &mut VirtioBlk,
        first_cluster: u32,
    ) -> Result<Vec<u8>, &'static str> {
        const MAX_DIR_BYTES: usize = 1024 * 1024;
        if first_cluster == 0 {
            if self.kind == FatKind::Fat32 {
                return self.read_chain(blk, self.root_cluster, MAX_DIR_BYTES);
            }
            let sectors = self.root_sectors as usize;
            let mut out = alloc::vec![0u8; sectors * 512];
            // Chunked: read_sectors handles the bounce-buffer limit.
            blk.read_sectors(self.root_start, sectors, &mut out)?;
            Ok(out)
        } else {
            self.read_chain(blk, first_cluster, MAX_DIR_BYTES)
        }
    }

    fn list_dir(
        &self,
        blk: &mut VirtioBlk,
        first_cluster: u32,
    ) -> Result<Vec<DirEntry>, &'static str> {
        let raw = self.read_dir_raw(blk, first_cluster)?;
        let mut entries = Vec::new();
        let mut lfn: Vec<u16> = Vec::new();
        let mut lfn_expected: u8 = 0;
        for chunk in raw.chunks_exact(32) {
            let first = chunk[0];
            if first == 0x00 {
                break; // end of directory
            }
            if first == 0xE5 {
                lfn.clear();
                lfn_expected = 0;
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
                }
                if seq == 0 || seq != lfn_expected || seq > 20 {
                    lfn.clear();
                    lfn_expected = 0;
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
            lfn.clear();
            lfn_expected = 0;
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
                size: rd32(chunk, 28),
                first_cluster: cluster_hi | rd16(chunk, 26) as u32,
            });
        }
        Ok(entries)
    }

    /// Resolve `path` ("/BIN/HELLO.ELF", "HELLO.ELF", "" or "/" for
    /// root). Returns the entry; root is a synthetic dir entry with
    /// first_cluster 0.
    fn resolve(&self, blk: &mut VirtioBlk, path: &str) -> Result<DirEntry, &'static str> {
        let mut current = DirEntry {
            name: String::from("/"),
            is_dir: true,
            size: 0,
            first_cluster: 0,
        };
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if !current.is_dir {
                return Err("not a directory");
            }
            let entries = self.list_dir(blk, current.first_cluster)?;
            let found = entries.into_iter().find(|e| {
                e.name.eq_ignore_ascii_case(part)
                    || (part == ".." && e.name == "..")
            });
            match found {
                Some(e) => {
                    // ".." pointing at cluster 0 means root on FAT.
                    current = e;
                }
                None => return Err("no such file or directory"),
            }
        }
        Ok(current)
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
    blk: VirtioBlk,
    fat: Fat,
}

static mut STORAGE: Option<Storage> = None;

pub struct StorageInfo {
    pub capacity_mib: u64,
    pub fat_name: &'static str,
    pub clusters: u32,
}

pub fn storage_info() -> Option<StorageInfo> {
    unsafe {
        (*ptr::addr_of!(STORAGE)).as_ref().map(|s| StorageInfo {
            capacity_mib: s.blk.capacity_sectors * 512 / (1024 * 1024),
            fat_name: s.fat.kind.name(),
            clusters: s.fat.clusters,
        })
    }
}

/// Probe PCI for virtio-blk and mount the FAT volume. Called once
/// from kernel init (interrupts still off; the driver polls).
pub fn init_storage() {
    let mut blk = match find_virtio_blk() {
        Some(b) => b,
        None => {
            crate::klog!("[storage] no disk; ls/cat/exec unavailable (attach virtio-blk)");
            return;
        }
    };
    match mount(&mut blk) {
        Ok(fat) => {
            crate::klog!(
                "[fat] mounted {} at LBA {}: {} clusters, {} sectors/cluster, data LBA {}",
                fat.kind.name(),
                fat.part_lba,
                fat.clusters,
                fat.sec_per_clus,
                fat.data_start
            );
            unsafe {
                *ptr::addr_of_mut!(STORAGE) = Some(Storage { blk, fat });
            }
        }
        Err(why) => {
            crate::klog!("[fat] mount failed: {}", why);
            // Keep the device around? No: without a filesystem the
            // shell commands cannot do anything useful.
        }
    }
}

fn mount(blk: &mut VirtioBlk) -> Result<Fat, &'static str> {
    let mut sector = [0u8; 512];
    blk.read_sectors(0, 1, &mut sector)?;
    // Superfloppy first (BPB at LBA 0, what mkdisk.py writes).
    if let Ok(fat) = Fat::parse_bpb(&sector, 0) {
        return Ok(fat);
    }
    // Otherwise look for an MBR partition table.
    if sector[510] != 0x55 || sector[511] != 0xAA {
        return Err("no FAT BPB and no MBR signature");
    }
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = sector[off + 4];
        let lba = rd32(&sector, off + 8) as u64;
        let count = rd32(&sector, off + 12) as u64;
        if ptype == 0 || lba == 0 || count == 0 {
            continue;
        }
        if lba + count > blk.capacity_sectors {
            continue;
        }
        let mut bs = [0u8; 512];
        if blk.read_sectors(lba, 1, &mut bs).is_err() {
            continue;
        }
        if let Ok(fat) = Fat::parse_bpb(&bs, lba) {
            crate::klog!("[fat] partition {} type {:#04x} at LBA {}", i, ptype, lba);
            return Ok(fat);
        }
    }
    Err("no FAT partition found")
}

fn with_storage<T>(
    f: impl FnOnce(&mut VirtioBlk, &Fat) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    disk_lock();
    let result = unsafe {
        match (*ptr::addr_of_mut!(STORAGE)).as_mut() {
            Some(s) => f(&mut s.blk, &s.fat),
            None => Err("no disk mounted (virtio-blk not found)"),
        }
    };
    disk_unlock();
    result
}

pub fn list_dir(path: &str) -> Result<Vec<DirEntry>, &'static str> {
    with_storage(|blk, fat| {
        let entry = fat.resolve(blk, path)?;
        if !entry.is_dir {
            return Err("not a directory");
        }
        fat.list_dir(blk, entry.first_cluster)
    })
}

/// Read a whole file (at most `max` bytes) from the FAT volume.
pub fn read_file(path: &str, max: usize) -> Result<Vec<u8>, &'static str> {
    with_storage(|blk, fat| {
        let entry = fat.resolve(blk, path)?;
        if entry.is_dir {
            return Err("is a directory");
        }
        if entry.size as usize > max {
            return Err("file too large");
        }
        if entry.size == 0 {
            return Ok(Vec::new());
        }
        if !fat.valid_cluster(entry.first_cluster) {
            return Err("file has invalid first cluster");
        }
        let mut data = fat.read_chain(blk, entry.first_cluster, max + 512 * 128)?;
        data.truncate(entry.size as usize);
        crate::klog!(
            "[fat] read {} ({} bytes, first cluster {})",
            path, entry.size, entry.first_cluster
        );
        Ok(data)
    })
}
