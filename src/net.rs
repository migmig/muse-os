//! Network stack: NIC drivers (legacy virtio-net, Intel
//! e1000/e1000e and Realtek r8169-family, all polling, behind
//! one enum dispatch) +
//! Ethernet / ARP / IPv4 / IPv6 / ICMP(v6) / NDP / UDP / DHCP /
//! DNS / TCP, written from scratch with no external crates.
//!
//! Design notes (honest scope):
//! - One interface, dual-stack IPv4+IPv6 (0.28.0). No
//!   fragmentation/reassembly in either family (frames over the
//!   MTU are dropped; IPv6 extension headers are dropped too),
//!   no TLS. IPv6 addressing is link-local (EUI-64 + DAD) plus a
//!   SLAAC global address from Router Advertisements; DHCPv6 is
//!   a fallback when no RA arrives (see the IPv6 section).
//! - A kernel thread (`netd`) polls the RX queue every 10 ms and
//!   drives DHCP + TCP retransmit timers; socket syscalls also poll
//!   opportunistically. Blocking is sleep-polling like pipes.
//! - TCP is a minimal client+server: 3-way handshake, in-order
//!   delivery (out-of-order segments are dropped and the peer
//!   retransmits), fixed-RTO retransmission with exponential
//!   backoff, fast retransmit on 3 duplicate ACKs, FIN close both
//!   ways, short TIME_WAIT. No congestion control, no window
//!   scaling/SACK/timestamps; the advertised window is the free
//!   space in a 16 KiB receive buffer.
//! - All state sits behind one spinlock (single CPU). The lock is
//!   never held while sleeping; waiters drop it and sleep-poll.
//! - Everything arriving from the wire is treated as hostile:
//!   lengths, checksums and header fields are validated before use
//!   and bad packets are counted and dropped, never panicked on.
//! - Without a supported NIC the stack stays disabled and the
//!   rest of the system is unaffected. Selection order when
//!   several NICs are present: virtio-net first (QEMU default,
//!   longest-tested path), then e1000-family, then Realtek
//!   r8169-family; if the preferred driver's init fails, the
//!   next one is tried before giving up.

use crate::kernel::{
    alloc_frames, deadline_ms, deadline_passed, inb, inw, map_mmio, outb, outw, phys_to_virt,
    sleep_ms, ticks, SpinLock,
};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{fence, Ordering};

// ---------------------------------------------------------------------------
// Errno values (Linux numbering, returned negated by the syscall layer)
// ---------------------------------------------------------------------------

pub const EAGAIN: i64 = 11;
pub const EINVAL: i64 = 22;
pub const EPIPE: i64 = 32;
pub const ENOTSOCK: i64 = 88;
pub const EDESTADDRREQ: i64 = 89;
pub const EMSGSIZE: i64 = 90;
pub const EADDRINUSE: i64 = 98;
pub const EADDRNOTAVAIL: i64 = 99;
pub const ENETDOWN: i64 = 100;
pub const ENETUNREACH: i64 = 101;
pub const ECONNABORTED: i64 = 103;
pub const ECONNRESET: i64 = 104;
pub const ENOBUFS: i64 = 105;
pub const EISCONN: i64 = 106;
pub const ETIMEDOUT: i64 = 110;
pub const ECONNREFUSED: i64 = 111;
pub const EALREADY: i64 = 114;
pub const EAFNOSUPPORT: i64 = 97;

pub type Ip = [u8; 4];
pub const IP_ANY: Ip = [0, 0, 0, 0];
pub const IP_BROADCAST: Ip = [255, 255, 255, 255];
pub const IP_LOOPBACK: Ip = [127, 0, 0, 1];

pub fn ip_str(ip: Ip) -> String {
    let mut s = String::new();
    for (i, octet) in ip.iter().enumerate() {
        if i > 0 {
            s.push('.');
        }
        // Small hand-rolled itoa; the shell has its own printers but
        // the net stack formats addresses for logs and tools.
        let mut n = *octet;
        let mut digits = [0u8; 3];
        let mut len = 0;
        loop {
            digits[len] = b'0' + (n % 10);
            len += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        for j in (0..len).rev() {
            s.push(digits[j] as char);
        }
    }
    s
}

pub fn parse_ip(s: &str) -> Option<Ip> {
    let mut ip = [0u8; 4];
    let mut parts = s.split('.');
    for slot in ip.iter_mut() {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        let mut v: u32 = 0;
        for ch in part.bytes() {
            if !ch.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (ch - b'0') as u32;
        }
        if v > 255 {
            return None;
        }
        *slot = v as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(ip)
}

fn is_loopback(ip: Ip) -> bool {
    ip[0] == 127
}

// ---------------------------------------------------------------------------
// IPv6 addresses (0.28.0). Sockets carry an IpAddr so the UDP/TCP
// machinery is family-agnostic; family-specific code (ARP/DHCPv4
// vs NDP/SLAAC) stays separate below.
// ---------------------------------------------------------------------------

pub type Ipv6 = [u8; 16];
pub const IP6_ANY: Ipv6 = [0; 16];
pub const IP6_LOOPBACK: Ipv6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const IP6_ALL_NODES: Ipv6 = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const IP6_ALL_ROUTERS: Ipv6 = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub const IP6_ALL_DHCP6: Ipv6 = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x02];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IpAddr {
    V4(Ip),
    V6(Ipv6),
}

impl IpAddr {
    pub fn family(&self) -> u8 {
        match self {
            IpAddr::V4(_) => 2,  // AF_INET
            IpAddr::V6(_) => 10, // AF_INET6
        }
    }
    pub fn is_unspecified(&self) -> bool {
        match self {
            IpAddr::V4(ip) => *ip == IP_ANY,
            IpAddr::V6(ip) => *ip == IP6_ANY,
        }
    }
    pub fn is_loopback(&self) -> bool {
        match self {
            IpAddr::V4(ip) => is_loopback(*ip),
            IpAddr::V6(ip) => *ip == IP6_LOOPBACK,
        }
    }
    pub fn unspecified(family: u8) -> IpAddr {
        if family == 10 {
            IpAddr::V6(IP6_ANY)
        } else {
            IpAddr::V4(IP_ANY)
        }
    }
}

pub fn ipaddr_str(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(ip) => ip_str(ip),
        IpAddr::V6(ip) => ip6_str(ip),
    }
}

fn is_link_local6(ip: &Ipv6) -> bool {
    ip[0] == 0xFE && ip[1] & 0xC0 == 0x80
}

fn is_multicast6(ip: &Ipv6) -> bool {
    ip[0] == 0xFF
}

fn is_multicast6_dst(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(ip) if is_multicast6(&ip))
}

/// fe80::/64 + modified EUI-64 of the MAC (RFC 4291).
fn link_local_from_mac(mac: [u8; 6]) -> Ipv6 {
    let mut ip = [0u8; 16];
    ip[0] = 0xFE;
    ip[1] = 0x80;
    ip[8] = mac[0] ^ 0x02;
    ip[9] = mac[1];
    ip[10] = mac[2];
    ip[11] = 0xFF;
    ip[12] = 0xFE;
    ip[13] = mac[3];
    ip[14] = mac[4];
    ip[15] = mac[5];
    ip
}

/// ff02::1:ffXX:XXXX solicited-node multicast for `ip`.
fn solicited_node(ip: &Ipv6) -> Ipv6 {
    let mut m = [0u8; 16];
    m[0] = 0xFF;
    m[1] = 0x02;
    m[11] = 0x01;
    m[12] = 0xFF;
    m[13] = ip[13];
    m[14] = ip[14];
    m[15] = ip[15];
    m
}

/// Ethernet multicast MAC 33:33:xx:xx:xx:xx for an IPv6 group.
fn multicast_mac(ip: &Ipv6) -> [u8; 6] {
    [0x33, 0x33, ip[12], ip[13], ip[14], ip[15]]
}

/// RFC 5952-ish text form: lowercase, longest zero run (>= 2
/// groups) compressed to "::".
pub fn ip6_str(ip: Ipv6) -> String {
    let groups: [u16; 8] = core::array::from_fn(|i| be16(&ip, i * 2));
    // Find the longest run of zero groups.
    let (mut best_start, mut best_len) = (usize::MAX, 0usize);
    let (mut cur_start, mut cur_len) = (0usize, 0usize);
    for i in 0..8 {
        if groups[i] == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    if best_len < 2 {
        best_start = usize::MAX;
    }
    let mut s = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start {
            s.push_str("::");
            i += best_len;
            if i >= 8 {
                break;
            }
            continue;
        }
        if !s.is_empty() && !s.ends_with(':') {
            s.push(':');
        }
        // Hex without leading zeros.
        let v = groups[i];
        let mut started = false;
        for shift in [12, 8, 4, 0] {
            let digit = (v >> shift) & 0xF;
            if digit != 0 || started || shift == 0 {
                s.push(char::from_digit(digit as u32, 16).unwrap());
                started = true;
            }
        }
        i += 1;
    }
    if s.is_empty() {
        s.push_str("::");
    }
    s
}

/// Parse an IPv6 literal: full form, "::" compression, and an
/// optional trailing embedded IPv4 part (e.g. ::ffff:10.0.2.15).
/// Zone ids (fe80::1%eth0) are not accepted.
pub fn parse_ip6(s: &str) -> Option<Ipv6> {
    if s.is_empty() || s.len() > 45 {
        return None;
    }
    let (head, tail) = match s.find("::") {
        Some(idx) => {
            if s[idx + 2..].contains("::") {
                return None;
            }
            (&s[..idx], Some(&s[idx + 2..]))
        }
        None => (s, None),
    };
    fn parse_groups(part: &str, out: &mut Vec<u16>) -> Option<()> {
        if part.is_empty() {
            return Some(());
        }
        for piece in part.split(':') {
            if piece.is_empty() {
                return None;
            }
            if piece.contains('.') {
                let v4 = parse_ip(piece)?;
                out.push(u16::from_be_bytes([v4[0], v4[1]]));
                out.push(u16::from_be_bytes([v4[2], v4[3]]));
            } else {
                if piece.len() > 4 {
                    return None;
                }
                let mut v: u32 = 0;
                for ch in piece.bytes() {
                    v = v * 16 + (ch as char).to_digit(16)?;
                }
                out.push(v as u16);
            }
        }
        Some(())
    }
    let mut head_groups = Vec::new();
    parse_groups(head, &mut head_groups)?;
    let mut groups = [0u16; 8];
    match tail {
        None => {
            if head_groups.len() != 8 {
                return None;
            }
            groups.copy_from_slice(&head_groups);
        }
        Some(tail) => {
            let mut tail_groups = Vec::new();
            parse_groups(tail, &mut tail_groups)?;
            if head_groups.len() + tail_groups.len() >= 8 {
                return None; // "::" must compress at least one group
            }
            groups[..head_groups.len()].copy_from_slice(&head_groups);
            let start = 8 - tail_groups.len();
            groups[start..].copy_from_slice(&tail_groups);
        }
    }
    let mut ip = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        ip[i * 2..i * 2 + 2].copy_from_slice(&g.to_be_bytes());
    }
    Some(ip)
}

/// Internet checksum (RFC 1071) over a byte slice.
fn csum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum over pseudo-header + segment (TCP/UDP/ICMPv6).
/// IPv4 pseudo-header is 12 bytes, IPv6 is 40 (RFC 8200 §8.1).
fn csum_pseudo(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 40];
    let pseudo_len = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo[0..4].copy_from_slice(&s);
            pseudo[4..8].copy_from_slice(&d);
            pseudo[9] = proto;
            pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            12
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo[0..16].copy_from_slice(&s);
            pseudo[16..32].copy_from_slice(&d);
            pseudo[32..36].copy_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo[39] = proto;
            40
        }
        _ => return 0, // family mismatch never reaches the wire
    };
    let pseudo = &pseudo[..pseudo_len];
    let mut sum: u32 = 0;
    for data in [pseudo, segment] {
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&last) = chunks.remainder().first() {
            sum += (last as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

// ---------------------------------------------------------------------------
// PCI config space (mechanism #1) — same approach as storage.rs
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
// Legacy virtio-net (transitional device, I/O BAR, split virtqueues)
// Queue 0 = RX, queue 1 = TX. No interrupts: RX is polled by netd,
// TX completes synchronously by polling the used ring.
// ---------------------------------------------------------------------------

const VIRTIO_VENDOR: u16 = 0x1AF4;
const VIRTIO_NET_LEGACY: u16 = 0x1000;
const VIRTIO_NET_MODERN: u16 = 0x1041;

const VIRTIO_STATUS_ACK: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FAILED: u8 = 128;

const VRING_DESC_F_WRITE: u16 = 2;

/// virtio_net_hdr (legacy, no MRG_RXBUF): flags, gso_type, hdr_len,
/// gso_size, csum_start, csum_offset.
const NET_HDR_LEN: usize = 10;
const RX_BUFS: usize = 32;
const RX_BUF_LEN: usize = 2048;
const TX_BUF_LEN: usize = 2048;
/// Ethernet payload we are willing to emit (no fragmentation).
pub const MTU: usize = 1500;

struct VirtQueue {
    queue_size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    avail_idx: u16,
    used_idx: u16,
}

impl VirtQueue {
    fn put_desc(&self, i: usize, addr: u64, len: u32, flags: u16, next: u16) {
        unsafe {
            let d = (phys_to_virt(self.desc) as *mut u8).add(i * 16);
            ptr::write_unaligned(d as *mut u64, addr);
            ptr::write_unaligned(d.add(8) as *mut u32, len);
            ptr::write_unaligned(d.add(12) as *mut u16, flags);
            ptr::write_unaligned(d.add(14) as *mut u16, next);
        }
    }

    /// Publish descriptor `head` on the available ring.
    fn submit(&mut self, head: u16) {
        unsafe {
            let avail = phys_to_virt(self.avail) as *mut u8;
            ptr::write_unaligned(avail as *mut u16, 1); // flags: no interrupts
            let slot = (self.avail_idx % self.queue_size) as usize;
            ptr::write_unaligned(avail.add(4 + slot * 2) as *mut u16, head);
            fence(Ordering::SeqCst);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            ptr::write_unaligned(avail.add(2) as *mut u16, self.avail_idx);
            fence(Ordering::SeqCst);
        }
    }

    /// Pop one used entry: (descriptor id, bytes written by device).
    fn poll_used(&mut self) -> Option<(u16, u32)> {
        let used_idx = unsafe { ptr::read_volatile(phys_to_virt(self.used + 2) as *const u16) };
        if used_idx == self.used_idx {
            return None;
        }
        let slot = (self.used_idx % self.queue_size) as usize;
        let (id, len) = unsafe {
            let e = (phys_to_virt(self.used) as *const u8).add(4 + slot * 8);
            (
                ptr::read_unaligned(e as *const u32) as u16,
                ptr::read_unaligned(e.add(4) as *const u32),
            )
        };
        fence(Ordering::SeqCst);
        self.used_idx = self.used_idx.wrapping_add(1);
        Some((id, len))
    }
}

struct VirtioNet {
    io_base: u16,
    mac: [u8; 6],
    rx: VirtQueue,
    tx: VirtQueue,
    rx_bufs: u64, // RX_BUFS * RX_BUF_LEN DMA area
    tx_buf: u64,  // one TX_BUF_LEN DMA buffer
}

impl VirtioNet {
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

    fn notify(&self, queue: u16) {
        self.set_reg16(0x10, queue); // QUEUE_NOTIFY
    }

    /// Transmit one Ethernet frame. Synchronous: submits descriptor
    /// 0 and spin-polls the used ring (bounded). The caller holds
    /// the net lock, so TX never races itself.
    fn transmit(&mut self, frame: &[u8]) -> bool {
        if frame.len() + NET_HDR_LEN > TX_BUF_LEN {
            return false;
        }
        unsafe {
            let buf = phys_to_virt(self.tx_buf) as *mut u8;
            ptr::write_bytes(buf, 0, NET_HDR_LEN); // no offloads
            ptr::copy_nonoverlapping(frame.as_ptr(), buf.add(NET_HDR_LEN), frame.len());
        }
        self.tx.put_desc(
            0,
            self.tx_buf,
            (NET_HDR_LEN + frame.len()) as u32,
            0,
            0,
        );
        self.tx.submit(0);
        self.notify(1);
        let mut spins = 0u64;
        loop {
            if self.tx.poll_used().is_some() {
                let _ = self.reg8(0x13); // clear ISR
                return true;
            }
            spins += 1;
            if spins > 50_000_000 {
                crate::klog!("[net] virtio-net TX timeout");
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn post_rx(&mut self, id: u16) {
        let addr = self.rx_bufs + id as u64 * RX_BUF_LEN as u64;
        self.rx.put_desc(id as usize, addr, RX_BUF_LEN as u32, VRING_DESC_F_WRITE, 0);
        self.rx.submit(id);
    }

    /// Pop one received Ethernet frame. `None` = nothing pending;
    /// `Some(empty)` = a malformed/short frame was consumed and
    /// should be counted as dropped by the caller.
    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        let (id, len) = self.rx.poll_used()?;
        let len = len as usize;
        let mut frame = Vec::new();
        if len > NET_HDR_LEN && len <= RX_BUF_LEN && (id as usize) < RX_BUFS {
            let start =
                phys_to_virt(self.rx_bufs) as usize + id as usize * RX_BUF_LEN + NET_HDR_LEN;
            let payload = len - NET_HDR_LEN;
            frame =
                unsafe { core::slice::from_raw_parts(start as *const u8, payload).to_vec() };
        }
        if (id as usize) < RX_BUFS {
            self.post_rx(id);
            self.notify(0);
        }
        Some(frame)
    }
}

fn setup_queue(dev: &VirtioNet, index: u16) -> Result<VirtQueue, &'static str> {
    dev.set_reg16(0x0E, index); // QUEUE_SEL
    let qsize = dev.reg16(0x0C); // QUEUE_NUM
    if qsize == 0 || qsize > 1024 || !qsize.is_power_of_two() {
        return Err("bad virtqueue size");
    }
    let desc_bytes = 16 * qsize as u64;
    let avail_bytes = 6 + 2 * qsize as u64;
    let used_off = (desc_bytes + avail_bytes + 4095) & !4095;
    let used_bytes = 6 + 8 * qsize as u64;
    let pages = ((used_off + used_bytes + 4095) / 4096) as usize;
    let vring = alloc_frames(pages).ok_or("out of frames for virtqueue")?;
    unsafe { ptr::write_bytes(phys_to_virt(vring) as *mut u8, 0, pages * 4096) };
    dev.set_reg32(0x08, (vring >> 12) as u32); // QUEUE_PFN
    Ok(VirtQueue {
        queue_size: qsize,
        desc: vring,
        avail: vring + desc_bytes,
        used: vring + used_off,
        avail_idx: 0,
        used_idx: 0,
    })
}

fn virtio_net_init(bus: u8, dev: u8, func: u8) -> Result<VirtioNet, &'static str> {
    let bar0 = pci_read32(bus, dev, func, 0x10);
    if bar0 & 1 == 0 {
        return Err("virtio BAR0 is not I/O space");
    }
    let io_base = (bar0 & 0xFFFC) as u16;
    if io_base == 0 {
        return Err("virtio BAR0 unassigned");
    }
    // I/O space + bus mastering (DMA), INTx disabled: we poll.
    let cmd = pci_read32(bus, dev, func, 0x04);
    pci_write32(bus, dev, func, 0x04, cmd | (1 << 0) | (1 << 2) | (1 << 10));

    // Placeholder queues, replaced below once the device is reset.
    let empty_q = VirtQueue {
        queue_size: 0,
        desc: 0,
        avail: 0,
        used: 0,
        avail_idx: 0,
        used_idx: 0,
    };
    let mut nic = VirtioNet {
        io_base,
        mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        rx: VirtQueue { ..empty_q },
        tx: empty_q,
        rx_bufs: 0,
        tx_buf: 0,
    };

    nic.set_reg8(0x12, 0); // reset
    let mut spins = 0;
    while nic.reg8(0x12) != 0 {
        spins += 1;
        if spins > 1_000_000 {
            return Err("virtio reset timeout");
        }
        core::hint::spin_loop();
    }
    nic.set_reg8(0x12, VIRTIO_STATUS_ACK);
    nic.set_reg8(0x12, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);

    // Features: accept only VIRTIO_NET_F_MAC (bit 5). Everything
    // else (checksum/GSO offloads, MRG_RXBUF, control queue, ...)
    // stays off, so frames arrive whole with a 10-byte header.
    let host_features = nic.reg32(0x00);
    let guest_features = host_features & (1 << 5);
    nic.set_reg32(0x04, guest_features);
    if guest_features != 0 {
        // Device config at BAR+0x14: mac[6], status u16.
        for i in 0..6 {
            nic.mac[i] = nic.reg8(0x14 + i as u16);
        }
    }
    crate::klog!(
        "[net] virtio-net at {:02x}:{:02x}.{} io={:#x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} host_features={:#x}",
        bus, dev, func, io_base,
        nic.mac[0], nic.mac[1], nic.mac[2], nic.mac[3], nic.mac[4], nic.mac[5],
        host_features
    );

    nic.rx = setup_queue(&nic, 0)?;
    nic.tx = setup_queue(&nic, 1)?;
    if (nic.rx.queue_size as usize) < RX_BUFS {
        nic.set_reg8(0x12, VIRTIO_STATUS_FAILED);
        return Err("RX queue smaller than buffer count");
    }
    nic.rx_bufs = alloc_frames(RX_BUFS * RX_BUF_LEN / 4096).ok_or("out of frames for RX")?;
    nic.tx_buf = alloc_frames(1).ok_or("out of frames for TX")?;
    unsafe {
        ptr::write_bytes(phys_to_virt(nic.rx_bufs) as *mut u8, 0, RX_BUFS * RX_BUF_LEN);
        ptr::write_bytes(phys_to_virt(nic.tx_buf) as *mut u8, 0, 4096);
    }
    for id in 0..RX_BUFS as u16 {
        nic.post_rx(id);
    }
    nic.set_reg8(
        0x12,
        VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
    );
    nic.notify(0);
    crate::klog!(
        "[net] queues rx={} tx={}, {} RX buffers posted",
        nic.rx.queue_size, nic.tx.queue_size, RX_BUFS
    );
    Ok(nic)
}

// ---------------------------------------------------------------------------
// Intel e1000 / e1000e (82540/82545/82571/82572/82573/82574/82575/
// 82576/82577/82578/82579/I217/I218/I219 family) — MMIO BAR,
// legacy RX/TX descriptor rings, polling. This is the NIC real
// PCs actually ship with; QEMU's `e1000e` model is an 82574L and
// its `e1000` model an 82540EM, both covered below.
//
// Honest scope: one RX/TX queue pair, no checksum/TSO offloads,
// no MSI/INTx (interrupts masked, netd polls), PHY handling is
// limited to CTRL.SLU/ASDE auto-negotiation — no per-chipset PHY
// workarounds (I217/I218/I219 in particular have errata a full
// driver handles via the PHY; here they may or may not link on
// real hardware, which is unverified — see README).
// ---------------------------------------------------------------------------

const INTEL_VENDOR: u16 = 0x8086;

/// PCI device IDs this driver claims (vendor 8086, class 0200).
/// QEMU models first, then common desktop/laptop parts. Server
/// multi-port parts (82571/82575/82576/82580/I350...) share the
/// same register model and are listed where the ID is well known;
/// only queue 0 of the first function is used.
const E1000_DEVICE_IDS: &[u16] = &[
    0x10D3, // 82574L (QEMU e1000e)
    0x100E, // 82540EM (QEMU e1000)
    0x100F, // 82545EM
    0x1019, // 82547EI
    0x1076, // 82541GI
    0x107C, // 82541PI
    0x109A, // 82573L
    0x1096, // 82571EB
    0x10B9, // 82572EI
    0x10A7, // 82575EB
    0x10C9, // 82576
    0x1510, // I350
    0x10EA, // 82577LM
    0x10EB, // 82577LC
    0x10EF, // 82578DM
    0x10F0, // 82578DC
    0x1502, // 82579LM
    0x1503, // 82579V
    0x153A, // I217-LM
    0x153B, // I217-V
    0x1559, // I218-V
    0x155A, // I218-LM
    0x15A0, // I218-LM (2)
    0x15A1, // I218-V (2)
    0x15A2, // I218-LM (3)
    0x15A3, // I218-V (3)
    0x15B7, // I219-LM
    0x15B8, // I219-V
    0x15D6, // I219-LM (2)
    0x15D7, // I219-V (2)
    0x15D8, // I219-LM (3)
    0x15E3, // I219-LM (4)
    0x15BB, // I219-LM (5)
    0x15BC, // I219-V (5)
    0x15BD, // I219-LM (6)
    0x15BE, // I219-V (6)
    0x15BF, // I219-LM (7)
    0x15C0, // I219-V (7)
    0x15F9, // I219-LM (10)
    0x15FA, // I219-V (10)
    0x15FB, // I219-LM (11)
    0x15FC, // I219-V (11)
];

// Register offsets (all 32-bit MMIO).
const E1000_CTRL: u64 = 0x0000;
const E1000_STATUS: u64 = 0x0008;
const E1000_EERD: u64 = 0x0014;
const E1000_CTRL_EXT: u64 = 0x0018;
const E1000_ICR: u64 = 0x00C0;
const E1000_IMC: u64 = 0x00D8;
const E1000_RCTL: u64 = 0x0100;
const E1000_TCTL: u64 = 0x0400;
const E1000_TIPG: u64 = 0x0410;
const E1000_RDBAL: u64 = 0x2800;
const E1000_RDBAH: u64 = 0x2804;
const E1000_RDLEN: u64 = 0x2808;
const E1000_RDH: u64 = 0x2810;
const E1000_RDT: u64 = 0x2818;
const E1000_TDBAL: u64 = 0x3800;
const E1000_TDBAH: u64 = 0x3804;
const E1000_TDLEN: u64 = 0x3808;
const E1000_TDH: u64 = 0x3810;
const E1000_TDT: u64 = 0x3818;
const E1000_MTA: u64 = 0x5200; // 128 entries
const E1000_RAL0: u64 = 0x5400;
const E1000_RAH0: u64 = 0x5404;

const E1000_CTRL_FD: u32 = 1 << 0;
const E1000_CTRL_ASDE: u32 = 1 << 5;
const E1000_CTRL_SLU: u32 = 1 << 6;
const E1000_CTRL_FRCSPD: u32 = 1 << 11;
const E1000_CTRL_FRCDPX: u32 = 1 << 12;
const E1000_CTRL_RST: u32 = 1 << 26;
const E1000_CTRL_EXT_DRV_LOAD: u32 = 1 << 28;

const E1000_STATUS_LU: u32 = 1 << 1;

const E1000_RCTL_EN: u32 = 1 << 1;
const E1000_RCTL_BAM: u32 = 1 << 15;
const E1000_RCTL_MPE: u32 = 1 << 4; // multicast promiscuous (IPv6 ND)
const E1000_RCTL_SECRC: u32 = 1 << 26;
// BSIZE bits 17:16 = 0 -> 2048-byte buffers, BSEX = 0.

const E1000_TCTL_EN: u32 = 1 << 1;
const E1000_TCTL_PSP: u32 = 1 << 3;

const E1000_RX_DESC_DD: u8 = 1 << 0;
const E1000_RX_DESC_EOP: u8 = 1 << 1;
const E1000_TX_CMD_EOP: u8 = 1 << 0;
const E1000_TX_CMD_IFCS: u8 = 1 << 1;
const E1000_TX_CMD_RS: u8 = 1 << 3;
const E1000_TX_DESC_DD: u8 = 1 << 0;

const E1000_RING: usize = 64; // descriptors per ring
const E1000_BUF_LEN: usize = 2048;

struct E1000 {
    mmio: u64, // physical BAR base (direct-mapped)
    mac: [u8; 6],
    device_id: u16,
    rx_ring: u64, // E1000_RING legacy descriptors, DMA
    tx_ring: u64,
    rx_bufs: u64, // E1000_RING * E1000_BUF_LEN
    tx_bufs: u64,
    rx_next: usize, // next descriptor to reap
    tx_next: usize, // next descriptor to fill
    tx_timeouts: u64,
}

impl E1000 {
    fn r32(&self, off: u64) -> u32 {
        unsafe { ptr::read_volatile(phys_to_virt(self.mmio + off) as *const u32) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { ptr::write_volatile(phys_to_virt(self.mmio + off) as *mut u32, v) }
    }

    fn link_up(&self) -> bool {
        self.r32(E1000_STATUS) & E1000_STATUS_LU != 0
    }

    /// Link speed in Mb/s from STATUS.SPEED (0/unknown if down).
    fn link_mbps(&self) -> u32 {
        if !self.link_up() {
            return 0;
        }
        match (self.r32(E1000_STATUS) >> 6) & 0b11 {
            0 => 10,
            1 => 100,
            _ => 1000,
        }
    }

    fn rx_desc(&self, i: usize) -> *mut u8 {
        (phys_to_virt(self.rx_ring) as *mut u8).wrapping_add(i * 16)
    }
    fn tx_desc(&self, i: usize) -> *mut u8 {
        (phys_to_virt(self.tx_ring) as *mut u8).wrapping_add(i * 16)
    }

    /// Transmit one Ethernet frame. Synchronous like virtio-net:
    /// fill one descriptor, ring the tail, spin (TSC-bounded)
    /// for the descriptor-done bit. Caller holds the net lock.
    fn transmit(&mut self, frame: &[u8]) -> bool {
        if frame.len() > E1000_BUF_LEN {
            return false;
        }
        let i = self.tx_next;
        let buf_phys = self.tx_bufs + (i * E1000_BUF_LEN) as u64;
        unsafe {
            ptr::copy_nonoverlapping(
                frame.as_ptr(),
                phys_to_virt(buf_phys) as *mut u8,
                frame.len(),
            );
            let d = self.tx_desc(i);
            ptr::write_unaligned(d as *mut u64, buf_phys);
            ptr::write_unaligned(d.add(8) as *mut u16, frame.len() as u16);
            *d.add(10) = 0; // CSO
            *d.add(11) = E1000_TX_CMD_EOP | E1000_TX_CMD_IFCS | E1000_TX_CMD_RS;
            *d.add(12) = 0; // status: clear DD before handing over
            *d.add(13) = 0; // CSS
            ptr::write_unaligned(d.add(14) as *mut u16, 0);
        }
        fence(Ordering::SeqCst);
        self.tx_next = (i + 1) % E1000_RING;
        self.w32(E1000_TDT, self.tx_next as u32);
        // 100 ms is generous for one frame even at 10 Mb/s with
        // the link still training; on timeout the descriptor is
        // abandoned (it may still complete later, harmlessly).
        let deadline = deadline_ms(100);
        loop {
            let status = unsafe { ptr::read_volatile(self.tx_desc(i).add(12)) };
            if status & E1000_TX_DESC_DD != 0 {
                return true;
            }
            if deadline_passed(deadline) {
                self.tx_timeouts += 1;
                crate::klog!(
                    "[net] e1000 TX timeout (link {}, total {})",
                    if self.link_up() { "up" } else { "down" },
                    self.tx_timeouts
                );
                return false;
            }
            core::hint::spin_loop();
        }
    }

    /// Pop one received frame; same contract as VirtioNet::poll_rx.
    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        let i = self.rx_next;
        let d = self.rx_desc(i);
        let status = unsafe { ptr::read_volatile(d.add(12)) };
        if status & E1000_RX_DESC_DD == 0 {
            return None;
        }
        fence(Ordering::SeqCst);
        let (len, errors) = unsafe {
            (
                ptr::read_unaligned(d.add(8) as *const u16) as usize,
                ptr::read_volatile(d.add(13)),
            )
        };
        let mut frame = Vec::new();
        if status & E1000_RX_DESC_EOP != 0 && errors == 0 && (14..=E1000_BUF_LEN).contains(&len)
        {
            let start = phys_to_virt(self.rx_bufs) as usize + i * E1000_BUF_LEN;
            frame = unsafe { core::slice::from_raw_parts(start as *const u8, len).to_vec() };
        }
        // Hand the descriptor back: clear status, advance tail.
        unsafe { ptr::write_volatile(d.add(12), 0) };
        fence(Ordering::SeqCst);
        self.w32(E1000_RDT, i as u32);
        self.rx_next = (i + 1) % E1000_RING;
        Some(frame)
    }
}

/// Read one EEPROM word via EERD. DONE is bit 4 on 82540-era
/// parts and bit 1 on 82571+; accept either. Bounded wait.
fn e1000_eeprom_read(nic: &E1000, addr: u32) -> Option<u16> {
    nic.w32(E1000_EERD, (addr << 8) | 1); // START
    let deadline = deadline_ms(50);
    loop {
        let v = nic.r32(E1000_EERD);
        if v & ((1 << 4) | (1 << 1)) != 0 {
            return Some((v >> 16) as u16);
        }
        if deadline_passed(deadline) {
            return None;
        }
        core::hint::spin_loop();
    }
}

fn e1000_init(bus: u8, dev: u8, func: u8, device_id: u16) -> Result<E1000, &'static str> {
    // BAR0: memory space, 32- or 64-bit. e1000e BAR0 is 128 KiB.
    let bar0 = pci_read32(bus, dev, func, 0x10);
    if bar0 & 1 != 0 {
        return Err("e1000 BAR0 is I/O space");
    }
    let mut mmio = (bar0 & 0xFFFF_FFF0) as u64;
    if bar0 & 0b110 == 0b100 {
        let bar1 = pci_read32(bus, dev, func, 0x14);
        mmio |= (bar1 as u64) << 32;
    }
    if mmio == 0 {
        return Err("e1000 BAR0 unassigned");
    }
    if !map_mmio(mmio, 0x2_0000) {
        return Err("e1000 BAR0 cannot be mapped");
    }
    // Memory space + bus mastering (DMA), INTx disabled: we poll.
    let cmd = pci_read32(bus, dev, func, 0x04);
    pci_write32(bus, dev, func, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));

    let mut nic = E1000 {
        mmio,
        mac: [0; 6],
        device_id,
        rx_ring: 0,
        tx_ring: 0,
        rx_bufs: 0,
        tx_bufs: 0,
        rx_next: 0,
        tx_next: 0,
        tx_timeouts: 0,
    };

    // Mask interrupts, then reset. RST self-clears; on real
    // hardware it can take a while, so the wait is wall-clock.
    nic.w32(E1000_IMC, 0xFFFF_FFFF);
    let _ = nic.r32(E1000_ICR);
    nic.w32(E1000_CTRL, nic.r32(E1000_CTRL) | E1000_CTRL_RST);
    let deadline = deadline_ms(1000);
    while nic.r32(E1000_CTRL) & E1000_CTRL_RST != 0 {
        if deadline_passed(deadline) {
            return Err("e1000 reset timeout");
        }
        core::hint::spin_loop();
    }
    nic.w32(E1000_IMC, 0xFFFF_FFFF);
    let _ = nic.r32(E1000_ICR);

    // Link: set link up + auto-speed-detect, let the PHY
    // auto-negotiate (clear forced speed/duplex). No per-chipset
    // PHY programming — documented limit.
    let ctrl = nic.r32(E1000_CTRL);
    nic.w32(
        E1000_CTRL,
        (ctrl | E1000_CTRL_FD | E1000_CTRL_ASDE | E1000_CTRL_SLU)
            & !(E1000_CTRL_FRCSPD | E1000_CTRL_FRCDPX),
    );
    // Tell firmware/ASF a driver is loaded (harmless elsewhere).
    nic.w32(E1000_CTRL_EXT, nic.r32(E1000_CTRL_EXT) | E1000_CTRL_EXT_DRV_LOAD);

    // MAC: RAL/RAH are loaded from EEPROM by hardware at reset
    // (QEMU too). Fall back to EEPROM words 0..2 if they look
    // invalid, then write the result back with the valid bit.
    let ral = nic.r32(E1000_RAL0);
    let rah = nic.r32(E1000_RAH0);
    nic.mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];
    if nic.mac == [0; 6] || nic.mac == [0xFF; 6] || nic.mac[0] & 1 != 0 {
        let mut mac = [0u8; 6];
        let mut ok = true;
        for w in 0..3u32 {
            match e1000_eeprom_read(&nic, w) {
                Some(word) => {
                    mac[(w * 2) as usize] = word as u8;
                    mac[(w * 2 + 1) as usize] = (word >> 8) as u8;
                }
                None => ok = false,
            }
        }
        if !ok || mac == [0; 6] || mac == [0xFF; 6] {
            return Err("e1000 MAC unreadable (RAL/RAH and EEPROM)");
        }
        nic.mac = mac;
    }
    nic.w32(
        E1000_RAL0,
        u32::from_le_bytes([nic.mac[0], nic.mac[1], nic.mac[2], nic.mac[3]]),
    );
    nic.w32(
        E1000_RAH0,
        (1 << 31) | u32::from_le_bytes([nic.mac[4], nic.mac[5], 0, 0]),
    );
    // MTA left zero; RCTL.MPE accepts all multicast (IPv6
    // solicited-node/all-nodes) and the stack filters by group.
    for i in 0..128u64 {
        nic.w32(E1000_MTA + i * 4, 0);
    }

    // Rings + buffers (DMA memory from the frame allocator;
    // frames are identity-physical, device sees physical addrs).
    nic.rx_ring = alloc_frames(1).ok_or("out of frames for e1000 RX ring")?;
    nic.tx_ring = alloc_frames(1).ok_or("out of frames for e1000 TX ring")?;
    nic.rx_bufs =
        alloc_frames(E1000_RING * E1000_BUF_LEN / 4096).ok_or("out of frames for e1000 RX")?;
    nic.tx_bufs =
        alloc_frames(E1000_RING * E1000_BUF_LEN / 4096).ok_or("out of frames for e1000 TX")?;
    unsafe {
        ptr::write_bytes(phys_to_virt(nic.rx_ring) as *mut u8, 0, 4096);
        ptr::write_bytes(phys_to_virt(nic.tx_ring) as *mut u8, 0, 4096);
        ptr::write_bytes(
            phys_to_virt(nic.rx_bufs) as *mut u8,
            0,
            E1000_RING * E1000_BUF_LEN,
        );
        ptr::write_bytes(
            phys_to_virt(nic.tx_bufs) as *mut u8,
            0,
            E1000_RING * E1000_BUF_LEN,
        );
        for i in 0..E1000_RING {
            let d = nic.rx_desc(i);
            ptr::write_unaligned(
                d as *mut u64,
                nic.rx_bufs + (i * E1000_BUF_LEN) as u64,
            );
        }
    }
    fence(Ordering::SeqCst);

    // RX ring registers, then enable reception.
    nic.w32(E1000_RDBAL, nic.rx_ring as u32);
    nic.w32(E1000_RDBAH, (nic.rx_ring >> 32) as u32);
    nic.w32(E1000_RDLEN, (E1000_RING * 16) as u32);
    nic.w32(E1000_RDH, 0);
    nic.w32(E1000_RDT, (E1000_RING - 1) as u32);
    nic.w32(E1000_RCTL, E1000_RCTL_EN | E1000_RCTL_BAM | E1000_RCTL_MPE | E1000_RCTL_SECRC);

    // TX ring registers, then enable transmission. CT/COLD are
    // the datasheet-recommended collision values; TIPG is the
    // standard copper inter-packet gap (10/8/6).
    nic.w32(E1000_TDBAL, nic.tx_ring as u32);
    nic.w32(E1000_TDBAH, (nic.tx_ring >> 32) as u32);
    nic.w32(E1000_TDLEN, (E1000_RING * 16) as u32);
    nic.w32(E1000_TDH, 0);
    nic.w32(E1000_TDT, 0);
    nic.w32(E1000_TIPG, 10 | (8 << 10) | (6 << 20));
    nic.w32(
        E1000_TCTL,
        E1000_TCTL_EN | E1000_TCTL_PSP | (0x10 << 4) | (0x40 << 12),
    );

    // Brief link wait: QEMU links immediately, real PHY
    // auto-negotiation can take seconds — don't stall boot for
    // it; DHCP retries in netd cover a late link.
    let deadline = deadline_ms(200);
    while !nic.link_up() && !deadline_passed(deadline) {
        core::hint::spin_loop();
    }
    crate::klog!(
        "[net] e1000/e1000e {:04x} at {:02x}:{:02x}.{} mmio={:#x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={} {}Mb/s rings={}",
        device_id, bus, dev, func, mmio,
        nic.mac[0], nic.mac[1], nic.mac[2], nic.mac[3], nic.mac[4], nic.mac[5],
        if nic.link_up() { "up" } else { "down" },
        nic.link_mbps(),
        E1000_RING
    );
    Ok(nic)
}

// ---------------------------------------------------------------------------
// Realtek RTL8168 / RTL8169 / RTL8111 family (0.27.0) — C+
// descriptor rings, MMIO BAR, polling. This is the other NIC
// real PCs commonly ship with (onboard GbE on most consumer
// boards). Register layout follows the RTL8169 datasheet /
// OSDev RTL8169 guide; descriptor format is the C+ mode shared
// by the whole family (16-byte descriptors: opts1, opts2/vlan,
// 64-bit buffer address; OWN/EOR/FS/LS in opts1).
//
// Honest scope: one RX ring + normal-priority TX ring, no
// checksum/TSO/VLAN offloads, no MSI/INTx (interrupts masked,
// netd polls), unicast+broadcast RX filter only. PHY handling
// is limited to checking BMCR auto-negotiation via PHYAR and
// restarting it if firmware left it off — a full driver (Linux
// r8169) carries extensive per-chipset PHY firmware patches;
// without them some boards may link slowly, at a lower speed,
// or not at all. QEMU has NO r8169-family model (only the older
// rtl8139, a different register interface this driver does not
// claim), so this driver cannot be exercised against an
// emulated device: `r8169test` verifies the driver logic
// against a RAM-backed fake register block driven by a
// simulator thread, and real-hardware behaviour is unverified
// (see README / docs/REAL-HARDWARE.md).
// ---------------------------------------------------------------------------

const REALTEK_VENDOR: u16 = 0x10EC;

/// PCI device IDs this driver claims (vendor 10EC, class 0200).
/// 8168 covers RTL8111/8168 onboard parts, 8169 the original
/// PCI GbE, 8161 the RTL8111B-era variant. Deliberately NOT
/// claimed: 8139 (RTL8139 10/100, different interface), 8125
/// (2.5 GbE, needs different PHY/queue handling), 8162/8126
/// (newer generations, untested register assumptions).
const R8169_DEVICE_IDS: &[u16] = &[
    0x8168, // RTL8111 / RTL8168 (onboard GbE, most common)
    0x8169, // RTL8169 / RTL8110 (PCI GbE)
    0x8161, // RTL8111B-era variant
];

// Register offsets. Byte/word/dword access widths matter on
// this chip; the accessors below are used at the right width.
const R8169_IDR0: u64 = 0x00; // MAC, 6 bytes
const R8169_MAR0: u64 = 0x08; // multicast filter, 8 bytes
const R8169_TX_DESC_LO: u64 = 0x20;
const R8169_TX_DESC_HI: u64 = 0x24;
const R8169_CHIP_CMD: u64 = 0x37; // byte: RST 0x10, RxEnb 0x08, TxEnb 0x04
const R8169_TX_POLL: u64 = 0x38; // byte: NPQ 0x40 kicks normal TX queue
const R8169_INTR_MASK: u64 = 0x3C; // word
const R8169_INTR_STATUS: u64 = 0x3E; // word, write-1-to-clear
const R8169_TX_CONFIG: u64 = 0x40;
const R8169_RX_CONFIG: u64 = 0x44;
const R8169_CFG9346: u64 = 0x50; // byte: 0xC0 unlock config regs, 0x00 lock
const R8169_PHYAR: u64 = 0x60; // PHY access: bit31 done/write, reg<<16, data
const R8169_PHY_STATUS: u64 = 0x6C; // byte: link/speed/duplex
const R8169_RX_MAX_SIZE: u64 = 0xDA; // word
const R8169_CPLUS_CMD: u64 = 0xE0; // word
const R8169_RX_DESC_LO: u64 = 0xE4;
const R8169_RX_DESC_HI: u64 = 0xE8;
const R8169_MTPS: u64 = 0xEC; // byte: max TX packet size (128-byte units)

const R8169_CMD_RST: u8 = 0x10;
const R8169_CMD_RX_ENB: u8 = 0x08;
const R8169_CMD_TX_ENB: u8 = 0x04;

const R8169_TX_POLL_NPQ: u8 = 0x40;

// RxConfig: RXFTH unlimited (7<<13), MXDMA unlimited (7<<8),
// accept broadcast + my physical address; no promiscuous, no
// multicast (same filter policy as the e1000 driver).
const R8169_RX_CONFIG_VAL: u32 = (7 << 13) | (7 << 8) | 0x08 | 0x04 | 0x02; // AB|AM|APM
// TxConfig: IFG normal (3<<24), MXDMA unlimited (7<<8).
const R8169_TX_CONFIG_VAL: u32 = (3 << 24) | (7 << 8);

// CPlusCmd bits we must keep clear: RX checksum offload and
// VLAN tag insertion/stripping would change frame contents
// under the stack; everything else is left as firmware set it.
const R8169_CPLUS_RX_CHKSUM: u16 = 0x0020;
const R8169_CPLUS_RX_VLAN: u16 = 0x0040;

// PHYstatus byte bits.
const R8169_PHY_LINK: u8 = 0x02;
const R8169_PHY_SPEED_10: u8 = 0x04;
const R8169_PHY_SPEED_100: u8 = 0x08;
const R8169_PHY_SPEED_1000: u8 = 0x10;

// Descriptor opts1 bits (both rings).
const R8169_DESC_OWN: u32 = 1 << 31; // owned by NIC
const R8169_DESC_EOR: u32 = 1 << 30; // end of ring
const R8169_DESC_FS: u32 = 1 << 29; // first segment
const R8169_DESC_LS: u32 = 1 << 28; // last segment
const R8169_DESC_LEN_MASK: u32 = 0x3FFF;
// RX completion error summary (RES) plus the specific causes.
const R8169_RX_ERR_MASK: u32 = 0x0020_0000 | 0x0010_0000 | 0x0008_0000 | 0x0040_0000;

const R8169_RING: usize = 64; // descriptors per ring
const R8169_BUF_LEN: usize = 2048;

struct R8169 {
    mmio: u64, // physical BAR base (direct-mapped; RAM in r8169test)
    mac: [u8; 6],
    device_id: u16,
    rx_ring: u64, // R8169_RING C+ descriptors, DMA, 256B-aligned
    tx_ring: u64,
    rx_bufs: u64, // R8169_RING * R8169_BUF_LEN
    tx_bufs: u64,
    rx_next: usize,
    tx_next: usize,
    tx_timeouts: u64,
}

impl R8169 {
    fn r8(&self, off: u64) -> u8 {
        unsafe { ptr::read_volatile(phys_to_virt(self.mmio + off) as *const u8) }
    }
    fn w8(&self, off: u64, v: u8) {
        unsafe { ptr::write_volatile(phys_to_virt(self.mmio + off) as *mut u8, v) }
    }
    fn r16(&self, off: u64) -> u16 {
        unsafe { ptr::read_volatile(phys_to_virt(self.mmio + off) as *const u16) }
    }
    fn w16(&self, off: u64, v: u16) {
        unsafe { ptr::write_volatile(phys_to_virt(self.mmio + off) as *mut u16, v) }
    }
    fn r32(&self, off: u64) -> u32 {
        unsafe { ptr::read_volatile(phys_to_virt(self.mmio + off) as *const u32) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { ptr::write_volatile(phys_to_virt(self.mmio + off) as *mut u32, v) }
    }

    fn link_up(&self) -> bool {
        self.r8(R8169_PHY_STATUS) & R8169_PHY_LINK != 0
    }

    fn link_mbps(&self) -> u32 {
        let s = self.r8(R8169_PHY_STATUS);
        if s & R8169_PHY_LINK == 0 {
            0
        } else if s & R8169_PHY_SPEED_1000 != 0 {
            1000
        } else if s & R8169_PHY_SPEED_100 != 0 {
            100
        } else if s & R8169_PHY_SPEED_10 != 0 {
            10
        } else {
            0
        }
    }

    fn rx_desc(&self, i: usize) -> *mut u8 {
        (phys_to_virt(self.rx_ring) as *mut u8).wrapping_add(i * 16)
    }
    fn tx_desc(&self, i: usize) -> *mut u8 {
        (phys_to_virt(self.tx_ring) as *mut u8).wrapping_add(i * 16)
    }
    fn desc_opts1(desc: *mut u8) -> u32 {
        unsafe { ptr::read_volatile(desc as *const u32) }
    }
    fn set_desc_opts1(desc: *mut u8, v: u32) {
        unsafe { ptr::write_volatile(desc as *mut u32, v) }
    }

    /// Transmit one Ethernet frame. Synchronous like the other
    /// drivers: fill one descriptor, kick TxPoll, spin
    /// (TSC-bounded) for the NIC to clear OWN. Caller holds
    /// the net lock.
    fn transmit(&mut self, frame: &[u8]) -> bool {
        if frame.len() > R8169_BUF_LEN || frame.len() > R8169_DESC_LEN_MASK as usize {
            return false;
        }
        let i = self.tx_next;
        let buf_phys = self.tx_bufs + (i * R8169_BUF_LEN) as u64;
        unsafe {
            ptr::copy_nonoverlapping(
                frame.as_ptr(),
                phys_to_virt(buf_phys) as *mut u8,
                frame.len(),
            );
            let d = self.tx_desc(i);
            ptr::write_unaligned(d.add(4) as *mut u32, 0); // opts2/vlan
            ptr::write_unaligned(d.add(8) as *mut u64, buf_phys);
        }
        fence(Ordering::SeqCst);
        // OWN last: handing the descriptor to the NIC.
        let eor = if i == R8169_RING - 1 { R8169_DESC_EOR } else { 0 };
        Self::set_desc_opts1(
            self.tx_desc(i),
            R8169_DESC_OWN
                | eor
                | R8169_DESC_FS
                | R8169_DESC_LS
                | (frame.len() as u32 & R8169_DESC_LEN_MASK),
        );
        fence(Ordering::SeqCst);
        self.tx_next = (i + 1) % R8169_RING;
        self.w8(R8169_TX_POLL, R8169_TX_POLL_NPQ);
        let deadline = deadline_ms(100);
        loop {
            if Self::desc_opts1(self.tx_desc(i)) & R8169_DESC_OWN == 0 {
                return true;
            }
            if deadline_passed(deadline) {
                self.tx_timeouts += 1;
                crate::klog!(
                    "[net] r8169 TX timeout (link {}, total {})",
                    if self.link_up() { "up" } else { "down" },
                    self.tx_timeouts
                );
                return false;
            }
            core::hint::spin_loop();
        }
    }

    /// Pop one received frame; same contract as the other
    /// drivers (empty Vec = consumed-but-dropped frame).
    /// Completion length includes the 4-byte FCS, stripped here.
    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        let i = self.rx_next;
        let d = self.rx_desc(i);
        let opts1 = Self::desc_opts1(d);
        if opts1 & R8169_DESC_OWN != 0 {
            return None; // still owned by the NIC
        }
        fence(Ordering::SeqCst);
        let len = (opts1 & R8169_DESC_LEN_MASK) as usize;
        let mut frame = Vec::new();
        if opts1 & R8169_DESC_FS != 0
            && opts1 & R8169_DESC_LS != 0
            && opts1 & R8169_RX_ERR_MASK == 0
            && (18..=R8169_BUF_LEN + 4).contains(&len)
        {
            let start = phys_to_virt(self.rx_bufs) as usize + i * R8169_BUF_LEN;
            frame = unsafe {
                core::slice::from_raw_parts(start as *const u8, len - 4).to_vec()
            };
        }
        // Hand the descriptor back to the NIC.
        let eor = if i == R8169_RING - 1 { R8169_DESC_EOR } else { 0 };
        Self::set_desc_opts1(
            d,
            R8169_DESC_OWN | eor | (R8169_BUF_LEN as u32 & R8169_DESC_LEN_MASK),
        );
        fence(Ordering::SeqCst);
        self.rx_next = (i + 1) % R8169_RING;
        Some(frame)
    }
}

/// Read one PHY (MII) register via PHYAR. Bounded wait; the
/// fake device in r8169test answers instantly.
fn r8169_phy_read(nic: &R8169, reg: u32) -> Option<u16> {
    nic.w32(R8169_PHYAR, reg << 16);
    let deadline = deadline_ms(50);
    loop {
        let v = nic.r32(R8169_PHYAR);
        if v & (1 << 31) != 0 {
            return Some(v as u16);
        }
        if deadline_passed(deadline) {
            return None;
        }
        core::hint::spin_loop();
    }
}

fn r8169_phy_write(nic: &R8169, reg: u32, val: u16) -> bool {
    nic.w32(R8169_PHYAR, (1 << 31) | (reg << 16) | val as u32);
    let deadline = deadline_ms(50);
    loop {
        if nic.r32(R8169_PHYAR) & (1 << 31) == 0 {
            return true;
        }
        if deadline_passed(deadline) {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Register-level init shared by the PCI path and r8169test's
/// fake register block. `mmio` must already be mapped (or RAM).
fn r8169_init_regs(mmio: u64, device_id: u16) -> Result<R8169, &'static str> {
    let mut nic = R8169 {
        mmio,
        mac: [0; 6],
        device_id,
        rx_ring: 0,
        tx_ring: 0,
        rx_bufs: 0,
        tx_bufs: 0,
        rx_next: 0,
        tx_next: 0,
        tx_timeouts: 0,
    };

    // Soft reset; the bit self-clears when the chip is ready.
    // Registers must not be touched while it is set.
    nic.w8(R8169_CHIP_CMD, R8169_CMD_RST);
    let deadline = deadline_ms(1000);
    while nic.r8(R8169_CHIP_CMD) & R8169_CMD_RST != 0 {
        if deadline_passed(deadline) {
            return Err("r8169 reset timeout");
        }
        core::hint::spin_loop();
    }

    // MAC: IDR0..5 are loaded from EEPROM by hardware at reset.
    for i in 0..6u64 {
        nic.mac[i as usize] = nic.r8(R8169_IDR0 + i);
    }
    if nic.mac == [0; 6] || nic.mac == [0xFF; 6] || nic.mac[0] & 1 != 0 {
        return Err("r8169 MAC unreadable (IDR0-5)");
    }

    // Rings + buffers. Descriptor rings must be 256-byte
    // aligned; whole frames from the allocator satisfy that.
    nic.rx_ring = alloc_frames(1).ok_or("out of frames for r8169 RX ring")?;
    nic.tx_ring = alloc_frames(1).ok_or("out of frames for r8169 TX ring")?;
    nic.rx_bufs =
        alloc_frames(R8169_RING * R8169_BUF_LEN / 4096).ok_or("out of frames for r8169 RX")?;
    nic.tx_bufs =
        alloc_frames(R8169_RING * R8169_BUF_LEN / 4096).ok_or("out of frames for r8169 TX")?;
    unsafe {
        ptr::write_bytes(phys_to_virt(nic.rx_ring) as *mut u8, 0, 4096);
        ptr::write_bytes(phys_to_virt(nic.tx_ring) as *mut u8, 0, 4096);
        ptr::write_bytes(
            phys_to_virt(nic.rx_bufs) as *mut u8,
            0,
            R8169_RING * R8169_BUF_LEN,
        );
        ptr::write_bytes(
            phys_to_virt(nic.tx_bufs) as *mut u8,
            0,
            R8169_RING * R8169_BUF_LEN,
        );
        for i in 0..R8169_RING {
            let d = nic.rx_desc(i);
            ptr::write_unaligned(d.add(8) as *mut u64, nic.rx_bufs + (i * R8169_BUF_LEN) as u64);
            let eor = if i == R8169_RING - 1 { R8169_DESC_EOR } else { 0 };
            R8169::set_desc_opts1(
                d,
                R8169_DESC_OWN | eor | (R8169_BUF_LEN as u32 & R8169_DESC_LEN_MASK),
            );
        }
    }
    fence(Ordering::SeqCst);

    // Unlock config registers, program the chip, lock again.
    nic.w8(R8169_CFG9346, 0xC0);
    // No multicast filter entries (unicast + broadcast only).
    for i in 0..8u64 {
        nic.w8(R8169_MAR0 + i, 0);
    }
    nic.w32(R8169_RX_CONFIG, R8169_RX_CONFIG_VAL);
    // TxEnb must be set before TxConfig takes effect.
    nic.w8(R8169_CHIP_CMD, R8169_CMD_TX_ENB);
    nic.w32(R8169_TX_CONFIG, R8169_TX_CONFIG_VAL);
    nic.w16(R8169_RX_MAX_SIZE, R8169_BUF_LEN as u16);
    nic.w8(R8169_MTPS, 0x3B);
    // Keep frame contents untouched: no RX checksum/VLAN offload.
    let cplus = nic.r16(R8169_CPLUS_CMD);
    nic.w16(
        R8169_CPLUS_CMD,
        cplus & !(R8169_CPLUS_RX_CHKSUM | R8169_CPLUS_RX_VLAN),
    );
    nic.w32(R8169_TX_DESC_LO, nic.tx_ring as u32);
    nic.w32(R8169_TX_DESC_HI, (nic.tx_ring >> 32) as u32);
    nic.w32(R8169_RX_DESC_LO, nic.rx_ring as u32);
    nic.w32(R8169_RX_DESC_HI, (nic.rx_ring >> 32) as u32);
    // Polling only: mask every interrupt, clear pending status.
    nic.w16(R8169_INTR_MASK, 0);
    nic.w16(R8169_INTR_STATUS, 0xFFFF);
    nic.w8(R8169_CHIP_CMD, R8169_CMD_RX_ENB | R8169_CMD_TX_ENB);
    nic.w8(R8169_CFG9346, 0x00);

    // PHY: if firmware left auto-negotiation off, turn it on
    // and restart it. No per-chipset PHY patches (documented).
    match r8169_phy_read(&nic, 0) {
        Some(bmcr) => {
            const BMCR_ANENABLE: u16 = 0x1000;
            const BMCR_ANRESTART: u16 = 0x0200;
            const BMCR_PDOWN: u16 = 0x0800;
            if bmcr & BMCR_ANENABLE == 0 || bmcr & BMCR_PDOWN != 0 {
                let v = (bmcr | BMCR_ANENABLE | BMCR_ANRESTART) & !BMCR_PDOWN;
                if r8169_phy_write(&nic, 0, v) {
                    crate::klog!("[net] r8169 PHY autoneg was off; enabled+restarted");
                }
            }
        }
        None => crate::klog!("[net] r8169 PHYAR read timed out; link state may be stale"),
    }

    // Brief link wait like e1000: real auto-negotiation can
    // take seconds; DHCP retries in netd cover a late link.
    let deadline = deadline_ms(200);
    while !nic.link_up() && !deadline_passed(deadline) {
        core::hint::spin_loop();
    }
    crate::klog!(
        "[net] r8169 {:04x} mmio={:#x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={} {}Mb/s rings={}",
        device_id, mmio,
        nic.mac[0], nic.mac[1], nic.mac[2], nic.mac[3], nic.mac[4], nic.mac[5],
        if nic.link_up() { "up" } else { "down" },
        nic.link_mbps(),
        R8169_RING
    );
    Ok(nic)
}

fn r8169_init(bus: u8, dev: u8, func: u8, device_id: u16) -> Result<R8169, &'static str> {
    // BAR layout varies: RTL8169 has BAR0=I/O, BAR1=MMIO;
    // RTL8168 adds a 64-bit MMIO BAR2. Prefer BAR2, then BAR1,
    // then any other memory BAR. Registers live in the first
    // 256 bytes; map one page.
    let mut mmio = 0u64;
    for bar in [2u8, 1, 3, 4, 5, 0] {
        let off = 0x10 + bar * 4;
        let v = pci_read32(bus, dev, func, off);
        if v & 1 != 0 {
            continue; // I/O space
        }
        let mut base = (v & 0xFFFF_FFF0) as u64;
        if v & 0b110 == 0b100 && bar < 5 {
            base |= (pci_read32(bus, dev, func, off + 4) as u64) << 32;
        }
        if base != 0 {
            mmio = base;
            break;
        }
    }
    if mmio == 0 {
        return Err("r8169 no MMIO BAR assigned");
    }
    if !map_mmio(mmio, 0x1000) {
        return Err("r8169 BAR cannot be mapped");
    }
    // Memory space + bus mastering (DMA), INTx disabled: we poll.
    let cmd = pci_read32(bus, dev, func, 0x04);
    pci_write32(bus, dev, func, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));
    crate::klog!(
        "[pci] found Realtek r8169-family {:04x} at {:02x}:{:02x}.{}",
        device_id, bus, dev, func
    );
    r8169_init_regs(mmio, device_id)
}


/// `r8169test`: driver-logic verification against a RAM-backed
/// fake register block, because QEMU has no r8169-family model.
/// A simulator kernel thread plays the hardware: it clears the
/// reset bit, answers PHYAR accesses, completes TX descriptors
/// (capturing the exact frame bytes), and injects RX frames
/// into the ring the driver programmed into the fake registers.
/// This proves the init sequence, descriptor format, ring wrap,
/// FCS stripping and error handling; it does NOT prove real
/// PHY/chipset behaviour.
pub fn r8169test() -> Vec<String> {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    // Shared simulator state. Single test thread + single sim
    // thread, ordered by SeqCst fences and the atomic counters.
    static SIM_STOP: AtomicBool = AtomicBool::new(false);
    static SIM_TX_COUNT: AtomicU64 = AtomicU64::new(0);
    static SIM_TX_EOR: AtomicU64 = AtomicU64::new(0);
    static SIM_TX_FSLS_BAD: AtomicU64 = AtomicU64::new(0);
    static SIM_RX_REQ: AtomicU64 = AtomicU64::new(0);
    static SIM_RX_DONE: AtomicU64 = AtomicU64::new(0);
    struct SimBuf(UnsafeCell<[u8; R8169_BUF_LEN]>);
    // SAFETY: access is ordered by the fences/counters above;
    // the two threads never touch the same buffer concurrently.
    unsafe impl Sync for SimBuf {}
    static SIM_TX_BYTES: SimBuf = SimBuf(UnsafeCell::new([0; R8169_BUF_LEN]));
    static SIM_TX_LEN: AtomicU64 = AtomicU64::new(0);
    static SIM_RX_BYTES: SimBuf = SimBuf(UnsafeCell::new([0; R8169_BUF_LEN]));
    static SIM_RX_LEN: AtomicU64 = AtomicU64::new(0);
    static SIM_RX_ERR: AtomicBool = AtomicBool::new(false);
    static SIM_BMCR: AtomicU64 = AtomicU64::new(0);

    fn sim_thread(regs: u64) {
        let r8 = |off: u64| unsafe {
            ptr::read_volatile(phys_to_virt(regs + off) as *const u8)
        };
        let w8 = |off: u64, v: u8| unsafe {
            ptr::write_volatile(phys_to_virt(regs + off) as *mut u8, v)
        };
        let r32 = |off: u64| unsafe {
            ptr::read_volatile(phys_to_virt(regs + off) as *const u32)
        };
        let w32 = |off: u64, v: u32| unsafe {
            ptr::write_volatile(phys_to_virt(regs + off) as *mut u32, v)
        };
        // BMCR with auto-negotiation OFF, so the driver's
        // enable+restart path is exercised.
        let mut bmcr: u16 = 0x2100;
        let mut phy_answered: u32 = 0;
        let mut tx_next = 0usize;
        let mut rx_next = 0usize;
        let mut rx_done = 0u64;
        while !SIM_STOP.load(Ordering::SeqCst) {
            // Reset: self-clear, drop Rx/Tx enable like hardware.
            let cmd = r8(R8169_CHIP_CMD);
            if cmd & R8169_CMD_RST != 0 {
                w8(R8169_CHIP_CMD, 0);
            }
            // PHYAR: bit31 clear = read request, answer with
            // bit31 set + data. A bit31-set value different from
            // our last answer is a driver write: latch it and
            // clear bit31.
            let phyar = r32(R8169_PHYAR);
            if phyar & (1 << 31) == 0 && (phyar >> 16) & 0x1F == 0 {
                phy_answered = (1 << 31) | bmcr as u32;
                w32(R8169_PHYAR, phy_answered);
            } else if phyar & (1 << 31) != 0 && phyar != phy_answered {
                bmcr = phyar as u16;
                SIM_BMCR.store(bmcr as u64, Ordering::SeqCst);
                phy_answered = phyar & !(1 << 31);
                w32(R8169_PHYAR, phy_answered);
            }
            // TX completion: scan from our index while OWN set.
            let tx_ring = (r32(R8169_TX_DESC_LO) as u64)
                | ((r32(R8169_TX_DESC_HI) as u64) << 32);
            if tx_ring != 0 && cmd & R8169_CMD_TX_ENB != 0 {
                loop {
                    let d = (phys_to_virt(tx_ring) as *mut u8).wrapping_add(tx_next * 16);
                    let opts1 = unsafe { ptr::read_volatile(d as *const u32) };
                    if opts1 & R8169_DESC_OWN == 0 {
                        break;
                    }
                    fence(Ordering::SeqCst);
                    let len = (opts1 & R8169_DESC_LEN_MASK) as usize;
                    let buf = unsafe { ptr::read_unaligned(d.add(8) as *const u64) };
                    if opts1 & (R8169_DESC_FS | R8169_DESC_LS)
                        != (R8169_DESC_FS | R8169_DESC_LS)
                    {
                        SIM_TX_FSLS_BAD.fetch_add(1, Ordering::SeqCst);
                    }
                    if opts1 & R8169_DESC_EOR != 0 {
                        SIM_TX_EOR.fetch_add(1, Ordering::SeqCst);
                    }
                    if len <= R8169_BUF_LEN {
                        unsafe {
                            ptr::copy_nonoverlapping(
                                phys_to_virt(buf) as *const u8,
                                SIM_TX_BYTES.0.get() as *mut u8,
                                len,
                            );
                        }
                        SIM_TX_LEN.store(len as u64, Ordering::SeqCst);
                    }
                    fence(Ordering::SeqCst);
                    SIM_TX_COUNT.fetch_add(1, Ordering::SeqCst);
                    unsafe {
                        ptr::write_volatile(d as *mut u32, opts1 & !R8169_DESC_OWN)
                    };
                    tx_next = (tx_next + 1) % R8169_RING;
                }
            }
            // RX injection on request.
            let req = SIM_RX_REQ.load(Ordering::SeqCst);
            if req != rx_done {
                let rx_ring = (r32(R8169_RX_DESC_LO) as u64)
                    | ((r32(R8169_RX_DESC_HI) as u64) << 32);
                if rx_ring != 0 {
                    let d = (phys_to_virt(rx_ring) as *mut u8).wrapping_add(rx_next * 16);
                    let opts1 = unsafe { ptr::read_volatile(d as *const u32) };
                    if opts1 & R8169_DESC_OWN != 0 {
                        let len = SIM_RX_LEN.load(Ordering::SeqCst) as usize;
                        let buf = unsafe { ptr::read_unaligned(d.add(8) as *const u64) };
                        unsafe {
                            ptr::copy_nonoverlapping(
                                SIM_RX_BYTES.0.get() as *const u8,
                                phys_to_virt(buf) as *mut u8,
                                len,
                            );
                            // Fake FCS tail the driver must strip.
                            ptr::write_bytes(
                                (phys_to_virt(buf) as *mut u8).add(len),
                                0xAB,
                                4,
                            );
                        }
                        fence(Ordering::SeqCst);
                        let eor = opts1 & R8169_DESC_EOR;
                        let err = if SIM_RX_ERR.load(Ordering::SeqCst) {
                            0x0020_0000 // RES error summary
                        } else {
                            0
                        };
                        unsafe {
                            ptr::write_volatile(
                                d as *mut u32,
                                eor | R8169_DESC_FS
                                    | R8169_DESC_LS
                                    | err
                                    | ((len + 4) as u32 & R8169_DESC_LEN_MASK),
                            )
                        };
                        rx_next = (rx_next + 1) % R8169_RING;
                        rx_done = req;
                        SIM_RX_DONE.store(req, Ordering::SeqCst);
                    }
                }
            }
            sleep_ms(1);
        }
    }

    let mut out = Vec::new();
    let mut pass = 0u32;
    let mut total = 0u32;
    let mut check = |out: &mut Vec<String>, name: &str, ok: bool| {
        total += 1;
        if ok {
            pass += 1;
        }
        out.push(alloc::format!("r8169 {}: {}", name, if ok { "ok" } else { "FAIL" }));
    };

    // Fake register block: one RAM frame, MAC + link prefilled
    // as hardware would after EEPROM load / negotiation.
    let regs = match alloc_frames(1) {
        Some(r) => r,
        None => return alloc::vec![String::from("r8169test: FAIL (no frame for fake regs)")],
    };
    let fake_mac = [0x52, 0x54, 0x00, 0x81, 0x68, 0x01];
    unsafe {
        ptr::write_bytes(phys_to_virt(regs) as *mut u8, 0, 4096);
        for (i, b) in fake_mac.iter().enumerate() {
            ptr::write_volatile((phys_to_virt(regs) as *mut u8).add(i), *b);
        }
        // PHYstatus: link up, 1000 Mb/s, full duplex.
        ptr::write_volatile(
            (phys_to_virt(regs) as *mut u8).add(R8169_PHY_STATUS as usize),
            R8169_PHY_LINK | R8169_PHY_SPEED_1000 | 0x01,
        );
        // CPlusCmd as firmware might leave it: offloads on.
        ptr::write_volatile(
            (phys_to_virt(regs) as *mut u8).add(R8169_CPLUS_CMD as usize) as *mut u16,
            R8169_CPLUS_RX_CHKSUM | R8169_CPLUS_RX_VLAN,
        );
    }
    SIM_STOP.store(false, Ordering::SeqCst);
    SIM_TX_COUNT.store(0, Ordering::SeqCst);
    SIM_TX_EOR.store(0, Ordering::SeqCst);
    SIM_TX_FSLS_BAD.store(0, Ordering::SeqCst);
    SIM_RX_REQ.store(0, Ordering::SeqCst);
    SIM_RX_DONE.store(0, Ordering::SeqCst);
    SIM_BMCR.store(0, Ordering::SeqCst);
    if crate::kernel::spawn("r8169sim", sim_thread, regs).is_none() {
        return alloc::vec![String::from("r8169test: FAIL (cannot spawn simulator)")];
    }

    let mut nic = match r8169_init_regs(regs, 0x8168) {
        Ok(n) => {
            check(&mut out, "init against fake regs", true);
            n
        }
        Err(why) => {
            check(&mut out, "init against fake regs", false);
            out.push(alloc::format!("r8169test: FAIL ({})", why));
            SIM_STOP.store(true, Ordering::SeqCst);
            return out;
        }
    };
    check(&mut out, "MAC read from IDR0-5", nic.mac == fake_mac);
    check(
        &mut out,
        "TX desc addr reg + 256B alignment",
        nic.r32(R8169_TX_DESC_LO) == nic.tx_ring as u32
            && nic.r32(R8169_TX_DESC_HI) == (nic.tx_ring >> 32) as u32
            && nic.tx_ring % 256 == 0,
    );
    check(
        &mut out,
        "RX desc addr reg + 256B alignment",
        nic.r32(R8169_RX_DESC_LO) == nic.rx_ring as u32
            && nic.r32(R8169_RX_DESC_HI) == (nic.rx_ring >> 32) as u32
            && nic.rx_ring % 256 == 0,
    );
    check(
        &mut out,
        "RxConfig unicast+broadcast+multicast, no promiscuous",
        nic.r32(R8169_RX_CONFIG) == R8169_RX_CONFIG_VAL,
    );
    check(
        &mut out,
        "TxConfig IFG/MXDMA",
        nic.r32(R8169_TX_CONFIG) == R8169_TX_CONFIG_VAL,
    );
    check(
        &mut out,
        "ChipCmd RxEnb|TxEnb, interrupts masked, config locked",
        nic.r8(R8169_CHIP_CMD) == (R8169_CMD_RX_ENB | R8169_CMD_TX_ENB)
            && nic.r16(R8169_INTR_MASK) == 0
            && nic.r8(R8169_CFG9346) == 0,
    );
    check(
        &mut out,
        "CPlusCmd RX checksum/VLAN offloads cleared",
        nic.r16(R8169_CPLUS_CMD) & (R8169_CPLUS_RX_CHKSUM | R8169_CPLUS_RX_VLAN) == 0,
    );
    check(
        &mut out,
        "link up 1000Mb/s from PHYstatus",
        nic.link_up() && nic.link_mbps() == 1000,
    );
    check(
        &mut out,
        "PHY autoneg enabled+restarted via PHYAR",
        SIM_BMCR.load(Ordering::SeqCst) & 0x1200 == 0x1200,
    );

    // TX: one frame, exact bytes captured by the simulator.
    let frame: Vec<u8> = (0..60u8).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
    let tx_ok = nic.transmit(&frame);
    fence(Ordering::SeqCst);
    let captured = unsafe {
        core::slice::from_raw_parts(
            SIM_TX_BYTES.0.get() as *const u8,
            SIM_TX_LEN.load(Ordering::SeqCst) as usize,
        )
        .to_vec()
    };
    check(
        &mut out,
        "TX frame exact bytes + FS/LS",
        tx_ok && captured == frame && SIM_TX_FSLS_BAD.load(Ordering::SeqCst) == 0,
    );

    // TX ring wrap: RING+5 more frames, all completed, EOR
    // seen exactly once (descriptor 63).
    let mut wrap_ok = true;
    for n in 0..(R8169_RING + 5) {
        let f: Vec<u8> = alloc::vec![0xA5; 64];
        if !nic.transmit(&f) {
            wrap_ok = false;
            break;
        }
        let _ = n;
    }
    check(
        &mut out,
        "TX ring wrap (69 frames, EOR once)",
        wrap_ok
            && SIM_TX_COUNT.load(Ordering::SeqCst) == 1 + (R8169_RING + 5) as u64
            && SIM_TX_EOR.load(Ordering::SeqCst) == 1,
    );

    // RX injection helper: hand a frame to the simulator,
    // wait for it to land in the ring, then poll the driver.
    let mut rx_seq = 0u64;
    let mut inject = |bytes: &[u8], err: bool| -> bool {
        rx_seq += 1;
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                SIM_RX_BYTES.0.get() as *mut u8,
                bytes.len(),
            );
        }
        SIM_RX_LEN.store(bytes.len() as u64, Ordering::SeqCst);
        SIM_RX_ERR.store(err, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        SIM_RX_REQ.store(rx_seq, Ordering::SeqCst);
        let deadline = deadline_ms(2000);
        while SIM_RX_DONE.load(Ordering::SeqCst) != rx_seq {
            if deadline_passed(deadline) {
                return false;
            }
            sleep_ms(1);
        }
        true
    };

    let rx_frame: Vec<u8> = (0..100u8).map(|i| 0xFF - i).collect();
    let injected = inject(&rx_frame, false);
    check(
        &mut out,
        "RX frame exact bytes, FCS stripped",
        injected && nic.poll_rx().as_deref() == Some(&rx_frame[..]),
    );

    // Error frame (RES bit) must be dropped, ring stays usable.
    let injected = inject(&rx_frame, true);
    let dropped = nic.poll_rx();
    check(
        &mut out,
        "RX error frame dropped",
        injected && dropped.as_deref() == Some(&[][..]),
    );
    let injected = inject(&rx_frame, false);
    check(
        &mut out,
        "RX works after error frame",
        injected && nic.poll_rx().as_deref() == Some(&rx_frame[..]),
    );

    // RX ring wrap: RING+3 sequential inject/poll cycles.
    let mut rx_wrap_ok = true;
    for n in 0..(R8169_RING + 3) {
        let f: Vec<u8> = (0..42u8).map(|i| i.wrapping_add(n as u8)).collect();
        if !inject(&f, false) || nic.poll_rx().as_deref() != Some(&f[..]) {
            rx_wrap_ok = false;
            break;
        }
    }
    check(&mut out, "RX ring wrap (67 frames)", rx_wrap_ok);

    // Oversize TX is rejected without touching the ring.
    let big = alloc::vec![0u8; R8169_BUF_LEN + 1];
    check(&mut out, "oversize TX rejected", !nic.transmit(&big));

    // TX timeout: with the simulator stopped, OWN never
    // clears and transmit must fail bounded, not hang.
    SIM_STOP.store(true, Ordering::SeqCst);
    sleep_ms(50);
    let timeouts_before = nic.tx_timeouts;
    let timed_out = !nic.transmit(&frame);
    check(
        &mut out,
        "TX timeout bounded with dead hardware",
        timed_out && nic.tx_timeouts == timeouts_before + 1,
    );

    // Mirror the verdict to serial: shell output itself is
    // screen-only, and this line is the test's second witness.
    crate::klog!(
        "[net] r8169test: {} {}/{}",
        if pass == total { "PASS" } else { "FAIL" },
        pass,
        total
    );
    out.push(alloc::format!(
        "r8169test: {} {}/{}",
        if pass == total { "PASS" } else { "FAIL" },
        pass,
        total
    ));
    let _ = crate::kernel::free_frames_at(nic.rx_ring, 1);
    let _ = crate::kernel::free_frames_at(nic.tx_ring, 1);
    let _ = crate::kernel::free_frames_at(nic.rx_bufs, R8169_RING * R8169_BUF_LEN / 4096);
    let _ = crate::kernel::free_frames_at(nic.tx_bufs, R8169_RING * R8169_BUF_LEN / 4096);
    let _ = crate::kernel::free_frames_at(regs, 1);
    out
}

// ---------------------------------------------------------------------------
// NIC dispatch: the IP stack talks to this enum only (0.26.0,
// same shape as storage's BlockDev; r8169 added 0.27.0).
// Selection rule, in order: virtio-net, e1000-family,
// r8169-family; if a driver's init fails, the next is tried.
// ---------------------------------------------------------------------------

enum Nic {
    Virtio(VirtioNet),
    E1000(E1000),
    R8169(R8169),
}

impl Nic {
    fn mac(&self) -> [u8; 6] {
        match self {
            Nic::Virtio(d) => d.mac,
            Nic::E1000(d) => d.mac,
            Nic::R8169(d) => d.mac,
        }
    }
    fn name(&self) -> &'static str {
        match self {
            Nic::Virtio(_) => "virtio-net",
            // Pre-82571 parts are plain "e1000"; the rest of the
            // claimed IDs are the e1000e generation.
            Nic::E1000(d) => match d.device_id {
                0x100E | 0x100F | 0x1019 | 0x1076 | 0x107C => "e1000",
                _ => "e1000e",
            },
            Nic::R8169(d) => match d.device_id {
                0x8169 => "r8169",
                0x8161 => "r8161",
                _ => "r8168",
            },
        }
    }
    /// (link up, Mb/s). virtio-net has no link concept here: the
    /// host side is always "up" at an nominal gigabit.
    fn link(&self) -> (bool, u32) {
        match self {
            Nic::Virtio(_) => (true, 1000),
            Nic::E1000(d) => (d.link_up(), d.link_mbps()),
            Nic::R8169(d) => (d.link_up(), d.link_mbps()),
        }
    }
    fn transmit(&mut self, frame: &[u8]) -> bool {
        match self {
            Nic::Virtio(d) => d.transmit(frame),
            Nic::E1000(d) => d.transmit(frame),
            Nic::R8169(d) => d.transmit(frame),
        }
    }
    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        match self {
            Nic::Virtio(d) => d.poll_rx(),
            Nic::E1000(d) => d.poll_rx(),
            Nic::R8169(d) => d.poll_rx(),
        }
    }
}

fn find_nic() -> Option<Nic> {
    let mut virtio_at: Option<(u8, u8, u8)> = None;
    let mut e1000_at: Option<(u8, u8, u8, u16)> = None;
    let mut r8169_at: Option<(u8, u8, u8, u16)> = None;
    let mut rtl8139_seen = false;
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
                if vendor == VIRTIO_VENDOR {
                    if device == VIRTIO_NET_MODERN {
                        modern_seen = true;
                    } else if device == VIRTIO_NET_LEGACY && virtio_at.is_none() {
                        virtio_at = Some((bus, dev, func));
                    }
                } else if vendor == INTEL_VENDOR && e1000_at.is_none() {
                    // Ethernet class only, and a known device ID:
                    // other Intel parts must not be claimed.
                    let class = pci_read32(bus, dev, func, 0x08) >> 16;
                    if class == 0x0200 && E1000_DEVICE_IDS.contains(&device) {
                        e1000_at = Some((bus, dev, func, device));
                    }
                } else if vendor == REALTEK_VENDOR {
                    let class = pci_read32(bus, dev, func, 0x08) >> 16;
                    if class == 0x0200 && R8169_DEVICE_IDS.contains(&device) {
                        if r8169_at.is_none() {
                            r8169_at = Some((bus, dev, func, device));
                        }
                    } else if device == 0x8139 {
                        // Older 10/100 part, different register
                        // interface: seen but never claimed.
                        rtl8139_seen = true;
                    }
                }
            }
        }
    }
    if virtio_at.is_some() && (e1000_at.is_some() || r8169_at.is_some()) {
        crate::klog!("[net] virtio-net and a real-hardware NIC both present; using virtio-net");
    } else if e1000_at.is_some() && r8169_at.is_some() {
        crate::klog!("[net] e1000 and r8169 both present; using e1000");
    }
    if let Some((bus, dev, func)) = virtio_at {
        crate::klog!(
            "[pci] found virtio-net (legacy) at {:02x}:{:02x}.{}",
            bus, dev, func
        );
        match virtio_net_init(bus, dev, func) {
            Ok(nic) => return Some(Nic::Virtio(nic)),
            Err(why) => crate::klog!("[net] virtio-net init failed: {}; trying next NIC", why),
        }
    }
    if let Some((bus, dev, func, device_id)) = e1000_at {
        crate::klog!(
            "[pci] found Intel e1000/e1000e {:04x} at {:02x}:{:02x}.{}",
            device_id, bus, dev, func
        );
        match e1000_init(bus, dev, func, device_id) {
            Ok(nic) => return Some(Nic::E1000(nic)),
            Err(why) => crate::klog!("[net] e1000 init failed: {}; trying next NIC", why),
        }
    }
    if let Some((bus, dev, func, device_id)) = r8169_at {
        match r8169_init(bus, dev, func, device_id) {
            Ok(nic) => return Some(Nic::R8169(nic)),
            Err(why) => crate::klog!("[net] r8169 init failed: {}", why),
        }
    }
    if rtl8139_seen {
        crate::klog!(
            "[net] Realtek rtl8139 present but unsupported (not r8169-family; QEMU has no r8169 model)"
        );
    }
    if modern_seen && virtio_at.is_none() && e1000_at.is_none() && r8169_at.is_none() {
        crate::klog!(
            "[net] only modern (1.0) virtio-net found; use -device virtio-net-pci,disable-modern=on"
        );
    } else {
        crate::klog!("[net] no supported NIC on PCI bus (network disabled)");
    }
    None
}

// ---------------------------------------------------------------------------
// Stack state
// ---------------------------------------------------------------------------

const MAX_SOCKETS: usize = 16;
const TCP_RX_CAP: usize = 16 * 1024;
const TCP_TX_CAP: usize = 16 * 1024;
const UDP_RX_QUEUE: usize = 16;
const RTO_INIT_TICKS: u64 = 100; // 1 s at 100 Hz
const RTO_MAX_TICKS: u64 = 800;
const TCP_MAX_RETRIES: u32 = 8;
const TIME_WAIT_TICKS: u64 = 100; // 1 s (short, documented)

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SockKind {
    Stream,
    Dgram,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
}

impl TcpState {
    fn name(self) -> &'static str {
        match self {
            TcpState::Closed => "CLOSED",
            TcpState::Listen => "LISTEN",
            TcpState::SynSent => "SYN-SENT",
            TcpState::SynReceived => "SYN-RECEIVED",
            TcpState::Established => "ESTABLISHED",
            TcpState::FinWait1 => "FIN-WAIT-1",
            TcpState::FinWait2 => "FIN-WAIT-2",
            TcpState::Closing => "CLOSING",
            TcpState::CloseWait => "CLOSE-WAIT",
            TcpState::LastAck => "LAST-ACK",
            TcpState::TimeWait => "TIME-WAIT",
        }
    }
}

struct UdpDatagram {
    src_ip: IpAddr,
    src_port: u16,
    data: Vec<u8>,
}

struct Socket {
    kind: SockKind,
    /// Address family: 2 (AF_INET) or 10 (AF_INET6). A socket
    /// only ever carries addresses of its own family (no
    /// v4-mapped addresses; IPV6_V6ONLY is effectively always on).
    family: u8,
    /// fd references (dup/fork add, close/exit remove). The accept
    /// queue holds one reference for queued children.
    refs: u32,
    nonblock: bool,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    udp_connected: bool,
    udp_rx: VecDeque<UdpDatagram>,
    // TCP
    state: TcpState,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_mss: usize,
    peer_wnd: u32,
    /// Unacknowledged + unsent data; byte 0 is sequence tx_buf_seq.
    tx_buf: Vec<u8>,
    tx_buf_seq: u32,
    rx_buf: VecDeque<u8>,
    rx_eof: bool,
    fin_queued: bool,
    fin_sent: bool,
    shutdown_rd: bool,
    /// Pending asynchronous error (positive errno), reported once
    /// via recv/send/poll SO_ERROR.
    err: i64,
    rto_deadline: u64, // 0 = no timer
    rto_ticks: u64,
    retries: u32,
    dup_acks: u32,
    connect_deadline: u64,
    timewait_deadline: u64,
    accept_queue: Vec<u32>,
    backlog: usize,
    rcvtimeo_ms: u64,
    sndtimeo_ms: u64,
    reuseaddr: bool,
}

impl Socket {
    fn new(kind: SockKind, family: u8) -> Socket {
        Socket {
            kind,
            family,
            refs: 1,
            nonblock: false,
            local_ip: IpAddr::unspecified(family),
            local_port: 0,
            remote_ip: IpAddr::unspecified(family),
            remote_port: 0,
            udp_connected: false,
            udp_rx: VecDeque::new(),
            state: TcpState::Closed,
            iss: 0,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            peer_mss: 536,
            peer_wnd: 0,
            tx_buf: Vec::new(),
            tx_buf_seq: 0,
            rx_buf: VecDeque::new(),
            rx_eof: false,
            fin_queued: false,
            fin_sent: false,
            shutdown_rd: false,
            err: 0,
            rto_deadline: 0,
            rto_ticks: RTO_INIT_TICKS,
            retries: 0,
            dup_acks: 0,
            connect_deadline: 0,
            timewait_deadline: 0,
            accept_queue: Vec::new(),
            backlog: 0,
            rcvtimeo_ms: 0,
            sndtimeo_ms: 0,
            reuseaddr: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dhcp6Phase {
    Idle, // not started, bound, or given up
    Solicit,
    Request,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DhcpPhase {
    Idle,       // no device, or finished (bound / fallback)
    Discover,
    Request,
}

/// IPv6 address lifecycle (RFC 4862): tentative while DAD runs,
/// preferred once DAD passes, failed on a detected conflict.
#[derive(Clone, Copy, PartialEq, Eq)]
enum V6AddrState {
    Tentative,
    Preferred,
    Failed,
}

impl V6AddrState {
    fn name(self) -> &'static str {
        match self {
            V6AddrState::Tentative => "tentative (DAD)",
            V6AddrState::Preferred => "preferred",
            V6AddrState::Failed => "DAD failed",
        }
    }
}

struct NetState {
    dev: Option<Nic>,
    mac: [u8; 6],
    ip: Ip,
    mask: Ip,
    gateway: Ip,
    dns: Ip,
    configured: bool,
    // IPv6 (0.28.0)
    ll: Ipv6,
    ll_state: V6AddrState,
    ll_dad_sent: bool,
    dad_deadline: u64,
    global: Option<Ipv6>,
    global_state: V6AddrState,
    global_dad_sent: bool,
    global_dad_deadline: u64,
    prefix: Ipv6,
    prefix_len: u8,
    router: Option<Ipv6>,
    ra_dns: Option<Ipv6>,
    ra_managed: bool,
    rs_tries: u32,
    rs_deadline: u64,
    dhcp6_phase: Dhcp6Phase,
    dhcp6_xid: u32,
    dhcp6_deadline: u64,
    dhcp6_tries: u32,
    dhcp6_server: Option<Ipv6>,
    dhcp6_server_duid: Vec<u8>,
    dhcp6_offer: Option<Ipv6>,
    ndp: [Option<(Ipv6, [u8; 6], u64)>; 8],
    /// Suppress RA/DAD logs while nettest injects synthetic
    /// frames (state is saved/restored around them).
    quiet_logs: bool,
    dhcp_bound: bool,
    dhcp_phase: DhcpPhase,
    dhcp_xid: u32,
    dhcp_deadline: u64,
    dhcp_tries: u32,
    dhcp_offer_ip: Ip,
    dhcp_server: Ip,
    arp: [Option<(Ip, [u8; 6], u64)>; 8],
    sockets: [Option<Socket>; MAX_SOCKETS],
    next_ephemeral: u16,
    ip_id: u16,
    isn_counter: u32,
    ping_seq: u16,
    ping_wait: Option<(u16, u16, Option<u64>)>, // id, seq, reply tick
    ping6_wait: Option<(u16, u16, Option<u64>)>,
    dns_wait: Option<DnsWait>,
    // Counters for `net` / `nettest`.
    rx_frames: u64,
    tx_frames: u64,
    rx_dropped: u64,
    bad_csum: u64,
}

struct DnsWait {
    port: u16,
    id: u16,
    qtype: u16, // 1 = A, 28 = AAAA
    result: Option<Result<IpAddr, &'static str>>,
    cname: Option<String>,
}

/// Guards the whole network stack state. Taken with local
/// interrupts off (SpinLock); closures never sleep (blocking
/// callers drop it and sleep-poll), so hold time is bounded.
static NET_LOCK: SpinLock = SpinLock::new();
static mut NET: Option<NetState> = None;

/// Run `f` with the stack locked. The state always exists after
/// init_net (device may be absent).
fn with_net<T>(f: impl FnOnce(&mut NetState) -> T) -> T {
    let flags = NET_LOCK.lock();
    let out = unsafe {
        let state = (*ptr::addr_of_mut!(NET))
            .as_mut()
            .expect("net state before init");
        f(state)
    };
    NET_LOCK.unlock(flags);
    out
}

/// Probe for the NIC and set up (unconfigured) stack state. Called
/// from kernel::init before the scheduler starts; DHCP runs later
/// in the netd thread once ticks advance.
pub fn init_net() {
    let dev = find_nic();
    let mac = dev.as_ref().map(|d| d.mac()).unwrap_or([0; 6]);
    let state = NetState {
        dev,
        mac,
        ip: IP_ANY,
        mask: [255, 255, 255, 0],
        gateway: IP_ANY,
        dns: IP_ANY,
        configured: false,
        ll: link_local_from_mac(mac),
        ll_state: V6AddrState::Tentative,
        ll_dad_sent: false,
        dad_deadline: 0,
        global: None,
        global_state: V6AddrState::Tentative,
        global_dad_sent: false,
        global_dad_deadline: 0,
        prefix: IP6_ANY,
        prefix_len: 0,
        router: None,
        ra_dns: None,
        ra_managed: false,
        rs_tries: 0,
        rs_deadline: 0,
        dhcp6_phase: Dhcp6Phase::Idle,
        dhcp6_xid: 0,
        dhcp6_deadline: 0,
        dhcp6_tries: 0,
        dhcp6_server: None,
        dhcp6_server_duid: Vec::new(),
        dhcp6_offer: None,
        ndp: [None; 8],
        quiet_logs: false,
        dhcp_bound: false,
        dhcp_phase: DhcpPhase::Idle,
        dhcp_xid: 0,
        dhcp_deadline: 0,
        dhcp_tries: 0,
        dhcp_offer_ip: IP_ANY,
        dhcp_server: IP_ANY,
        arp: [None; 8],
        sockets: [const { None }; MAX_SOCKETS],
        next_ephemeral: 49152,
        ip_id: 1,
        isn_counter: 0,
        ping_seq: 0,
        ping_wait: None,
        ping6_wait: None,
        dns_wait: None,
        rx_frames: 0,
        tx_frames: 0,
        rx_dropped: 0,
        bad_csum: 0,
    };
    unsafe {
        *ptr::addr_of_mut!(NET) = Some(state);
    }
}

/// Spawn the netd polling thread if a NIC is present. Called after
/// the scheduler exists.
pub fn start_netd() {
    let present = with_net(|s| s.dev.is_some());
    if !present {
        return;
    }
    match crate::kernel::spawn("netd", netd_entry, 0) {
        Some(id) => crate::klog!("[net] netd polling thread task {}", id),
        None => crate::klog!("[net] WARNING: netd spawn failed; network will not progress"),
    }
}

fn netd_entry(_arg: u64) {
    // Kick off DHCP now that the timer runs.
    with_net(|s| {
        if s.dev.is_some() && !s.configured {
            s.dhcp_phase = DhcpPhase::Discover;
            s.dhcp_tries = 0;
            s.dhcp_deadline = 0; // send immediately in poll
            s.dhcp_xid = 0x4D55_0000 ^ (ticks() as u32) ^ (s.mac[5] as u32);
        }
    });
    loop {
        poll();
        sleep_ms(10);
    }
}

/// Process received frames and timers. Safe to call from any task.
pub fn poll() {
    with_net(|s| s.poll_locked());
}

impl NetState {
    fn poll_locked(&mut self) {
        // Drain the RX queue (driver-agnostic since 0.26.0).
        loop {
            let frame = match self.dev.as_mut() {
                Some(dev) => match dev.poll_rx() {
                    Some(frame) => frame,
                    None => break,
                },
                None => break,
            };
            if frame.is_empty() {
                self.rx_dropped += 1;
                continue;
            }
            self.rx_frames += 1;
            self.process_frame(&frame);
        }
        self.dhcp_tick();
        self.v6_tick();
        self.tcp_timers();
        self.reap_sockets();
    }

    // -------------------------------------------------------------------
    // Ethernet / ARP / IPv4 transmit path
    // -------------------------------------------------------------------

    fn send_frame(&mut self, dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> bool {
        if payload.len() > MTU {
            return false;
        }
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&self.mac);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        // Ethernet minimum frame size (without FCS).
        while frame.len() < 60 {
            frame.push(0);
        }
        match self.dev.as_mut() {
            Some(dev) => {
                if dev.transmit(&frame) {
                    self.tx_frames += 1;
                    true
                } else {
                    false
                }
            }
            None => false,
        }
    }

    fn arp_learn(&mut self, ip: Ip, mac: [u8; 6]) {
        if ip == IP_ANY || mac == [0; 6] {
            return;
        }
        let now = ticks();
        let mut oldest = 0usize;
        let mut oldest_tick = u64::MAX;
        for (i, slot) in self.arp.iter_mut().enumerate() {
            match slot {
                Some((known, m, t)) if *known == ip => {
                    *m = mac;
                    *t = now;
                    return;
                }
                Some((_, _, t)) => {
                    if *t < oldest_tick {
                        oldest_tick = *t;
                        oldest = i;
                    }
                }
                None => {
                    *slot = Some((ip, mac, now));
                    return;
                }
            }
        }
        self.arp[oldest] = Some((ip, mac, now));
    }

    fn arp_lookup(&self, ip: Ip) -> Option<[u8; 6]> {
        for slot in self.arp.iter().flatten() {
            if slot.0 == ip {
                return Some(slot.1);
            }
        }
        None
    }

    fn arp_request(&mut self, target: Ip) {
        let mut pkt = [0u8; 28];
        put_be16(&mut pkt, 0, 1); // Ethernet
        put_be16(&mut pkt, 2, 0x0800); // IPv4
        pkt[4] = 6;
        pkt[5] = 4;
        put_be16(&mut pkt, 6, 1); // request
        pkt[8..14].copy_from_slice(&self.mac);
        pkt[14..18].copy_from_slice(&self.ip);
        // target MAC zero
        pkt[24..28].copy_from_slice(&target);
        self.send_frame([0xFF; 6], 0x0806, &pkt);
    }

    /// Next-hop IP for a destination (itself on-link, else gateway).
    fn next_hop(&self, dst: Ip) -> Ip {
        if dst == IP_BROADCAST {
            return dst;
        }
        let on_link = (0..4).all(|i| dst[i] & self.mask[i] == self.ip[i] & self.mask[i]);
        if on_link || self.gateway == IP_ANY {
            dst
        } else {
            self.gateway
        }
    }

    /// Send an IPv4 packet. Returns false when the next hop's MAC
    /// is not yet known (an ARP request has been issued; callers
    /// with retransmission timers simply retry). Loopback and
    /// own-address destinations are delivered internally.
    fn ip_send(&mut self, src: Ip, dst: Ip, proto: u8, payload: &[u8]) -> bool {
        if payload.len() + 20 > MTU {
            return false;
        }
        let total = 20 + payload.len();
        let mut pkt = alloc::vec![0u8; total];
        pkt[0] = 0x45; // IPv4, IHL 5
        put_be16(&mut pkt, 2, total as u16);
        self.ip_id = self.ip_id.wrapping_add(1);
        put_be16(&mut pkt, 4, self.ip_id);
        put_be16(&mut pkt, 6, 0x4000); // DF, no fragmentation
        pkt[8] = 64; // TTL
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let sum = csum(&pkt[..20]);
        put_be16(&mut pkt, 10, sum);
        pkt[20..].copy_from_slice(payload);

        if is_loopback(dst) || (self.configured && dst == self.ip) {
            self.handle_ipv4(&pkt);
            return true;
        }
        if self.dev.is_none() {
            return false;
        }
        if dst == IP_BROADCAST {
            return self.send_frame([0xFF; 6], 0x0800, &pkt);
        }
        let hop = self.next_hop(dst);
        match self.arp_lookup(hop) {
            Some(mac) => self.send_frame(mac, 0x0800, &pkt),
            None => {
                self.arp_request(hop);
                false
            }
        }
    }

    /// Blocking ARP resolution for syscall/command context (never
    /// called with the lock held or from netd).
    fn resolve_mac_blocking(dst: Ip) -> bool {
        if is_loopback(dst) || dst == IP_BROADCAST {
            return true;
        }
        for _ in 0..200 {
            let done = with_net(|s| {
                if s.dev.is_none() {
                    return true; // nothing to resolve; send will fail
                }
                let hop = s.next_hop(dst);
                if hop == IP_BROADCAST || dst == s.ip || s.arp_lookup(hop).is_some() {
                    true
                } else {
                    s.arp_request(hop);
                    false
                }
            });
            if done {
                return true;
            }
            sleep_ms(10);
        }
        false
    }


    // -------------------------------------------------------------------
    // IPv6 core (0.28.0): link-local + DAD, NDP, RS/RA + SLAAC,
    // DHCPv6 fallback, ICMPv6. One interface, no extension
    // headers, no fragmentation (documented limits).
    // -------------------------------------------------------------------

    /// Is `ip` one of our unicast addresses (any DAD state
    /// except failed)? Used for NDP target checks.
    fn is_our_addr6(&self, ip: &Ipv6) -> bool {
        (*ip == self.ll && self.ll_state != V6AddrState::Failed)
            || (self.global == Some(*ip) && self.global_state != V6AddrState::Failed)
    }

    /// Preferred (usable) unicast address check for RX delivery.
    fn is_preferred_addr6(&self, ip: &Ipv6) -> bool {
        (*ip == self.ll && self.ll_state == V6AddrState::Preferred)
            || (self.global == Some(*ip) && self.global_state == V6AddrState::Preferred)
    }

    fn v6_source_for(&self, dst: &Ipv6) -> Ipv6 {
        if *dst == IP6_LOOPBACK {
            return IP6_LOOPBACK;
        }
        if is_link_local6(dst) || is_multicast6(dst) {
            return self.ll;
        }
        match self.global {
            Some(g) if self.global_state == V6AddrState::Preferred => g,
            _ => self.ll,
        }
    }

    fn ndp_learn(&mut self, ip: Ipv6, mac: [u8; 6]) {
        if ip == IP6_ANY || mac == [0; 6] || is_multicast6(&ip) {
            return;
        }
        let now = ticks();
        let mut oldest = 0usize;
        let mut oldest_tick = u64::MAX;
        for (i, slot) in self.ndp.iter_mut().enumerate() {
            match slot {
                Some((known, m, t)) if *known == ip => {
                    *m = mac;
                    *t = now;
                    return;
                }
                Some((_, _, t)) => {
                    if *t < oldest_tick {
                        oldest_tick = *t;
                        oldest = i;
                    }
                }
                None => {
                    *slot = Some((ip, mac, now));
                    return;
                }
            }
        }
        self.ndp[oldest] = Some((ip, mac, now));
    }

    fn ndp_lookup(&self, ip: &Ipv6) -> Option<[u8; 6]> {
        for slot in self.ndp.iter().flatten() {
            if slot.0 == *ip {
                return Some(slot.1);
            }
        }
        None
    }

    /// Next hop for a destination: itself when link-local or
    /// on-link (same SLAAC prefix), else the default router.
    /// With no router known we still try the destination itself
    /// (optimistic on-link; NDP failure surfaces as a timeout).
    fn next_hop6(&self, dst: &Ipv6) -> Ipv6 {
        if is_link_local6(dst) || is_multicast6(dst) {
            return *dst;
        }
        if self.prefix_len > 0 {
            let full = (self.prefix_len / 8) as usize;
            let rem = self.prefix_len % 8;
            let mut on_link = dst[..full] == self.prefix[..full];
            if on_link && rem > 0 && full < 16 {
                let mask = 0xFFu8 << (8 - rem);
                on_link = dst[full] & mask == self.prefix[full] & mask;
            }
            if on_link {
                return *dst;
            }
        }
        self.router.unwrap_or(*dst)
    }

    /// Send an ICMPv6 message with correct pseudo-header checksum.
    fn icmp6_send(&mut self, src: Ipv6, dst: Ipv6, msg: &mut [u8], hop_limit: u8) -> bool {
        msg[2] = 0;
        msg[3] = 0;
        let sum = csum_pseudo(IpAddr::V6(src), IpAddr::V6(dst), 58, msg);
        put_be16(msg, 2, sum);
        self.ip6_send(src, dst, 58, msg, hop_limit)
    }

    /// Neighbor Solicitation for `target` (src :: = DAD probe).
    fn ndp_solicit(&mut self, src: Ipv6, target: Ipv6) {
        let dst = solicited_node(&target);
        let mut msg = alloc::vec![0u8; 24];
        msg[0] = 135; // NS
        msg[8..24].copy_from_slice(&target);
        if src != IP6_ANY {
            // Source link-layer address option.
            msg.push(1);
            msg.push(1);
            msg.extend_from_slice(&self.mac);
        }
        self.icmp6_send(src, dst, &mut msg, 255);
    }

    fn send_na(&mut self, target: Ipv6, dst: Ipv6, solicited: bool) {
        let mut msg = alloc::vec![0u8; 24];
        msg[0] = 136; // NA
        // Flags: router=0, solicited, override=1.
        msg[4] = if solicited { 0x60 } else { 0x20 };
        msg[8..24].copy_from_slice(&target);
        msg.push(2); // target link-layer address option
        msg.push(1);
        msg.extend_from_slice(&self.mac);
        self.icmp6_send(target, dst, &mut msg, 255);
    }

    fn send_rs(&mut self) {
        let src = if self.ll_state == V6AddrState::Preferred {
            self.ll
        } else {
            IP6_ANY
        };
        let mut msg = alloc::vec![0u8; 8];
        msg[0] = 133; // RS
        if src != IP6_ANY {
            msg.push(1);
            msg.push(1);
            msg.extend_from_slice(&self.mac);
        }
        self.icmp6_send(src, IP6_ALL_ROUTERS, &mut msg, 255);
    }

    /// Send an IPv6 packet. Returns false when the next hop's
    /// MAC is not yet known (an NS has been issued; callers with
    /// retransmission timers simply retry). Loopback and
    /// own-address destinations are delivered internally.
    fn ip6_send(
        &mut self,
        src: Ipv6,
        dst: Ipv6,
        next_header: u8,
        payload: &[u8],
        hop_limit: u8,
    ) -> bool {
        if payload.len() + 40 > MTU {
            return false;
        }
        let mut pkt = alloc::vec![0u8; 40 + payload.len()];
        pkt[0] = 0x60; // version 6, traffic class / flow label 0
        put_be16(&mut pkt, 4, payload.len() as u16);
        pkt[6] = next_header;
        pkt[7] = hop_limit;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..].copy_from_slice(payload);

        if dst == IP6_LOOPBACK || self.is_preferred_addr6(&dst) {
            let mac = self.mac;
            self.handle_ipv6(mac, &pkt);
            return true;
        }
        if self.dev.is_none() {
            return false;
        }
        if is_multicast6(&dst) {
            return self.send_frame(multicast_mac(&dst), 0x86DD, &pkt);
        }
        let hop = self.next_hop6(&dst);
        match self.ndp_lookup(&hop) {
            Some(mac) => self.send_frame(mac, 0x86DD, &pkt),
            None => {
                let ns_src = self.v6_source_for(&hop);
                self.ndp_solicit(ns_src, hop);
                false
            }
        }
    }

    /// Blocking NDP resolution for syscall/command context
    /// (never called with the lock held or from netd).
    fn resolve_ndp_blocking(dst: Ipv6) -> bool {
        if dst == IP6_LOOPBACK || is_multicast6(&dst) {
            return true;
        }
        for _ in 0..200 {
            let done = with_net(|s| {
                if s.dev.is_none() {
                    return true; // nothing to resolve; send will fail
                }
                if s.is_preferred_addr6(&dst) {
                    return true;
                }
                let hop = s.next_hop6(&dst);
                if s.ndp_lookup(&hop).is_some() {
                    true
                } else {
                    let src = s.v6_source_for(&hop);
                    s.ndp_solicit(src, hop);
                    false
                }
            });
            if done {
                return true;
            }
            sleep_ms(10);
        }
        false
    }

    fn handle_ipv6(&mut self, src_mac: [u8; 6], pkt: &[u8]) {
        if pkt.len() < 40 || pkt[0] >> 4 != 6 {
            self.rx_dropped += 1;
            return;
        }
        let payload_len = be16(pkt, 4) as usize;
        if 40 + payload_len > pkt.len() {
            self.rx_dropped += 1;
            return;
        }
        let next_header = pkt[6];
        let hop_limit = pkt[7];
        let src: Ipv6 = pkt[8..24].try_into().unwrap();
        let dst: Ipv6 = pkt[24..40].try_into().unwrap();
        if is_multicast6(&src) {
            self.rx_dropped += 1;
            return;
        }
        let for_us = dst == IP6_LOOPBACK
            || self.is_preferred_addr6(&dst)
            || dst == IP6_ALL_NODES
            || dst == solicited_node(&self.ll)
            || self.global.map_or(false, |g| dst == solicited_node(&g))
            || dst == IP6_ALL_DHCP6;
        if !for_us {
            self.rx_dropped += 1;
            return;
        }
        let payload = pkt[40..40 + payload_len].to_vec();
        match next_header {
            58 => self.handle_icmpv6(src_mac, src, dst, hop_limit, &payload),
            17 => {
                if src == IP6_ANY {
                    self.rx_dropped += 1;
                    return;
                }
                self.handle_udp(IpAddr::V6(src), IpAddr::V6(dst), &payload)
            }
            6 => {
                if src == IP6_ANY {
                    self.rx_dropped += 1;
                    return;
                }
                self.handle_tcp(IpAddr::V6(src), IpAddr::V6(dst), &payload)
            }
            _ => {
                // Extension headers (hop-by-hop, routing,
                // fragment, AH/ESP, destination options) and
                // unknown protocols: dropped, documented.
                self.rx_dropped += 1;
            }
        }
    }

    fn handle_icmpv6(
        &mut self,
        src_mac: [u8; 6],
        src: Ipv6,
        dst: Ipv6,
        hop_limit: u8,
        msg: &[u8],
    ) {
        if msg.len() < 8
            || csum_pseudo(IpAddr::V6(src), IpAddr::V6(dst), 58, msg) != 0
        {
            self.bad_csum += 1;
            self.rx_dropped += 1;
            return;
        }
        match (msg[0], msg[1]) {
            (128, 0) => {
                // Echo request -> reply.
                let mut reply = msg.to_vec();
                reply[0] = 129;
                let reply_src = if is_multicast6(&dst) {
                    self.v6_source_for(&src)
                } else {
                    dst
                };
                self.icmp6_send(reply_src, src, &mut reply, 64);
            }
            (129, 0) => {
                let id = be16(msg, 4);
                let seq = be16(msg, 6);
                if let Some((wid, wseq, slot)) = &mut self.ping6_wait {
                    if *wid == id && *wseq == seq {
                        *slot = Some(ticks());
                    }
                }
            }
            (135, 0) => self.handle_ns(src_mac, src, hop_limit, msg),
            (136, 0) => self.handle_na(src_mac, src, hop_limit, msg),
            (134, 0) => self.handle_ra(src_mac, src, hop_limit, msg),
            (1, _) => {
                // Destination unreachable: surface ECONNREFUSED
                // to a connected UDP6 socket matching the quote.
                if msg.len() >= 8 + 40 + 8 {
                    let inner = &msg[8..];
                    if inner[0] >> 4 == 6 && inner[6] == 17 {
                        let orig_dst: Ipv6 = inner[24..40].try_into().unwrap();
                        let sport = be16(inner, 40);
                        let dport = be16(inner, 42);
                        for slot in self.sockets.iter_mut().flatten() {
                            if slot.kind == SockKind::Dgram
                                && slot.udp_connected
                                && slot.local_port == sport
                                && slot.remote_port == dport
                                && slot.remote_ip == IpAddr::V6(orig_dst)
                            {
                                slot.err = ECONNREFUSED;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Parse an ND option list; returns (src_ll, tgt_ll) MACs.
    fn nd_options(msg: &[u8], mut off: usize) -> (Option<[u8; 6]>, Option<[u8; 6]>) {
        let mut src_ll = None;
        let mut tgt_ll = None;
        while off + 2 <= msg.len() {
            let ty = msg[off];
            let len_units = msg[off + 1] as usize;
            if len_units == 0 {
                break; // malformed; stop (RFC 4861 §4.6)
            }
            let len = len_units * 8;
            if off + len > msg.len() {
                break;
            }
            if len == 8 && (ty == 1 || ty == 2) {
                let mac: [u8; 6] = msg[off + 2..off + 8].try_into().unwrap();
                if ty == 1 {
                    src_ll = Some(mac);
                } else {
                    tgt_ll = Some(mac);
                }
            }
            off += len;
        }
        (src_ll, tgt_ll)
    }

    fn handle_ns(&mut self, src_mac: [u8; 6], src: Ipv6, hop_limit: u8, msg: &[u8]) {
        // RFC 4861 §7.1.1 validity: hop limit 255, code 0,
        // target not multicast, src :: only for DAD (and then
        // no source link-layer option).
        if hop_limit != 255 || msg.len() < 24 {
            self.rx_dropped += 1;
            return;
        }
        let target: Ipv6 = msg[8..24].try_into().unwrap();
        if is_multicast6(&target) {
            self.rx_dropped += 1;
            return;
        }
        let (src_ll, _) = Self::nd_options(msg, 24);
        if src == IP6_ANY && src_ll.is_some() {
            self.rx_dropped += 1;
            return;
        }
        if src != IP6_ANY {
            self.ndp_learn(src, src_ll.unwrap_or(src_mac));
        }
        if !self.is_our_addr6(&target) {
            return;
        }
        // DAD probe from another node for our tentative
        // address: that is a conflict (RFC 4862 §5.4.3) unless
        // it is our own probe looped back (src MAC == ours).
        let tentative = (target == self.ll && self.ll_state == V6AddrState::Tentative)
            || (self.global == Some(target)
                && self.global_state == V6AddrState::Tentative);
        if tentative && src == IP6_ANY && src_mac != self.mac {
            self.dad_conflict(target);
            return;
        }
        if src == IP6_ANY {
            return; // DAD probe: never answer with NA
        }
        if self.is_preferred_addr6(&target) {
            self.send_na(target, src, true);
        }
    }

    fn handle_na(&mut self, src_mac: [u8; 6], src: Ipv6, hop_limit: u8, msg: &[u8]) {
        if hop_limit != 255 || msg.len() < 24 {
            self.rx_dropped += 1;
            return;
        }
        let target: Ipv6 = msg[8..24].try_into().unwrap();
        if is_multicast6(&target) {
            self.rx_dropped += 1;
            return;
        }
        let (_, tgt_ll) = Self::nd_options(msg, 24);
        // NA for our tentative address from another node = DAD
        // conflict. Our own NA never arrives from the wire, so
        // any such NA is someone else claiming the address.
        let tentative = (target == self.ll && self.ll_state == V6AddrState::Tentative)
            || (self.global == Some(target)
                && self.global_state == V6AddrState::Tentative);
        if tentative && src_mac != self.mac {
            self.dad_conflict(target);
            return;
        }
        if !self.is_our_addr6(&target) {
            self.ndp_learn(target, tgt_ll.unwrap_or(src_mac));
        }
        let _ = src;
    }

    fn dad_conflict(&mut self, addr: Ipv6) {
        if addr == self.ll {
            self.ll_state = V6AddrState::Failed;
        }
        if self.global == Some(addr) {
            self.global_state = V6AddrState::Failed;
        }
        if !self.quiet_logs {
            crate::klog!(
                "[net] ipv6 DAD conflict: {} is already in use; address disabled",
                ip6_str(addr)
            );
        }
    }

    fn handle_ra(&mut self, src_mac: [u8; 6], src: Ipv6, hop_limit: u8, msg: &[u8]) {
        // RFC 4861 §6.1.2 validity: hop limit 255, code 0,
        // source must be link-local.
        if hop_limit != 255 || msg.len() < 16 || !is_link_local6(&src) {
            self.rx_dropped += 1;
            return;
        }
        let managed = msg[5] & 0x80 != 0;
        let router_lifetime = be16(msg, 6);
        self.ndp_learn(src, src_mac);
        let mut changed = false;
        if router_lifetime > 0 && self.router != Some(src) {
            self.router = Some(src);
            changed = true;
        }
        if self.ra_managed != managed {
            self.ra_managed = managed;
            changed = true;
        }
        // Options.
        let mut off = 16usize;
        while off + 2 <= msg.len() {
            let ty = msg[off];
            let len_units = msg[off + 1] as usize;
            if len_units == 0 {
                break;
            }
            let len = len_units * 8;
            if off + len > msg.len() {
                break;
            }
            match ty {
                1 if len == 8 => {
                    let mac: [u8; 6] = msg[off + 2..off + 8].try_into().unwrap();
                    self.ndp_learn(src, mac);
                }
                3 if len == 32 => {
                    // Prefix information (RFC 4861 §4.6.2).
                    let plen = msg[off + 2];
                    let flags = msg[off + 3];
                    let valid_lifetime = u32::from_be_bytes(
                        msg[off + 4..off + 8].try_into().unwrap(),
                    );
                    let prefix: Ipv6 = msg[off + 16..off + 32].try_into().unwrap();
                    if flags & 0x40 != 0 && plen == 64 && valid_lifetime > 0 {
                        // Autonomous + /64: SLAAC (RFC 4862).
                        let mut addr = prefix;
                        addr[8..16].copy_from_slice(&self.ll[8..16]);
                        if self.prefix != prefix || self.prefix_len != plen {
                            self.prefix = prefix;
                            self.prefix_len = plen;
                            changed = true;
                        }
                        if self.global != Some(addr) {
                            self.global = Some(addr);
                            self.global_state = V6AddrState::Tentative;
                            self.global_dad_sent = false;
                            changed = true;
                            if !self.quiet_logs {
                                crate::klog!(
                                    "[net] ipv6 SLAAC address {} (DAD pending)",
                                    ip6_str(addr)
                                );
                            }
                        }
                    } else if flags & 0x80 != 0 && self.prefix_len == 0 {
                        // On-link prefix only: remember for
                        // next-hop decisions.
                        self.prefix = prefix;
                        self.prefix_len = plen;
                    }
                }
                25 if len >= 24 => {
                    // RDNSS (RFC 8106): first server wins.
                    let dns: Ipv6 = msg[off + 8..off + 24].try_into().unwrap();
                    if self.ra_dns != Some(dns) {
                        self.ra_dns = Some(dns);
                        changed = true;
                    }
                }
                _ => {}
            }
            off += len;
        }
        if changed && !self.quiet_logs {
            crate::klog!(
                "[net] ipv6 RA from {} router={} prefix={}/{} managed={} dns={}",
                ip6_str(src),
                self.router.map(ip6_str).unwrap_or_else(|| "-".into()),
                ip6_str(self.prefix),
                self.prefix_len,
                managed,
                self.ra_dns.map(ip6_str).unwrap_or_else(|| "-".into())
            );
        }
        // Managed flag: addresses come from DHCPv6.
        if managed
            && self.global.is_none()
            && self.dhcp6_phase == Dhcp6Phase::Idle
            && self.ll_state == V6AddrState::Preferred
        {
            self.dhcp6_start();
        }
    }

    /// DAD / RS / DHCPv6 timers, driven from poll_locked.
    fn v6_tick(&mut self) {
        if self.dev.is_none() {
            return;
        }
        let now = ticks();
        // Link-local DAD.
        if self.ll_state == V6AddrState::Tentative {
            if !self.ll_dad_sent {
                self.ll_dad_sent = true;
                self.dad_deadline = now + 100; // 1 s (RFC 4862)
                let ll = self.ll;
                self.ndp_solicit(IP6_ANY, ll);
            } else if now >= self.dad_deadline {
                self.ll_state = V6AddrState::Preferred;
                crate::klog!(
                    "[net] ipv6 link-local {} preferred (DAD ok)",
                    ip6_str(self.ll)
                );
                self.rs_tries = 0;
                self.rs_deadline = now; // solicit a router now
            }
        }
        // Global DAD.
        if let Some(global) = self.global {
            if self.global_state == V6AddrState::Tentative {
                if !self.global_dad_sent {
                    self.global_dad_sent = true;
                    self.global_dad_deadline = now + 100;
                    self.ndp_solicit(IP6_ANY, global);
                } else if now >= self.global_dad_deadline {
                    self.global_state = V6AddrState::Preferred;
                    crate::klog!(
                        "[net] ipv6 global {} preferred (DAD ok)",
                        ip6_str(global)
                    );
                }
            }
        }
        // Router solicitation until an RA gives us a router.
        if self.ll_state == V6AddrState::Preferred
            && self.router.is_none()
            && self.rs_tries < 5
            && now >= self.rs_deadline
        {
            self.send_rs();
            self.rs_tries += 1;
            self.rs_deadline = now + 400; // 4 s between RS
            if self.rs_tries >= 5
                && self.global.is_none()
                && self.dhcp6_phase == Dhcp6Phase::Idle
            {
                // No RA at all (e.g. a DHCPv6-only network):
                // fall back to DHCPv6 for a global address.
                crate::klog!("[net] ipv6 no RA after RS retries; trying DHCPv6");
                self.dhcp6_start();
            }
        }
        self.dhcp6_tick();
    }

    // --- DHCPv6 client (RFC 8415, IA_NA only) ---
    // Started when an RA sets the Managed flag, or as a fallback
    // when no RA arrives. Stateless DHCPv6 (information-request
    // for DNS only) is not implemented; RDNSS covers DNS.

    fn dhcp6_start(&mut self) {
        if self.ll_state != V6AddrState::Preferred {
            return;
        }
        self.dhcp6_phase = Dhcp6Phase::Solicit;
        self.dhcp6_tries = 0;
        self.dhcp6_deadline = 0;
        self.dhcp6_xid = 0x4D55_00 ^ (ticks() as u32 & 0xFF) ^ self.mac[5] as u32;
        crate::klog!("[net] dhcp6 solicit");
    }

    fn dhcp6_tick(&mut self) {
        if self.dhcp6_phase == Dhcp6Phase::Idle {
            return;
        }
        let now = ticks();
        if now < self.dhcp6_deadline {
            return;
        }
        if self.dhcp6_tries >= 6 {
            self.dhcp6_phase = Dhcp6Phase::Idle;
            crate::klog!("[net] dhcp6 gave up (no server); link-local/SLAAC only");
            return;
        }
        let msg_type = match self.dhcp6_phase {
            Dhcp6Phase::Solicit => 1,
            Dhcp6Phase::Request => 3,
            Dhcp6Phase::Idle => return,
        };
        self.dhcp6_send(msg_type);
        self.dhcp6_tries += 1;
        // 1s, 2s, 4s, 8s... retransmission backoff.
        let backoff = 100u64 << self.dhcp6_tries.min(4);
        self.dhcp6_deadline = now + backoff;
    }

    fn dhcp6_send(&mut self, msg_type: u8) {
        let mut pkt = Vec::new();
        pkt.push(msg_type);
        pkt.extend_from_slice(&self.dhcp6_xid.to_be_bytes()[1..4]);
        // Client DUID (option 1): DUID-LL, Ethernet.
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&10u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes()); // DUID-LL
        pkt.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        pkt.extend_from_slice(&self.mac);
        // Server DUID (option 2) on Request.
        if msg_type == 3 && !self.dhcp6_server_duid.is_empty() {
            pkt.extend_from_slice(&2u16.to_be_bytes());
            pkt.extend_from_slice(&(self.dhcp6_server_duid.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&self.dhcp6_server_duid);
        }
        // IA_NA (option 3): IAID=1, T1=T2=0; on Request include
        // the offered IA Address (option 5).
        let ia_body_len = if msg_type == 3 && self.dhcp6_offer.is_some() {
            12 + 4 + 24
        } else {
            12
        };
        pkt.extend_from_slice(&3u16.to_be_bytes());
        pkt.extend_from_slice(&(ia_body_len as u16).to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes()); // IAID
        pkt.extend_from_slice(&0u32.to_be_bytes()); // T1
        pkt.extend_from_slice(&0u32.to_be_bytes()); // T2
        if msg_type == 3 {
            if let Some(addr) = self.dhcp6_offer {
                pkt.extend_from_slice(&5u16.to_be_bytes());
                pkt.extend_from_slice(&24u16.to_be_bytes());
                pkt.extend_from_slice(&addr);
                pkt.extend_from_slice(&0u32.to_be_bytes()); // preferred lifetime
                pkt.extend_from_slice(&0u32.to_be_bytes()); // valid lifetime
            }
        }
        // Elapsed time (option 8) + ORO (option 6: DNS=23).
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&6u16.to_be_bytes());
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&23u16.to_be_bytes());
        let ll = self.ll;
        self.udp_send_raw(
            IpAddr::V6(ll),
            546,
            IpAddr::V6(IP6_ALL_DHCP6),
            547,
            &pkt,
        );
    }

    fn dhcp6_handle(&mut self, src: IpAddr, data: &[u8]) {
        if data.len() < 4 || self.dhcp6_phase == Dhcp6Phase::Idle {
            return;
        }
        let msg_type = data[0];
        let xid = u32::from_be_bytes([0, data[1], data[2], data[3]]);
        if xid != self.dhcp6_xid & 0x00FF_FFFF {
            return;
        }
        let mut server_duid: Vec<u8> = Vec::new();
        let mut offered: Option<Ipv6> = None;
        let mut dns: Option<Ipv6> = None;
        let mut status_ok = true;
        let mut off = 4usize;
        while off + 4 <= data.len() {
            let code = be16(data, off);
            let len = be16(data, off + 2) as usize;
            let body = off + 4;
            if body + len > data.len() {
                break;
            }
            match code {
                2 => server_duid = data[body..body + len].to_vec(),
                3 if len >= 12 => {
                    // IA_NA: walk sub-options for IA Address.
                    let mut sub = body + 12;
                    while sub + 4 <= body + len {
                        let scode = be16(data, sub);
                        let slen = be16(data, sub + 2) as usize;
                        let sbody = sub + 4;
                        if sbody + slen > body + len {
                            break;
                        }
                        if scode == 5 && slen >= 24 {
                            offered = Some(data[sbody..sbody + 16].try_into().unwrap());
                        }
                        if scode == 13 && slen >= 2 && be16(data, sbody) != 0 {
                            status_ok = false;
                        }
                        sub = sbody + slen;
                    }
                }
                23 if len >= 16 => {
                    dns = Some(data[body..body + 16].try_into().unwrap());
                }
                13 if len >= 2 && be16(data, body) != 0 => {
                    status_ok = false;
                }
                _ => {}
            }
            off = body + len;
        }
        if !status_ok {
            crate::klog!("[net] dhcp6 server returned an error status");
            self.dhcp6_phase = Dhcp6Phase::Idle;
            return;
        }
        match (self.dhcp6_phase, msg_type) {
            (Dhcp6Phase::Solicit, 2) => {
                // Advertise -> Request the offered address.
                if let Some(addr) = offered {
                    self.dhcp6_offer = Some(addr);
                    self.dhcp6_server_duid = server_duid;
                    if let IpAddr::V6(server) = src {
                        self.dhcp6_server = Some(server);
                    }
                    self.dhcp6_phase = Dhcp6Phase::Request;
                    self.dhcp6_tries = 0;
                    self.dhcp6_deadline = 0;
                    crate::klog!("[net] dhcp6 advertise {}; requesting", ip6_str(addr));
                }
            }
            (Dhcp6Phase::Request, 7) => {
                // Reply -> bind (DAD still applies).
                if let Some(addr) = offered.or(self.dhcp6_offer) {
                    self.global = Some(addr);
                    self.global_state = V6AddrState::Tentative;
                    self.global_dad_sent = false;
                    if let Some(d) = dns {
                        self.ra_dns = Some(d);
                    }
                    self.dhcp6_phase = Dhcp6Phase::Idle;
                    crate::klog!(
                        "[net] dhcp6 bound {} (DAD pending) dns={}",
                        ip6_str(addr),
                        self.ra_dns.map(ip6_str).unwrap_or_else(|| "-".into())
                    );
                }
            }
            _ => {}
        }
    }

    // -------------------------------------------------------------------
    // Receive path
    // -------------------------------------------------------------------

    fn process_frame(&mut self, frame: &[u8]) {
        if frame.len() < 14 {
            self.rx_dropped += 1;
            return;
        }
        let dst_mac: [u8; 6] = frame[0..6].try_into().unwrap();
        if dst_mac != self.mac && dst_mac != [0xFF; 6] && dst_mac[0] & 1 == 0 {
            self.rx_dropped += 1; // not for us (unicast to someone else)
            return;
        }
        match be16(frame, 12) {
            0x0806 => self.handle_arp(&frame[14..]),
            0x0800 => self.handle_ipv4(&frame[14..]),
            0x86DD => {
                let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                self.handle_ipv6(src_mac, &frame[14..])
            }
            _ => {
                self.rx_dropped += 1;
            }
        }
    }

    fn handle_arp(&mut self, pkt: &[u8]) {
        if pkt.len() < 28
            || be16(pkt, 0) != 1
            || be16(pkt, 2) != 0x0800
            || pkt[4] != 6
            || pkt[5] != 4
        {
            self.rx_dropped += 1;
            return;
        }
        let oper = be16(pkt, 6);
        let sender_mac: [u8; 6] = pkt[8..14].try_into().unwrap();
        let sender_ip: Ip = pkt[14..18].try_into().unwrap();
        let target_ip: Ip = pkt[24..28].try_into().unwrap();
        self.arp_learn(sender_ip, sender_mac);
        if oper == 1 && self.configured && target_ip == self.ip {
            let mut reply = [0u8; 28];
            put_be16(&mut reply, 0, 1);
            put_be16(&mut reply, 2, 0x0800);
            reply[4] = 6;
            reply[5] = 4;
            put_be16(&mut reply, 6, 2); // reply
            reply[8..14].copy_from_slice(&self.mac);
            reply[14..18].copy_from_slice(&self.ip);
            reply[18..24].copy_from_slice(&sender_mac);
            reply[24..28].copy_from_slice(&sender_ip);
            self.send_frame(sender_mac, 0x0806, &reply);
        }
    }

    fn handle_ipv4(&mut self, pkt: &[u8]) {
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            self.rx_dropped += 1;
            return;
        }
        let ihl = (pkt[0] & 0x0F) as usize * 4;
        let total = be16(pkt, 2) as usize;
        if ihl < 20 || total < ihl || total > pkt.len() {
            self.rx_dropped += 1;
            return;
        }
        if csum(&pkt[..ihl]) != 0 {
            self.bad_csum += 1;
            self.rx_dropped += 1;
            return;
        }
        let frag = be16(pkt, 6);
        if frag & 0x2000 != 0 || frag & 0x1FFF != 0 {
            self.rx_dropped += 1; // no reassembly (documented)
            return;
        }
        let src: Ip = pkt[12..16].try_into().unwrap();
        let dst: Ip = pkt[16..20].try_into().unwrap();
        let proto = pkt[9];
        let for_us = dst == IP_BROADCAST
            || is_loopback(dst)
            || (self.configured && dst == self.ip)
            || (!self.configured && proto == 17); // DHCP replies pre-config
        if !for_us {
            self.rx_dropped += 1;
            return;
        }
        let payload = pkt[ihl..total].to_vec();
        match proto {
            1 => self.handle_icmp(src, dst, &payload),
            17 => self.handle_udp(IpAddr::V4(src), IpAddr::V4(dst), &payload),
            6 => self.handle_tcp(IpAddr::V4(src), IpAddr::V4(dst), &payload),
            _ => {
                self.rx_dropped += 1;
            }
        }
    }

    fn handle_icmp(&mut self, src: Ip, dst: Ip, msg: &[u8]) {
        if msg.len() < 8 || csum(msg) != 0 {
            self.bad_csum += 1;
            self.rx_dropped += 1;
            return;
        }
        match (msg[0], msg[1]) {
            (8, 0) => {
                // Echo request -> reply (swap type, fix checksum).
                if dst == IP_BROADCAST {
                    return; // no broadcast ping replies (smurf guard)
                }
                let mut reply = msg.to_vec();
                reply[0] = 0;
                reply[2] = 0;
                reply[3] = 0;
                let sum = csum(&reply);
                put_be16(&mut reply, 2, sum);
                let reply_src = if is_loopback(dst) { IP_LOOPBACK } else { self.ip };
                self.ip_send(reply_src, src, 1, &reply);
            }
            (0, 0) => {
                let id = be16(msg, 4);
                let seq = be16(msg, 6);
                if let Some((wid, wseq, slot)) = &mut self.ping_wait {
                    if *wid == id && *wseq == seq {
                        *slot = Some(ticks());
                    }
                }
            }
            (3, _) => {
                // Destination unreachable: surface ECONNREFUSED to a
                // connected UDP socket matching the embedded header.
                if msg.len() >= 8 + 20 + 8 {
                    let inner = &msg[8..];
                    if inner[0] >> 4 == 4 && inner[9] == 17 {
                        let ihl = (inner[0] & 0x0F) as usize * 4;
                        if inner.len() >= ihl + 8 {
                            let orig_dst: Ip = inner[16..20].try_into().unwrap();
                            let sport = be16(inner, ihl);
                            let dport = be16(inner, ihl + 2);
                            for slot in self.sockets.iter_mut().flatten() {
                                if slot.kind == SockKind::Dgram
                                    && slot.udp_connected
                                    && slot.local_port == sport
                                    && slot.remote_port == dport
                                    && slot.remote_ip == IpAddr::V4(orig_dst)
                                {
                                    slot.err = ECONNREFUSED;
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_udp(&mut self, src: IpAddr, dst: IpAddr, seg: &[u8]) {
        if seg.len() < 8 {
            self.rx_dropped += 1;
            return;
        }
        let sport = be16(seg, 0);
        let dport = be16(seg, 2);
        let len = be16(seg, 4) as usize;
        if len < 8 || len > seg.len() {
            self.rx_dropped += 1;
            return;
        }
        let seg = &seg[..len];
        let wire_csum = be16(seg, 6);
        if wire_csum != 0 && csum_pseudo(src, dst, 17, seg) != 0 {
            self.bad_csum += 1;
            self.rx_dropped += 1;
            return;
        }
        let data = &seg[8..];

        // DHCP client ports (v4 68, v6 546).
        if dport == 68 && matches!(dst, IpAddr::V4(_)) {
            self.dhcp_handle(data);
            return;
        }
        if dport == 546 && matches!(dst, IpAddr::V6(_)) {
            self.dhcp6_handle(src, data);
            return;
        }
        // Internal DNS resolver port.
        let dns_match = match &self.dns_wait {
            Some(w) => w.port == dport,
            None => false,
        };
        if dns_match {
            self.dns_handle(data);
            return;
        }

        let mut delivered = false;
        for slot in self.sockets.iter_mut().flatten() {
            if slot.kind != SockKind::Dgram || slot.local_port != dport {
                continue;
            }
            if slot.family != dst.family() {
                continue;
            }
            if !slot.local_ip.is_unspecified() && slot.local_ip != dst && !dst.is_loopback() {
                continue;
            }
            if slot.udp_connected
                && (slot.remote_ip != src || slot.remote_port != sport)
            {
                continue;
            }
            if slot.udp_rx.len() >= UDP_RX_QUEUE {
                self.rx_dropped += 1;
            } else {
                slot.udp_rx.push_back(UdpDatagram {
                    src_ip: src,
                    src_port: sport,
                    data: data.to_vec(),
                });
            }
            delivered = true;
            break;
        }
        if !delivered
            && dst != IpAddr::V4(IP_BROADCAST)
            && !dst.is_loopback()
            && !is_multicast6_dst(dst)
            && (self.configured || matches!(dst, IpAddr::V6(_)))
        {
            // Port unreachable with the original IP header + 8
            // bytes quoted, as RFC 792 / RFC 4443 require.
            match (src, dst) {
                (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
                    let mut msg = alloc::vec![0u8; 8 + 20 + 8];
                    msg[0] = 3;
                    msg[1] = 3;
                    msg[8] = 0x45;
                    put_be16(&mut msg, 10, (20 + len) as u16);
                    msg[16] = 64;
                    msg[17] = 17;
                    msg[20..24].copy_from_slice(&src4);
                    msg[24..28].copy_from_slice(&dst4);
                    msg[28..36].copy_from_slice(&seg[..8]);
                    let sum = csum(&msg);
                    put_be16(&mut msg, 2, sum);
                    self.ip_send(self.ip, src4, 1, &msg);
                }
                (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
                    let mut msg = alloc::vec![0u8; 8 + 40 + 8];
                    msg[0] = 1; // destination unreachable
                    msg[1] = 4; // port unreachable
                    msg[8] = 0x60;
                    put_be16(&mut msg, 12, len as u16);
                    msg[14] = 64;
                    msg[15] = 17;
                    msg[16..32].copy_from_slice(&src6);
                    msg[32..48].copy_from_slice(&dst6);
                    msg[48..56].copy_from_slice(&seg[..8]);
                    let sum = csum_pseudo(
                        IpAddr::V6(dst6),
                        IpAddr::V6(src6),
                        58,
                        &msg,
                    );
                    put_be16(&mut msg, 2, sum);
                    self.ip6_send(dst6, src6, 58, &msg, 64);
                }
                _ => {}
            }
        }
    }

    fn udp_send_raw(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        data: &[u8],
    ) -> bool {
        let ip_hdr = if matches!(dst_ip, IpAddr::V6(_)) { 40 } else { 20 };
        if data.len() + 8 + ip_hdr > MTU {
            return false;
        }
        let mut seg = alloc::vec![0u8; 8 + data.len()];
        put_be16(&mut seg, 0, src_port);
        put_be16(&mut seg, 2, dst_port);
        put_be16(&mut seg, 4, (8 + data.len()) as u16);
        seg[8..].copy_from_slice(data);
        let mut sum = csum_pseudo(src_ip, dst_ip, 17, &seg);
        if sum == 0 {
            sum = 0xFFFF; // 0 means "no checksum" on the wire
        }
        put_be16(&mut seg, 6, sum);
        self.ip_send_any(src_ip, dst_ip, 17, &seg)
    }

    /// Family-dispatching IP send for UDP/TCP.
    fn ip_send_any(&mut self, src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> bool {
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => self.ip_send(s, d, proto, payload),
            (IpAddr::V6(s), IpAddr::V6(d)) => self.ip6_send(s, d, proto, payload, 64),
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// DHCP client (DISCOVER/OFFER/REQUEST/ACK, static fallback)
// ---------------------------------------------------------------------------

impl NetState {
    fn dhcp_send(&mut self, msg_type: u8) {
        let mut pkt = alloc::vec![0u8; 300];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1; // Ethernet
        pkt[2] = 6; // hlen
        put_be32(&mut pkt, 4, self.dhcp_xid);
        put_be16(&mut pkt, 10, 0x8000); // broadcast flag
        pkt[28..34].copy_from_slice(&self.mac);
        put_be32(&mut pkt, 236, 0x6382_5363); // magic cookie
        let mut o = 240;
        let mut opt = |pkt: &mut [u8], code: u8, data: &[u8]| {
            pkt[o] = code;
            pkt[o + 1] = data.len() as u8;
            pkt[o + 2..o + 2 + data.len()].copy_from_slice(data);
            o += 2 + data.len();
        };
        opt(&mut pkt, 53, &[msg_type]);
        if msg_type == 3 {
            // REQUEST: ask for the offered address from that server.
            let ip = self.dhcp_offer_ip;
            let server = self.dhcp_server;
            opt(&mut pkt, 50, &ip);
            opt(&mut pkt, 54, &server);
        }
        opt(&mut pkt, 55, &[1, 3, 6, 15]); // mask, router, DNS, domain
        let mut cid = [0u8; 7];
        cid[0] = 1;
        cid[1..7].copy_from_slice(&self.mac);
        opt(&mut pkt, 61, &cid);
        pkt[o] = 255;
        self.udp_send_raw(IpAddr::V4(IP_ANY), 68, IpAddr::V4(IP_BROADCAST), 67, &pkt);
    }

    fn dhcp_tick(&mut self) {
        if self.dev.is_none() || self.configured {
            return;
        }
        if self.dhcp_phase == DhcpPhase::Idle {
            return;
        }
        let now = ticks();
        if now < self.dhcp_deadline {
            return;
        }
        self.dhcp_tries += 1;
        if self.dhcp_tries > 8 {
            // Honest fallback: QEMU user-net defaults, clearly
            // logged and shown by `net` as static, not DHCP.
            self.ip = [10, 0, 2, 15];
            self.mask = [255, 255, 255, 0];
            self.gateway = [10, 0, 2, 2];
            self.dns = [10, 0, 2, 3];
            self.configured = true;
            self.dhcp_bound = false;
            self.dhcp_phase = DhcpPhase::Idle;
            crate::klog!(
                "[net] DHCP failed after {} tries; static fallback {}/24 gw {} dns {}",
                self.dhcp_tries,
                ip_str(self.ip),
                ip_str(self.gateway),
                ip_str(self.dns)
            );
            return;
        }
        match self.dhcp_phase {
            DhcpPhase::Discover => {
                crate::klog!("[net] DHCP discover (try {})", self.dhcp_tries);
                self.dhcp_send(1);
            }
            DhcpPhase::Request => {
                crate::klog!("[net] DHCP request {} (try {})", ip_str(self.dhcp_offer_ip), self.dhcp_tries);
                self.dhcp_send(3);
            }
            DhcpPhase::Idle => {}
        }
        self.dhcp_deadline = now + 200; // 2 s
    }

    fn dhcp_handle(&mut self, pkt: &[u8]) {
        if pkt.len() < 240 || pkt[0] != 2 {
            return; // BOOTREPLY only
        }
        let xid = u32::from_be_bytes(pkt[4..8].try_into().unwrap());
        if xid != self.dhcp_xid {
            return;
        }
        if pkt[236..240] != [0x63, 0x82, 0x53, 0x63] {
            return;
        }
        let yiaddr: Ip = pkt[16..20].try_into().unwrap();
        let mut msg_type = 0u8;
        let mut mask = [255, 255, 255, 0];
        let mut router = IP_ANY;
        let mut dns = IP_ANY;
        let mut server = IP_ANY;
        let mut o = 240;
        while o < pkt.len() {
            let code = pkt[o];
            if code == 255 {
                break;
            }
            if code == 0 {
                o += 1;
                continue;
            }
            if o + 1 >= pkt.len() {
                break;
            }
            let len = pkt[o + 1] as usize;
            if o + 2 + len > pkt.len() {
                break;
            }
            let data = &pkt[o + 2..o + 2 + len];
            match code {
                53 if len >= 1 => msg_type = data[0],
                1 if len >= 4 => mask = data[0..4].try_into().unwrap(),
                3 if len >= 4 => router = data[0..4].try_into().unwrap(),
                6 if len >= 4 => dns = data[0..4].try_into().unwrap(),
                54 if len >= 4 => server = data[0..4].try_into().unwrap(),
                _ => {}
            }
            o += 2 + len;
        }
        match msg_type {
            2 => {
                // OFFER -> REQUEST it.
                self.dhcp_offer_ip = yiaddr;
                self.dhcp_server = server;
                self.dhcp_phase = DhcpPhase::Request;
                self.dhcp_tries = 0;
                self.dhcp_deadline = 0;
                crate::klog!(
                    "[net] DHCP offer {} from {}",
                    ip_str(yiaddr),
                    ip_str(server)
                );
                self.dhcp_tick();
            }
            5 => {
                // ACK: bound.
                self.ip = yiaddr;
                self.mask = mask;
                self.gateway = router;
                self.dns = dns;
                self.configured = true;
                self.dhcp_bound = true;
                self.dhcp_phase = DhcpPhase::Idle;
                crate::klog!(
                    "[net] DHCP bound: ip {} mask {} gw {} dns {}",
                    ip_str(self.ip),
                    ip_str(self.mask),
                    ip_str(self.gateway),
                    ip_str(self.dns)
                );
                // Announce ourselves so the gateway learns our MAC.
                self.arp_request(self.gateway);
            }
            6 => {
                crate::klog!("[net] DHCP NAK, restarting");
                self.dhcp_phase = DhcpPhase::Discover;
                self.dhcp_tries = 0;
                self.dhcp_deadline = 0;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// DNS client (A records, CNAME chase)
// ---------------------------------------------------------------------------

fn dns_encode_name(name: &str, out: &mut Vec<u8>) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    true
}

/// Skip a (possibly compressed) DNS name; returns offset past it.
fn dns_skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: name ends after 2 bytes.
            if off + 1 >= msg.len() {
                return None;
            }
            return Some(off + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        off += 1 + len;
        if off > msg.len() {
            return None;
        }
    }
}

/// Decode a (possibly compressed) DNS name at `off`.
fn dns_decode_name(msg: &[u8], mut off: usize) -> Option<String> {
    let mut name = String::new();
    let mut jumps = 0;
    loop {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(off + 1)? as usize;
            off = ptr;
            jumps += 1;
            if jumps > 8 {
                return None;
            }
            continue;
        }
        if len & 0xC0 != 0 || off + 1 + len > msg.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in &msg[off + 1..off + 1 + len] {
            name.push(b as char);
        }
        off += 1 + len;
    }
    Some(name)
}

impl NetState {
    fn dns_handle(&mut self, msg: &[u8]) {
        let (want_id, already, qtype) = match &self.dns_wait {
            Some(w) => (w.id, w.result.is_some(), w.qtype),
            None => return,
        };
        if already || msg.len() < 12 || be16(msg, 0) != want_id {
            return;
        }
        let flags = be16(msg, 2);
        if flags & 0x8000 == 0 {
            return; // not a response
        }
        let rcode = flags & 0x000F;
        let result: Result<IpAddr, &'static str> = if rcode == 3 {
            Err("NXDOMAIN")
        } else if rcode != 0 {
            Err("DNS server error")
        } else {
            let qd = be16(msg, 4) as usize;
            let an = be16(msg, 6) as usize;
            let mut off = 12usize;
            let mut parsed = Err(if qtype == 28 {
                "no AAAA record in answer"
            } else {
                "no A record in answer"
            });
            let mut ok = true;
            for _ in 0..qd {
                match dns_skip_name(msg, off) {
                    Some(next) => off = next + 4,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                for _ in 0..an {
                    let name_off = off;
                    match dns_skip_name(msg, off) {
                        Some(next) => off = next,
                        None => break,
                    }
                    if off + 10 > msg.len() {
                        break;
                    }
                    let rtype = be16(msg, off);
                    let rdlen = be16(msg, off + 8) as usize;
                    let rdata = off + 10;
                    if rdata + rdlen > msg.len() {
                        break;
                    }
                    if rtype == 1 && rdlen == 4 && qtype == 1 {
                        parsed = Ok(IpAddr::V4(msg[rdata..rdata + 4].try_into().unwrap()));
                        break;
                    }
                    if rtype == 28 && rdlen == 16 && qtype == 28 {
                        parsed = Ok(IpAddr::V6(msg[rdata..rdata + 16].try_into().unwrap()));
                        break;
                    }
                    if rtype == 5 {
                        if let Some(target) = dns_decode_name(msg, rdata) {
                            if let Some(w) = &mut self.dns_wait {
                                w.cname = Some(target);
                            }
                            let _ = name_off;
                        }
                    }
                    off = rdata + rdlen;
                }
            }
            parsed
        };
        if let Some(w) = &mut self.dns_wait {
            // Only finish on success or a definitive error; a
            // CNAME-only answer keeps waiting for the chase query
            // that dns_resolve issues next.
            if result.is_ok() || w.cname.is_none() {
                w.result = Some(result);
            }
        }
    }
}

/// Resolve a hostname to an IPv4 address (A record).
pub fn dns_resolve(name: &str) -> Result<Ip, &'static str> {
    match dns_resolve_family(name, 1)? {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err("unexpected AAAA answer"),
    }
}

/// Resolve a hostname to an IPv6 address (AAAA record).
pub fn dns_resolve6(name: &str) -> Result<Ipv6, &'static str> {
    match dns_resolve_family(name, 28)? {
        IpAddr::V6(ip) => Ok(ip),
        IpAddr::V4(_) => Err("unexpected A answer"),
    }
}

/// DNS lookup over whichever transport has a server: the
/// DHCPv4-provided server first, else the RA/DHCPv6 one.
/// Blocking; syscall/command context only.
fn dns_resolve_family(name: &str, qtype: u16) -> Result<IpAddr, &'static str> {
    if qtype == 1 {
        if let Some(ip) = parse_ip(name) {
            return Ok(IpAddr::V4(ip));
        }
    } else if let Some(ip) = parse_ip6(name) {
        return Ok(IpAddr::V6(ip));
    }
    if name == "localhost" {
        return Ok(if qtype == 28 {
            IpAddr::V6(IP6_LOOPBACK)
        } else {
            IpAddr::V4(IP_LOOPBACK)
        });
    }
    let have_v4_dns = with_net(|s| s.dns != IP_ANY);
    if have_v4_dns && !wait_configured(5000) {
        return Err("network not configured (no DHCP lease)");
    }
    let mut current = String::from(name);
    for _chase in 0..4 {
        let mut last_err = "DNS timeout";
        for _attempt in 0..3 {
            let (port, id, dns_ip, src_ip) = with_net(|s| {
                let port = s.alloc_ephemeral();
                let id = (ticks() as u16) ^ port ^ 0x4D55;
                s.dns_wait = Some(DnsWait {
                    port,
                    id,
                    qtype,
                    result: None,
                    cname: None,
                });
                if s.dns != IP_ANY {
                    (
                        port,
                        id,
                        IpAddr::V4(s.dns),
                        IpAddr::V4(if is_loopback(s.dns) { IP_LOOPBACK } else { s.ip }),
                    )
                } else if let Some(dns6) = s.ra_dns {
                    (port, id, IpAddr::V6(dns6), IpAddr::V6(s.v6_source_for(&dns6)))
                } else {
                    (port, id, IpAddr::V4(IP_ANY), IpAddr::V4(IP_ANY))
                }
            });
            if dns_ip.is_unspecified() {
                with_net(|s| s.dns_wait = None);
                return Err("no DNS server (DHCP/RA/DHCPv6)");
            }
            let mut query = Vec::new();
            query.extend_from_slice(&id.to_be_bytes());
            query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
            query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
            query.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            if !dns_encode_name(&current, &mut query) {
                with_net(|s| s.dns_wait = None);
                return Err("invalid hostname");
            }
            query.extend_from_slice(&qtype.to_be_bytes()); // A or AAAA
            query.extend_from_slice(&1u16.to_be_bytes()); // IN
            match dns_ip {
                IpAddr::V4(ip) if !is_loopback(ip) => {
                    NetState::resolve_mac_blocking(ip);
                }
                IpAddr::V6(ip) if ip != IP6_LOOPBACK => {
                    NetState::resolve_ndp_blocking(ip);
                }
                _ => {}
            }
            with_net(|s| {
                s.udp_send_raw(src_ip, port, dns_ip, 53, &query);
            });
            let deadline = ticks() + 200; // 2 s per attempt
            loop {
                poll();
                let state = with_net(|s| match &s.dns_wait {
                    Some(w) => (w.result, w.cname.clone()),
                    None => (None, None),
                });
                if let Some(result) = state.0 {
                    with_net(|s| s.dns_wait = None);
                    return result;
                }
                if let Some(target) = state.1 {
                    // CNAME chase: re-query the target.
                    with_net(|s| s.dns_wait = None);
                    current = target;
                    last_err = "CNAME chase";
                    break;
                }
                if ticks() >= deadline {
                    with_net(|s| s.dns_wait = None);
                    break;
                }
                sleep_ms(10);
            }
            if last_err == "CNAME chase" {
                break;
            }
        }
        if last_err != "CNAME chase" {
            return Err(last_err);
        }
    }
    Err("too many CNAME hops")
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

impl NetState {
    fn alloc_ephemeral(&mut self) -> u16 {
        for _ in 0..1024 {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port >= 65535 { 49152 } else { port + 1 };
            if !self.port_in_use(port, None) {
                return port;
            }
        }
        self.next_ephemeral
    }

    fn port_in_use(&self, port: u16, except: Option<u32>) -> bool {
        self.sockets.iter().enumerate().any(|(i, slot)| {
            Some(i as u32) != except
                && slot.as_ref().map_or(false, |s| s.local_port == port)
        }) || port == 68
            || self.dns_wait.as_ref().map_or(false, |w| w.port == port)
    }

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(1);
        (ticks() as u32)
            .wrapping_mul(2654435761)
            ^ self.isn_counter.wrapping_mul(0x9E3779B9)
            ^ ((self.mac[4] as u32) << 8)
            ^ self.mac[5] as u32
    }

    fn sock(&mut self, id: u32) -> Option<&mut Socket> {
        self.sockets.get_mut(id as usize).and_then(|s| s.as_mut())
    }

    /// Emit one TCP segment for socket `id` with explicit seq/ack.
    fn tcp_segment(
        &mut self,
        id: u32,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
        with_mss: bool,
    ) -> bool {
        let (src_ip, src_port, dst_ip, dst_port, window) = match self.sock(id) {
            Some(s) => (
                s.local_ip,
                s.local_port,
                s.remote_ip,
                s.remote_port,
                (TCP_RX_CAP - s.rx_buf.len().min(TCP_RX_CAP)) as u16,
            ),
            None => return false,
        };
        self.tcp_segment_raw(
            src_ip, src_port, dst_ip, dst_port, flags, seq, ack, window, payload, with_mss,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_segment_raw(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        window: u16,
        payload: &[u8],
        with_mss: bool,
    ) -> bool {
        let hdr_len = if with_mss { 24 } else { 20 };
        let ip_hdr = if matches!(dst_ip, IpAddr::V6(_)) { 40 } else { 20 };
        if hdr_len + payload.len() + ip_hdr > MTU {
            return false;
        }
        let mut seg = alloc::vec![0u8; hdr_len + payload.len()];
        put_be16(&mut seg, 0, src_port);
        put_be16(&mut seg, 2, dst_port);
        put_be32(&mut seg, 4, seq);
        put_be32(&mut seg, 8, ack);
        seg[12] = ((hdr_len / 4) as u8) << 4;
        seg[13] = flags;
        put_be16(&mut seg, 14, window);
        if with_mss {
            seg[20] = 2; // MSS option
            seg[21] = 4;
            put_be16(&mut seg, 22, (MTU - ip_hdr - 20) as u16);
        }
        seg[hdr_len..].copy_from_slice(payload);
        let sum = csum_pseudo(src_ip, dst_ip, 6, &seg);
        put_be16(&mut seg, 16, sum);
        self.ip_send_any(src_ip, dst_ip, 6, &seg)
    }

    fn tcp_send_ack(&mut self, id: u32) {
        let (seq, ack) = match self.sock(id) {
            Some(s) => (s.snd_nxt, s.rcv_nxt),
            None => return,
        };
        self.tcp_segment(id, TCP_ACK, seq, ack, &[], false);
    }

    /// Push unsent data / FIN as window and MSS allow.
    fn tcp_try_send(&mut self, id: u32) {
        loop {
            let (state, seq, ack, payload, send_fin) = {
                let s = match self.sock(id) {
                    Some(s) => s,
                    None => return,
                };
                if !matches!(
                    s.state,
                    TcpState::Established
                        | TcpState::CloseWait
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::Closing
                        | TcpState::LastAck
                ) {
                    return;
                }
                let data_sent = s
                    .snd_nxt
                    .wrapping_sub(s.tx_buf_seq)
                    .wrapping_sub(s.fin_sent as u32) as usize;
                let unsent = s.tx_buf.len().saturating_sub(data_sent);
                let in_flight = s.snd_nxt.wrapping_sub(s.snd_una);
                let usable = (s.peer_wnd as i64 - in_flight as i64).max(0) as usize;
                let mss_cap = if s.family == 10 { MTU - 60 } else { MTU - 40 };
                let n = unsent.min(s.peer_mss).min(usable).min(mss_cap);
                if n > 0 {
                    let payload = s.tx_buf[data_sent..data_sent + n].to_vec();
                    (s.state, s.snd_nxt, s.rcv_nxt, payload, false)
                } else if unsent == 0 && s.fin_queued && !s.fin_sent {
                    (s.state, s.snd_nxt, s.rcv_nxt, Vec::new(), true)
                } else {
                    return;
                }
            };
            let flags = if send_fin {
                TCP_FIN | TCP_ACK
            } else {
                TCP_PSH | TCP_ACK
            };
            if !self.tcp_segment(id, flags, seq, ack, &payload, false) {
                // ARP not resolved yet; retransmit timer retries.
                if let Some(s) = self.sock(id) {
                    if s.rto_deadline == 0 {
                        s.rto_deadline = ticks() + 20;
                    }
                }
                return;
            }
            let now = ticks();
            if let Some(s) = self.sock(id) {
                s.snd_nxt = s.snd_nxt.wrapping_add(payload.len() as u32);
                if send_fin {
                    s.fin_sent = true;
                    s.snd_nxt = s.snd_nxt.wrapping_add(1);
                    s.state = match state {
                        TcpState::Established | TcpState::SynReceived => TcpState::FinWait1,
                        TcpState::CloseWait => TcpState::LastAck,
                        other => other,
                    };
                }
                if s.rto_deadline == 0 {
                    s.rto_deadline = now + s.rto_ticks;
                }
            }
            if send_fin {
                return;
            }
        }
    }

    fn tcp_retransmit(&mut self, id: u32) {
        let (state, una, nxt, ack, payload, flags, with_mss) = {
            let s = match self.sock(id) {
                Some(s) => s,
                None => return,
            };
            match s.state {
                TcpState::SynSent => (
                    s.state,
                    s.snd_una,
                    s.snd_nxt,
                    0,
                    Vec::new(),
                    TCP_SYN,
                    true,
                ),
                TcpState::SynReceived => (
                    s.state,
                    s.snd_una,
                    s.snd_nxt,
                    s.rcv_nxt,
                    Vec::new(),
                    TCP_SYN | TCP_ACK,
                    true,
                ),
                _ => {
                    if s.snd_una == s.snd_nxt {
                        return; // nothing unacknowledged
                    }
                    // Oldest unacked: data from tx_buf front, or FIN.
                    let fin_unacked = s.fin_sent
                        && s.snd_nxt == s.snd_una.wrapping_add(1)
                        && s.tx_buf.is_empty();
                    if fin_unacked {
                        (
                            s.state,
                            s.snd_una,
                            s.snd_nxt,
                            s.rcv_nxt,
                            Vec::new(),
                            TCP_FIN | TCP_ACK,
                            false,
                        )
                    } else {
                        let mss_cap = if s.family == 10 { MTU - 60 } else { MTU - 40 };
                        let n = s.tx_buf.len().min(s.peer_mss).min(mss_cap);
                        (
                            s.state,
                            s.snd_una,
                            s.snd_nxt,
                            s.rcv_nxt,
                            s.tx_buf[..n].to_vec(),
                            TCP_PSH | TCP_ACK,
                            false,
                        )
                    }
                }
            }
        };
        let _ = (state, nxt);
        self.tcp_segment(id, flags, una, ack, &payload, with_mss);
    }

    fn tcp_timers(&mut self) {
        let now = ticks();
        for id in 0..MAX_SOCKETS as u32 {
            let (state, deadline, connect_deadline, tw_deadline) = match self.sock(id) {
                Some(s) => (
                    s.state,
                    s.rto_deadline,
                    s.connect_deadline,
                    s.timewait_deadline,
                ),
                None => continue,
            };
            if state == TcpState::TimeWait && tw_deadline != 0 && now >= tw_deadline {
                if let Some(s) = self.sock(id) {
                    s.state = TcpState::Closed;
                    s.timewait_deadline = 0;
                }
                continue;
            }
            if state == TcpState::SynSent && connect_deadline != 0 && now >= connect_deadline {
                if let Some(s) = self.sock(id) {
                    s.state = TcpState::Closed;
                    s.err = ETIMEDOUT;
                    s.rto_deadline = 0;
                }
                crate::klog!("[net] tcp connect timeout (socket {})", id);
                continue;
            }
            if deadline == 0 || now < deadline {
                continue;
            }
            // RTO expiry.
            let give_up = match self.sock(id) {
                Some(s) => {
                    s.retries += 1;
                    if s.retries > TCP_MAX_RETRIES {
                        s.state = TcpState::Closed;
                        if s.err == 0 {
                            s.err = ETIMEDOUT;
                        }
                        s.rto_deadline = 0;
                        true
                    } else {
                        s.rto_ticks = (s.rto_ticks * 2).min(RTO_MAX_TICKS);
                        s.rto_deadline = now + s.rto_ticks;
                        false
                    }
                }
                None => true,
            };
            if give_up {
                crate::klog!("[net] tcp retransmit limit (socket {})", id);
            } else {
                self.tcp_retransmit(id);
            }
        }
    }

    /// Free socket slots nobody references and TCP is done with.
    fn reap_sockets(&mut self) {
        for id in 0..MAX_SOCKETS {
            let free = match &self.sockets[id] {
                Some(s) => {
                    s.refs == 0
                        && (s.kind == SockKind::Dgram || s.state == TcpState::Closed)
                }
                None => false,
            };
            if free {
                self.sockets[id] = None;
            }
        }
    }

    fn handle_tcp(&mut self, src: IpAddr, dst: IpAddr, seg: &[u8]) {
        if seg.len() < 20 {
            self.rx_dropped += 1;
            return;
        }
        let sport = be16(seg, 0);
        let dport = be16(seg, 2);
        let seq = u32::from_be_bytes(seg[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(seg[8..12].try_into().unwrap());
        let hdr_len = (seg[12] >> 4) as usize * 4;
        if hdr_len < 20 || hdr_len > seg.len() {
            self.rx_dropped += 1;
            return;
        }
        if csum_pseudo(src, dst, 6, seg) != 0 {
            self.bad_csum += 1;
            self.rx_dropped += 1;
            return;
        }
        let flags = seg[13];
        let window = be16(seg, 14) as u32;
        let payload = seg[hdr_len..].to_vec();
        // MSS option (only meaningful on SYN).
        let mut peer_mss = 536usize;
        if flags & TCP_SYN != 0 {
            let mut o = 20;
            while o < hdr_len {
                match seg[o] {
                    0 => break,
                    1 => o += 1,
                    2 if o + 4 <= hdr_len && seg[o + 1] == 4 => {
                        peer_mss = (be16(seg, o + 2) as usize).clamp(64, MTU - 40);
                        o += 4;
                    }
                    _ => {
                        if o + 1 >= hdr_len || seg[o + 1] < 2 {
                            break;
                        }
                        o += seg[o + 1] as usize;
                    }
                }
            }
        }

        // Find the socket: exact 4-tuple first, then listener.
        let mut found: Option<u32> = None;
        let mut listener: Option<u32> = None;
        for (i, slot) in self.sockets.iter().enumerate() {
            if let Some(s) = slot {
                if s.kind != SockKind::Stream || s.local_port != dport || s.family != dst.family()
                {
                    continue;
                }
                if s.state == TcpState::Listen {
                    if s.local_ip.is_unspecified() || s.local_ip == dst || dst.is_loopback() {
                        listener = Some(i as u32);
                    }
                } else if s.remote_port == sport && s.remote_ip == src {
                    found = Some(i as u32);
                }
            }
        }

        if found.is_none() {
            if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
                if let Some(lid) = listener {
                    self.tcp_accept_syn(lid, src, sport, dst, seq, peer_mss, window);
                } else {
                    // Closed port: RST+ACK.
                    self.tcp_segment_raw(
                        dst, dport, src, sport,
                        TCP_RST | TCP_ACK,
                        0,
                        seq.wrapping_add(1),
                        0,
                        &[],
                        false,
                    );
                }
            } else if flags & TCP_RST == 0 {
                // Segment for a dead connection: RST (RFC 793).
                let (rseq, rack) = if flags & TCP_ACK != 0 {
                    (ack, 0)
                } else {
                    (0, seq.wrapping_add(payload.len() as u32))
                };
                let rflags = if flags & TCP_ACK != 0 {
                    TCP_RST
                } else {
                    TCP_RST | TCP_ACK
                };
                self.tcp_segment_raw(dst, dport, src, sport, rflags, rseq, rack, 0, &[], false);
            }
            return;
        }

        let id = found.unwrap();
        let state = self.sock(id).map(|s| s.state).unwrap_or(TcpState::Closed);

        if flags & TCP_RST != 0 {
            if let Some(s) = self.sock(id) {
                match state {
                    TcpState::SynSent => {
                        s.err = ECONNREFUSED;
                        s.state = TcpState::Closed;
                    }
                    TcpState::SynReceived => {
                        s.state = TcpState::Closed;
                        s.err = ECONNRESET;
                    }
                    TcpState::Listen => {}
                    _ => {
                        if s.err == 0 {
                            s.err = ECONNRESET;
                        }
                        s.state = TcpState::Closed;
                        s.rx_eof = true;
                    }
                }
                s.rto_deadline = 0;
            }
            // Drop a reset child from its listener's accept queue.
            for slot in self.sockets.iter_mut().flatten() {
                slot.accept_queue.retain(|&q| q != id);
            }
            if state == TcpState::SynReceived {
                if let Some(s) = self.sock(id) {
                    s.refs = 0; // queue owned it; reap frees the slot
                }
            }
            return;
        }

        match state {
            TcpState::SynSent => {
                if flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK) {
                    let iss = self.sock(id).map(|s| s.iss).unwrap_or(0);
                    if ack != iss.wrapping_add(1) {
                        return;
                    }
                    if let Some(s) = self.sock(id) {
                        s.rcv_nxt = seq.wrapping_add(1);
                        s.snd_una = ack;
                        s.peer_mss = peer_mss;
                        s.peer_wnd = window;
                        s.state = TcpState::Established;
                        s.rto_deadline = 0;
                        s.retries = 0;
                        s.connect_deadline = 0;
                    }
                    crate::klog!(
                        "[net] tcp established {}:{} -> {}:{}",
                        ipaddr_str(dst),
                        dport,
                        ipaddr_str(src),
                        sport
                    );
                    self.tcp_send_ack(id);
                    self.tcp_try_send(id);
                }
            }
            TcpState::SynReceived => {
                if flags & TCP_ACK != 0 {
                    let iss = self.sock(id).map(|s| s.iss).unwrap_or(0);
                    if ack == iss.wrapping_add(1) {
                        if let Some(s) = self.sock(id) {
                            s.snd_una = ack;
                            s.peer_wnd = window;
                            s.state = TcpState::Established;
                            s.rto_deadline = 0;
                            s.retries = 0;
                        }
                        crate::klog!(
                            "[net] tcp accepted {}:{} <- {}:{}",
                            ipaddr_str(dst),
                            dport,
                            ipaddr_str(src),
                            sport
                        );
                    }
                }
            }
            TcpState::Listen | TcpState::Closed => {}
            _ => {
                self.tcp_established_input(id, seq, ack, flags, window, &payload);
            }
        }
    }

    fn tcp_accept_syn(
        &mut self,
        listener: u32,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        seq: u32,
        peer_mss: usize,
        window: u32,
    ) {
        let (backlog, queued, local_ip, local_port, family) = match self.sock(listener) {
            Some(s) => (
                s.backlog,
                s.accept_queue.len(),
                s.local_ip,
                s.local_port,
                s.family,
            ),
            None => return,
        };
        if queued >= backlog.max(1) {
            return; // drop; peer retransmits the SYN
        }
        let child = match self.sockets.iter().position(|s| s.is_none()) {
            Some(i) => i as u32,
            None => return,
        };
        let iss = self.next_isn();
        let mut s = Socket::new(SockKind::Stream, family);
        s.refs = 1; // owned by the accept queue until accept()
        s.local_ip = if local_ip.is_unspecified() {
            // The address the SYN was sent to (loopback stays
            // loopback; a v4 broadcast SYN is answered from our
            // configured address).
            if dst == IpAddr::V4(IP_BROADCAST) {
                IpAddr::V4(self.ip)
            } else {
                dst
            }
        } else {
            local_ip
        };
        s.local_port = local_port;
        s.remote_ip = src;
        s.remote_port = sport;
        s.state = TcpState::SynReceived;
        s.iss = iss;
        s.snd_una = iss;
        s.snd_nxt = iss.wrapping_add(1);
        s.tx_buf_seq = iss.wrapping_add(1);
        s.rcv_nxt = seq.wrapping_add(1);
        s.peer_mss = peer_mss;
        s.peer_wnd = window;
        s.rto_deadline = ticks() + RTO_INIT_TICKS;
        self.sockets[child as usize] = Some(s);
        if let Some(l) = self.sock(listener) {
            l.accept_queue.push(child);
        }
        self.tcp_segment(
            child,
            TCP_SYN | TCP_ACK,
            iss,
            seq.wrapping_add(1),
            &[],
            true,
        );
    }

    fn tcp_established_input(
        &mut self,
        id: u32,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u32,
        payload: &[u8],
    ) {
        let mut fast_retransmit = false;
        let mut send_ack = false;
        let mut try_send = false;
        {
            let s = match self.sock(id) {
                Some(s) => s,
                None => return,
            };
            s.peer_wnd = window;
            // ACK processing.
            if flags & TCP_ACK != 0 {
                if seq_after(ack, s.snd_una) && !seq_after(ack, s.snd_nxt) {
                    // Drain acknowledged data from tx_buf.
                    if seq_after(ack, s.tx_buf_seq) {
                        let acked = ack.wrapping_sub(s.tx_buf_seq) as usize;
                        let drain = acked.min(s.tx_buf.len());
                        s.tx_buf.drain(..drain);
                        s.tx_buf_seq = s.tx_buf_seq.wrapping_add(drain as u32);
                    }
                    s.snd_una = ack;
                    s.dup_acks = 0;
                    s.retries = 0;
                    s.rto_ticks = RTO_INIT_TICKS;
                    if s.snd_una == s.snd_nxt {
                        s.rto_deadline = 0;
                    } else {
                        s.rto_deadline = ticks() + s.rto_ticks;
                    }
                    // FIN acknowledged?
                    if s.fin_sent && s.snd_una == s.snd_nxt {
                        s.state = match s.state {
                            TcpState::FinWait1 => TcpState::FinWait2,
                            TcpState::Closing => TcpState::TimeWait,
                            TcpState::LastAck => TcpState::Closed,
                            other => other,
                        };
                        if s.state == TcpState::TimeWait {
                            s.timewait_deadline = ticks() + TIME_WAIT_TICKS;
                        }
                    }
                    try_send = true;
                } else if ack == s.snd_una && payload.is_empty() && s.snd_una != s.snd_nxt {
                    s.dup_acks += 1;
                    if s.dup_acks >= 3 {
                        s.dup_acks = 0;
                        fast_retransmit = true;
                    }
                }
            }
            // Data processing (in-order only; overlap trimmed).
            let mut data = payload;
            let mut data_seq = seq;
            if seq_before(data_seq, s.rcv_nxt) {
                let overlap = s.rcv_nxt.wrapping_sub(data_seq) as usize;
                if overlap >= data.len() {
                    data = &[];
                } else {
                    data = &data[overlap..];
                    data_seq = s.rcv_nxt;
                }
            }
            if !data.is_empty() {
                if data_seq == s.rcv_nxt && !s.shutdown_rd {
                    let space = TCP_RX_CAP - s.rx_buf.len().min(TCP_RX_CAP);
                    let take = data.len().min(space);
                    s.rx_buf.extend(data[..take].iter().copied());
                    s.rcv_nxt = s.rcv_nxt.wrapping_add(take as u32);
                }
                send_ack = true; // ACK data, dup-ACK gaps/overlaps
            }
            // FIN processing.
            if flags & TCP_FIN != 0 {
                let fin_seq = seq.wrapping_add(payload.len() as u32);
                if fin_seq == s.rcv_nxt {
                    s.rcv_nxt = s.rcv_nxt.wrapping_add(1);
                    s.rx_eof = true;
                    s.state = match s.state {
                        TcpState::Established => TcpState::CloseWait,
                        TcpState::FinWait1 => {
                            if s.fin_sent && s.snd_una == s.snd_nxt {
                                TcpState::TimeWait
                            } else {
                                TcpState::Closing
                            }
                        }
                        TcpState::FinWait2 => TcpState::TimeWait,
                        other => other,
                    };
                    if s.state == TcpState::TimeWait {
                        s.timewait_deadline = ticks() + TIME_WAIT_TICKS;
                    }
                    send_ack = true;
                } else {
                    send_ack = true; // dup ACK to resync
                }
            }
        }
        if fast_retransmit {
            self.tcp_retransmit(id);
        }
        if send_ack {
            self.tcp_send_ack(id);
        }
        if try_send {
            self.tcp_try_send(id);
        }
    }
}

// ---------------------------------------------------------------------------
// Public API for the shell and the syscall layer
// ---------------------------------------------------------------------------

pub struct NetInfo {
    pub present: bool,
    /// Driver name ("virtio-net" / "e1000e"), "" when absent.
    pub driver: &'static str,
    pub link_up: bool,
    pub link_mbps: u32,
    pub mac: [u8; 6],
    pub ip: Ip,
    pub mask: Ip,
    pub gateway: Ip,
    pub dns: Ip,
    pub configured: bool,
    pub dhcp_bound: bool,
    pub ll: Ipv6,
    pub ll_state: &'static str,
    pub global: Option<Ipv6>,
    pub global_state: &'static str,
    pub router: Option<Ipv6>,
    pub ra_dns: Option<Ipv6>,
    pub prefix: Ipv6,
    pub prefix_len: u8,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_dropped: u64,
    pub bad_csum: u64,
}

pub fn info() -> NetInfo {
    with_net(|s| {
        let (link_up, link_mbps) = s.dev.as_ref().map(|d| d.link()).unwrap_or((false, 0));
        NetInfo {
            present: s.dev.is_some(),
            driver: s.dev.as_ref().map(|d| d.name()).unwrap_or(""),
            link_up,
            link_mbps,
            mac: s.mac,
            ip: s.ip,
            mask: s.mask,
            gateway: s.gateway,
            dns: s.dns,
            configured: s.configured,
            dhcp_bound: s.dhcp_bound,
            ll: s.ll,
            ll_state: s.ll_state.name(),
            global: s.global,
            global_state: s.global_state.name(),
            router: s.router,
            ra_dns: s.ra_dns,
            prefix: s.prefix,
            prefix_len: s.prefix_len,
            rx_frames: s.rx_frames,
            tx_frames: s.tx_frames,
            rx_dropped: s.rx_dropped,
            bad_csum: s.bad_csum,
        }
    })
}

pub fn present() -> bool {
    with_net(|s| s.dev.is_some())
}

/// Wait (sleep-polling) for DHCP/static configuration.
pub fn wait_configured(timeout_ms: u64) -> bool {
    let deadline = ticks() + timeout_ms / 10;
    loop {
        let (present, configured) = with_net(|s| (s.dev.is_some(), s.configured));
        if configured {
            return true;
        }
        if !present || ticks() >= deadline {
            return configured;
        }
        sleep_ms(10);
    }
}

/// One ICMP echo round trip. Returns RTT in ms (10 ms tick grain).
pub fn ping(dst: Ip, timeout_ms: u64) -> Result<u64, &'static str> {
    if is_loopback(dst) {
        // Loopback echo through the real ICMP path.
    } else if !wait_configured(5000) {
        return Err("network not configured (no DHCP lease)");
    }
    if !is_loopback(dst) {
        NetState::resolve_mac_blocking(dst);
    }
    let (id, seq, src) = with_net(|s| {
        s.ping_seq = s.ping_seq.wrapping_add(1);
        let seq = s.ping_seq;
        s.ping_wait = Some((0x4D55, seq, None));
        (0x4D55u16, seq, if is_loopback(dst) { IP_LOOPBACK } else { s.ip })
    });
    let mut msg = alloc::vec![0u8; 8 + 32];
    msg[0] = 8; // echo request
    put_be16(&mut msg, 4, id);
    put_be16(&mut msg, 6, seq);
    for (i, b) in msg[8..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let sum = csum(&msg);
    put_be16(&mut msg, 2, sum);
    let sent_at = ticks();
    let sent = with_net(|s| s.ip_send(src, dst, 1, &msg));
    if !sent {
        with_net(|s| s.ping_wait = None);
        return Err("send failed (ARP unresolved?)");
    }
    let deadline = ticks() + timeout_ms / 10;
    loop {
        poll();
        let reply = with_net(|s| match &s.ping_wait {
            Some((_, _, slot)) => *slot,
            None => None,
        });
        if let Some(at) = reply {
            with_net(|s| s.ping_wait = None);
            return Ok((at - sent_at) * 10);
        }
        if ticks() >= deadline {
            with_net(|s| s.ping_wait = None);
            return Err("timeout");
        }
        sleep_ms(5);
    }
}

/// One ICMPv6 echo round trip. Returns RTT in ms (10 ms tick grain).
pub fn ping6(dst: Ipv6, timeout_ms: u64) -> Result<u64, &'static str> {
    if dst != IP6_LOOPBACK {
        if !present() {
            return Err("no NIC");
        }
        // Wait briefly for DAD so the source address is usable.
        let deadline = ticks() + 300;
        loop {
            let ready = with_net(|s| {
                s.ll_state == V6AddrState::Preferred || s.is_preferred_addr6(&dst)
            });
            if ready || ticks() >= deadline {
                break;
            }
            sleep_ms(10);
        }
        NetState::resolve_ndp_blocking(dst);
    }
    let (id, seq, src) = with_net(|s| {
        s.ping_seq = s.ping_seq.wrapping_add(1);
        let seq = s.ping_seq;
        s.ping6_wait = Some((0x4D55, seq, None));
        (0x4D55u16, seq, s.v6_source_for(&dst))
    });
    let mut msg = alloc::vec![0u8; 8 + 32];
    msg[0] = 128; // echo request
    put_be16(&mut msg, 4, id);
    put_be16(&mut msg, 6, seq);
    for (i, b) in msg[8..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let sent_at = ticks();
    let sent = with_net(|s| s.icmp6_send(src, dst, &mut msg, 64));
    if !sent {
        with_net(|s| s.ping6_wait = None);
        return Err("send failed (NDP unresolved?)");
    }
    let deadline = ticks() + timeout_ms / 10;
    loop {
        poll();
        let reply = with_net(|s| match &s.ping6_wait {
            Some((_, _, slot)) => *slot,
            None => None,
        });
        if let Some(at) = reply {
            with_net(|s| s.ping6_wait = None);
            return Ok((at - sent_at) * 10);
        }
        if ticks() >= deadline {
            with_net(|s| s.ping6_wait = None);
            return Err("timeout");
        }
        sleep_ms(5);
    }
}

// --- Socket operations (single-step; blocking loops live in the
// --- syscall layer, which owns user copies and timeouts) ---

pub fn sock_create(kind: SockKind, nonblock: bool, family: u8) -> Result<u32, i64> {
    with_net(|s| {
        if s.dev.is_none() {
            // Loopback-only sockets still work without a NIC? No:
            // keep it honest and simple — no device, no sockets,
            // except that loopback would be nice for tests. The
            // stack state exists either way, so allow creation and
            // let non-loopback operations fail with ENETDOWN.
        }
        for (i, slot) in s.sockets.iter_mut().enumerate() {
            if slot.is_none() {
                let mut sock = Socket::new(kind, family);
                sock.nonblock = nonblock;
                *slot = Some(sock);
                return Ok(i as u32);
            }
        }
        Err(ENOBUFS)
    })
}

pub fn sock_ref(id: u32) {
    with_net(|s| {
        if let Some(sock) = s.sock(id) {
            sock.refs += 1;
        }
    });
}

/// An fd referencing this socket was destroyed.
pub fn sock_unref(id: u32) {
    with_net(|s| {
        let mut rst_children: Vec<u32> = Vec::new();
        if let Some(sock) = s.sock(id) {
            sock.refs = sock.refs.saturating_sub(1);
            if sock.refs == 0 {
                match sock.kind {
                    SockKind::Dgram => {}
                    SockKind::Stream => match sock.state {
                        TcpState::Listen => {
                            rst_children = core::mem::take(&mut sock.accept_queue);
                            sock.state = TcpState::Closed;
                        }
                        TcpState::Established
                        | TcpState::CloseWait
                        | TcpState::SynReceived => {
                            // Orphaned connection: finish the FIN
                            // handshake in the background.
                            sock.fin_queued = true;
                        }
                        TcpState::SynSent => {
                            sock.state = TcpState::Closed;
                            sock.err = ECONNABORTED;
                        }
                        _ => {}
                    },
                }
            }
        }
        for child in rst_children {
            let (seq, ack) = match s.sock(child) {
                Some(c) => (c.snd_nxt, c.rcv_nxt),
                None => continue,
            };
            s.tcp_segment(child, TCP_RST | TCP_ACK, seq, ack, &[], false);
            if let Some(c) = s.sock(child) {
                c.state = TcpState::Closed;
                c.refs = 0;
            }
        }
        // Push FIN for a just-orphaned connection.
        let needs_fin = match s.sock(id) {
            Some(sock) => sock.refs == 0 && sock.fin_queued && !sock.fin_sent,
            None => false,
        };
        if needs_fin {
            s.tcp_try_send(id);
        }
        s.reap_sockets();
    });
}

pub fn sock_bind(id: u32, ip: IpAddr, port: u16) -> Result<(), i64> {
    with_net(|s| {
        let (kind, state, cur_port, family) = match s.sock(id) {
            Some(sock) => (sock.kind, sock.state, sock.local_port, sock.family),
            None => return Err(ENOTSOCK),
        };
        if ip.family() != family {
            return Err(EAFNOSUPPORT);
        }
        if kind == SockKind::Stream && state != TcpState::Closed {
            return Err(EINVAL);
        }
        if cur_port != 0 && port != 0 {
            return Err(EINVAL);
        }
        let local_ok = match ip {
            IpAddr::V4(v4) => v4 == IP_ANY || v4 == s.ip || is_loopback(v4),
            IpAddr::V6(v6) => {
                v6 == IP6_ANY || v6 == IP6_LOOPBACK || s.is_our_addr6(&v6)
            }
        };
        if !local_ok {
            return Err(EADDRNOTAVAIL);
        }
        let port = if port == 0 { s.alloc_ephemeral() } else { port };
        if s.port_in_use(port, Some(id)) {
            let reuse = s.sock(id).map(|x| x.reuseaddr).unwrap_or(false);
            if !reuse {
                return Err(EADDRINUSE);
            }
        }
        if let Some(sock) = s.sock(id) {
            sock.local_ip = ip;
            sock.local_port = port;
        }
        Ok(())
    })
}

pub fn sock_listen(id: u32, backlog: i64) -> Result<(), i64> {
    with_net(|s| {
        let sock = s.sock(id).ok_or(ENOTSOCK)?;
        if sock.kind != SockKind::Stream {
            return Err(EINVAL);
        }
        if sock.local_port == 0 {
            return Err(EINVAL);
        }
        if sock.state != TcpState::Closed && sock.state != TcpState::Listen {
            return Err(EINVAL);
        }
        sock.state = TcpState::Listen;
        sock.backlog = backlog.clamp(1, 16) as usize;
        crate::klog!("[net] tcp listening on port {}", sock.local_port);
        Ok(())
    })
}

/// Start a TCP connect (SYN) or set the UDP peer. Completion is
/// observed via sock_connect_status.
pub fn sock_connect_start(id: u32, ip: IpAddr, port: u16) -> Result<(), i64> {
    let family = with_net(|s| s.sock(id).map(|x| x.family)).ok_or(ENOTSOCK)?;
    if ip.family() != family {
        return Err(EAFNOSUPPORT);
    }
    if !ip.is_loopback() {
        if !present() {
            return Err(ENETDOWN);
        }
        match ip {
            IpAddr::V4(_) => {
                if !wait_configured(5000) {
                    return Err(ENETDOWN);
                }
            }
            IpAddr::V6(v6) => {
                NetState::resolve_ndp_blocking(v6);
            }
        }
    }
    with_net(|s| {
        let kind = s.sock(id).map(|x| x.kind).ok_or(ENOTSOCK)?;
        match kind {
            SockKind::Dgram => {
                if s.sock(id).map(|x| x.local_port).unwrap_or(0) == 0 {
                    let p = s.alloc_ephemeral();
                    if let Some(sock) = s.sock(id) {
                        sock.local_port = p;
                    }
                }
                let our_ip = match ip {
                    IpAddr::V4(v4) => {
                        IpAddr::V4(if is_loopback(v4) { IP_LOOPBACK } else { s.ip })
                    }
                    IpAddr::V6(v6) => IpAddr::V6(s.v6_source_for(&v6)),
                };
                if let Some(sock) = s.sock(id) {
                    sock.remote_ip = ip;
                    sock.remote_port = port;
                    sock.udp_connected = true;
                    sock.err = 0;
                    if sock.local_ip.is_unspecified() {
                        sock.local_ip = our_ip;
                    }
                }
                Ok(())
            }
            SockKind::Stream => {
                let state = s.sock(id).map(|x| x.state).unwrap_or(TcpState::Closed);
                match state {
                    TcpState::SynSent => return Err(EALREADY),
                    TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::FinWait2 => return Err(EISCONN),
                    TcpState::Closed => {}
                    _ => return Err(EINVAL),
                }
                if s.sock(id).map(|x| x.local_port).unwrap_or(0) == 0 {
                    let p = s.alloc_ephemeral();
                    if let Some(sock) = s.sock(id) {
                        sock.local_port = p;
                    }
                }
                let iss = s.next_isn();
                let local_ip = match ip {
                    IpAddr::V4(v4) => {
                        IpAddr::V4(if is_loopback(v4) { IP_LOOPBACK } else { s.ip })
                    }
                    IpAddr::V6(v6) => IpAddr::V6(s.v6_source_for(&v6)),
                };
                if let Some(sock) = s.sock(id) {
                    if sock.local_ip.is_unspecified() {
                        sock.local_ip = local_ip;
                    }
                    sock.remote_ip = ip;
                    sock.remote_port = port;
                    sock.state = TcpState::SynSent;
                    sock.iss = iss;
                    sock.snd_una = iss;
                    sock.snd_nxt = iss.wrapping_add(1);
                    sock.tx_buf_seq = iss.wrapping_add(1);
                    sock.err = 0;
                    sock.retries = 0;
                    sock.rto_ticks = RTO_INIT_TICKS;
                    sock.rto_deadline = ticks() + RTO_INIT_TICKS;
                    sock.connect_deadline = ticks() + 1000; // 10 s
                }
                crate::klog!("[net] tcp connect -> {}:{}", ipaddr_str(ip), port);
                // SYN may fail to leave if ARP/NDP is unresolved;
                // the retransmit timer resends it.
                match ip {
                    IpAddr::V4(v4) if !is_loopback(v4) => {
                        let hop = s.next_hop(v4);
                        if s.arp_lookup(hop).is_none() {
                            s.arp_request(hop);
                            if let Some(sock) = s.sock(id) {
                                sock.rto_deadline = ticks() + 20; // retry soon
                            }
                        }
                    }
                    IpAddr::V6(v6) if v6 != IP6_LOOPBACK => {
                        let hop = s.next_hop6(&v6);
                        if s.ndp_lookup(&hop).is_none() && !s.is_preferred_addr6(&v6) {
                            let src = s.v6_source_for(&hop);
                            s.ndp_solicit(src, hop);
                            if let Some(sock) = s.sock(id) {
                                sock.rto_deadline = ticks() + 20;
                            }
                        }
                    }
                    _ => {}
                }
                s.tcp_segment(id, TCP_SYN, iss, 0, &[], true);
                Ok(())
            }
        }
    })
}

/// Connect progress: Ok(true) established, Ok(false) in progress.
pub fn sock_connect_status(id: u32) -> Result<bool, i64> {
    poll();
    with_net(|s| match s.sock(id) {
        Some(sock) => {
            if sock.kind == SockKind::Dgram {
                return Ok(true);
            }
            match sock.state {
                TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::TimeWait => Ok(true),
                TcpState::SynSent | TcpState::SynReceived => Ok(false),
                _ => Err(if sock.err != 0 { sock.err } else { ECONNREFUSED }),
            }
        }
        None => Err(ENOTSOCK),
    })
}

/// Accept one queued connection. Err(EAGAIN) when none is ready.
pub fn sock_accept(id: u32) -> Result<u32, i64> {
    poll();
    with_net(|s| {
        let state = s.sock(id).map(|x| x.state).ok_or(ENOTSOCK)?;
        if state != TcpState::Listen {
            return Err(EINVAL);
        }
        // Only hand out established children; SYN-RECEIVED ones
        // stay queued until their handshake completes.
        let queue = s.sock(id).map(|x| x.accept_queue.clone()).unwrap_or_default();
        for child in queue {
            let ready = s
                .sock(child)
                .map(|c| c.state == TcpState::Established || c.state == TcpState::CloseWait)
                .unwrap_or(false);
            if ready {
                if let Some(l) = s.sock(id) {
                    l.accept_queue.retain(|&q| q != child);
                }
                // Reference transfers from queue to the new fd.
                return Ok(child);
            }
        }
        Err(EAGAIN)
    })
}

/// Send data. TCP: copies into the tx buffer (short count when
/// full, EAGAIN when no space). UDP: one datagram to `dst` or the
/// connected peer.
pub fn sock_send(id: u32, data: &[u8], dst: Option<(IpAddr, u16)>) -> Result<usize, i64> {
    poll();
    // UDP to a new destination may need ARP first (blocking,
    // outside the lock).
    let udp_dst = with_net(|s| match s.sock(id) {
        Some(sock) if sock.kind == SockKind::Dgram => {
            Some(dst.unwrap_or((sock.remote_ip, sock.remote_port)))
        }
        _ => None,
    });
    if let Some((ip, _)) = udp_dst {
        if !ip.is_unspecified() && ip != IpAddr::V4(IP_BROADCAST) && !ip.is_loopback() {
            if !present() {
                return Err(ENETDOWN);
            }
            match ip {
                IpAddr::V4(v4) => {
                    if !wait_configured(5000) {
                        return Err(ENETDOWN);
                    }
                    NetState::resolve_mac_blocking(v4);
                }
                IpAddr::V6(v6) => {
                    NetState::resolve_ndp_blocking(v6);
                }
            }
        }
    }
    with_net(|s| {
        let kind = s.sock(id).map(|x| x.kind).ok_or(ENOTSOCK)?;
        match kind {
            SockKind::Dgram => {
                let (dst_ip, dst_port) = match dst {
                    Some(d) => d,
                    None => {
                        let sock = s.sock(id).unwrap();
                        if !sock.udp_connected {
                            return Err(EDESTADDRREQ);
                        }
                        (sock.remote_ip, sock.remote_port)
                    }
                };
                if dst_ip.family() != s.sock(id).map(|x| x.family).unwrap_or(0) {
                    return Err(EAFNOSUPPORT);
                }
                let overhead = if dst_ip.family() == 10 { 48 } else { 28 };
                if data.len() + overhead > MTU {
                    return Err(EMSGSIZE);
                }
                if s.sock(id).map(|x| x.local_port).unwrap_or(0) == 0 {
                    let p = s.alloc_ephemeral();
                    if let Some(sock) = s.sock(id) {
                        sock.local_port = p;
                    }
                }
                let (bound_ip, src_port) = {
                    let sock = s.sock(id).unwrap();
                    (sock.local_ip, sock.local_port)
                };
                let src_ip = if !bound_ip.is_unspecified() {
                    bound_ip
                } else {
                    match dst_ip {
                        IpAddr::V4(v4) => IpAddr::V4(if is_loopback(v4) {
                            IP_LOOPBACK
                        } else {
                            s.ip
                        }),
                        IpAddr::V6(v6) => IpAddr::V6(s.v6_source_for(&v6)),
                    }
                };
                if s.udp_send_raw(src_ip, src_port, dst_ip, dst_port, data) {
                    Ok(data.len())
                } else {
                    Err(ENETUNREACH)
                }
            }
            SockKind::Stream => {
                let (state, err, fin_queued, tx_len) = {
                    let sock = s.sock(id).unwrap();
                    (sock.state, sock.err, sock.fin_queued, sock.tx_buf.len())
                };
                if fin_queued {
                    return Err(EPIPE);
                }
                match state {
                    TcpState::Established | TcpState::CloseWait => {}
                    TcpState::SynSent | TcpState::SynReceived => return Err(EAGAIN),
                    TcpState::Closed => {
                        return Err(if err == ECONNRESET || err == 0 {
                            EPIPE
                        } else {
                            err
                        })
                    }
                    _ => return Err(EPIPE),
                }
                let space = TCP_TX_CAP - tx_len.min(TCP_TX_CAP);
                if space == 0 {
                    return Err(EAGAIN);
                }
                let n = data.len().min(space);
                if let Some(sock) = s.sock(id) {
                    sock.tx_buf.extend_from_slice(&data[..n]);
                }
                s.tcp_try_send(id);
                Ok(n)
            }
        }
    })
}

/// Receive data. Ok((0, _)) is TCP EOF. Err(EAGAIN) = would block.
pub fn sock_recv(
    id: u32,
    buf: &mut [u8],
    peek: bool,
) -> Result<(usize, Option<(IpAddr, u16)>), i64> {
    poll();
    with_net(|s| {
        let kind = s.sock(id).map(|x| x.kind).ok_or(ENOTSOCK)?;
        match kind {
            SockKind::Dgram => {
                let sock = s.sock(id).unwrap();
                if let Some(dgram) = sock.udp_rx.front() {
                    let n = dgram.data.len().min(buf.len());
                    buf[..n].copy_from_slice(&dgram.data[..n]);
                    let from = (dgram.src_ip, dgram.src_port);
                    if !peek {
                        sock.udp_rx.pop_front();
                    }
                    return Ok((n, Some(from)));
                }
                if sock.err != 0 {
                    let err = sock.err;
                    sock.err = 0;
                    return Err(err);
                }
                Err(EAGAIN)
            }
            SockKind::Stream => {
                let sock = s.sock(id).unwrap();
                if !sock.rx_buf.is_empty() && !sock.shutdown_rd {
                    let n = sock.rx_buf.len().min(buf.len());
                    for (i, b) in sock.rx_buf.iter().take(n).enumerate() {
                        buf[i] = *b;
                    }
                    if !peek {
                        sock.rx_buf.drain(..n);
                    }
                    let from = (sock.remote_ip, sock.remote_port);
                    // Window reopened: tell the peer.
                    if !peek {
                        s.tcp_send_ack(id);
                    }
                    return Ok((n, Some(from)));
                }
                if sock.rx_eof || sock.shutdown_rd {
                    return Ok((0, None));
                }
                if sock.err != 0 {
                    let err = sock.err;
                    sock.err = 0;
                    return Err(err);
                }
                match sock.state {
                    TcpState::Closed => Ok((0, None)),
                    TcpState::Listen => Err(EINVAL),
                    _ => Err(EAGAIN),
                }
            }
        }
    })
}

pub struct SockPoll {
    pub readable: bool,
    pub writable: bool,
    pub err: bool,
    pub hup: bool,
}

pub fn sock_poll(id: u32) -> SockPoll {
    poll();
    with_net(|s| {
        // Snapshot the socket fields first: checking the accept
        // queue needs a second borrow of the table.
        let snap = s.sock(id).map(|sock| {
            (
                sock.kind,
                sock.state,
                sock.udp_rx.is_empty(),
                sock.rx_buf.is_empty(),
                sock.rx_eof,
                sock.err,
                sock.tx_buf.len(),
                sock.accept_queue.clone(),
            )
        });
        match snap {
            Some((kind, state, udp_empty, rx_empty, rx_eof, err, tx_len, queue)) => match kind {
                SockKind::Dgram => SockPoll {
                    readable: !udp_empty || err != 0,
                    writable: true,
                    err: err != 0,
                    hup: false,
                },
                SockKind::Stream => {
                    let accept_ready = state == TcpState::Listen
                        && queue.iter().any(|&c| {
                            s.sock(c)
                                .map(|x| {
                                    x.state == TcpState::Established
                                        || x.state == TcpState::CloseWait
                                })
                                .unwrap_or(false)
                        });
                    let connect_done = matches!(
                        state,
                        TcpState::Established
                            | TcpState::CloseWait
                            | TcpState::FinWait1
                            | TcpState::FinWait2
                    ) || (state == TcpState::Closed && err != 0);
                    SockPoll {
                        readable: accept_ready || !rx_empty || rx_eof || err != 0,
                        writable: connect_done
                            && (state != TcpState::Established || tx_len < TCP_TX_CAP),
                        err: err != 0,
                        hup: rx_eof && rx_empty,
                    }
                }
            },
            None => SockPoll {
                readable: false,
                writable: false,
                err: true,
                hup: true,
            },
        }
    })
}

pub fn sock_shutdown(id: u32, how: u64) -> Result<(), i64> {
    with_net(|s| {
        let kind = s.sock(id).map(|x| x.kind).ok_or(ENOTSOCK)?;
        if kind == SockKind::Dgram {
            return Ok(());
        }
        let mut send_fin = false;
        if let Some(sock) = s.sock(id) {
            if how == 0 || how == 2 {
                sock.shutdown_rd = true;
                sock.rx_buf.clear();
            }
            if how == 1 || how == 2 {
                if matches!(
                    sock.state,
                    TcpState::Established | TcpState::CloseWait | TcpState::SynReceived
                ) {
                    sock.fin_queued = true;
                    send_fin = true;
                }
            }
        }
        if send_fin {
            s.tcp_try_send(id);
        }
        Ok(())
    })
}

pub fn sock_addrs(id: u32) -> Option<((IpAddr, u16), (IpAddr, u16))> {
    with_net(|s| {
        s.sock(id).map(|sock| {
            (
                (sock.local_ip, sock.local_port),
                (sock.remote_ip, sock.remote_port),
            )
        })
    })
}

pub fn sock_nonblock(id: u32) -> bool {
    with_net(|s| s.sock(id).map(|x| x.nonblock).unwrap_or(false))
}

pub fn sock_set_nonblock(id: u32, nonblock: bool) {
    with_net(|s| {
        if let Some(sock) = s.sock(id) {
            sock.nonblock = nonblock;
        }
    });
}

pub fn sock_timeouts(id: u32) -> (u64, u64) {
    with_net(|s| {
        s.sock(id)
            .map(|x| (x.rcvtimeo_ms, x.sndtimeo_ms))
            .unwrap_or((0, 0))
    })
}

pub fn sock_set_timeout(id: u32, recv: bool, ms: u64) {
    with_net(|s| {
        if let Some(sock) = s.sock(id) {
            if recv {
                sock.rcvtimeo_ms = ms;
            } else {
                sock.sndtimeo_ms = ms;
            }
        }
    });
}

pub fn sock_take_error(id: u32) -> i64 {
    with_net(|s| match s.sock(id) {
        Some(sock) => {
            let err = sock.err;
            sock.err = 0;
            err
        }
        None => ENOTSOCK,
    })
}

pub fn sock_set_reuseaddr(id: u32) {
    with_net(|s| {
        if let Some(sock) = s.sock(id) {
            sock.reuseaddr = true;
        }
    });
}

pub fn sock_kind(id: u32) -> Option<SockKind> {
    with_net(|s| s.sock(id).map(|x| x.kind))
}

/// Snapshot rows for `netstat`.
pub fn socket_table() -> Vec<(u32, &'static str, &'static str, (IpAddr, u16), (IpAddr, u16))> {
    with_net(|s| {
        let mut rows = Vec::new();
        for (i, slot) in s.sockets.iter().enumerate() {
            if let Some(sock) = slot {
                rows.push((
                    i as u32,
                    match (sock.kind, sock.family) {
                        (SockKind::Stream, 10) => "tcp6",
                        (SockKind::Stream, _) => "tcp",
                        (SockKind::Dgram, 10) => "udp6",
                        (SockKind::Dgram, _) => "udp",
                    },
                    match sock.kind {
                        SockKind::Stream => sock.state.name(),
                        SockKind::Dgram => {
                            if sock.udp_connected {
                                "CONNECTED"
                            } else {
                                "UNCONN"
                            }
                        }
                    },
                    (sock.local_ip, sock.local_port),
                    (sock.remote_ip, sock.remote_port),
                ));
            }
        }
        rows
    })
}

/// HTTP GET helper for the kernel shell `httpget` command: connect,
/// send the request, read to EOF (bounded), return the status line,
/// total bytes and a printable preview.
pub fn http_get(
    ip: Ip,
    port: u16,
    host: &str,
    path: &str,
) -> Result<(String, usize, String), &'static str> {
    let id = sock_create(SockKind::Stream, false, 2).map_err(|_| "socket failed")?;
    let result = (|| {
        sock_connect_start(id, IpAddr::V4(ip), port).map_err(|_| "connect failed")?;
        let deadline = ticks() + 1000;
        loop {
            match sock_connect_status(id) {
                Ok(true) => break,
                Ok(false) => {
                    if ticks() >= deadline {
                        return Err("connect timeout");
                    }
                    sleep_ms(10);
                }
                Err(ECONNREFUSED) => return Err("connection refused"),
                Err(_) => return Err("connect error"),
            }
        }
        let mut req = String::from("GET ");
        req.push_str(path);
        req.push_str(" HTTP/1.0\r\nHost: ");
        req.push_str(host);
        req.push_str("\r\nUser-Agent: MuseOS/0.13\r\nConnection: close\r\n\r\n");
        let mut sent = 0;
        while sent < req.len() {
            match sock_send(id, &req.as_bytes()[sent..], None) {
                Ok(n) => sent += n,
                Err(EAGAIN) => sleep_ms(10),
                Err(_) => return Err("send failed"),
            }
        }
        let mut total = 0usize;
        let mut preview = String::new();
        let deadline = ticks() + 1500; // 15 s overall
        loop {
            let mut buf = [0u8; 2048];
            match sock_recv(id, &mut buf, false) {
                Ok((0, _)) => break,
                Ok((n, _)) => {
                    total += n;
                    if preview.len() < 1024 {
                        for &b in &buf[..n] {
                            if preview.len() >= 1024 {
                                break;
                            }
                            preview.push(match b {
                                b'\n' | b'\r' | b'\t' | 0x20..=0x7E => b as char,
                                _ => '.',
                            });
                        }
                    }
                    if total > 1024 * 1024 {
                        break;
                    }
                }
                Err(EAGAIN) => {
                    if ticks() >= deadline {
                        return Err("read timeout");
                    }
                    sleep_ms(10);
                }
                Err(_) => break,
            }
        }
        let first_line = preview
            .lines()
            .next()
            .unwrap_or("")
            .trim_end()
            .chars()
            .take(80)
            .collect::<String>();
        Ok((first_line, total, preview))
    })();
    sock_unref(id);
    result
}

/// Internal self-tests for `nettest`: checksum known-answer plus
/// synthetic bad-checksum frames that must be dropped silently.
pub fn nettest() -> Vec<String> {
    let mut out = Vec::new();
    // RFC 1071 worked example.
    let kat = csum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]);
    out.push(alloc::format!(
        "checksum KAT (RFC1071): {:#06x} {}",
        kat,
        if kat == 0x220d { "ok" } else { "FAIL" }
    ));
    // IPv6 pseudo-header checksum KAT: ICMPv6 echo fe80::1 ->
    // fe80::2, id 0x1234 seq 1, payload "abcd" (computed
    // independently of this code).
    let mut echo6 = alloc::vec![0u8; 12];
    echo6[0] = 128;
    put_be16(&mut echo6, 4, 0x1234);
    put_be16(&mut echo6, 6, 1);
    echo6[8..12].copy_from_slice(b"abcd");
    let mut src6 = IP6_ANY;
    src6[0] = 0xFE;
    src6[1] = 0x80;
    src6[15] = 1;
    let mut dst6 = src6;
    dst6[15] = 2;
    let kat6 = csum_pseudo(IpAddr::V6(src6), IpAddr::V6(dst6), 58, &echo6);
    out.push(alloc::format!(
        "ipv6 checksum KAT: {:#06x} {}",
        kat6,
        if kat6 == 0xabb8 { "ok" } else { "FAIL" }
    ));
    // Address text round-trips + invalid forms.
    let rt_ok = parse_ip6("::1") == Some(IP6_LOOPBACK)
        && parse_ip6("fe80::5054:ff:fe12:3456").map(ip6_str).as_deref()
            == Some("fe80::5054:ff:fe12:3456")
        && parse_ip6("2001:db8:0:0:1:0:0:1").map(ip6_str).as_deref()
            == Some("2001:db8::1:0:0:1")
        && parse_ip6("::ffff:10.0.2.15").is_some()
        && parse_ip6("fe80:::1").is_none()
        && parse_ip6("12345::").is_none()
        && parse_ip6("1:2:3:4:5:6:7").is_none();
    out.push(alloc::format!(
        "ipv6 parse/format round-trip: {}",
        if rt_ok { "ok" } else { "FAIL" }
    ));
    with_net(|s| {
        let our_ip = if s.configured { s.ip } else { [10, 0, 2, 15] };
        let src_ip = [10, 0, 2, 99];
        let src_mac = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x63];
        let our_mac = s.mac;
        let build_frame = |proto: u8, payload: &[u8], corrupt_ip: bool| -> Vec<u8> {
            let mut pkt = alloc::vec![0u8; 20 + payload.len()];
            pkt[0] = 0x45;
            put_be16(&mut pkt, 2, (20 + payload.len()) as u16);
            pkt[8] = 64;
            pkt[9] = proto;
            pkt[12..16].copy_from_slice(&src_ip);
            pkt[16..20].copy_from_slice(&our_ip);
            let sum = csum(&pkt[..20]);
            put_be16(&mut pkt, 10, if corrupt_ip { sum ^ 0xFFFF } else { sum });
            pkt[20..].copy_from_slice(payload);
            let mut frame = Vec::new();
            frame.extend_from_slice(&our_mac);
            frame.extend_from_slice(&src_mac);
            frame.extend_from_slice(&0x0800u16.to_be_bytes());
            frame.extend_from_slice(&pkt);
            frame
        };

        // 1. ICMP echo with a bad IP checksum: dropped, no reply.
        let mut icmp = alloc::vec![0u8; 8];
        icmp[0] = 8;
        let sum = csum(&icmp);
        put_be16(&mut icmp, 2, sum);
        let (tx0, bad0) = (s.tx_frames, s.bad_csum);
        let frame = build_frame(1, &icmp, true);
        s.process_frame(&frame);
        out.push(alloc::format!(
            "bad IP checksum dropped: {} (bad_csum {}->{}, tx unchanged: {})",
            if s.bad_csum == bad0 + 1 && s.tx_frames == tx0 { "ok" } else { "FAIL" },
            bad0,
            s.bad_csum,
            s.tx_frames == tx0
        ));

        // 2. TCP SYN to a closed port with a bad TCP checksum:
        // dropped, no RST.
        let mut seg = alloc::vec![0u8; 20];
        put_be16(&mut seg, 0, 40000);
        put_be16(&mut seg, 2, 59998);
        put_be32(&mut seg, 4, 12345);
        seg[12] = 5 << 4;
        seg[13] = TCP_SYN;
        put_be16(&mut seg, 14, 8192);
        let good = csum_pseudo(IpAddr::V4(src_ip), IpAddr::V4(our_ip), 6, &seg);
        put_be16(&mut seg, 16, good ^ 0xFFFF);
        let (tx0, bad0) = (s.tx_frames, s.bad_csum);
        let frame = build_frame(6, &seg, false);
        s.process_frame(&frame);
        out.push(alloc::format!(
            "bad TCP checksum dropped: {} (bad_csum {}->{}, tx unchanged: {})",
            if s.bad_csum == bad0 + 1 && s.tx_frames == tx0 { "ok" } else { "FAIL" },
            bad0,
            s.bad_csum,
            s.tx_frames == tx0
        ));

        // 3. Same SYN with a good checksum: RST must be emitted
        // (only observable as a TX when a NIC is present).
        put_be16(&mut seg, 16, good);
        let tx0 = s.tx_frames;
        let frame = build_frame(6, &seg, false);
        s.process_frame(&frame);
        if s.dev.is_some() && s.configured {
            out.push(alloc::format!(
                "closed-port SYN -> RST sent: {} (tx {}->{})",
                if s.tx_frames == tx0 + 1 { "ok" } else { "FAIL" },
                tx0,
                s.tx_frames
            ));
        } else {
            out.push(String::from(
                "closed-port SYN -> RST: skipped (no NIC or unconfigured)",
            ));
        }

        // --- IPv6 synthetic-frame tests (0.28.0) ---
        s.quiet_logs = true;
        let fake_mac = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x64];
        let mut peer_ll = IP6_ANY;
        peer_ll[0] = 0xFE;
        peer_ll[1] = 0x80;
        peer_ll[15] = 0x63;
        let build6 = |src: Ipv6, dst: Ipv6, hop: u8, msg: &[u8]| -> Vec<u8> {
            let mut pkt = alloc::vec![0u8; 40 + msg.len()];
            pkt[0] = 0x60;
            put_be16(&mut pkt, 4, msg.len() as u16);
            pkt[6] = 58;
            pkt[7] = hop;
            pkt[8..24].copy_from_slice(&src);
            pkt[24..40].copy_from_slice(&dst);
            pkt[40..].copy_from_slice(msg);
            let mut frame = Vec::new();
            frame.extend_from_slice(&our_mac);
            frame.extend_from_slice(&fake_mac);
            frame.extend_from_slice(&0x86DDu16.to_be_bytes());
            frame.extend_from_slice(&pkt);
            frame
        };
        let icmp6_msg = |src: Ipv6, dst: Ipv6, ty: u8, body: &[u8]| -> Vec<u8> {
            let mut msg = alloc::vec![0u8; 8 + body.len()];
            msg[0] = ty;
            msg[8..].copy_from_slice(body);
            let sum = csum_pseudo(IpAddr::V6(src), IpAddr::V6(dst), 58, &msg);
            put_be16(&mut msg, 2, sum);
            msg
        };

        // 4. ICMPv6 echo with a bad checksum: dropped, no reply.
        {
            let mut msg = icmp6_msg(peer_ll, s.ll, 128, &[0; 8]);
            msg[2] ^= 0xFF; // corrupt checksum
            let (tx0, bad0) = (s.tx_frames, s.bad_csum);
            let frame = build6(peer_ll, s.ll, 64, &msg);
            s.process_frame(&frame);
            out.push(alloc::format!(
                "bad ICMPv6 checksum dropped: {} (bad_csum {}->{}, tx unchanged: {})",
                if s.bad_csum == bad0 + 1 && s.tx_frames == tx0 { "ok" } else { "FAIL" },
                bad0,
                s.bad_csum,
                s.tx_frames == tx0
            ));
        }

        // 5. NS for our link-local -> NA emitted (needs DAD done
        // and a NIC to observe the TX).
        if s.dev.is_some() && s.ll_state == V6AddrState::Preferred {
            let mut body = alloc::vec![0u8; 16];
            body.copy_from_slice(&s.ll);
            let dst = solicited_node(&s.ll);
            let mut msg = icmp6_msg(peer_ll, dst, 135, &body);
            msg.extend_from_slice(&[1, 1]);
            msg.extend_from_slice(&fake_mac);
            // Recompute checksum over the extended message.
            msg[2] = 0;
            msg[3] = 0;
            let sum = csum_pseudo(IpAddr::V6(peer_ll), IpAddr::V6(dst), 58, &msg);
            put_be16(&mut msg, 2, sum);
            let tx0 = s.tx_frames;
            let frame = build6(peer_ll, dst, 255, &msg);
            s.process_frame(&frame);
            out.push(alloc::format!(
                "NS for our link-local -> NA sent: {} (tx {}->{})",
                if s.tx_frames == tx0 + 1 { "ok" } else { "FAIL" },
                tx0,
                s.tx_frames
            ));
        } else {
            out.push(String::from(
                "NS for our link-local -> NA: skipped (no NIC or DAD pending)",
            ));
        }

        // 6/7. RA handling with state save/restore: hop limit
        // != 255 must be ignored; a valid RA must form the SLAAC
        // global, router and RDNSS entries.
        {
            let saved = (
                s.global,
                s.global_state,
                s.global_dad_sent,
                s.prefix,
                s.prefix_len,
                s.router,
                s.ra_dns,
                s.ra_managed,
                s.ndp,
            );
            let mut router_ll = IP6_ANY;
            router_ll[0] = 0xFE;
            router_ll[1] = 0x80;
            router_ll[15] = 2;
            let prefix: Ipv6 = parse_ip6("2001:db8:1::").unwrap();
            let mut ra_body = alloc::vec![0u8; 8];
            put_be16(&mut ra_body, 2, 1800); // router lifetime
            // Prefix option: L+A flags, /64, valid lifetime.
            ra_body.extend_from_slice(&[3, 4, 64, 0xC0]);
            ra_body.extend_from_slice(&86400u32.to_be_bytes());
            ra_body.extend_from_slice(&86400u32.to_be_bytes());
            ra_body.extend_from_slice(&[0; 4]);
            ra_body.extend_from_slice(&prefix);
            // RDNSS option: lifetime + one server.
            ra_body.extend_from_slice(&[25, 3, 0, 0]);
            ra_body.extend_from_slice(&1800u32.to_be_bytes());
            ra_body.extend_from_slice(&parse_ip6("2001:db8::53").unwrap());
            let msg = icmp6_msg(router_ll, IP6_ALL_NODES, 134, &ra_body);

            let frame = build6(router_ll, IP6_ALL_NODES, 64, &msg);
            s.process_frame(&frame);
            let ignored = s.global == saved.0 && s.router == saved.5;
            out.push(alloc::format!(
                "RA with hop limit != 255 ignored: {}",
                if ignored { "ok" } else { "FAIL" }
            ));

            let frame = build6(router_ll, IP6_ALL_NODES, 255, &msg);
            s.process_frame(&frame);
            let mut expect = prefix;
            expect[8..16].copy_from_slice(&s.ll[8..16]);
            let slaac_ok = s.global == Some(expect)
                && s.router == Some(router_ll)
                && s.ra_dns == parse_ip6("2001:db8::53");
            out.push(alloc::format!(
                "valid RA -> SLAAC {} + router + RDNSS: {}",
                ip6_str(expect),
                if slaac_ok { "ok" } else { "FAIL" }
            ));
            // Restore pre-test state.
            s.global = saved.0;
            s.global_state = saved.1;
            s.global_dad_sent = saved.2;
            s.prefix = saved.3;
            s.prefix_len = saved.4;
            s.router = saved.5;
            s.ra_dns = saved.6;
            s.ra_managed = saved.7;
            s.ndp = saved.8;
        }

        // 8. DAD conflict: NA claiming our tentative link-local
        // from another MAC disables the address (state restored).
        {
            let saved_state = s.ll_state;
            s.ll_state = V6AddrState::Tentative;
            let mut body = alloc::vec![0u8; 16];
            body.copy_from_slice(&s.ll);
            let mut msg = icmp6_msg(s.ll, IP6_ALL_NODES, 136, &body);
            msg[4] = 0x20; // override flag
            msg[2] = 0;
            msg[3] = 0;
            let sum = csum_pseudo(
                IpAddr::V6(s.ll),
                IpAddr::V6(IP6_ALL_NODES),
                58,
                &msg,
            );
            put_be16(&mut msg, 2, sum);
            let frame = build6(s.ll, IP6_ALL_NODES, 255, &msg);
            s.process_frame(&frame);
            let conflict_ok = s.ll_state == V6AddrState::Failed;
            out.push(alloc::format!(
                "DAD conflict NA disables tentative address: {}",
                if conflict_ok { "ok" } else { "FAIL" }
            ));
            s.ll_state = saved_state;
        }
        s.quiet_logs = false;
    });
    let fail = out.iter().filter(|l| l.contains("FAIL")).count();
    let skipped = out.iter().filter(|l| l.contains("skipped")).count();
    crate::klog!(
        "[net] nettest: {} ok, {} FAIL, {} skipped",
        out.len() - fail - skipped,
        fail,
        skipped
    );
    out
}
