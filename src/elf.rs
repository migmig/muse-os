//! ELF64 loader front-end: parse + validate, no mapping here.
//!
//! The kernel (kernel.rs) turns a validated [`ElfImage`] into a user
//! address space. Validation is deliberately strict — a malformed ELF
//! must produce a clean `Err`, never a kernel panic:
//!   * ELF64, little-endian, x86-64, ET_EXEC or ET_DYN (PIE)
//!   * at most one PT_INTERP, a bounded printable path string; the
//!     kernel resolves it on the FAT disk and maps that interpreter
//!     (ld-musl) as a second image (0.15.0 dynamic linking)
//!   * program-header table fully inside the file, bounded count
//!   * every PT_LOAD: filesz <= memsz, file range inside the image,
//!     virtual range inside the user window, alignment congruence,
//!     permission bits sane and never W+X (W^X)
//!   * entry point inside an executable PT_LOAD
//!
//! ET_DYN images linked below the user window are relocated by a load
//! bias so their lowest segment lands at the window base.

/// One PT_LOAD segment, already relocated by the load bias.
#[derive(Clone, Copy)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub filesz: u64,
    pub offset: u64,
    /// ELF p_flags: 4=R, 2=W, 1=X.
    pub flags: u32,
}

pub const MAX_SEGMENTS: usize = 8;

/// PT_INTERP path, copied out of the image (bounded, validated).
#[derive(Clone, Copy)]
pub struct Interp {
    buf: [u8; 128],
    len: usize,
}

impl Interp {
    pub fn as_str(&self) -> &str {
        // Validated as printable ASCII during parse.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

pub struct ElfImage {
    pub entry: u64,
    pub segments: [Segment; MAX_SEGMENTS],
    pub count: usize,
    /// Page-aligned end of the highest segment: the initial brk.
    pub brk_base: u64,
    pub is_dyn: bool,
    /// Relocated address of the program headers in memory (for
    /// AT_PHDR); 0 when the phdrs are not inside any PT_LOAD.
    pub phdr_va: u64,
    pub phnum: u64,
    pub phentsize: u64,
    /// PT_DYNAMIC present: a self-relocating static PIE (musl
    /// rcrt1) or a dynamically linked program. The kernel runs
    /// those with the Linux syscall ABI.
    pub has_dynamic: bool,
    /// PT_INTERP path when dynamically linked (ld-musl).
    pub interp: Option<Interp>,
    /// Relocated page-aligned base of the lowest segment
    /// (AT_BASE for an interpreter image).
    pub load_base: u64,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    let mut v = [0u8; 4];
    v.copy_from_slice(b.get(off..off + 4)?);
    Some(u32::from_le_bytes(v))
}

fn rd64(b: &[u8], off: usize) -> Option<u64> {
    let mut v = [0u8; 8];
    v.copy_from_slice(b.get(off..off + 8)?);
    Some(u64::from_le_bytes(v))
}

/// Parse and validate `bytes` as an ELF64 executable whose segments
/// must land in `[user_base, user_limit)`. `max_span` caps the total
/// virtual footprint of the loaded image (segments only, not heap).
pub fn parse(
    bytes: &[u8],
    user_base: u64,
    user_limit: u64,
    max_span: u64,
) -> Result<ElfImage, &'static str> {
    parse_with_size(bytes, bytes.len() as u64, user_base, user_limit, max_span)
}

/// Like `parse`, but `bytes` is only the head of the file (the
/// demand-paging loader reads the first pages through the page
/// cache and faults the rest in). The ELF header, program
/// headers and PT_INTERP string must lie inside `bytes`; segment
/// file ranges are validated against the true `file_size`.
pub fn parse_with_size(
    bytes: &[u8],
    file_size: u64,
    user_base: u64,
    user_limit: u64,
    max_span: u64,
) -> Result<ElfImage, &'static str> {
    // ---- ELF header (64 bytes) ----
    if bytes.len() < 64 {
        return Err("file too small for ELF header");
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("bad ELF magic");
    }
    if bytes[4] != 2 {
        return Err("not ELF64 (EI_CLASS)");
    }
    if bytes[5] != 1 {
        return Err("not little-endian (EI_DATA)");
    }
    if bytes[6] != 1 {
        return Err("bad EI_VERSION");
    }
    let e_type = rd16(bytes, 16).ok_or("truncated header")?;
    let is_dyn = match e_type {
        2 => false, // ET_EXEC
        3 => true,  // ET_DYN
        _ => return Err("not ET_EXEC/ET_DYN"),
    };
    if rd16(bytes, 18).ok_or("truncated header")? != 0x3E {
        return Err("not x86-64 (e_machine)");
    }
    if rd32(bytes, 20).ok_or("truncated header")? != 1 {
        return Err("bad e_version");
    }
    let entry_raw = rd64(bytes, 24).ok_or("truncated header")?;
    let phoff = rd64(bytes, 32).ok_or("truncated header")?;
    if rd16(bytes, 52).ok_or("truncated header")? != 64 {
        return Err("bad e_ehsize");
    }
    let phentsize = rd16(bytes, 54).ok_or("truncated header")? as u64;
    let phnum = rd16(bytes, 56).ok_or("truncated header")? as u64;
    if phentsize != 56 {
        return Err("bad e_phentsize");
    }
    if phnum == 0 || phnum > 32 {
        return Err("bad e_phnum");
    }
    let ph_end = phoff
        .checked_add(phnum * phentsize)
        .ok_or("program header overflow")?;
    if phoff < 64 || ph_end > bytes.len() as u64 {
        return Err("program headers outside file");
    }

    // ---- Program headers: collect PT_LOAD and PT_INTERP ----
    let mut segments = [Segment {
        vaddr: 0,
        memsz: 0,
        filesz: 0,
        offset: 0,
        flags: 0,
    }; MAX_SEGMENTS];
    let mut count = 0usize;
    let mut min_vaddr = u64::MAX;
    let mut has_dynamic = false;
    let mut phdr_vaddr: Option<u64> = None;
    let mut interp: Option<Interp> = None;
    for i in 0..phnum {
        let off = (phoff + i * phentsize) as usize;
        let p_type = rd32(bytes, off).ok_or("truncated phdr")?;
        if p_type == PT_INTERP {
            if interp.is_some() {
                return Err("multiple PT_INTERP segments");
            }
            let offset = rd64(bytes, off + 8).ok_or("truncated phdr")?;
            let filesz = rd64(bytes, off + 32).ok_or("truncated phdr")?;
            let end = offset
                .checked_add(filesz)
                .ok_or("PT_INTERP range overflow")?;
            if filesz < 2 || filesz > 128 || end > file_size || end > bytes.len() as u64 {
                return Err("PT_INTERP outside file or too long");
            }
            let raw = &bytes[offset as usize..end as usize];
            // NUL-terminated, printable ASCII path, no interior NUL.
            let nul = raw
                .iter()
                .position(|&b| b == 0)
                .ok_or("PT_INTERP not NUL-terminated")?;
            if nul == 0 || raw[..nul].iter().any(|&b| !(0x21..=0x7e).contains(&b)) {
                return Err("PT_INTERP path not printable ASCII");
            }
            let mut buf = [0u8; 128];
            buf[..nul].copy_from_slice(&raw[..nul]);
            interp = Some(Interp { buf, len: nul });
            continue;
        }
        if p_type == PT_DYNAMIC {
            has_dynamic = true;
            continue;
        }
        if p_type == PT_PHDR {
            phdr_vaddr = rd64(bytes, off + 16);
            continue;
        }
        if p_type != PT_LOAD {
            continue;
        }
        if count >= MAX_SEGMENTS {
            return Err("too many PT_LOAD segments");
        }
        let flags = rd32(bytes, off + 4).ok_or("truncated phdr")?;
        let offset = rd64(bytes, off + 8).ok_or("truncated phdr")?;
        let vaddr = rd64(bytes, off + 16).ok_or("truncated phdr")?;
        let filesz = rd64(bytes, off + 32).ok_or("truncated phdr")?;
        let memsz = rd64(bytes, off + 40).ok_or("truncated phdr")?;
        let align = rd64(bytes, off + 48).ok_or("truncated phdr")?;
        if memsz == 0 {
            continue;
        }
        if filesz > memsz {
            return Err("segment filesz > memsz");
        }
        let file_end = offset.checked_add(filesz).ok_or("segment file overflow")?;
        if file_end > file_size {
            return Err("segment file range outside image");
        }
        if align > 1 {
            if !align.is_power_of_two() || align > 0x10_0000 {
                return Err("bad segment alignment");
            }
            if vaddr % align != offset % align {
                return Err("segment vaddr/offset not congruent");
            }
        }
        if flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err("unknown segment permission bits");
        }
        if flags & PF_W != 0 && flags & PF_X != 0 {
            return Err("segment is writable AND executable (W^X)");
        }
        if flags == 0 {
            return Err("segment with no permissions");
        }
        vaddr.checked_add(memsz).ok_or("segment vaddr overflow")?;
        min_vaddr = min_vaddr.min(vaddr & !0xFFF);
        segments[count] = Segment {
            vaddr,
            memsz,
            filesz,
            offset,
            flags,
        };
        count += 1;
    }
    if count == 0 {
        return Err("no PT_LOAD segments");
    }

    // ---- Load bias (ET_DYN linked below the user window) ----
    let bias = if is_dyn && min_vaddr < user_base {
        user_base - min_vaddr
    } else {
        0
    };
    let entry = entry_raw.checked_add(bias).ok_or("entry overflow")?;

    // ---- Relocated ranges must fit the user window + span cap ----
    let mut highest_end = 0u64;
    let mut entry_ok = false;
    for seg in segments[..count].iter_mut() {
        seg.vaddr = seg.vaddr.checked_add(bias).ok_or("segment vaddr overflow")?;
        let end = seg
            .vaddr
            .checked_add(seg.memsz)
            .ok_or("segment vaddr overflow")?;
        if seg.vaddr < user_base || end > user_limit {
            return Err("segment outside user address window");
        }
        if end - user_base > max_span {
            return Err("image span too large");
        }
        highest_end = highest_end.max(end);
        if seg.flags & PF_X != 0 && entry >= seg.vaddr && entry < end {
            entry_ok = true;
        }
    }
    if !entry_ok {
        return Err("entry point not in an executable segment");
    }

    // Overlapping segment *byte* ranges are always a bug; sharing a
    // page is handled by the mapper (which checks permission match).
    for i in 0..count {
        for j in i + 1..count {
            let (a, b) = (segments[i], segments[j]);
            if a.vaddr < b.vaddr + b.memsz && b.vaddr < a.vaddr + a.memsz {
                return Err("overlapping PT_LOAD segments");
            }
        }
    }

    let brk_base = (highest_end + 0xFFF) & !0xFFF;
    // AT_PHDR: prefer the PT_PHDR vaddr; otherwise the phdrs are
    // reachable when the first PT_LOAD covers the ELF header
    // (offset 0), which is how static PIEs are linked.
    let phdr_va = match phdr_vaddr {
        Some(v) => v.checked_add(bias).unwrap_or(0),
        None => {
            let mut va = 0;
            for seg in segments[..count].iter() {
                if seg.offset <= phoff
                    && phoff + phnum * phentsize <= seg.offset + seg.filesz
                {
                    va = seg.vaddr + (phoff - seg.offset);
                    break;
                }
            }
            va
        }
    };
    Ok(ElfImage {
        entry,
        segments,
        count,
        brk_base,
        is_dyn,
        phdr_va,
        phnum,
        phentsize,
        has_dynamic,
        interp,
        load_base: min_vaddr + bias,
    })
}
