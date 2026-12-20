//! MuseOS userland `hello`: a real ELF64 program running in ring 3.
//!
//! Built as a separate no_std Rust binary (x86_64-unknown-none, custom
//! linker script at USER_BASE), embedded into the kernel image, and
//! loaded by the kernel ELF loader. It talks to the kernel only via
//! the syscall ABI:
//!   0 write, 1 getpid, 2 yield, 3 sleep_ms, 4 exit,
//!   5 uptime_ticks, 6 progress, 7 brk, 8 mmap, 9 munmap
//!
//! The heap is a free-list malloc/free on top of brk: when no free
//! block fits, the program break grows (page granular, zeroed,
//! RW+NX); freeing the top block shrinks it back.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::ptr;

// ---------------------------------------------------------------------------
// Syscall wrappers (rax = number, rdi/rsi/rdx = args, rax = result;
// the syscall instruction clobbers rcx and r11)
// ---------------------------------------------------------------------------

const SYS_WRITE: u64 = 0;
const SYS_GETPID: u64 = 1;
#[allow(dead_code)]
const SYS_YIELD: u64 = 2;
const SYS_SLEEP_MS: u64 = 3;
const SYS_EXIT: u64 = 4;
const SYS_UPTIME: u64 = 5;
const SYS_PROGRESS: u64 = 6;
const SYS_BRK: u64 = 7;
const SYS_MMAP: u64 = 8;
const SYS_MUNMAP: u64 = 9;

#[inline]
unsafe fn syscall3(num: u64, a: u64, b: u64, c: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        inlateout("rax") num => ret,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    ret
}

fn write(fd: u64, buf: &[u8]) -> i64 {
    unsafe { syscall3(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64) }
}

fn getpid() -> i64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) }
}

fn uptime_ticks() -> i64 {
    unsafe { syscall3(SYS_UPTIME, 0, 0, 0) }
}

fn sleep_ms(ms: u64) {
    unsafe { syscall3(SYS_SLEEP_MS, ms, 0, 0) };
}

fn progress() -> i64 {
    unsafe { syscall3(SYS_PROGRESS, 0, 0, 0) }
}

/// Linux-style brk: brk(0) queries the current break; on failure the
/// current (unchanged) break is returned.
fn brk(addr: usize) -> usize {
    unsafe { syscall3(SYS_BRK, addr as u64, 0, 0) as usize }
}

/// Anonymous mmap. prot: 1=R, 2=W, 4=X (W+X is rejected by the kernel).
fn mmap(len: usize, prot: u64) -> i64 {
    unsafe { syscall3(SYS_MMAP, len as u64, prot, 0) }
}

fn munmap(addr: usize, len: usize) -> i64 {
    unsafe { syscall3(SYS_MUNMAP, addr as u64, len as u64, 0) }
}

fn exit(code: i64) -> ! {
    unsafe { syscall3(SYS_EXIT, code as u64, 0, 0) };
    loop {
        unsafe { asm!("pause", options(nomem, nostack)) }
    }
}

// ---------------------------------------------------------------------------
// Console printing via write(1, ...)
// ---------------------------------------------------------------------------

struct Console;

impl core::fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let n = write(1, &rest[..rest.len().min(512)]);
            if n <= 0 {
                return Err(core::fmt::Error);
            }
            rest = &rest[n as usize..];
        }
        Ok(())
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = writeln!(Console, $($arg)*);
    }};
}

// ---------------------------------------------------------------------------
// Free-list heap on top of brk.
//
// Blocks tile [heap_start, heap_end) exactly. Each block has a 16-byte
// header (size including header, low bit = in use) followed by the
// payload. malloc is first-fit with splitting; free coalesces with
// both neighbours (implicit list scan) and returns a large top block
// to the kernel by shrinking brk.
// ---------------------------------------------------------------------------

const PAGE: usize = 4096;
const HDR: usize = 16;
const MIN_BLOCK: usize = 32;
const GROW_MIN: usize = 64 * 1024;

static mut HEAP_START: usize = 0;
static mut HEAP_END: usize = 0; // == current program break

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

unsafe fn block_size(hdr: usize) -> usize {
    (*(hdr as *const usize)) & !1
}

unsafe fn block_used(hdr: usize) -> bool {
    (*(hdr as *const usize)) & 1 != 0
}

unsafe fn block_write(hdr: usize, size: usize, used: bool) {
    *(hdr as *mut usize) = size | (used as usize);
}

/// Grow the heap by at least `need` more bytes. Returns false when the
/// kernel refuses (brk limit reached).
unsafe fn heap_grow(need: usize) -> bool {
    let cur_end = HEAP_END;
    let grow = align_up(need.max(GROW_MIN), PAGE);
    let want = cur_end + grow;
    let got = brk(want);
    if got != want {
        return false;
    }
    // Extend the top block if it is free, else create a new free block.
    let mut hdr = HEAP_START;
    let mut last = 0usize;
    while hdr < cur_end {
        last = hdr;
        hdr += block_size(hdr);
    }
    if last != 0 && !block_used(last) {
        let s = block_size(last);
        block_write(last, s + grow, false);
    } else {
        block_write(cur_end, grow, false);
    }
    HEAP_END = want;
    true
}

fn heap_init() {
    unsafe {
        let start = brk(0);
        HEAP_START = start;
        HEAP_END = start;
    }
}

fn malloc(size: usize) -> *mut u8 {
    if size == 0 {
        return ptr::null_mut();
    }
    let need = align_up(size + HDR, 16).max(MIN_BLOCK);
    unsafe {
        loop {
            let mut hdr = HEAP_START;
            while hdr < HEAP_END {
                let s = block_size(hdr);
                if s == 0 {
                    return ptr::null_mut(); // corrupt heap; do not loop
                }
                if !block_used(hdr) && s >= need {
                    if s - need >= MIN_BLOCK {
                        block_write(hdr, need, true);
                        block_write(hdr + need, s - need, false);
                    } else {
                        block_write(hdr, s, true);
                    }
                    return (hdr + HDR) as *mut u8;
                }
                hdr += s;
            }
            if !heap_grow(need) {
                return ptr::null_mut();
            }
        }
    }
}

fn free(p: *mut u8) {
    if p.is_null() {
        return;
    }
    unsafe {
        let hdr = p as usize - HDR;
        if hdr < HEAP_START || hdr >= HEAP_END || !block_used(hdr) {
            println!("[elf] free: bad/double free ignored");
            return;
        }
        block_write(hdr, block_size(hdr), false);
        // Coalesce: merge every run of adjacent free blocks.
        let mut cur = HEAP_START;
        while cur < HEAP_END {
            let s = block_size(cur);
            if s == 0 {
                break;
            }
            let next = cur + s;
            if !block_used(cur) && next < HEAP_END && !block_used(next) {
                block_write(cur, s + block_size(next), false);
                continue; // re-check merged block against its new neighbour
            }
            cur = next;
        }
        // Return a large free top block to the kernel (shrink brk),
        // keeping a GROW_MIN-sized heap so the next malloc reuses
        // freed space instead of growing again.
        let mut cur = HEAP_START;
        while cur < HEAP_END {
            let s = block_size(cur);
            if cur + s == HEAP_END && !block_used(cur) && s > GROW_MIN {
                let keep = GROW_MIN;
                let new_end = HEAP_END - (s - keep);
                if brk(new_end) == new_end {
                    block_write(cur, keep, false);
                    HEAP_END = new_end;
                }
                break;
            }
            cur += s;
        }
    }
}

/// (heap bytes, used payload bytes, free payload bytes, block count)
fn heap_stats() -> (usize, usize, usize, usize) {
    unsafe {
        let (mut used, mut freeb, mut blocks) = (0usize, 0usize, 0usize);
        let mut hdr = HEAP_START;
        while hdr < HEAP_END {
            let s = block_size(hdr);
            if s == 0 {
                break;
            }
            blocks += 1;
            if block_used(hdr) {
                used += s - HDR;
            } else {
                freeb += s - HDR;
            }
            hdr += s;
        }
        (HEAP_END - HEAP_START, used, freeb, blocks)
    }
}

fn print_heap(tag: &str) {
    let (total, used, freeb, blocks) = heap_stats();
    let brk_now = brk(0);
    println!(
        "[elf] heap {}: total={} used={} free={} blocks={} brk={:#x}",
        tag, total, used, freeb, blocks, brk_now
    );
}

// ---------------------------------------------------------------------------
// Demo
// ---------------------------------------------------------------------------

fn fill_and_check(p: *mut u8, len: usize, seed: u8) -> bool {
    unsafe {
        for i in 0..len {
            *p.add(i) = seed.wrapping_add((i % 251) as u8);
        }
        let mut sum: u64 = 0;
        for i in 0..len {
            sum = sum.wrapping_add(*p.add(i) as u64);
        }
        // Recompute the expected checksum independently.
        let mut expect: u64 = 0;
        for i in 0..len {
            expect = expect.wrapping_add(seed.wrapping_add((i % 251) as u8) as u64);
        }
        sum == expect
    }
}

fn rust_main(argc: i64, argv: *const *const u8) -> i64 {
    let argv0 = if argc > 0 && !argv.is_null() {
        unsafe {
            let p = *argv;
            let mut len = 0;
            while *p.add(len) != 0 && len < 64 {
                len += 1;
            }
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(p, len))
        }
    } else {
        "?"
    };
    println!(
        "[elf] hello from ELF ring 3! pid={} argc={} argv0={}",
        getpid(),
        argc,
        argv0
    );
    println!("[elf] uptime_ticks={}", uptime_ticks());

    heap_init();
    print_heap("init");

    // Small allocation (first brk growth: 64 KiB).
    let small = malloc(100);
    if small.is_null() || !fill_and_check(small, 100, 7) {
        println!("[elf] ERROR: small malloc failed");
        return 1;
    }
    println!("[elf] malloc(100) ok at {:#x}", small as usize);
    print_heap("after small");

    // Big allocation: forces the heap to grow well past the first brk.
    let big_len = 200 * 1024;
    let big = malloc(big_len);
    if big.is_null() || !fill_and_check(big, big_len, 0x5A) {
        println!("[elf] ERROR: big malloc failed");
        return 1;
    }
    println!(
        "[elf] malloc({}) ok at {:#x}, checksum verified",
        big_len, big as usize
    );
    print_heap("after big");

    // Free the big block: coalescing + brk shrink back to the kernel.
    free(big);
    print_heap("after free(big)");

    // Reuse: a fresh allocation must land in freed space, not grow.
    let brk_before = brk(0);
    let again = malloc(4096);
    if again.is_null() || !fill_and_check(again, 4096, 0xA5) {
        println!("[elf] ERROR: reuse malloc failed");
        return 1;
    }
    println!(
        "[elf] malloc(4096) reuse at {:#x} (brk unchanged: {})",
        again as usize,
        brk(0) == brk_before
    );
    free(again);
    free(small);
    print_heap("after free all");

    // Anonymous mmap: RW mapping outside the brk heap.
    let mm = mmap(8192, 1 | 2);
    if mm < 0 {
        println!("[elf] ERROR: mmap failed errno={}", mm);
        return 1;
    }
    let ok = fill_and_check(mm as *mut u8, 8192, 0x3C);
    println!("[elf] mmap(8192, RW) at {:#x} ok={}", mm, ok);
    // W+X must be rejected (W^X).
    let wx = mmap(4096, 1 | 2 | 4);
    println!("[elf] mmap(W+X) errno={} (rejected)", wx);
    let un = munmap(mm as usize, 8192);
    println!("[elf] munmap -> {}", un);
    if !ok || wx >= 0 || un != 0 {
        println!("[elf] ERROR: mmap demo failed");
        return 1;
    }

    progress();
    sleep_ms(200);
    println!("[elf] done, exiting with code 7");
    7
}

// ---------------------------------------------------------------------------
// Entry + runtime glue
// ---------------------------------------------------------------------------

global_asm!(
    r#"
    .section .text._start
    .global _start
    _start:
        // Kernel sets RSP -> argc, argv[], NULL, envp NULL, auxv...
        mov rdi, [rsp]
        lea rsi, [rsp + 8]
        and rsp, -16
        call rust_main
        mov rdi, rax
        mov eax, 4
        syscall
    .Lhang:
        jmp .Lhang
    "#
);

#[no_mangle]
extern "C" fn rust_main_entry(argc: i64, argv: *const *const u8) -> i64 {
    rust_main(argc, argv)
}

// The asm calls `rust_main`; alias it to the Rust entry above.
global_asm!(".global rust_main\n.set rust_main, rust_main_entry");

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = write(2, b"[elf] panic!\n");
    exit(101)
}

// Compiler-emitted memory routines (no libc in ring 3 either).
#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
    // Volatile byte loop: a plain copy here can be idiom-recognised
    // by the compiler into a call to memcpy itself (infinite recursion).
    let (d, s) = (dst as *mut u8, src as *const u8);
    for i in 0..n {
        ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i)));
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
    let (d, s) = (dst as *mut u8, src as *const u8);
    if (d as usize) < (s as usize) {
        for i in 0..n {
            ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i)));
        }
    } else {
        for i in (0..n).rev() {
            ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i)));
        }
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut core::ffi::c_void, c: i32, n: usize) -> *mut core::ffi::c_void {
    // Volatile loop for the same anti-recursion reason as memcpy:
    // zeroing a big stack array must not call memset from memset.
    let d = dst as *mut u8;
    for i in 0..n {
        ptr::write_volatile(d.add(i), c as u8);
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const core::ffi::c_void, b: *const core::ffi::c_void, n: usize) -> i32 {
    let (a, b) = (a as *const u8, b as *const u8);
    for i in 0..n {
        let (x, y) = (*a.add(i), *b.add(i));
        if x != y {
            return x as i32 - y as i32;
        }
    }
    0
}
