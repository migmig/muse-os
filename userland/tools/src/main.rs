//! MuseOS userland coreutils: one multi-call ELF, dispatched by
//! argv[0]. The data disk carries the same bytes as SEQ.ELF,
//! COUNT.ELF, CAT.ELF, ECHO.ELF and UPPER.ELF, so the shell's
//! fork+exec+pipe pipeline runs real separate programs:
//!
//!   seq 20 | count        -> lines=20 bytes=51
//!   echo hello | upper    -> HELLO
//!
//! Syscalls used: write(0), exit(4), open(10), read(11), close(12).

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::ptr;

const SYS_WRITE: u64 = 0;
const SYS_EXIT: u64 = 4;
const SYS_OPEN: u64 = 10;
const SYS_READ: u64 = 11;
const SYS_CLOSE: u64 = 12;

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

/// Write all bytes, chunking under the console's 1024-byte cap and
/// looping over short pipe writes.
fn write_all(fd: u64, buf: &[u8]) -> bool {
    let mut rest = buf;
    while !rest.is_empty() {
        let n = write(fd, &rest[..rest.len().min(512)]);
        if n <= 0 {
            return false;
        }
        rest = &rest[n as usize..];
    }
    true
}

fn read(fd: u64, buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

fn open(path: &[u8]) -> i64 {
    // path must be NUL-terminated by the caller.
    unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, 0, 0) }
}

fn close(fd: u64) -> i64 {
    unsafe { syscall3(SYS_CLOSE, fd, 0, 0) }
}

fn exit(code: i64) -> ! {
    unsafe { syscall3(SYS_EXIT, code as u64, 0, 0) };
    loop {
        unsafe { asm!("pause", options(nomem, nostack)) }
    }
}

struct Console;

impl core::fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if write_all(1, s.as_bytes()) {
            Ok(())
        } else {
            Err(core::fmt::Error)
        }
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = writeln!(Console, $($arg)*);
    }};
}

fn eprintln(s: &str) {
    let _ = write_all(2, s.as_bytes());
    let _ = write_all(2, b"\n");
}

// ---------------------------------------------------------------------------
// argv handling
// ---------------------------------------------------------------------------

fn arg_str(argv: *const *const u8, i: i64) -> &'static str {
    unsafe {
        let p = *argv.add(i as usize);
        if p.is_null() {
            return "";
        }
        let mut len = 0;
        while *p.add(len) != 0 && len < 256 {
            len += 1;
        }
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(p, len))
    }
}

/// "BIN/SEQ.ELF" -> "SEQ", "seq" -> "SEQ"
fn prog_name(argv0: &str) -> [u8; 16] {
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    let stem = match base.rfind('.') {
        Some(i) => &base[..i],
        None => base,
    };
    let mut out = [0u8; 16];
    for (i, b) in stem.bytes().take(15).enumerate() {
        out[i] = b.to_ascii_uppercase();
    }
    out
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(v)
}

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

fn cmd_seq(argc: i64, argv: *const *const u8, argi: i64) -> i64 {
    let n = if argi < argc {
        match parse_u64(arg_str(argv, argi)) {
            Some(v) => v.min(100_000),
            None => {
                eprintln("usage: seq [count]");
                return 2;
            }
        }
    } else {
        10
    };
    // Buffered output: one write syscall per ~512 bytes, so a pipe
    // reader sees chunky flow instead of a syscall per line.
    let mut buf = [0u8; 512];
    let mut len = 0usize;
    let mut i = 1u64;
    while i <= n {
        let mut num = [0u8; 24];
        let mut pos = num.len();
        let mut v = i;
        loop {
            pos -= 1;
            num[pos] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let digits = &num[pos..];
        if len + digits.len() + 1 > buf.len() {
            if !write_all(1, &buf[..len]) {
                return 1; // broken pipe / console error
            }
            len = 0;
        }
        buf[len..len + digits.len()].copy_from_slice(digits);
        len += digits.len();
        buf[len] = b'\n';
        len += 1;
        i += 1;
    }
    if len > 0 && !write_all(1, &buf[..len]) {
        return 1;
    }
    0
}

fn cmd_count() -> i64 {
    let mut buf = [0u8; 1024];
    let (mut lines, mut bytes) = (0u64, 0u64);
    loop {
        let n = read(0, &mut buf);
        if n < 0 {
            eprintln("count: read error");
            return 1;
        }
        if n == 0 {
            break; // EOF: last writer closed the pipe
        }
        bytes += n as u64;
        lines += buf[..n as usize].iter().filter(|&&b| b == b'\n').count() as u64;
    }
    println!("lines={} bytes={}", lines, bytes);
    0
}

fn copy_fd_to_stdout(fd: u64, upper: bool) -> i64 {
    let mut buf = [0u8; 1024];
    loop {
        let n = read(fd, &mut buf);
        if n < 0 {
            eprintln("read error");
            return 1;
        }
        if n == 0 {
            return 0;
        }
        if upper {
            for b in buf[..n as usize].iter_mut() {
                *b = b.to_ascii_uppercase();
            }
        }
        if !write_all(1, &buf[..n as usize]) {
            return 1;
        }
    }
}

fn cmd_cat(argc: i64, argv: *const *const u8, argi: i64) -> i64 {
    if argi >= argc {
        return copy_fd_to_stdout(0, false);
    }
    let path = arg_str(argv, argi);
    let mut cpath = [0u8; 128];
    if path.len() >= cpath.len() {
        eprintln("cat: path too long");
        return 2;
    }
    cpath[..path.len()].copy_from_slice(path.as_bytes());
    let fd = open(&cpath);
    if fd < 0 {
        eprintln("cat: cannot open file");
        return 1;
    }
    let rc = copy_fd_to_stdout(fd as u64, false);
    close(fd as u64);
    rc
}

fn cmd_echo(argc: i64, argv: *const *const u8, argi: i64) -> i64 {
    let mut i = argi;
    while i < argc {
        if i > argi && !write_all(1, b" ") {
            return 1;
        }
        if !write_all(1, arg_str(argv, i).as_bytes()) {
            return 1;
        }
        i += 1;
    }
    if write_all(1, b"\n") {
        0
    } else {
        1
    }
}

fn rust_main(argc: i64, argv: *const *const u8) -> i64 {
    if argc <= 0 {
        eprintln("tools: no argv[0]");
        return 2;
    }
    let name = prog_name(arg_str(argv, 0));
    let name = core::str::from_utf8(&name).unwrap_or("").trim_end_matches('\0');
    // Multi-call dispatch; "tools seq 5" also works (shift argv).
    let (prog, argi) = match name {
        "SEQ" | "COUNT" | "CAT" | "ECHO" | "UPPER" => (name, 1),
        _ if argc > 1 => {
            let sub = prog_name(arg_str(argv, 1));
            let sub = core::str::from_utf8(&sub).unwrap_or("").trim_end_matches('\0');
            // Leak-free trick: match on a copy in a static-sized buf
            // is awkward; compare byte-wise instead below.
            let _ = sub;
            ("", 2)
        }
        _ => ("", 1),
    };
    let prog = if prog.is_empty() && argi == 2 {
        // Resolve the subcommand name from argv[1].
        let sub = prog_name(arg_str(argv, 1));
        match &sub {
            b"SEQ\0\0\0\0\0\0\0\0\0\0\0\0\0" => "SEQ",
            b"COUNT\0\0\0\0\0\0\0\0\0\0\0" => "COUNT",
            b"CAT\0\0\0\0\0\0\0\0\0\0\0\0\0" => "CAT",
            b"ECHO\0\0\0\0\0\0\0\0\0\0\0\0" => "ECHO",
            b"UPPER\0\0\0\0\0\0\0\0\0\0\0" => "UPPER",
            _ => "",
        }
    } else {
        prog
    };
    match prog {
        "SEQ" => cmd_seq(argc, argv, argi),
        "COUNT" => cmd_count(),
        "CAT" => cmd_cat(argc, argv, argi),
        "ECHO" => cmd_echo(argc, argv, argi),
        "UPPER" => copy_fd_to_stdout(0, true),
        _ => {
            eprintln("usage: seq|count|cat|echo|upper (dispatch by argv[0])");
            2
        }
    }
}

// ---------------------------------------------------------------------------
// Entry + runtime glue (same shape as userland/hello)
// ---------------------------------------------------------------------------

global_asm!(
    r#"
    .section .text._start
    .global _start
    _start:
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

global_asm!(".global rust_main\n.set rust_main, rust_main_entry");

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = write(2, b"[tools] panic!\n");
    exit(101)
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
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
