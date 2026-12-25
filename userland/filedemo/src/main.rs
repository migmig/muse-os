//! MuseOS userland `filedemo`: file syscalls + FAT write, ring 3.
//!
//! Run from the FAT disk with `exec FILEDEMO.ELF`. It exercises:
//!   open/read/close on README.TXT, stat, create+write OUTPUT.TXT
//!   (multi-cluster), read-back verification, append, lseek,
//!   unlink, mkdir + file inside it, getdents, and the error paths
//!   (ENOENT, EBADF, EFAULT). Syscall ABI:
//!   0 write, 1 getpid, 2 yield, 3 sleep_ms, 4 exit, 5 uptime,
//!   6 progress, 7 brk, 8 mmap, 9 munmap, 10 open, 11 read,
//!   12 close, 13 lseek, 14 unlink, 15 mkdir, 16 stat, 17 fstat,
//!   18 getdents

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::ptr;

const SYS_WRITE: u64 = 0;
const SYS_GETPID: u64 = 1;
const SYS_EXIT: u64 = 4;
const SYS_OPEN: u64 = 10;
const SYS_READ: u64 = 11;
const SYS_CLOSE: u64 = 12;
const SYS_LSEEK: u64 = 13;
const SYS_UNLINK: u64 = 14;
const SYS_MKDIR: u64 = 15;
const SYS_STAT: u64 = 16;
const SYS_FSTAT: u64 = 17;
const SYS_GETDENTS: u64 = 18;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 64;
const O_TRUNC: u64 = 512;
const O_APPEND: u64 = 1024;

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

// Paths must be NUL-terminated for the kernel; call sites use
// static NUL-terminated literals via openz.

fn openz(path: &'static [u8], flags: u64) -> i64 {
    debug_assert_eq!(path[path.len() - 1], 0);
    unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, flags, 0) }
}

fn read(fd: i64, buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_READ, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

fn close(fd: i64) -> i64 {
    unsafe { syscall3(SYS_CLOSE, fd as u64, 0, 0) }
}

fn lseek(fd: i64, off: i64, whence: u64) -> i64 {
    unsafe { syscall3(SYS_LSEEK, fd as u64, off as u64, whence) }
}

fn unlinkz(path: &'static [u8]) -> i64 {
    unsafe { syscall3(SYS_UNLINK, path.as_ptr() as u64, 0, 0) }
}

fn mkdirz(path: &'static [u8]) -> i64 {
    unsafe { syscall3(SYS_MKDIR, path.as_ptr() as u64, 0, 0) }
}

/// Returns (size, is_dir) or negative errno in size.
fn statz(path: &'static [u8]) -> (i64, bool) {
    let mut buf = [0u64; 2];
    let r = unsafe { syscall3(SYS_STAT, path.as_ptr() as u64, buf.as_mut_ptr() as u64, 0) };
    if r < 0 {
        (r, false)
    } else {
        (buf[0] as i64, buf[1] != 0)
    }
}

fn fstat(fd: i64) -> (i64, bool) {
    let mut buf = [0u64; 2];
    let r = unsafe { syscall3(SYS_FSTAT, fd as u64, buf.as_mut_ptr() as u64, 0) };
    if r < 0 {
        (r, false)
    } else {
        (buf[0] as i64, buf[1] != 0)
    }
}

fn getpid() -> i64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) }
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

static mut FAILURES: i64 = 0;

fn check(ok: bool, what: &str) {
    if ok {
        println!("[file] ok: {}", what);
    } else {
        println!("[file] FAIL: {}", what);
        unsafe { FAILURES += 1 };
    }
}

/// The OUTPUT.TXT payload: header + 40 pattern lines (multi-cluster
/// on the 1 KiB-cluster disk) so chain growth is exercised.
fn build_payload(buf: &mut [u8]) -> usize {
    let header = b"MuseOS file syscall demo\nwritten by FILEDEMO.ELF in ring 3\n";
    let mut n = 0;
    buf[n..n + header.len()].copy_from_slice(header);
    n += header.len();
    for line in 0..40u8 {
        // "line NN: 0123456789abcdef...z\n" (54 bytes)
        let text = b"line   : abcdefghijklmnopqrstuvwxyz0123456789\n";
        let start = n;
        buf[n..n + text.len()].copy_from_slice(text);
        buf[start + 5] = b'0' + line / 10;
        buf[start + 6] = b'0' + line % 10;
        n += text.len();
    }
    n
}

fn rust_main(_argc: i64, _argv: *const *const u8) -> i64 {
    println!("[file] filedemo pid={} starting", getpid());

    // 1) stat + open/read README.TXT.
    let (size, is_dir) = statz(b"README.TXT\0");
    println!("[file] stat README.TXT size={} is_dir={}", size, is_dir);
    check(size > 0 && !is_dir, "stat README.TXT");
    let fd = openz(b"README.TXT\0", O_RDONLY);
    check(fd >= 3, "open README.TXT");
    let mut buf = [0u8; 4096];
    let n = read(fd, &mut buf);
    let first_line_end = buf[..n.max(0) as usize]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(n.max(0) as usize);
    let first = core::str::from_utf8(&buf[..first_line_end]).unwrap_or("?");
    println!("[file] read README.TXT {} bytes, first line: {}", n, first);
    check(n == size, "read README.TXT full size");
    // write to a read-only fd -> EBADF (-9)
    let w = write(fd as u64, b"nope");
    println!("[file] write(read-only fd) errno={}", w);
    check(w == -9, "write to O_RDONLY fd gives EBADF");
    // read into a kernel pointer -> EFAULT (-14), offset untouched
    let bad = unsafe { syscall3(SYS_READ, fd as u64, 0x100000, 4) };
    println!("[file] read(kernel ptr) errno={}", bad);
    check(bad == -14, "read to kernel pointer gives EFAULT");
    check(close(fd) == 0, "close README.TXT");
    check(close(fd) == -9, "double close gives EBADF");

    // 2) Missing file -> ENOENT (-2); bad path pointer -> EFAULT.
    let missing = openz(b"NOPE.TXT\0", O_RDONLY);
    println!("[file] open NOPE.TXT errno={}", missing);
    check(missing == -2, "open missing file gives ENOENT");
    let badpath = unsafe { syscall3(SYS_OPEN, 0x100000, O_RDONLY, 0) };
    println!("[file] open(kernel ptr) errno={}", badpath);
    check(badpath == -14, "open with kernel pointer gives EFAULT");

    // 3) Previous OUTPUT.TXT (second run): report, then truncate.
    let (prev_size, _) = statz(b"OUTPUT.TXT\0");
    if prev_size >= 0 {
        println!("[file] OUTPUT.TXT already exists ({} bytes), truncating", prev_size);
    } else {
        println!("[file] OUTPUT.TXT does not exist yet, creating");
    }
    let mut payload = [0u8; 4096];
    let payload_len = build_payload(&mut payload);
    let out = openz(b"OUTPUT.TXT\0", O_WRONLY | O_CREAT | O_TRUNC);
    check(out >= 3, "open OUTPUT.TXT O_CREAT|O_TRUNC");
    // Two writes: header+some lines, then the rest (chain growth).
    let half = payload_len / 2;
    let w1 = write(out as u64, &payload[..half]);
    let w2 = write(out as u64, &payload[half..payload_len]);
    println!(
        "[file] wrote OUTPUT.TXT {} + {} = {} bytes",
        w1,
        w2,
        w1 + w2
    );
    check(w1 == half as i64 && w2 == (payload_len - half) as i64, "write OUTPUT.TXT");
    let (fsize, _) = fstat(out);
    check(fsize == payload_len as i64, "fstat OUTPUT.TXT size");
    check(close(out) == 0, "close OUTPUT.TXT");

    // 4) Read it back and verify byte for byte.
    let back = openz(b"OUTPUT.TXT\0", O_RDONLY);
    let mut readback = [0u8; 4096];
    let mut total = 0usize;
    loop {
        let r = read(back, &mut readback[total..]);
        if r <= 0 {
            break;
        }
        total += r as usize;
    }
    let verified = total == payload_len && readback[..total] == payload[..payload_len];
    println!("[file] read back {} bytes, verified={}", total, verified);
    check(verified, "OUTPUT.TXT read-back matches");
    // lseek: jump to the last line and check it.
    let pos = lseek(back, -46, 2); // SEEK_END - one pattern line
    let mut tail = [0u8; 46];
    let tn = read(back, &mut tail);
    let tail_ok = pos == (payload_len - 46) as i64
        && tn == 46
        && &tail[..] == &payload[payload_len - 46..payload_len];
    println!("[file] lseek END-46 -> {}, tail ok={}", pos, tail_ok);
    check(tail_ok, "lseek + tail read");
    close(back);

    // 5) Append a line.
    let app = openz(b"OUTPUT.TXT\0", O_WRONLY | O_APPEND);
    let line = b"appended by filedemo (O_APPEND)\n";
    let aw = write(app as u64, line);
    close(app);
    let (new_size, _) = statz(b"OUTPUT.TXT\0");
    println!(
        "[file] append {} bytes -> OUTPUT.TXT size {}",
        aw, new_size
    );
    check(
        aw == line.len() as i64 && new_size == (payload_len + line.len()) as i64,
        "append grows OUTPUT.TXT",
    );

    // 6) Create + unlink a temp file.
    let tmp = openz(b"TEMP.TXT\0", O_RDWR | O_CREAT | O_TRUNC);
    write(tmp as u64, b"temporary\n");
    close(tmp);
    let un = unlinkz(b"TEMP.TXT\0");
    let gone = openz(b"TEMP.TXT\0", O_RDONLY);
    println!("[file] unlink TEMP.TXT -> {}, reopen errno={}", un, gone);
    check(un == 0 && gone == -2, "unlink removes TEMP.TXT");

    // 7) mkdir + file inside (EEXIST on second run is fine).
    let mk = mkdirz(b"DEMODIR\0");
    println!("[file] mkdir DEMODIR -> {}", mk);
    check(mk == 0 || mk == -17, "mkdir DEMODIR (or EEXIST)");
    let inner = openz(b"DEMODIR/INNER.TXT\0", O_RDWR | O_CREAT | O_TRUNC);
    check(inner >= 3, "create DEMODIR/INNER.TXT");
    write(inner as u64, b"hello from a subdirectory\n");
    let seek0 = lseek(inner, 0, 0);
    let mut ibuf = [0u8; 64];
    let in_n = read(inner, &mut ibuf);
    let inner_ok = seek0 == 0 && &ibuf[..in_n.max(0) as usize] == b"hello from a subdirectory\n";
    println!("[file] DEMODIR/INNER.TXT read {} bytes ok={}", in_n, inner_ok);
    check(inner_ok, "subdir file write/read");
    close(inner);

    // 8) getdents on the root directory.
    let dir = openz(b"/\0", O_RDONLY);
    check(dir >= 3, "open / as directory");
    let mut dents = [0u8; 64 * 64];
    let dn = unsafe {
        syscall3(
            SYS_GETDENTS,
            dir as u64,
            dents.as_mut_ptr() as u64,
            dents.len() as u64,
        )
    };
    let mut names_ok = false;
    let mut count = 0;
    if dn > 0 {
        count = (dn / 64) as usize;
        for i in 0..count {
            let rec = &dents[i * 64..(i + 1) * 64];
            let name_len = rec[..48].iter().position(|&b| b == 0).unwrap_or(48);
            let name = core::str::from_utf8(&rec[..name_len]).unwrap_or("?");
            if name == "OUTPUT.TXT" {
                names_ok = true;
            }
        }
    }
    println!("[file] getdents / -> {} entries, OUTPUT.TXT listed={}", count, names_ok);
    check(dn > 0 && names_ok, "getdents lists OUTPUT.TXT");
    close(dir);

    let failures = unsafe { FAILURES };
    if failures == 0 {
        println!("[file] all file syscall checks passed, exiting 0");
        0
    } else {
        println!("[file] {} checks FAILED, exiting 1", failures);
        1
    }
}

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
    let _ = write(2, b"[file] panic!\n");
    exit(101)
}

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
