//! MuseOS userland shell (`sh`): a ring-3 program that runs other
//! programs the Unix way — fork, dup2, execve, waitpid, pipes.
//!
//!   sh$ seq 20 | count
//!   lines=20 bytes=51
//!   sh$ echo hello museos | upper
//!   HELLO MUSEOS
//!   sh$ echo hi > OUT.TXT
//!   sh$ cat OUT.TXT
//!
//! Builtins: help echo exit ls cat cd pwd pid mv ln demo selftest
//! true false. `mv old new` renames, `ln -s target link` makes a
//! symlink (0.17.0); ls shows links as `name -> target`.
//! `cd`/`pwd` use the process cwd (0.16.0): relative paths in
//! ls/cat/redirection and external commands resolve against it,
//! and children inherit it across fork/exec.
//! Anything else is an external ELF from the FAT disk: `seq` runs
//! SEQ.ELF (the ".ELF" suffix and case are forgiving). Pipelines up
//! to 4 stages, `>`/`<` redirection, no quoting/globbing/job control.
//! `selftest` runs counted fork/pipe/exec/wait checks in-process.
//!
//! Syscalls: write 0, getpid 1, exit 4, open 10, read 11, close 12,
//! getdents 18, fork 19, execve 20, waitpid 21, pipe 22, dup 23,
//! dup2 24, getppid 25, chdir 37, getcwd 38, rename 40,
//! symlink 41, readlink 42.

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
const SYS_GETDENTS: u64 = 18;
const SYS_FORK: u64 = 19;
const SYS_EXECVE: u64 = 20;
const SYS_WAITPID: u64 = 21;
const SYS_PIPE: u64 = 22;
const SYS_DUP: u64 = 23;
const SYS_DUP2: u64 = 24;
const SYS_GETPPID: u64 = 25;
const SYS_CHDIR: u64 = 37;
const SYS_GETCWD: u64 = 38;
const SYS_RENAME: u64 = 40;
const SYS_SYMLINK: u64 = 41;
const SYS_READLINK: u64 = 42;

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

fn open_cstr(path: &[u8], flags: u64) -> i64 {
    unsafe { syscall3(SYS_OPEN, path.as_ptr() as u64, flags, 0) }
}

fn open_path(path: &str, flags: u64) -> i64 {
    let mut buf = [0u8; 128];
    if path.len() >= buf.len() {
        return -36; // ENAMETOOLONG
    }
    buf[..path.len()].copy_from_slice(path.as_bytes());
    open_cstr(&buf, flags)
}

fn close(fd: i64) -> i64 {
    unsafe { syscall3(SYS_CLOSE, fd as u64, 0, 0) }
}

fn getpid() -> i64 {
    unsafe { syscall3(SYS_GETPID, 0, 0, 0) }
}

fn getppid() -> i64 {
    unsafe { syscall3(SYS_GETPPID, 0, 0, 0) }
}

fn chdir(path: &str) -> i64 {
    let mut buf = [0u8; 128];
    if path.len() >= buf.len() {
        return -36; // ENAMETOOLONG
    }
    buf[..path.len()].copy_from_slice(path.as_bytes());
    unsafe { syscall3(SYS_CHDIR, buf.as_ptr() as u64, 0, 0) }
}

fn cstr2(num: u64, a: &str, b: &str) -> i64 {
    let mut bufa = [0u8; 128];
    let mut bufb = [0u8; 128];
    if a.len() >= bufa.len() || b.len() >= bufb.len() {
        return -36; // ENAMETOOLONG
    }
    bufa[..a.len()].copy_from_slice(a.as_bytes());
    bufb[..b.len()].copy_from_slice(b.as_bytes());
    unsafe { syscall3(num, bufa.as_ptr() as u64, bufb.as_ptr() as u64, 0) }
}

fn readlink(path: &str, buf: &mut [u8]) -> i64 {
    let mut p = [0u8; 128];
    if path.len() >= p.len() {
        return -36;
    }
    p[..path.len()].copy_from_slice(path.as_bytes());
    unsafe {
        syscall3(
            SYS_READLINK,
            p.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    }
}

/// Current working directory into `buf`; returns its length.
fn getcwd(buf: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_GETCWD, buf.as_mut_ptr() as u64, buf.len() as u64, 0) }
}

fn fork() -> i64 {
    unsafe { syscall3(SYS_FORK, 0, 0, 0) }
}

fn waitpid(pid: i64, status: &mut i32) -> i64 {
    unsafe { syscall3(SYS_WAITPID, pid as u64, status as *mut i32 as u64, 0) }
}

fn pipe(fds: &mut [i32; 2]) -> i64 {
    unsafe { syscall3(SYS_PIPE, fds.as_mut_ptr() as u64, 0, 0) }
}

fn dup(old: i64) -> i64 {
    unsafe { syscall3(SYS_DUP, old as u64, 0, 0) }
}

fn dup2(old: i64, new: i64) -> i64 {
    unsafe { syscall3(SYS_DUP2, old as u64, new as u64, 0) }
}

fn execve(path: &[u8], argv: &[u64]) -> i64 {
    unsafe {
        syscall3(
            SYS_EXECVE,
            path.as_ptr() as u64,
            argv.as_ptr() as u64,
            0,
        )
    }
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
// Tokeniser: whitespace-separated, with | > < as their own tokens
// even when glued to a word ("seq 5|count" works). No quoting.
// ---------------------------------------------------------------------------

const MAX_TOKENS: usize = 40;
const MAX_TOKEN_LEN: usize = 63;
const MAX_STAGES: usize = 4;
const MAX_ARGS: usize = 16;

struct Tokens {
    buf: [[u8; MAX_TOKEN_LEN + 1]; MAX_TOKENS],
    lens: [usize; MAX_TOKENS],
    count: usize,
}

impl Tokens {
    fn get(&self, i: usize) -> &str {
        core::str::from_utf8(&self.buf[i][..self.lens[i]]).unwrap_or("")
    }
}

fn tokenize(line: &[u8]) -> Option<Tokens> {
    let mut toks = Tokens {
        buf: [[0; MAX_TOKEN_LEN + 1]; MAX_TOKENS],
        lens: [0; MAX_TOKENS],
        count: 0,
    };
    let mut i = 0usize;
    while i < line.len() {
        let b = line[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if toks.count >= MAX_TOKENS {
            return None;
        }
        let slot = toks.count;
        if b == b'|' || b == b'>' || b == b'<' {
            toks.buf[slot][0] = b;
            toks.lens[slot] = 1;
            toks.count += 1;
            i += 1;
            continue;
        }
        let mut len = 0usize;
        while i < line.len() {
            let b = line[i];
            if b == b' ' || b == b'\t' || b == b'|' || b == b'>' || b == b'<' {
                break;
            }
            if len >= MAX_TOKEN_LEN {
                return None;
            }
            toks.buf[slot][len] = b;
            len += 1;
            i += 1;
        }
        toks.lens[slot] = len;
        toks.count += 1;
    }
    Some(toks)
}

struct Stage {
    argv: [usize; MAX_ARGS], // token indices
    argc: usize,
    in_tok: Option<usize>,
    out_tok: Option<usize>,
}

impl Stage {
    const fn empty() -> Stage {
        Stage {
            argv: [0; MAX_ARGS],
            argc: 0,
            in_tok: None,
            out_tok: None,
        }
    }
}

fn parse_stages(toks: &Tokens) -> Option<([Stage; MAX_STAGES], usize)> {
    let mut stages = [Stage::empty(), Stage::empty(), Stage::empty(), Stage::empty()];
    let mut n = 1usize;
    let mut i = 0usize;
    while i < toks.count {
        let tok = toks.get(i);
        match tok {
            "|" => {
                if stages[n - 1].argc == 0 || n >= MAX_STAGES {
                    return None;
                }
                n += 1;
                i += 1;
            }
            ">" | "<" => {
                if i + 1 >= toks.count {
                    return None;
                }
                if tok == ">" {
                    stages[n - 1].out_tok = Some(i + 1);
                } else {
                    stages[n - 1].in_tok = Some(i + 1);
                }
                i += 2;
            }
            _ => {
                let st = &mut stages[n - 1];
                if st.argc >= MAX_ARGS {
                    return None;
                }
                st.argv[st.argc] = i;
                st.argc += 1;
                i += 1;
            }
        }
    }
    if stages[n - 1].argc == 0 {
        return None;
    }
    Some((stages, n))
}

// ---------------------------------------------------------------------------
// Builtins
// ---------------------------------------------------------------------------

enum Builtin {
    Code(i64),
    Exit(i64),
}

fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "help" | "echo" | "exit" | "ls" | "cat" | "cd" | "pwd" | "pid"
            | "mv" | "ln" | "demo" | "selftest" | "true" | "false"
    )
}

fn builtin_ls(path: &str) -> i64 {
    let fd = open_path(path, 0);
    if fd < 0 {
        println!("ls: cannot open {} (errno {})", path, fd);
        return 1;
    }
    let mut buf = [0u8; 64 * 8];
    loop {
        let n = unsafe {
            syscall3(SYS_GETDENTS, fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
        };
        if n < 0 {
            println!("ls: getdents errno {}", n);
            close(fd);
            return 1;
        }
        if n == 0 {
            break;
        }
        for rec in buf[..n as usize].chunks_exact(64) {
            let name_len = rec[..48].iter().position(|&b| b == 0).unwrap_or(48);
            let name = core::str::from_utf8(&rec[..name_len]).unwrap_or("?");
            let size = u64::from_le_bytes(rec[48..56].try_into().unwrap());
            let kind = u64::from_le_bytes(rec[56..64].try_into().unwrap());
            if kind == 2 {
                // Symlink: show the target (path is relative to
                // the listed directory, which is where we are
                // only when ls has no argument; use the listed
                // path as the prefix either way).
                let mut full = [0u8; 160];
                let mut fl = 0usize;
                if path != "." {
                    full[..path.len()].copy_from_slice(path.as_bytes());
                    fl = path.len();
                    full[fl] = b'/';
                    fl += 1;
                }
                full[fl..fl + name.len()].copy_from_slice(name.as_bytes());
                fl += name.len();
                let full = core::str::from_utf8(&full[..fl]).unwrap_or(name);
                let mut tbuf = [0u8; 128];
                let tn = readlink(full, &mut tbuf);
                if tn > 0 {
                    println!(
                        "{} -> {}",
                        name,
                        core::str::from_utf8(&tbuf[..tn as usize]).unwrap_or("?")
                    );
                } else {
                    println!("{} -> (bad link)", name);
                }
            } else if kind == 1 {
                println!("{}/", name);
            } else {
                println!("{}  {} bytes", name, size);
            }
        }
    }
    close(fd);
    0
}

fn builtin_cat(path: &str) -> i64 {
    let fd = open_path(path, 0);
    if fd < 0 {
        println!("cat: cannot open {} (errno {})", path, fd);
        return 1;
    }
    let mut buf = [0u8; 1024];
    let mut rc = 0;
    loop {
        let n = read(fd as u64, &mut buf);
        if n < 0 {
            println!("cat: read errno {}", n);
            rc = 1;
            break;
        }
        if n == 0 {
            break;
        }
        if !write_all(1, &buf[..n as usize]) {
            rc = 1;
            break;
        }
    }
    close(fd);
    rc
}

fn parse_i64(s: &str) -> Option<i64> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for b in digits.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as i64)?;
    }
    Some(if neg { -v } else { v })
}

fn run_builtin(toks: &Tokens, st: &Stage) -> Option<Builtin> {
    let name = toks.get(st.argv[0]);
    let arg = |i: usize| -> &str {
        if i < st.argc {
            toks.get(st.argv[i])
        } else {
            ""
        }
    };
    let code = match name {
        "help" => {
            println!("builtins: help echo exit ls cat cd pwd pid mv ln demo selftest true false");
            println!("mv old new    ln -s target link    (rename / symlink)");
            println!("external: seq count cat echo upper (ELF files on the FAT disk)");
            println!("pipelines:  seq 20 | count    echo hello | upper | count");
            println!("redirect:   echo hi > OUT.TXT    count < README.TXT");
            println!("try 'demo' for a pipeline show, 'selftest' for counted checks");
            0
        }
        "echo" => {
            let mut i = 1;
            while i < st.argc {
                if i > 1 {
                    let _ = write_all(1, b" ");
                }
                let _ = write_all(1, arg(i).as_bytes());
                i += 1;
            }
            let _ = write_all(1, b"\n");
            0
        }
        "exit" => {
            return Some(Builtin::Exit(if st.argc > 1 {
                parse_i64(arg(1)).unwrap_or(0)
            } else {
                0
            }));
        }
        "ls" => builtin_ls(if st.argc > 1 { arg(1) } else { "." }),
        "cd" => {
            let target = if st.argc > 1 { arg(1) } else { "/" };
            let rc = chdir(target);
            if rc < 0 {
                println!("cd: {}: errno {}", target, rc);
                1
            } else {
                0
            }
        }
        "cat" => {
            if st.argc > 1 {
                builtin_cat(arg(1))
            } else {
                println!("usage: cat <file>");
                2
            }
        }
        "pwd" => {
            let mut buf = [0u8; 256];
            let n = getcwd(&mut buf);
            if n < 0 {
                println!("pwd: errno {}", n);
                1
            } else {
                println!("{}", core::str::from_utf8(&buf[..n as usize]).unwrap_or("?"));
                0
            }
        }
        "mv" => {
            if st.argc < 3 {
                println!("usage: mv <old> <new>");
                2
            } else {
                let rc = cstr2(SYS_RENAME, arg(1), arg(2));
                if rc < 0 {
                    println!("mv: {} -> {}: errno {}", arg(1), arg(2), rc);
                    1
                } else {
                    0
                }
            }
        }
        "ln" => {
            if st.argc >= 4 && arg(1) == "-s" {
                let rc = cstr2(SYS_SYMLINK, arg(2), arg(3));
                if rc < 0 {
                    println!("ln: {}: errno {}", arg(3), rc);
                    1
                } else {
                    0
                }
            } else {
                println!("usage: ln -s <target> <link>  (hard links unsupported)");
                2
            }
        }
        "pid" => {
            println!("pid={} ppid={}", getpid(), getppid());
            0
        }
        "true" => 0,
        "false" => 1,
        "demo" => {
            println!("[demo] seq 20 | count");
            run_line(b"seq 20 | count");
            println!("[demo] echo hello museos | upper | count");
            run_line(b"echo hello museos | upper | count");
            println!("[demo] seq 5");
            run_line(b"seq 5");
            0
        }
        "selftest" => selftest(),
        _ => return None,
    };
    Some(Builtin::Code(code))
}

// ---------------------------------------------------------------------------
// External execution: fork + (dup2 plumbing) + execve + waitpid
// ---------------------------------------------------------------------------

/// In the child: try to exec the stage's program. Never returns.
fn child_exec(toks: &Tokens, st: &Stage) -> ! {
    // NUL-terminated argv strings + pointer array, built on the
    // child's own stack (fork gave it a private copy).
    let mut strs = [[0u8; MAX_TOKEN_LEN + 1]; MAX_ARGS];
    let mut ptrs = [0u64; MAX_ARGS + 1];
    for i in 0..st.argc {
        let tok = toks.get(st.argv[i]);
        strs[i][..tok.len()].copy_from_slice(tok.as_bytes());
        ptrs[i] = strs[i].as_ptr() as u64;
    }
    ptrs[st.argc] = 0;
    let name = toks.get(st.argv[0]);
    // Candidate 1: as typed. Candidate 2: name + ".ELF".
    let mut path = [0u8; 96];
    path[..name.len()].copy_from_slice(name.as_bytes());
    let mut err = execve(&path, &ptrs);
    let base = name.rsplit('/').next().unwrap_or(name);
    if err < 0 && !base.contains('.') && name.len() + 4 < path.len() {
        path[name.len()..name.len() + 4].copy_from_slice(b".ELF");
        err = execve(&path, &ptrs);
    }
    println!("sh: exec {} failed (errno {})", name, err);
    exit(127)
}

/// Run one parsed line. Returns the last stage's exit code.
fn run_stages(toks: &Tokens, stages: &[Stage; MAX_STAGES], n: usize) -> i64 {
    // Single builtin without plumbing runs in the shell process.
    if n == 1
        && stages[0].in_tok.is_none()
        && stages[0].out_tok.is_none()
        && is_builtin(toks.get(stages[0].argv[0]))
    {
        return match run_builtin(toks, &stages[0]) {
            Some(Builtin::Code(c)) => c,
            Some(Builtin::Exit(c)) => exit(c),
            None => 0,
        };
    }

    let mut pids = [0i64; MAX_STAGES];
    let mut prev_read: i64 = -1;
    for i in 0..n {
        let st = &stages[i];
        let mut fds = [-1i32; 2];
        if i + 1 < n && pipe(&mut fds) < 0 {
            eprintln("sh: pipe failed");
            break;
        }
        let pid = fork();
        if pid == 0 {
            // Child: wire stdin/stdout, then builtin or exec.
            if prev_read >= 0 {
                dup2(prev_read, 0);
                close(prev_read);
            }
            if fds[1] >= 0 {
                dup2(fds[1] as i64, 1);
            }
            if fds[0] >= 0 {
                close(fds[0] as i64);
            }
            if fds[1] >= 0 {
                close(fds[1] as i64);
            }
            if let Some(tok) = st.in_tok {
                let fd = open_path(toks.get(tok), 0);
                if fd < 0 {
                    println!("sh: cannot open {} (errno {})", toks.get(tok), fd);
                    exit(1);
                }
                dup2(fd, 0);
                close(fd);
            }
            if let Some(tok) = st.out_tok {
                // O_WRONLY | O_CREAT | O_TRUNC
                let fd = open_path(toks.get(tok), 1 | 64 | 512);
                if fd < 0 {
                    println!("sh: cannot create {} (errno {})", toks.get(tok), fd);
                    exit(1);
                }
                dup2(fd, 1);
                close(fd);
            }
            if is_builtin(toks.get(st.argv[0])) {
                match run_builtin(toks, st) {
                    Some(Builtin::Code(c)) => exit(c),
                    Some(Builtin::Exit(c)) => exit(c),
                    None => exit(127),
                }
            }
            child_exec(toks, st);
        }
        if pid < 0 {
            eprintln("sh: fork failed");
            if fds[0] >= 0 {
                close(fds[0] as i64);
            }
            if fds[1] >= 0 {
                close(fds[1] as i64);
            }
            break;
        }
        pids[i] = pid;
        if prev_read >= 0 {
            close(prev_read);
        }
        if fds[1] >= 0 {
            close(fds[1] as i64);
        }
        prev_read = fds[0] as i64;
    }
    if prev_read >= 0 {
        close(prev_read);
    }
    // Reap every stage; report codes so pipelines are observable.
    let mut codes = [0i64; MAX_STAGES];
    for i in 0..n {
        if pids[i] > 0 {
            let mut status: i32 = 0;
            waitpid(pids[i], &mut status);
            codes[i] = status as i64;
        }
    }
    if n > 1 {
        let mut msg = [0u8; 96];
        let mut len = 0usize;
        let head = b"[sh] pipeline exit codes:";
        msg[..head.len()].copy_from_slice(head);
        len += head.len();
        for i in 0..n {
            let mut num = [0u8; 24];
            let s = fmt_i64(&mut num, codes[i]);
            msg[len] = b' ';
            len += 1;
            msg[len..len + s.len()].copy_from_slice(s.as_bytes());
            len += s.len();
        }
        msg[len] = b'\n';
        let _ = write_all(1, &msg[..len + 1]);
    } else if codes[0] != 0 {
        println!("[sh] exit code {}", codes[0]);
    }
    codes[n - 1]
}

fn fmt_i64(buf: &mut [u8; 24], v: i64) -> &str {
    let mut pos = buf.len();
    let mut v = v;
    let neg = v < 0;
    if neg {
        v = -v;
    }
    loop {
        pos -= 1;
        buf[pos] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    core::str::from_utf8(&buf[pos..]).unwrap_or("?")
}

fn run_line(line: &[u8]) -> i64 {
    let toks = match tokenize(line) {
        Some(t) if t.count > 0 => t,
        Some(_) => return 0,
        None => {
            eprintln("sh: line too long / too many tokens");
            return 2;
        }
    };
    match parse_stages(&toks) {
        Some((stages, n)) => run_stages(&toks, &stages, n),
        None => {
            eprintln("sh: syntax error (empty pipeline stage?)");
            2
        }
    }
}

// ---------------------------------------------------------------------------
// selftest: counted fork/pipe/exec/wait checks with negative cases
// ---------------------------------------------------------------------------

struct Tally {
    pass: u32,
    total: u32,
    pipe_bytes: u64,
}

fn check(t: &mut Tally, name: &str, ok: bool) {
    t.total += 1;
    if ok {
        t.pass += 1;
        println!("[selftest] ok   {}", name);
    } else {
        println!("[selftest] FAIL {}", name);
    }
}

static mut ISOLATION: u64 = 111;

fn selftest() -> i64 {
    let mut t = Tally {
        pass: 0,
        total: 0,
        pipe_bytes: 0,
    };
    let my_pid = getpid();
    println!("[selftest] shell pid={} ppid={}", my_pid, getppid());
    check(&mut t, "getpid > 0", my_pid > 0);

    // fork + waitpid: child exits 42, parent collects it once.
    let pid = fork();
    if pid == 0 {
        exit(42);
    }
    let mut status: i32 = 0;
    let reaped = waitpid(pid, &mut status);
    check(
        &mut t,
        "fork/waitpid exit code 42",
        pid > 0 && reaped == pid && status == 42,
    );

    // Child sees the shell as its parent.
    let pid = fork();
    if pid == 0 {
        exit(if getppid() == my_pid { 9 } else { 8 });
    }
    let mut status: i32 = 0;
    waitpid(pid, &mut status);
    check(&mut t, "child getppid == shell pid", status == 9);

    // Address-space isolation: child scribbles, parent unaffected.
    unsafe { ISOLATION = 111 };
    let pid = fork();
    if pid == 0 {
        unsafe { ISOLATION = 222 };
        exit(0);
    }
    let mut status: i32 = 0;
    waitpid(pid, &mut status);
    check(
        &mut t,
        "fork memory isolation (parent var still 111)",
        unsafe { ISOLATION } == 111,
    );

    // Pipe: child writes, parent reads to EOF, exit code collected.
    {
        let mut fds = [0i32; 2];
        let ok_pipe = pipe(&mut fds) == 0;
        let pid = fork();
        if pid == 0 {
            close(fds[0] as i64);
            write_all(fds[1] as u64, b"pipe-ok-1234");
            close(fds[1] as i64);
            exit(5);
        }
        close(fds[1] as i64);
        let mut got = [0u8; 64];
        let mut len = 0usize;
        loop {
            let n = read(fds[0] as u64, &mut got[len..]);
            if n <= 0 {
                break;
            }
            len += n as usize;
        }
        close(fds[0] as i64);
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        t.pipe_bytes += len as u64;
        check(
            &mut t,
            "pipe child->parent 12 bytes + EOF + exit 5",
            ok_pipe && &got[..len] == b"pipe-ok-1234" && status == 5,
        );
    }

    // dup2 + exec: child's stdout is the pipe, SEQ.ELF output flows.
    {
        let mut fds = [0i32; 2];
        pipe(&mut fds);
        let pid = fork();
        if pid == 0 {
            dup2(fds[1] as i64, 1);
            close(fds[0] as i64);
            close(fds[1] as i64);
            let path = b"SEQ.ELF\0";
            let a0 = b"seq\0";
            let a1 = b"5\0";
            let argv = [a0.as_ptr() as u64, a1.as_ptr() as u64, 0];
            let err = execve(path, &argv);
            println!("exec SEQ.ELF errno {}", err);
            exit(127);
        }
        close(fds[1] as i64);
        let mut got = [0u8; 64];
        let mut len = 0usize;
        loop {
            let n = read(fds[0] as u64, &mut got[len..]);
            if n <= 0 {
                break;
            }
            len += n as usize;
        }
        close(fds[0] as i64);
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        t.pipe_bytes += len as u64;
        check(
            &mut t,
            "dup2+exec SEQ.ELF 5 -> 10 pipe bytes",
            &got[..len] == b"1\n2\n3\n4\n5\n" && status == 0,
        );
    }

    // Big transfer: 20000 bytes through a 4096-byte ring (blocking
    // write/read flow control), checksum verified by the parent.
    {
        let mut fds = [0i32; 2];
        pipe(&mut fds);
        let pid = fork();
        if pid == 0 {
            close(fds[0] as i64);
            let mut chunk = [0u8; 1024];
            let mut sent = 0usize;
            while sent < 20_000 {
                let want = (20_000 - sent).min(chunk.len());
                for i in 0..want {
                    chunk[i] = ((sent + i) % 251) as u8;
                }
                if !write_all(fds[1] as u64, &chunk[..want]) {
                    exit(1);
                }
                sent += want;
            }
            close(fds[1] as i64);
            exit(0);
        }
        close(fds[1] as i64);
        let mut buf = [0u8; 1024];
        let (mut total, mut sum) = (0usize, 0u64);
        loop {
            let n = read(fds[0] as u64, &mut buf);
            if n <= 0 {
                break;
            }
            for &b in &buf[..n as usize] {
                sum += b as u64;
            }
            total += n as usize;
        }
        close(fds[0] as i64);
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        let expect: u64 = (0..20_000usize).map(|i| (i % 251) as u64).sum();
        t.pipe_bytes += total as u64;
        check(
            &mut t,
            "pipe 20000-byte transfer + checksum",
            total == 20_000 && sum == expect && status == 0,
        );
    }

    // dup: write through the duplicate after closing the original.
    {
        let mut fds = [0i32; 2];
        pipe(&mut fds);
        let dupfd = dup(fds[1] as i64);
        close(fds[1] as i64);
        write_all(dupfd as u64, b"dup!");
        close(dupfd);
        let mut got = [0u8; 16];
        let n = read(fds[0] as u64, &mut got);
        let eof = read(fds[0] as u64, &mut got);
        close(fds[0] as i64);
        t.pipe_bytes += if n > 0 { n as u64 } else { 0 };
        check(
            &mut t,
            "dup pipe write end + EOF after last close",
            dupfd >= 0 && n == 4 && &got[..4] == b"dup!" && eof == 0,
        );
    }

    // exec failure keeps the old image: child reports via exit code.
    {
        let pid = fork();
        if pid == 0 {
            let path = b"NOPE.ELF\0";
            let argv = [path.as_ptr() as u64, 0];
            let err = execve(path, &argv);
            exit(if err == -2 { 3 } else { 6 });
        }
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        check(&mut t, "exec missing file -> -ENOENT, child survives", status == 3);
    }
    {
        let pid = fork();
        if pid == 0 {
            let path = b"README.TXT\0";
            let argv = [path.as_ptr() as u64, 0];
            let err = execve(path, &argv);
            // -8 ENOEXEC with a disk; -2 if the disk is absent.
            exit(if err == -8 { 4 } else if err == -2 { 6 } else { 7 });
        }
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        check(
            &mut t,
            "exec non-ELF -> -ENOEXEC, child survives",
            status == 4 || status == 6,
        );
    }

    // Broken pipe: no readers -> -EPIPE, not a hang or panic.
    {
        let mut fds = [0i32; 2];
        pipe(&mut fds);
        close(fds[0] as i64);
        let n = write(fds[1] as u64, b"nobody listening");
        close(fds[1] as i64);
        check(&mut t, "write to readerless pipe -> -EPIPE (-32)", n == -32);
    }

    // Bad fds everywhere -> -EBADF.
    {
        let mut buf = [0u8; 4];
        let r = read(99, &mut buf);
        let w = write(99, b"x");
        let c = close(99);
        let d = dup(99);
        let d2 = dup2(99, 5);
        check(
            &mut t,
            "bad fd read/write/close/dup/dup2 -> -EBADF (-9)",
            r == -9 && w == -9 && c == -9 && d == -9 && d2 == -9,
        );
    }

    // Faulting child dies alone; parent collects 128+14 and lives.
    {
        let pid = fork();
        if pid == 0 {
            let v = unsafe { ptr::read_volatile(0x100000 as *const u8) };
            exit(v as i64);
        }
        let mut status: i32 = 0;
        waitpid(pid, &mut status);
        check(
            &mut t,
            "child ring-3 fault -> wait code 142, parent alive",
            status == 142,
        );
    }

    // No children left: waitpid -> -ECHILD.
    {
        let mut status: i32 = 0;
        let r = waitpid(-1, &mut status);
        check(&mut t, "waitpid with no children -> -ECHILD (-10)", r == -10);
    }

    println!(
        "[selftest] {}/{} checks passed, pipe bytes verified: {}",
        t.pass, t.total, t.pipe_bytes
    );
    if t.pass == t.total {
        0
    } else {
        1
    }
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

/// Read one line from stdin, echoing as we go (the kernel keyboard
/// ring does not echo; the kernel shell echoes for itself).
/// Returns None on EOF.
fn read_line(buf: &mut [u8]) -> Option<usize> {
    let mut len = 0usize;
    loop {
        let mut byte = [0u8; 1];
        let n = read(0, &mut byte);
        if n <= 0 {
            return if len > 0 { Some(len) } else { None };
        }
        match byte[0] {
            b'\n' | b'\r' => {
                let _ = write_all(1, b"\n");
                return Some(len);
            }
            0x08 | 0x7F => {
                if len > 0 {
                    len -= 1;
                    let _ = write_all(1, b"\x08 \x08");
                }
            }
            b if (0x20..=0x7E).contains(&b) => {
                if len < buf.len() {
                    buf[len] = b;
                    len += 1;
                    let _ = write_all(1, &[b]);
                }
            }
            _ => {}
        }
    }
}

fn rust_main(_argc: i64, _argv: *const *const u8) -> i64 {
    println!("[sh] MuseOS user shell (ring 3) pid={} ppid={}", getpid(), getppid());
    println!("[sh] fork/exec/pipe shell - 'help', 'demo', 'selftest', 'exit'");
    let mut line = [0u8; 256];
    loop {
        let _ = write_all(1, b"sh$ ");
        match read_line(&mut line) {
            Some(len) => {
                if len > 0 {
                    run_line(&line[..len]);
                }
            }
            None => {
                println!("[sh] EOF, exiting");
                return 0;
            }
        }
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
    let _ = write(2, b"[sh] panic!\n");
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
