#!/usr/bin/env python3
"""MuseOS 데이터 디스크 이미지 생성기 (Python 표준 라이브러리만 사용).

FAT16 파일시스템 이미지를 직접 써서 macOS와 Linux에서 똑같이 동작한다.
커널의 virtio-blk + FAT 드라이버가 읽는 디스크이며, 내용은:

    /HELLO.ELF        유저랜드 hello (exec 데모)
    /FILEDEMO.ELF     파일 시스템 콜 + FAT 쓰기 데모
    /SH.ELF           유저랜드 셸 (fork/exec/파이프)
    /SEQ.ELF 등       coreutils 멀티콜 (SEQ/COUNT/CAT/ECHO/UPPER)
    /README.TXT       안내 텍스트 (cat 데모)
    /long-name.txt    LFN(긴 파일 이름) 테스트 파일
    /BIN/HELLO.ELF    서브디렉터리 안의 복사본
    /BIN/NOTE.TXT     서브디렉터리 텍스트
    /DYNHELLO.ELF 등  동적 링크 musl 데모 (PT_INTERP ld-musl)
    /LIB/ld-musl-x86_64.so.1, /LIB/libc.so, /LIB/libfoo.so
                      동적 링커 + 공유 라이브러리 (LFN)
    /ALT/libbar.so    기본 검색 경로 밖에 둔 라이브러리
                      (LD_LIBRARY_PATH=/alt 로만 찾힘, 0.16.0)

사용법:
    python3 tools/mkdisk.py <hello.elf> [filedemo.elf] [sh.elf] [tools.elf] <출력 이미지> [--size-mib 16]
"""

import argparse
import struct
import sys

SECTOR = 512
SECTORS_PER_CLUSTER = 2          # 1 KiB 클러스터
RESERVED_SECTORS = 1
NUM_FATS = 2
ROOT_ENTRIES = 512
MEDIA = 0xF8
# 고정 타임스탬프 (2026-12-20 00:00:00) — 빌드 재현성용
DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 20
DOS_TIME = 0

ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F

README_TXT = b"""\
MuseOS data disk (FAT16 on virtio-blk)
======================================
This file was read by the kernel's own FAT driver, straight off a
virtio-blk disk. No firmware, no external crates.

Try:
  ls                list this directory
  ls BIN            list the BIN subdirectory
  cat README.TXT    this file
  cat long-name.txt LFN (long file name) test
  exec HELLO.ELF    run the ELF program from disk (ring 3)
  exec BIN/HELLO.ELF hello from a subdirectory
  exec FILEDEMO.ELF file syscalls + FAT write demo (creates OUTPUT.TXT)
  cat OUTPUT.TXT    see what filedemo wrote
  rm OUTPUT.TXT     delete it again
  sh                userland shell (fork/exec/pipe), then:
                      seq 20 | count
                      echo hello | upper
                      demo / selftest / exit
                      helloc / cfile   C + musl libc demos
                      seq 20 | wc      C wc in a pipeline
                      netdemo          C sockets: DNS + HTTP + loopback
                      netdemo6         C IPv6 sockets: UDP6/TCP6 loopback
                      threads          C pthread: mutex/condvar/barrier
                      dynhello         dynamic musl + dlopen + file mmap
                      dynfoo           DT_NEEDED libfoo.so from /lib
                      dynbar           missing libbar.so: ld-musl error
                      paths            cwd/dirfd/envp checks (20)
                      spawn            posix_spawn/rename/symlink checks
                      spawn verify     re-check link after reboot
                      prio             priority scheduling checks + share
                      pgcache          page cache / demand paging checks
                      sigdemo          signals + job control checks
                      ttydemo          tty/pty + termios checks
                      sleep 30 & / jobs / fg / bg   shell job control
                      cd LIB / pwd / ls   shell cwd (0.16.0)
  net / ping 10.0.2.2 / ping6 fe80::1 / nslookup example.com
"""

LONG_NAME_TXT = b"""\
This file has a long file name (LFN): long-name.txt
Its 8.3 alias is LONG-N~1.TXT, but the kernel FAT driver
understands VFAT LFN entries and shows the real name in 'ls'.
"""

NOTE_TXT = b"""\
You are inside the BIN subdirectory.
exec BIN/HELLO.ELF runs the same program from here.
"""


def fat16_layout(total_sectors):
    root_dir_sectors = (ROOT_ENTRIES * 32) // SECTOR
    fat_sectors = 1
    while True:
        data_sectors = (
            total_sectors - RESERVED_SECTORS
            - NUM_FATS * fat_sectors - root_dir_sectors
        )
        clusters = data_sectors // SECTORS_PER_CLUSTER
        needed = -(-((clusters + 2) * 2) // SECTOR)
        if needed <= fat_sectors:
            return fat_sectors, clusters
        fat_sectors = needed


def dir_entry(name11, attr, cluster, size):
    assert len(name11) == 11
    entry = bytearray(32)
    entry[0:11] = name11
    entry[11] = attr
    struct.pack_into("<H", entry, 14, DOS_TIME)
    struct.pack_into("<H", entry, 16, DOS_DATE)
    struct.pack_into("<H", entry, 18, DOS_DATE)
    struct.pack_into("<H", entry, 22, DOS_TIME)
    struct.pack_into("<H", entry, 24, DOS_DATE)
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def lfn_checksum(name11):
    total = 0
    for b in name11:
        total = (((total & 1) << 7) | (total >> 1)) + b
        total &= 0xFF
    return total


def lfn_entries(long_name, name11):
    """VFAT LFN 엔트리들 (마지막 파트부터 역순으로 기록)."""
    encoded = [ord(c) for c in long_name] + [0x0000]
    while len(encoded) % 13:
        encoded.append(0xFFFF)
    parts = [encoded[i:i + 13] for i in range(0, len(encoded), 13)]
    checksum = lfn_checksum(name11)
    out = bytearray()
    for idx in range(len(parts) - 1, -1, -1):
        entry = bytearray(32)
        entry[0] = (idx + 1) | (0x40 if idx == len(parts) - 1 else 0)
        entry[11] = ATTR_LFN
        entry[12] = 0
        entry[13] = checksum
        chars = parts[idx]
        positions = list(range(1, 11, 2)) + list(range(14, 26, 2)) + \
            list(range(28, 32, 2))
        for pos, ch in zip(positions, chars):
            struct.pack_into("<H", entry, pos, ch)
        out += entry
    return bytes(out)


class Node:
    def __init__(self, name, data=None, children=None, long_name=None):
        self.name = name              # 표시 이름 (8.3 또는 LFN)
        self.data = data              # 파일이면 bytes, 디렉터리면 None
        self.children = children or []
        self.long_name = long_name    # LFN이 필요하면 표시 이름
        self.cluster = 0              # 할당된 첫 클러스터
        self.clusters = 0

    @property
    def is_dir(self):
        return self.data is None

    def name11(self):
        if "." in self.name and not self.is_dir:
            base, ext = self.name.rsplit(".", 1)
        else:
            base, ext = self.name, ""
        if self.long_name:
            # 8.3 별칭: LONG-N~1.TXT 형태
            clean = "".join(c for c in base.upper()
                            if c.isalnum() or c == "-")
            base = clean[:6] + "~1"
        return base.upper().ljust(8)[:8].encode("ascii") + \
            ext.upper().ljust(3)[:3].encode("ascii")


def build_image(root_children, size_mib):
    total_sectors = size_mib * 1024 * 1024 // SECTOR
    fat_sectors, clusters = fat16_layout(total_sectors)
    if not (4085 <= clusters <= 65524):
        raise ValueError(
            "이미지 크기 %dMiB는 FAT16 범위를 벗어납니다 (클러스터 %d개)"
            % (size_mib, clusters))
    cluster_bytes = SECTORS_PER_CLUSTER * SECTOR

    # 클러스터 할당: 디렉터리(1클러스터) + 파일 데이터, 깊이 우선
    next_cluster = [2]
    allocations = []  # (node, first_cluster, count)

    def allocate(node):
        if node.is_dir:
            node.clusters = 1
        else:
            node.clusters = max(1, -(-len(node.data) // cluster_bytes))
        node.cluster = next_cluster[0]
        next_cluster[0] += node.clusters
        allocations.append(node)
        for child in node.children:
            allocate(child)

    for child in root_children:
        allocate(child)
    if next_cluster[0] - 2 > clusters:
        raise ValueError("파일이 이미지에 들어가지 않습니다")

    img = bytearray(total_sectors * SECTOR)

    # --- 부트 섹터 (BPB) ---
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MUSEOS  "
    struct.pack_into("<H", bs, 11, SECTOR)
    bs[13] = SECTORS_PER_CLUSTER
    struct.pack_into("<H", bs, 14, RESERVED_SECTORS)
    bs[16] = NUM_FATS
    struct.pack_into("<H", bs, 17, ROOT_ENTRIES)
    struct.pack_into("<H", bs, 19, 0)
    bs[21] = MEDIA
    struct.pack_into("<H", bs, 22, fat_sectors)
    struct.pack_into("<H", bs, 24, 63)
    struct.pack_into("<H", bs, 26, 255)
    struct.pack_into("<I", bs, 28, 0)
    struct.pack_into("<I", bs, 32, total_sectors)
    bs[36] = 0x80
    bs[38] = 0x29
    struct.pack_into("<I", bs, 39, 0x4D555345)    # "MUSE"
    bs[43:54] = b"MUSEDATA   "
    bs[54:62] = b"FAT16   "
    bs[510:512] = b"\x55\xaa"
    img[0:SECTOR] = bs

    # --- FAT ---
    fat = bytearray(fat_sectors * SECTOR)
    struct.pack_into("<H", fat, 0, 0xFF00 | MEDIA)
    struct.pack_into("<H", fat, 2, 0xFFFF)
    for node in allocations:
        for i in range(node.clusters):
            cluster = node.cluster + i
            nxt = cluster + 1 if i + 1 < node.clusters else 0xFFFF
            struct.pack_into("<H", fat, cluster * 2, nxt)
    fat_start = RESERVED_SECTORS * SECTOR
    for n in range(NUM_FATS):
        off = fat_start + n * fat_sectors * SECTOR
        img[off:off + len(fat)] = fat

    root_start = fat_start + NUM_FATS * fat_sectors * SECTOR
    data_start = root_start + ROOT_ENTRIES * 32

    def cluster_offset(cluster):
        return data_start + (cluster - 2) * cluster_bytes

    def entries_for(children):
        out = bytearray()
        for child in children:
            if child.long_name:
                out += lfn_entries(child.long_name, child.name11())
            attr = ATTR_DIRECTORY if child.is_dir else ATTR_ARCHIVE
            size = 0 if child.is_dir else len(child.data)
            out += dir_entry(child.name11(), attr, child.cluster, size)
        return bytes(out)

    # --- 루트 디렉터리 ---
    root = bytearray()
    root += dir_entry(b"MUSEDATA   ", ATTR_VOLUME_ID, 0, 0)
    root += entries_for(root_children)
    img[root_start:root_start + len(root)] = root

    # --- 서브디렉터리 + 파일 데이터 ---
    def write_node(node, parent_cluster):
        if node.is_dir:
            body = bytearray()
            body += dir_entry(b".          ", ATTR_DIRECTORY,
                              node.cluster, 0)
            body += dir_entry(b"..         ", ATTR_DIRECTORY,
                              parent_cluster, 0)
            body += entries_for(node.children)
            off = cluster_offset(node.cluster)
            img[off:off + len(body)] = body
            for child in node.children:
                write_node(child, node.cluster)
        else:
            off = cluster_offset(node.cluster)
            img[off:off + len(node.data)] = node.data

    for child in root_children:
        write_node(child, 0)

    return bytes(img)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+",
                        help="hello.elf [filedemo.elf] [sh.elf] [tools.elf] 출력이미지")
    parser.add_argument("--helloc", help="musl C demo ELF (HELLOC.ELF)")
    parser.add_argument("--cfile", help="musl C file/fork demo ELF (CFILE.ELF)")
    parser.add_argument("--wc", help="musl C wc ELF (WC.ELF)")
    parser.add_argument("--netdemo", help="musl C sockets demo ELF (NETDEMO.ELF)")
    parser.add_argument("--netdemo6", help="musl C IPv6 sockets demo ELF (NETDEMO6.ELF)")
    parser.add_argument("--threads", help="musl pthread demo ELF (THREADS.ELF)")
    parser.add_argument("--paths", help="musl cwd/dirfd/envp demo ELF (PATHS.ELF)")
    parser.add_argument("--spawn", help="musl posix_spawn/rename/symlink demo ELF (SPAWN.ELF)")
    parser.add_argument("--prio", help="musl priority scheduling demo ELF (PRIO.ELF)")
    parser.add_argument("--pgcache", help="musl page cache demo ELF (PGCACHE.ELF)")
    parser.add_argument("--sigdemo", help="musl signals/job-control demo ELF (SIGDEMO.ELF)")
    parser.add_argument("--ttydemo", help="musl tty/pty/termios demo ELF (TTYDEMO.ELF)")
    parser.add_argument("--libbar", help="libbar.so for /ALT/libbar.so")
    parser.add_argument("--dynhello", help="dynamic musl demo ELF (DYNHELLO.ELF)")
    parser.add_argument("--dynfoo", help="dynamic libfoo demo ELF (DYNFOO.ELF)")
    parser.add_argument("--dynbar", help="missing-library demo ELF (DYNBAR.ELF)")
    parser.add_argument("--libfoo", help="libfoo.so for /LIB/libfoo.so")
    parser.add_argument("--libc", help="musl libc.so for /LIB/libc.so")
    parser.add_argument("--ldmusl", help="ld-musl for /LIB/ld-musl-x86_64.so.1")
    parser.add_argument("--size-mib", type=int, default=16,
                        help="이미지 크기 MiB (기본 16)")
    args = parser.parse_args(argv)

    filedemo_path = sh_path = tools_path = None
    if len(args.inputs) == 2:
        hello_path, image_path = args.inputs
    elif len(args.inputs) == 3:
        hello_path, filedemo_path, image_path = args.inputs
    elif len(args.inputs) == 4:
        hello_path, filedemo_path, sh_path, image_path = args.inputs
    elif len(args.inputs) == 5:
        hello_path, filedemo_path, sh_path, tools_path, image_path = args.inputs
    else:
        parser.error("hello.elf [filedemo.elf] [sh.elf] [tools.elf] 출력이미지 순서로 지정하세요")
    args.image = image_path

    def read_input(path):
        with open(path, "rb") as f:
            data = f.read()
        if not data:
            raise ValueError("입력 파일이 비어 있습니다: %s" % path)
        return data

    try:
        hello = read_input(hello_path)
        filedemo = read_input(filedemo_path) if filedemo_path else None
        sh = read_input(sh_path) if sh_path else None
        tools = read_input(tools_path) if tools_path else None
        helloc = read_input(args.helloc) if args.helloc else None
        cfile = read_input(args.cfile) if args.cfile else None
        wc = read_input(args.wc) if args.wc else None
        netdemo = read_input(args.netdemo) if args.netdemo else None
        netdemo6 = read_input(args.netdemo6) if args.netdemo6 else None
        threads = read_input(args.threads) if args.threads else None
        paths = read_input(args.paths) if args.paths else None
        spawn = read_input(args.spawn) if args.spawn else None
        prio = read_input(args.prio) if args.prio else None
        pgcache = read_input(args.pgcache) if args.pgcache else None
        sigdemo = read_input(args.sigdemo) if args.sigdemo else None
        ttydemo = read_input(args.ttydemo) if args.ttydemo else None
        libbar = read_input(args.libbar) if args.libbar else None
        dynhello = read_input(args.dynhello) if args.dynhello else None
        dynfoo = read_input(args.dynfoo) if args.dynfoo else None
        dynbar = read_input(args.dynbar) if args.dynbar else None
        libfoo = read_input(args.libfoo) if args.libfoo else None
        libc = read_input(args.libc) if args.libc else None
        ldmusl = read_input(args.ldmusl) if args.ldmusl else None
    except (OSError, ValueError) as e:
        print("mkdisk: %s" % e, file=sys.stderr)
        return 1

    tree = [
        Node("HELLO.ELF", data=hello),
        Node("README.TXT", data=README_TXT),
        Node("long-name.txt", data=LONG_NAME_TXT,
             long_name="long-name.txt"),
    ]
    if filedemo is not None:
        tree.append(Node("FILEDEMO.ELF", data=filedemo))
    if sh is not None:
        tree.append(Node("SH.ELF", data=sh))
    if tools is not None:
        # coreutils 멀티콜: 같은 ELF를 argv[0] 이름별로 복사
        for tool_name in ("SEQ", "COUNT", "CAT", "ECHO", "UPPER"):
            tree.append(Node(tool_name + ".ELF", data=tools))
    if helloc is not None:
        tree.append(Node("HELLOC.ELF", data=helloc))
    if cfile is not None:
        tree.append(Node("CFILE.ELF", data=cfile))
    if wc is not None:
        tree.append(Node("WC.ELF", data=wc))
    if netdemo is not None:
        tree.append(Node("NETDEMO.ELF", data=netdemo))
    if netdemo6 is not None:
        tree.append(Node("NETDEMO6.ELF", data=netdemo6))
    if threads is not None:
        tree.append(Node("THREADS.ELF", data=threads))
    if dynhello is not None:
        tree.append(Node("DYNHELLO.ELF", data=dynhello))
    if dynfoo is not None:
        tree.append(Node("DYNFOO.ELF", data=dynfoo))
    if dynbar is not None:
        tree.append(Node("DYNBAR.ELF", data=dynbar))
    if paths is not None:
        tree.append(Node("PATHS.ELF", data=paths))
    if spawn is not None:
        tree.append(Node("SPAWN.ELF", data=spawn))
    if prio is not None:
        tree.append(Node("PRIO.ELF", data=prio))
    if pgcache is not None:
        tree.append(Node("PGCACHE.ELF", data=pgcache))
    if sigdemo is not None:
        tree.append(Node("SIGDEMO.ELF", data=sigdemo))
    if ttydemo is not None:
        tree.append(Node("TTYDEMO.ELF", data=ttydemo))
    if libbar is not None:
        tree.append(Node("ALT", children=[
            Node("libbar.so", data=libbar, long_name="libbar.so"),
        ]))
    lib_children = []
    if ldmusl is not None:
        lib_children.append(Node("ld-musl-x86_64.so.1", data=ldmusl,
                                 long_name="ld-musl-x86_64.so.1"))
    if libc is not None:
        lib_children.append(Node("libc.so", data=libc,
                                 long_name="libc.so"))
    if libfoo is not None:
        lib_children.append(Node("libfoo.so", data=libfoo,
                                 long_name="libfoo.so"))
    if lib_children:
        tree.append(Node("LIB", children=lib_children))
    tree += [
        Node("BIN", children=[
            Node("HELLO.ELF", data=hello),
            Node("NOTE.TXT", data=NOTE_TXT),
        ]),
    ]
    try:
        img = build_image(tree, args.size_mib)
    except ValueError as e:
        print("mkdisk: %s" % e, file=sys.stderr)
        return 1

    with open(args.image, "wb") as f:
        f.write(img)
    print("OK: %s (%d bytes, FAT16, HELLO.ELF %d bytes + README.TXT + BIN/)"
          % (args.image, len(img), len(hello)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
