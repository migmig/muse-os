#!/usr/bin/env python3
"""MuseOS ESP 디스크 이미지 생성기 (Python 표준 라이브러리만 사용).

mtools(mformat/mmd/mcopy) 없이 FAT16 파일시스템 이미지를 직접 써서
macOS와 Linux에서 똑같이 동작한다. 이미지 안에는
EFI/BOOT/BOOTX64.EFI 하나만 들어간다.

사용법:
    python3 tools/mkesp.py <BOOTX64.EFI> <출력 이미지> [--size-mib 64]
"""

import argparse
import struct
import sys

SECTOR = 512
SECTORS_PER_CLUSTER = 4          # 2 KiB 클러스터
RESERVED_SECTORS = 1
NUM_FATS = 2
ROOT_ENTRIES = 512
MEDIA = 0xF8
# 고정 타임스탬프 (2026-12-19 00:00:00) — 빌드 재현성용
DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 19
DOS_TIME = 0

ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20


def fat16_layout(total_sectors):
    """FAT16 레이아웃 계산. (fat_sectors, data_sectors, clusters) 반환."""
    root_dir_sectors = (ROOT_ENTRIES * 32) // SECTOR
    fat_sectors = 1
    while True:
        data_sectors = (
            total_sectors - RESERVED_SECTORS
            - NUM_FATS * fat_sectors - root_dir_sectors
        )
        clusters = data_sectors // SECTORS_PER_CLUSTER
        needed = -(-((clusters + 2) * 2) // SECTOR)  # ceil
        if needed <= fat_sectors:
            return fat_sectors, data_sectors, clusters
        fat_sectors = needed


def dir_entry(name11, attr, cluster, size):
    """32바이트 FAT 디렉터리 엔트리."""
    assert len(name11) == 11
    entry = bytearray(32)
    entry[0:11] = name11
    entry[11] = attr
    struct.pack_into("<H", entry, 14, DOS_TIME)   # 생성 시간
    struct.pack_into("<H", entry, 16, DOS_DATE)   # 생성 날짜
    struct.pack_into("<H", entry, 18, DOS_DATE)   # 접근 날짜
    struct.pack_into("<H", entry, 22, DOS_TIME)   # 수정 시간
    struct.pack_into("<H", entry, 24, DOS_DATE)   # 수정 날짜
    struct.pack_into("<H", entry, 26, cluster)    # 시작 클러스터 (하위)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def name83(name, ext):
    return name.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def build_image(efi_data, size_mib):
    total_sectors = size_mib * 1024 * 1024 // SECTOR
    fat_sectors, data_sectors, clusters = fat16_layout(total_sectors)
    if not (4085 <= clusters <= 65524):
        raise ValueError(
            "이미지 크기 %dMiB는 FAT16 범위를 벗어납니다 (클러스터 %d개)"
            % (size_mib, clusters))

    cluster_bytes = SECTORS_PER_CLUSTER * SECTOR
    file_clusters = -(-len(efi_data) // cluster_bytes)
    # 클러스터 2=EFI, 3=EFI/BOOT, 4..=파일 데이터
    if 2 + file_clusters > clusters:
        raise ValueError("BOOTX64.EFI가 이미지에 들어가지 않습니다")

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
    struct.pack_into("<H", bs, 19, 0)             # total16 (0이면 total32 사용)
    bs[21] = MEDIA
    struct.pack_into("<H", bs, 22, fat_sectors)
    struct.pack_into("<H", bs, 24, 63)            # sectors/track
    struct.pack_into("<H", bs, 26, 255)           # heads
    struct.pack_into("<I", bs, 28, 0)             # hidden sectors
    struct.pack_into("<I", bs, 32, total_sectors)
    bs[36] = 0x80                                 # drive number
    bs[38] = 0x29                                 # extended boot signature
    struct.pack_into("<I", bs, 39, 0x4D555345)    # volume id "MUSE"
    bs[43:54] = b"MUSEOS     "
    bs[54:62] = b"FAT16   "
    bs[510:512] = b"\x55\xaa"
    img[0:SECTOR] = bs

    # --- FAT (2개 동일하게) ---
    fat = bytearray(fat_sectors * SECTOR)
    struct.pack_into("<H", fat, 0, 0xFF00 | MEDIA)  # 클러스터 0
    struct.pack_into("<H", fat, 2, 0xFFFF)          # 클러스터 1 (EOC 마커)
    # 디렉터리 클러스터 2, 3은 각각 단일 클러스터 체인 종료
    struct.pack_into("<H", fat, 2 * 2, 0xFFFF)
    struct.pack_into("<H", fat, 3 * 2, 0xFFFF)
    for i in range(file_clusters):
        cluster = 4 + i
        nxt = cluster + 1 if i + 1 < file_clusters else 0xFFFF
        struct.pack_into("<H", fat, cluster * 2, nxt)
    fat_start = RESERVED_SECTORS * SECTOR
    for n in range(NUM_FATS):
        off = fat_start + n * fat_sectors * SECTOR
        img[off:off + len(fat)] = fat

    root_start = fat_start + NUM_FATS * fat_sectors * SECTOR
    data_start = root_start + ROOT_ENTRIES * 32

    def cluster_offset(cluster):
        return data_start + (cluster - 2) * cluster_bytes

    # --- 루트 디렉터리: 볼륨 레이블 + EFI ---
    root = bytearray()
    root += dir_entry(b"MUSEOS     ", ATTR_VOLUME_ID, 0, 0)
    root += dir_entry(name83("EFI", ""), ATTR_DIRECTORY, 2, 0)
    img[root_start:root_start + len(root)] = root

    # --- EFI 디렉터리: ., .., BOOT ---
    efi_dir = bytearray()
    efi_dir += dir_entry(b".          ", ATTR_DIRECTORY, 2, 0)
    efi_dir += dir_entry(b"..         ", ATTR_DIRECTORY, 0, 0)
    efi_dir += dir_entry(name83("BOOT", ""), ATTR_DIRECTORY, 3, 0)
    off = cluster_offset(2)
    img[off:off + len(efi_dir)] = efi_dir

    # --- EFI/BOOT 디렉터리: ., .., BOOTX64.EFI ---
    boot_dir = bytearray()
    boot_dir += dir_entry(b".          ", ATTR_DIRECTORY, 3, 0)
    boot_dir += dir_entry(b"..         ", ATTR_DIRECTORY, 2, 0)
    boot_dir += dir_entry(name83("BOOTX64", "EFI"), ATTR_ARCHIVE, 4,
                          len(efi_data))
    off = cluster_offset(3)
    img[off:off + len(boot_dir)] = boot_dir

    # --- 파일 데이터 ---
    off = cluster_offset(4)
    img[off:off + len(efi_data)] = efi_data

    return bytes(img)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("efi", help="입력 BOOTX64.EFI 경로")
    parser.add_argument("image", help="출력 ESP 이미지 경로")
    parser.add_argument("--size-mib", type=int, default=64,
                        help="이미지 크기 MiB (기본 64)")
    args = parser.parse_args(argv)

    try:
        with open(args.efi, "rb") as f:
            efi_data = f.read()
    except OSError as e:
        print("mkesp: %s" % e, file=sys.stderr)
        return 1
    if not efi_data:
        print("mkesp: 입력 파일이 비어 있습니다: %s" % args.efi,
              file=sys.stderr)
        return 1

    try:
        img = build_image(efi_data, args.size_mib)
    except ValueError as e:
        print("mkesp: %s" % e, file=sys.stderr)
        return 1

    with open(args.image, "wb") as f:
        f.write(img)
    print("OK: %s (%d bytes, FAT16 ESP, EFI/BOOT/BOOTX64.EFI %d bytes)"
          % (args.image, len(img), len(efi_data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
