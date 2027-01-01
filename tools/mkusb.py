#!/usr/bin/env python3
"""MuseOS USB 스틱 부팅 이미지 생성기 (0.25.0, 표준 라이브러리만).

GPT 디스크 이미지를 만든다:

    파티션 1  ESP (FAT16, EFI/BOOT/BOOTX64.EFI)   -- muse-os.img 내용
    파티션 2  데이터 (FAT16, 데모 ELF 등)          -- disk.img 내용

실 PC/Mac 펌웨어는 ESP의 fallback 경로(EFI/BOOT/BOOTX64.EFI)로
부팅하고, 커널은 같은 스틱의 데이터 파티션을 USB 대용량
스토리지로 찾아 마운트한다(ESP는 마운트 후보에서 제외됨).

사용법:
    python3 tools/mkusb.py <esp.img> <disk.img> <출력 muse-os-usb.img>

이미지를 USB 스틱에 쓰는 방법은 docs/REAL-HARDWARE.md 참고.
주의: 스틱 전체가 덮어써진다.
"""

import struct
import sys
import uuid
import zlib

SECTOR = 512
ALIGN = 2048  # 1 MiB 정렬 (섹터 단위)

ESP_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
DATA_TYPE = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
# 고정 GUID (빌드 재현성용)
DISK_GUID = uuid.UUID("4D555345-4F53-0001-0000-000000000001")
ESP_GUID = uuid.UUID("4D555345-4F53-0002-0000-000000000002")
DATA_GUID = uuid.UUID("4D555345-4F53-0003-0000-000000000003")


def align_up(n, a=ALIGN):
    return -(-n // a) * a


def gpt_header(current_lba, backup_lba, first_usable, last_usable,
               entries_lba, entries_crc):
    hdr = bytearray(SECTOR)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)   # revision 1.0
    struct.pack_into("<I", hdr, 12, 92)          # header size
    struct.pack_into("<Q", hdr, 24, current_lba)
    struct.pack_into("<Q", hdr, 32, backup_lba)
    struct.pack_into("<Q", hdr, 40, first_usable)
    struct.pack_into("<Q", hdr, 48, last_usable)
    hdr[56:72] = DISK_GUID.bytes_le
    struct.pack_into("<Q", hdr, 72, entries_lba)
    struct.pack_into("<I", hdr, 80, 128)         # entry count
    struct.pack_into("<I", hdr, 84, 128)         # entry size
    struct.pack_into("<I", hdr, 88, entries_crc)
    crc = zlib.crc32(bytes(hdr[:92])) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr)


def gpt_entry(type_guid, uniq_guid, first, last, name):
    e = bytearray(128)
    e[0:16] = type_guid.bytes_le
    e[16:32] = uniq_guid.bytes_le
    struct.pack_into("<Q", e, 32, first)
    struct.pack_into("<Q", e, 40, last)
    struct.pack_into("<Q", e, 48, 0)  # attributes
    encoded = name.encode("utf-16-le")[:72]
    e[56:56 + len(encoded)] = encoded
    return bytes(e)


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    esp_path, data_path, out_path = argv[1], argv[2], argv[3]
    with open(esp_path, "rb") as f:
        esp = f.read()
    with open(data_path, "rb") as f:
        data = f.read()
    if len(esp) % SECTOR or len(data) % SECTOR:
        print("mkusb: 입력 이미지가 512바이트 배수가 아닙니다", file=sys.stderr)
        return 1

    esp_sectors = len(esp) // SECTOR
    data_sectors = len(data) // SECTOR
    esp_first = ALIGN
    esp_last = esp_first + esp_sectors - 1
    data_first = align_up(esp_last + 1)
    data_last = data_first + data_sectors - 1
    # 백업 GPT: 엔트리 32섹터 + 헤더 1섹터, 1MiB 정렬로 마감
    last_usable = data_last
    backup_entries_lba = align_up(data_last + 1)
    backup_header_lba = backup_entries_lba + 32
    total_sectors = align_up(backup_header_lba + 1)
    first_usable = 34

    entries = bytearray(128 * 128)
    entries[0:128] = gpt_entry(ESP_TYPE, ESP_GUID, esp_first, esp_last,
                               "MUSEOS ESP")
    entries[128:256] = gpt_entry(DATA_TYPE, DATA_GUID, data_first,
                                 data_last, "MUSEOS DATA")
    entries_crc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF

    # 보호 MBR
    mbr = bytearray(SECTOR)
    mbr[446] = 0x00                    # boot indicator
    mbr[447:450] = b"\x00\x02\x00"     # CHS start (dummy)
    mbr[450] = 0xEE                    # GPT protective
    mbr[451:454] = b"\xff\xff\xff"     # CHS end (dummy)
    struct.pack_into("<I", mbr, 454, 1)
    struct.pack_into("<I", mbr, 458, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"

    with open(out_path, "wb") as f:
        f.truncate(total_sectors * SECTOR)  # sparse
        f.seek(0)
        f.write(bytes(mbr))
        f.seek(SECTOR)
        f.write(gpt_header(1, backup_header_lba, first_usable,
                           last_usable, 2, entries_crc))
        f.seek(2 * SECTOR)
        f.write(bytes(entries))
        f.seek(esp_first * SECTOR)
        f.write(esp)
        f.seek(data_first * SECTOR)
        f.write(data)
        f.seek(backup_entries_lba * SECTOR)
        f.write(bytes(entries))
        f.seek(backup_header_lba * SECTOR)
        f.write(gpt_header(backup_header_lba, 1, first_usable,
                           last_usable, backup_entries_lba, entries_crc))
    print("OK: %s (%d MiB, GPT: ESP LBA %d..%d, DATA LBA %d..%d)"
          % (out_path, total_sectors * SECTOR // (1024 * 1024),
             esp_first, esp_last, data_first, data_last))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
