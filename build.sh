#!/usr/bin/env bash
# MuseOS 빌드 + 부팅 가능한 ESP 디스크 이미지 생성
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

# 1) Rust UEFI 바이너리 빌드
cargo build --release
EFI=target/x86_64-unknown-uefi/release/muse-os.efi
cp "$EFI" BOOTX64.EFI

# 2) FAT ESP 이미지 생성 (64MiB) — EFI/BOOT/BOOTX64.EFI 배치
IMG=muse-os.img
rm -f "$IMG"
dd if=/dev/zero of="$IMG" bs=1M count=64 status=none
mformat -i "$IMG" -F ::
mmd -i "$IMG" ::/EFI
mmd -i "$IMG" ::/EFI/BOOT
mcopy -i "$IMG" BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI

echo "OK: BOOTX64.EFI ($(stat -c%s BOOTX64.EFI) bytes), $IMG ($(stat -c%s "$IMG") bytes)"
echo "QEMU 실행: ./run.sh"
