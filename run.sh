#!/usr/bin/env bash
# QEMU + OVMF(UEFI 펌웨어)로 MuseOS 부팅
set -euo pipefail
cd "$(dirname "$0")"

OVMF_CODE=""
for p in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd; do
  [ -f "$p" ] && OVMF_CODE="$p" && break
done
[ -n "$OVMF_CODE" ] || { echo "OVMF를 찾을 수 없습니다: sudo apt install ovmf" >&2; exit 1; }

exec qemu-system-x86_64 \
  -machine q35 \
  -m 256M \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
  -drive format=raw,file=muse-os.img \
  -net none
