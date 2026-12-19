#!/bin/sh
# QEMU + UEFI 펌웨어로 MuseOS 부팅 — 실제 로직은 Makefile에 있다 (macOS/Linux 공용).
set -eu
cd "$(dirname "$0")"
exec make run "$@"
