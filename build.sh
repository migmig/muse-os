#!/bin/sh
# MuseOS 빌드 + ESP 이미지 생성 — 실제 로직은 Makefile에 있다 (macOS/Linux 공용).
set -eu
cd "$(dirname "$0")"
exec make "$@"
