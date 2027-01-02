# MuseOS Makefile — macOS (GNU make 3.81) / Linux 공용
#
#   make          커널 빌드 + ESP 이미지 생성 (기본)
#   make build    BOOTX64.EFI만 빌드 (유저랜드 hello.elf 먼저 빌드)
#   make userland 유저랜드 ELF만 빌드
#   make img      muse-os.img (FAT16 ESP) 생성
#   make disk     disk.img (FAT16 데이터 디스크, HELLO/FILEDEMO/SH/도구 ELF 포함) 생성
#   make usb-img  muse-os-usb.img (GPT: ESP+데이터, 실기기 USB 스틱용, 0.25.0)
#   make run      QEMU + UEFI 펌웨어(OVMF/edk2)로 부팅 (데이터 디스크 포함)
#   make clean    빌드 산출물 삭제 (musl 캐시는 clean-musl)
#   make help     도움말
#
# 환경변수 오버라이드:
#   OVMF_CODE / OVMF_VARS   UEFI 펌웨어 경로 직접 지정
#   ACCEL                   QEMU 가속 (kvm / hvf / tcg, 기본 자동 감지)
#   MEM                     게스트 메모리 (기본 256M)
#   QEMU_ARGS               QEMU 추가 인자 (예: QEMU_ARGS="-serial stdio")
#   NET                     user(기본, slirp 네트워크) / none(NIC 없이 부팅)
#   NIC                     virtio(기본) / e1000e / r8169 / rtl8139 / none (NIC 종류)
#                           r8169는 QEMU 모델이 없어 오류로 안내, rtl8139는 미지원 확인용
#   SMP                     게스트 CPU 수 (기본 4, SMP=1 단일 코어)
#   USB                     on(기본, xHCI+USB 키보드/마우스) / only(PS/2 제거, USB만) /
#                           hub(키보드/마우스를 허브 뒤에) / hub-only(허브+PS/2 제거) / none
#   DISK                    virtio(기본) / ahci / nvme / usb(USB 스틱) / usb-hub(허브 뒤 스틱) /
#                           none (데이터 디스크 연결 방식, 0.23.0/0.24.0)

TARGET  := x86_64-unknown-uefi
USER_TARGET := x86_64-unknown-none
HELLO_ELF := userland/hello.elf
HELLO_SRC := userland/hello/target/$(USER_TARGET)/release/hello
FILEDEMO_ELF := userland/filedemo.elf
FILEDEMO_SRC := userland/filedemo/target/$(USER_TARGET)/release/filedemo
SH_ELF := userland/sh.elf
SH_SRC := userland/sh/target/$(USER_TARGET)/release/sh
TOOLS_ELF := userland/tools.elf
TOOLS_SRC := userland/tools/target/$(USER_TARGET)/release/tools
C_ELFS := userland/c/helloc.elf userland/c/cfile.elf userland/c/wc.elf userland/c/netdemo.elf userland/c/netdemo6.elf userland/c/threads.elf userland/c/paths.elf userland/c/spawn.elf userland/c/prio.elf userland/c/pgcache.elf userland/c/sigdemo.elf userland/c/ttydemo.elf userland/c/dynhello.elf userland/c/dynfoo.elf userland/c/dynbar.elf
C_SRCS := userland/c/helloc.c userland/c/cfile.c userland/c/wc.c userland/c/netdemo.c userland/c/netdemo6.c userland/c/threads.c userland/c/paths.c userland/c/spawn.c userland/c/prio.c userland/c/pgcache.c userland/c/sigdemo.c userland/c/ttydemo.c userland/c/dynhello.c userland/c/dynfoo.c userland/c/dynbar.c userland/c/foo.c userland/c/foo.h userland/c/bar.c
EFI_SRC := target/$(TARGET)/release/muse-os.efi
EFI     := BOOTX64.EFI
IMG     := muse-os.img
DISK_IMG := disk.img
USB_IMG := muse-os-usb.img
comma := ,
VARS    := .ovmf-vars.fd
MEM     ?= 256M
# QEMU user networking (slirp): guest 10.0.2.15/24 via DHCP,
# gateway 10.0.2.2, DNS 10.0.2.3. NET=none boots without a NIC.
# Port forward example:
#   make run QEMU_ARGS="-netdev user,id=net0,hostfwd=tcp::18080-:8080"
# (then the built-in -netdev below must be replaced; simpler:
#  NET=none make run QEMU_ARGS="-netdev user,id=net0,hostfwd=tcp::18080-:8080 -device virtio-net-pci,netdev=net0,disable-modern=on")
NET     ?= user
# NIC model: virtio (legacy virtio-net-pci, default), e1000e
# (Intel 82574L, real-hardware driver path, 0.26.0), r8169
# (Realtek driver, 0.27.0 — QEMU has no r8169-family model, so
# this errors with an explanation instead of silently booting
# something else; verify with the in-kernel `r8169test`),
# rtl8139 (unsupported older Realtek, negative test only), none.
# NET=none still boots without any NIC and wins over NIC.
NIC     ?= virtio
# Guest CPUs: the kernel enumerates them from the ACPI MADT and
# boots APs via INIT-SIPI-SIPI. SMP=1 keeps the single-CPU path.
SMP     ?= 4
# USB (0.22.0 HID, 0.24.0 hub/storage): qemu-xhci + usb-kbd/
# usb-mouse. USB=only also drops the PS/2 controller (i8042=off)
# to prove USB-only input; USB=hub puts kbd/mouse behind a
# usb-hub, USB=hub-only does both; USB=none boots without a
# controller (PS/2 only, as before).
USB     ?= on
# Data disk attachment (0.23.0/0.24.0): virtio (legacy
# virtio-blk), ahci (ich9-ahci + ide-hd), nvme (NVMe namespace),
# usb (usb-storage stick on a root port), usb-hub (stick behind
# a usb-hub; needs USB != none), none. The ESP boot image stays
# on the default drive either way; the kernel picks the data
# volume over the ESP by scoring.
DISK    ?= virtio
PYTHON  ?= python3

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

# rustup으로 설치한 cargo가 PATH에 없을 수 있다 (특히 macOS 새 셸)
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: all build img disk usb-img run clean clean-musl help check-rust check-python userland c-userland

all: img disk

build: $(EFI)

# 유저랜드 ELF (hello는 커널에 include_bytes!로 내장, filedemo는 디스크행)
userland: $(HELLO_ELF) $(FILEDEMO_ELF) $(SH_ELF) $(TOOLS_ELF) $(C_ELFS)

# C + musl libc 데모 (Linux x86_64 + gcc 필요; 아니면 경고 후 건너뜀)
c-userland: $(C_ELFS)

$(C_ELFS): $(C_SRCS) tools/build-musl.sh
	sh tools/build-musl.sh

$(HELLO_ELF): userland/hello/src/main.rs userland/hello/Cargo.toml \
		userland/hello/linker.ld userland/hello/.cargo/config.toml | check-rust
	cd userland/hello && cargo build --release
	cp $(HELLO_SRC) $(HELLO_ELF)
	@echo "OK: $(HELLO_ELF)"

$(FILEDEMO_ELF): userland/filedemo/src/main.rs userland/filedemo/Cargo.toml \
		userland/filedemo/linker.ld userland/filedemo/.cargo/config.toml | check-rust
	cd userland/filedemo && cargo build --release
	cp $(FILEDEMO_SRC) $(FILEDEMO_ELF)
	@echo "OK: $(FILEDEMO_ELF)"

$(SH_ELF): userland/sh/src/main.rs userland/sh/Cargo.toml \
		userland/sh/linker.ld userland/sh/.cargo/config.toml | check-rust
	cd userland/sh && cargo build --release
	cp $(SH_SRC) $(SH_ELF)
	@echo "OK: $(SH_ELF)"

$(TOOLS_ELF): userland/tools/src/main.rs userland/tools/Cargo.toml \
		userland/tools/linker.ld userland/tools/.cargo/config.toml | check-rust
	cd userland/tools && cargo build --release
	cp $(TOOLS_SRC) $(TOOLS_ELF)
	@echo "OK: $(TOOLS_ELF)"

img: $(IMG)

$(EFI): src/main.rs src/kernel.rs src/elf.rs src/font.rs src/storage.rs src/net.rs src/usb.rs Cargo.toml .cargo/config.toml $(HELLO_ELF) $(SH_ELF) | check-rust
	cargo build --release
	cp $(EFI_SRC) $(EFI)
	@echo "OK: $(EFI)"

$(IMG): $(EFI) tools/mkesp.py | check-python
	$(PYTHON) tools/mkesp.py $(EFI) $(IMG)

disk: $(DISK_IMG)

# 실기기 USB 스틱 이미지 (0.25.0): GPT에 ESP 파티션(muse-os.img)과
# 데이터 파티션(disk.img)을 함께 넣는다. 쓰는 법은
# docs/REAL-HARDWARE.md 참고 (스틱 전체가 덮어써진다).
usb-img: $(USB_IMG)

$(USB_IMG): $(IMG) $(DISK_IMG) tools/mkusb.py | check-python
	$(PYTHON) tools/mkusb.py $(IMG) $(DISK_IMG) $(USB_IMG)

$(DISK_IMG): $(HELLO_ELF) $(FILEDEMO_ELF) $(SH_ELF) $(TOOLS_ELF) $(C_ELFS) tools/mkdisk.py | check-python
	@args=""; \
	[ -f userland/c/helloc.elf ] && args="$$args --helloc userland/c/helloc.elf"; \
	[ -f userland/c/cfile.elf ] && args="$$args --cfile userland/c/cfile.elf"; \
	[ -f userland/c/wc.elf ] && args="$$args --wc userland/c/wc.elf"; \
	[ -f userland/c/netdemo.elf ] && args="$$args --netdemo userland/c/netdemo.elf"; \
	[ -f userland/c/netdemo6.elf ] && args="$$args --netdemo6 userland/c/netdemo6.elf"; \
	[ -f userland/c/threads.elf ] && args="$$args --threads userland/c/threads.elf"; \
	[ -f userland/c/paths.elf ] && args="$$args --paths userland/c/paths.elf"; \
	[ -f userland/c/spawn.elf ] && args="$$args --spawn userland/c/spawn.elf"; \
	[ -f userland/c/prio.elf ] && args="$$args --prio userland/c/prio.elf"; \
	[ -f userland/c/pgcache.elf ] && args="$$args --pgcache userland/c/pgcache.elf"; \
	[ -f userland/c/sigdemo.elf ] && args="$$args --sigdemo userland/c/sigdemo.elf"; \
	[ -f userland/c/ttydemo.elf ] && args="$$args --ttydemo userland/c/ttydemo.elf"; \
	[ -f userland/c/libbar.so ] && args="$$args --libbar userland/c/libbar.so"; \
	[ -f userland/c/dynhello.elf ] && args="$$args --dynhello userland/c/dynhello.elf"; \
	[ -f userland/c/dynfoo.elf ] && args="$$args --dynfoo userland/c/dynfoo.elf"; \
	[ -f userland/c/dynbar.elf ] && args="$$args --dynbar userland/c/dynbar.elf"; \
	[ -f userland/c/libfoo.so ] && args="$$args --libfoo userland/c/libfoo.so"; \
	[ -f userland/c/.musl/prefix/lib/libc.so ] && args="$$args --libc userland/c/.musl/prefix/lib/libc.so"; \
	[ -f userland/c/.musl/prefix/lib/ld-musl-x86_64.so.1 ] && args="$$args --ldmusl userland/c/.musl/prefix/lib/ld-musl-x86_64.so.1"; \
	$(PYTHON) tools/mkdisk.py $$args $(HELLO_ELF) $(FILEDEMO_ELF) $(SH_ELF) $(TOOLS_ELF) $(DISK_IMG)

check-rust:
	@command -v cargo >/dev/null 2>&1 || { \
		echo "오류: cargo를 찾을 수 없습니다. Rust를 설치하세요:" >&2; \
		echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2; \
		exit 1; }
	@if command -v rustup >/dev/null 2>&1; then \
		for t in $(TARGET) $(USER_TARGET); do \
			rustup target list --installed | grep -qx "$$t" || { \
				echo "오류: Rust 타깃 $$t이(가) 없습니다. 설치하세요:" >&2; \
				echo "  rustup target add $$t" >&2; \
				exit 1; }; \
		done; \
	fi

check-python:
	@command -v $(PYTHON) >/dev/null 2>&1 || { \
		echo "오류: $(PYTHON)을 찾을 수 없습니다 (ESP 이미지 생성에 필요)." >&2; \
		echo "  macOS: brew install python3   Linux: sudo apt install python3" >&2; \
		exit 1; }

run: $(IMG) $(DISK_IMG)
	@command -v qemu-system-x86_64 >/dev/null 2>&1 || { \
		echo "오류: qemu-system-x86_64를 찾을 수 없습니다." >&2; \
		echo "  macOS: brew install qemu" >&2; \
		echo "  Linux: sudo apt install qemu-system-x86 ovmf" >&2; \
		exit 1; }
	@case "$(DISK)" in virtio|ahci|nvme|usb|usb-hub|none) ;; *) \
		echo "오류: DISK=$(DISK) — virtio/ahci/nvme/usb/usb-hub/none 중 하나여야 합니다." >&2; exit 1;; esac
	@case "$(USB)" in on|only|hub|hub-only|none) ;; *) \
		echo "오류: USB=$(USB) — on/only/hub/hub-only/none 중 하나여야 합니다." >&2; exit 1;; esac
	@case "$(NIC)" in virtio|e1000e|rtl8139|none) ;; r8169) \
		echo "오류: QEMU에는 r8169 계열 모델이 없습니다 (rtl8139만 있음, 다른 인터페이스)." >&2; \
		echo "  드라이버 검증은 부팅 후 셸에서 r8169test, 실기기 확인은 docs/REAL-HARDWARE.md 참조." >&2; exit 1;; *) \
		echo "오류: NIC=$(NIC) — virtio/e1000e/r8169/rtl8139/none 중 하나여야 합니다." >&2; exit 1;; esac
	@if [ "$(USB)" = none ]; then case "$(DISK)" in usb|usb-hub) \
		echo "오류: DISK=$(DISK)에는 USB 컨트롤러가 필요합니다 (USB=none과 함께 쓸 수 없음)." >&2; exit 1;; esac; fi
	@set -e; \
	code="$(OVMF_CODE)"; vars="$(OVMF_VARS)"; \
	brew_prefix=""; \
	if command -v brew >/dev/null 2>&1; then brew_prefix=$$(brew --prefix); fi; \
	if [ -z "$$code" ]; then \
		for p in \
			/usr/share/OVMF/OVMF_CODE_4M.fd \
			/usr/share/OVMF/OVMF_CODE.fd \
			/usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
			/usr/share/edk2/ovmf/OVMF_CODE.fd \
			/usr/share/qemu-kvm/OVMF_CODE.fd \
			/usr/share/qemu/OVMF.fd \
			$$brew_prefix/share/qemu/edk2-x86_64-code.fd \
			/opt/homebrew/share/qemu/edk2-x86_64-code.fd \
			/usr/local/share/qemu/edk2-x86_64-code.fd; do \
			if [ -f "$$p" ]; then code="$$p"; break; fi; \
		done; \
	fi; \
	if [ -z "$$code" ] || [ ! -f "$$code" ]; then \
		echo "오류: UEFI 펌웨어(OVMF/edk2)를 찾을 수 없습니다." >&2; \
		echo "  macOS: brew install qemu   (edk2 펌웨어가 함께 설치됩니다)" >&2; \
		echo "  Linux: sudo apt install ovmf" >&2; \
		echo "  또는 OVMF_CODE=/path/to/OVMF_CODE.fd make run" >&2; \
		exit 1; \
	fi; \
	if [ -z "$$vars" ]; then \
		guess=$$(echo "$$code" | sed 's/CODE/VARS/'); \
		if [ "$$guess" != "$$code" ] && [ -f "$$guess" ]; then vars="$$guess"; fi; \
	fi; \
	if [ -z "$$vars" ]; then \
		for p in \
			/usr/share/OVMF/OVMF_VARS_4M.fd \
			/usr/share/OVMF/OVMF_VARS.fd \
			/usr/share/edk2-ovmf/x64/OVMF_VARS.fd \
			/usr/share/edk2/ovmf/OVMF_VARS.fd \
			/usr/share/qemu-kvm/OVMF_VARS.fd \
			$$brew_prefix/share/qemu/edk2-i386-vars.fd \
			/opt/homebrew/share/qemu/edk2-i386-vars.fd \
			/usr/local/share/qemu/edk2-i386-vars.fd; do \
			if [ -f "$$p" ]; then vars="$$p"; break; fi; \
		done; \
	fi; \
	accel="$(ACCEL)"; cpu=""; \
	if [ -z "$$accel" ]; then \
		if [ "$(UNAME_S)" = "Linux" ] && [ "$(UNAME_M)" = "x86_64" ] && [ -w /dev/kvm ]; then \
			accel=kvm; cpu="-cpu host"; \
		elif [ "$(UNAME_S)" = "Darwin" ] && [ "$(UNAME_M)" = "x86_64" ]; then \
			accel=hvf; cpu="-cpu host"; \
		else \
			accel=tcg; cpu="-cpu qemu64"; \
		fi; \
	fi; \
	drives="-drive if=pflash,format=raw,readonly=on,file=$$code"; \
	if [ -n "$$vars" ] && [ -f "$$vars" ]; then \
		if [ ! -f "$(VARS)" ] || \
		   [ "$$(wc -c < "$(VARS)")" != "$$(wc -c < "$$vars")" ]; then \
			cp "$$vars" "$(VARS)"; \
		fi; \
		drives="$$drives -drive if=pflash,format=raw,file=$(VARS)"; \
	fi; \
	usb_args=""; \
	case "$(USB)" in \
	none) ;; \
	hub|hub-only) usb_args="-device qemu-xhci,id=xhci -device usb-hub,id=hub0,bus=xhci.0,port=1 -device usb-kbd,bus=xhci.0,port=1.1 -device usb-mouse,bus=xhci.0,port=1.2";; \
	*) usb_args="-device qemu-xhci,id=xhci -device usb-kbd -device usb-mouse";; \
	esac; \
	case "$(DISK)" in \
	usb) usb_args="$$usb_args -device usb-storage,drive=musedisk,bus=xhci.0,port=3";; \
	usb-hub) case "$(USB)" in \
		hub|hub-only) usb_args="$$usb_args -device usb-storage,drive=musedisk,bus=xhci.0,port=1.3";; \
		*) usb_args="$$usb_args -device usb-hub,id=hub0,bus=xhci.0,port=1 -device usb-storage,drive=musedisk,bus=xhci.0,port=1.1";; \
		esac;; \
	esac; \
	echo "QEMU: accel=$$accel smp=$(SMP) disk=$(DISK) usb=$(USB) nic=$(NIC) firmware=$$code"; \
	exec qemu-system-x86_64 \
		-machine q35$(if $(filter only hub-only,$(USB)),$(comma)i8042=off) -m $(MEM) -smp $(SMP) -accel $$accel $$cpu \
		$$drives \
		-drive format=raw,file=$(IMG) \
		$(if $(filter none,$(DISK)),,-drive if=none,format=raw,file=$(DISK_IMG),id=musedisk) \
		$(if $(filter virtio,$(DISK)),-device virtio-blk-pci,drive=musedisk,disable-modern=on) \
		$(if $(filter ahci,$(DISK)),-device ahci,id=ahci0 -device ide-hd,drive=musedisk,bus=ahci0.0) \
		$(if $(filter nvme,$(DISK)),-device nvme,drive=musedisk,serial=museos0) \
		$(if $(filter none,$(NET) $(NIC)),-net none,-netdev user,id=net0 $(if $(filter e1000e,$(NIC)),-device e1000e,netdev=net0,$(if $(filter rtl8139,$(NIC)),-device rtl8139,netdev=net0,-device virtio-net-pci,netdev=net0,disable-modern=on))) \
		$$usb_args \
		$(QEMU_ARGS)

clean:
	cargo clean 2>/dev/null || rm -rf target
	(cd userland/hello && cargo clean) 2>/dev/null || rm -rf userland/hello/target
	(cd userland/filedemo && cargo clean) 2>/dev/null || rm -rf userland/filedemo/target
	(cd userland/sh && cargo clean) 2>/dev/null || rm -rf userland/sh/target
	(cd userland/tools && cargo clean) 2>/dev/null || rm -rf userland/tools/target
	rm -f $(EFI) $(IMG) $(DISK_IMG) $(USB_IMG) $(VARS) $(HELLO_ELF) $(FILEDEMO_ELF) $(SH_ELF) $(TOOLS_ELF) $(C_ELFS) userland/c/libfoo.so userland/c/libbar.so

clean-musl:
	rm -rf userland/c/.musl

help:
	@echo "MuseOS — make 타깃"
	@echo "  make          커널 빌드 + ESP 이미지 생성 (기본)"
	@echo "  make build    BOOTX64.EFI만 빌드 (유저랜드 ELF 포함)"
	@echo "  make userland 유저랜드 ELF(hello/filedemo/sh/tools + C/musl)만 빌드"
	@echo "  make c-userland C + musl 데모만 빌드 (Linux x86_64 + gcc, musl 다운로드)" 
	@echo "  make img      muse-os.img (FAT16 ESP) 생성"
	@echo "  make disk     disk.img (FAT16 데이터 디스크) 생성"
	@echo "  make usb-img  muse-os-usb.img (GPT ESP+데이터, 실기기 USB 스틱용; docs/REAL-HARDWARE.md)"
	@echo "  make run      QEMU + UEFI 펌웨어로 부팅 (virtio-blk 디스크 + virtio-net user 네트워크)"
	@echo "                NET=none make run  # NIC 없이 부팅"
	@echo "                NIC=e1000e make run # Intel e1000e NIC로 부팅 (실기기 드라이버 경로)"
	@echo "                NIC=r8169 make run  # QEMU 모델 없음 안내 (드라이버 검증은 셸 r8169test)"
	@echo "                SMP=1 make run     # 단일 코어 부팅 (기본 SMP=4)"
	@echo "                USB=only make run  # PS/2 없이 USB 키보드/마우스만"
	@echo "                USB=hub make run   # 키보드/마우스를 USB 허브 뒤에 (hub-only=PS/2 제거 포함)"
	@echo "                USB=none make run  # xHCI 없이 PS/2만"
	@echo "                DISK=ahci make run # 데이터 디스크를 AHCI로 연결 (nvme/none도 가능)"
	@echo "                DISK=usb make run  # 데이터 디스크를 USB 스틱으로 (usb-hub=허브 뒤 스틱)"
	@echo "  make clean    빌드 산출물 삭제"
	@echo ""
	@echo "준비물:"
	@echo "  Rust:  rustup target add $(TARGET) $(USER_TARGET)"
	@echo "  QEMU:  macOS 'brew install qemu' / Linux 'sudo apt install qemu-system-x86 ovmf'"
	@echo "  Python 3 (ESP 이미지 생성, 표준 라이브러리만 사용)"
	@echo ""
	@echo "환경변수: OVMF_CODE, OVMF_VARS, ACCEL(kvm/hvf/tcg), MEM, SMP, NET, NIC, USB, DISK, QEMU_ARGS"
	@echo "  예) make run QEMU_ARGS=\"-serial stdio\"   # 시리얼 커널 로그"
