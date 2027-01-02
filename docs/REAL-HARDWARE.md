# MuseOS 실하드웨어 부팅 체크리스트 (0.25.0)

> **정직한 전제**: MuseOS는 지금까지 QEMU/TCG에서만 검증됐다.
> 실제 PC/Mac에서 부팅된 적은 없다. 이 문서는 "실기기에서
> 시도해볼 수 있는 상태"를 만드는 체크리스트이며, 성공을
> 보장하지 않는다. 실패하면 아래 "보고할 정보"를 모아달라.

## 1. USB 스틱 이미지 만들기

```sh
make usb-img        # muse-os-usb.img (GPT: ESP + 데이터 파티션)
```

이미지 구조:

| 파티션 | 내용 | 용도 |
|---|---|---|
| 1. ESP (FAT16) | `EFI/BOOT/BOOTX64.EFI` | 펌웨어가 fallback 경로로 부팅 |
| 2. 데이터 (FAT16) | 데모 ELF, README.TXT 등 | 커널이 USB 스토리지로 마운트 |

스틱에 쓰기 (**스틱 전체가 지워진다.** 디스크 번호를 반드시
두 번 확인할 것):

```sh
# macOS: diskutil list 로 /dev/diskN 확인 후
diskutil unmountDisk /dev/diskN
sudo dd if=muse-os-usb.img of=/dev/rdiskN bs=4m
diskutil eject /dev/diskN

# Linux: lsblk 로 /dev/sdX 확인 후
sudo dd if=muse-os-usb.img of=/dev/sdX bs=4M conv=fsync
sync
```

## 2. 펌웨어 설정

- **Secure Boot 끄기.** BOOTX64.EFI는 서명되지 않았다.
  Secure Boot가 켜져 있으면 펌웨어가 실행을 거부한다
  (보통 "Security Violation" 류 메시지). 서명/shim은 아직 없다.
- **UEFI 모드**로 부팅 (CSM/Legacy 아님). x86_64 UEFI 전용이다.
  Apple Silicon Mac은 아키텍처가 달라 부팅할 수 없다.
  Intel Mac은 Option 키 부팅 메뉴에서 "EFI Boot"를 고른다.
- 부팅 메뉴(F12/F8/Esc 등, 제조사별)에서 USB 스틱을 고른다.
- Fast Boot가 켜져 있으면 USB 열거가 늦어질 수 있다.
  안 보이면 Fast Boot를 끄고 다시 시도한다.

## 3. 부팅하면 보이는 것 (정상 경로)

1. 검은 화면에 `MuseOS 0.25.0 loader` + 단계 문구
   (GOP → ACPI RSDP → ExitBootServices).
   여기서 멈추면 마지막 문구가 멈춘 지점이다.
2. 데스크톱 + 셸 프롬프트 `museos>`.
3. 확인할 것:
   - `info` — 해상도, CPU 수, 시리얼 유무
   - `dmesg` — 드라이버가 찾은 것/경고 (사진 찍기 좋다)
   - `disks` — 데이터 파티션이 USB로 마운트됐는지
   - `usb` — 키보드/마우스/허브/스틱 트리
   - `ls`, `cat README.TXT`, `sh` 후 `helloc`, `ttydemo`
   - 키보드 입력(USB/PS/2), 마우스 드래그

## 4. 알려진 실기기 차이와 한계

- **입력**: USB HID(부트 프로토콜)와 PS/2만 지원.
  Bluetooth 키보드, 리포트 프로토콜 전용 장치는 안 된다.
  노트북 내장 키보드는 보통 PS/2 또는 USB로 붙어 동작할
  가능성이 높지만 보장하지 않는다.
- **스토리지**: AHCI(SATA)/NVMe/USB BOT. 데이터 볼륨은
  FAT16/32, 512바이트 논리 섹터만. 내장 디스크의 기존
  파티션은 마커 스코어링으로 고르므로, MuseOS 데이터가
  없는 볼륨은 마운트하지 않는다(쓰지 않는다). 단, 스틱의
  데이터 파티션에 쓴 파일은 실제로 스틱에 남는다.
- **네트워크**: Intel e1000/e1000e 계열(82574/82579/I217/
  I218/I219 등, 0.26.0)과 Realtek RTL8111/8168/8169/8161
  (0.27.0)을 지원한다. 둘 다 있으면 e1000을 먼저 쓴다.
  `net` 명령에 드라이버와 링크 상태가 보인다. 칩셋별 PHY
  워크어라운드/펌웨어 패치가 없어 특정 기기에서는 링크가
  안 될 수 있고, 그 경우 `dmesg`의 `[net] e1000` 또는
  `[net] r8169` 줄(디바이스 ID·링크 상태)을 보고해 달라.
  r8169 드라이버는 QEMU 모델이 없어 가짜 레지스터
  시뮬레이션(`r8169test`)으로만 검증된 상태라, 실기기에서
  링크·DHCP가 되는지가 첫 실증이 된다. rtl8139·8125
  (2.5GbE) 등 다른 NIC는 미지원이라 `net`이 비어 있는 게
  정상이다.
- **그래픽**: GOP 선형 프레임버퍼만. blt-only 모드만 있는
  펌웨어에서는 화면 없이 시리얼만 남는다(대부분의 실기기는
  선형 FB를 제공한다).
- **CPU**: xAPIC MMIO 사용(x2APIC 모드는 전환 시도).
  16코어까지, 4GiB 넘는 RAM은 프레임 할당기가 쓰지 않는다.
- **전원**: `shutdown`/`reboot`는 ACPI 포트/키보드 컨트롤러
  방식이라 실기기에서 안 꺼질 수 있다. 전원 버튼으로 끈다.
- **시계**: RTC를 읽는다. 시간대가 틀어져 보일 수 있다.

## 5. 실패 시 보고할 정보

- 기기 모델, 펌웨어(UEFI) 버전, Secure Boot/Fast Boot 설정
- 멈춘 단계: 펌웨어 부팅 메뉴에 스틱이 보이는지,
  로더 문구 마지막 줄, 데스크톱까지 갔는지
- `dmesg` 화면 사진 (또는 패닉 화면 — 부트 로그 꼬리가
  함께 표시된다)
- 키보드/마우스/스틱 연결 방식 (허브 경유 여부 포함)
- 내장 디스크 종류 (SATA/NVMe), RAM 크기, 화면 해상도

## 6. QEMU에서 먼저 확인하기

실기기 전에 같은 이미지를 QEMU USB 스틱으로 부팅해볼 수 있다:

```sh
make usb-img
# ESP+데이터가 한 스틱에 있는 구성 (실기기와 동일)
qemu-system-x86_64 -machine q35 -m 256M -smp 4 \
  -drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -device qemu-xhci -device usb-kbd -device usb-mouse \
  -drive if=none,format=raw,file=muse-os-usb.img,id=stick \
  -device usb-storage,drive=stick,bootindex=0
```
