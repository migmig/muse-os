# MuseOS 0.4.0 — Rust로 만든 진짜 커널

UEFI 펌웨어가 `BOOTX64.EFI`를 로드하면, 로더 단계에서 그래픽 모드와
메모리 맵을 확보한 뒤 **ExitBootServices로 펌웨어를 완전히 종료**하고
자체 커널로 기계를 인수합니다. 외부 크레이트는 하나도 쓰지 않습니다.

![MuseOS 부팅 화면](boot-screenshot-sched.png)

## 부팅 흐름

1. **로더 단계 (UEFI)**: COM1 시리얼 초기화 → GOP(그래픽 출력 프로토콜)
   탐색·모드 설정(최대 1920×1080) → ACPI RSDP 위치 확인 →
   GetMemoryMap + ExitBootServices (맵 키 재시도 루프 포함)
2. **커널 단계**: 자체 GDT+TSS(더블 폴트용 IST 스택), IDT(예외 + IRQ),
   8259 PIC 리맵(벡터 32/40), PIT 100Hz 타이머(IRQ0),
   PS/2 키보드(IRQ1, 스캔코드 셋 1), 물리 프레임 할당자,
   힙 할당자(`alloc`의 Vec/String/Box 동작), 자체 페이지 테이블,
   시리얼 커널 로그
3. **셸**: GOP 프레임버퍼에 직접 그린 데스크톱 창 안에서 동작.
   입력은 펌웨어 콘솔이 아니라 PS/2 인터럽트 링 버퍼에서만 옵니다.
   작업 표시줄 업타임은 타이머 틱으로 매초 갱신됩니다.
4. **스케줄러**: 셸 자체가 태스크 0인 선점형 커널 스레드 스케줄러.
   PIT 100Hz 타이머 인터럽트가 5틱(50ms) 퀀텀마다 라운드로빈으로
   강제 전환하므로, yield 없이 바쁜 루프를 도는 태스크도 CPU를 뺏깁니다.
   태스크마다 32KiB 전용 커널 스택, `sleep`/`yield`/`kill` 지원,
   할 일이 없으면 idle 태스크가 `hlt`로 쉽니다.

## 명령어

`help` `about` `version` `info` `mem`(메모리 맵·프레임 통계)
`heap`(힙 통계 + alloc 데모) `uptime`(PIT 틱) `int3`(브레이크포인트
예외 핸들러 복구 테스트) `gfx` `time`(CMOS RTC) `echo` `clear`
`ps`(태스크 목록: 상태·틱·전환 횟수·진행 카운터)
`spawn`(데모 태스크 3개 시작: 바쁜 루프 alpha/beta + 1초마다 깨는 sleeper)
`kill <id>`(태스크 종료) `reboot`(PS/2 컨트롤러 리셋)
`shutdown`(ACPI/QEMU 전원 포트)

선점 확인법: `spawn` 후 `ps`를 몇 번 실행하면, yield를 전혀 하지 않는
alpha/beta 양쪽의 PROGRESS 카운터가 모두 증가하고 sleeper가 1초마다
`[sleeper] wake`를 찍습니다. 그 와중에도 셸 입력은 계속 동작합니다.

치명적 CPU 예외(#PF/#GP/#DF 등)는 레지스터 덤프를 시리얼과 화면에
찍고 멈춥니다. 패닉도 마찬가지입니다.

## 메모리 보호

- **자체 4단계 페이지 테이블** (identity 매핑): 커널 이미지는 PE 섹션별로
  `.text`=R-X, `.rdata`=R, `.data`=RW+NX. 그 외 RAM·프레임버퍼는 RW+NX
- **널 페이지 미매핑**: 주소 0 역참조는 #PF. 프레임 0은 할당하지 않음
- `EFER.NXE`, `CR0.WP`, CPU가 지원하면 `CR4.SMEP/SMAP/UMIP`
  (`info` 명령으로 활성 상태 확인)
- **힙**: 블록 헤더를 체크섬으로 봉인. 헤더 오염·이중 해제·힙 밖 포인터
  해제는 즉시 패닉
- **프레임 할당자**: 부팅 시 Conventional이었던 프레임만 해제 가능.
  예약 영역(펌웨어·ACPI·커널 이미지)과 이중 해제는 거부

5단계 페이징이 켜져 있거나 자신의 PE 헤더를 해석하지 못하면 경고를
시리얼에 남기고 펌웨어 페이지 테이블을 그대로 씁니다.

## 빌드 / 실행 (macOS · Linux 공용)

준비물:

- Rust (rustup) + UEFI 타깃: `rustup target add x86_64-unknown-uefi`
- Python 3 — ESP 이미지 생성용 (표준 라이브러리만 사용, mtools 불필요)
- QEMU + UEFI 펌웨어
  - macOS: `brew install qemu` (edk2 펌웨어가 함께 설치됨)
  - Linux: `sudo apt install qemu-system-x86 ovmf`

```bash
make          # 커널 빌드 + ESP 이미지(muse-os.img) 생성
make build    # BOOTX64.EFI만 빌드
make img      # ESP 이미지만 생성
make run      # QEMU + UEFI 펌웨어로 부팅
make clean    # 빌드 산출물 삭제
make help     # 도움말
```

`./build.sh`와 `./run.sh`도 그대로 쓸 수 있습니다 (내부적으로 make 호출).

시리얼 커널 로그를 보려면:

```bash
make run QEMU_ARGS="-serial stdio"
```

로더부터 커널 초기화, 셸 명령, 예외까지 전부 찍힙니다.
펌웨어 경로를 직접 지정하려면 `OVMF_CODE=... OVMF_VARS=... make run`,
가속 방식은 `ACCEL=kvm|hvf|tcg`로 강제할 수 있습니다 (기본 자동 감지:
Linux는 kvm, Intel Mac은 hvf).

**Apple Silicon Mac 주의**: 커널이 x86_64라 QEMU가 소프트웨어 에뮬레이션
(tcg)으로 돌립니다. 빌드는 네이티브 속도로 되지만 부팅·실행은 느립니다.

> macOS 경로는 Homebrew QEMU의 표준 펌웨어 위치
> (`$(brew --prefix)/share/qemu/edk2-x86_64-code.fd` 등)를 탐색하도록
> 작성했지만, 실제 Mac에서의 테스트는 아직 못 했습니다. Linux에서는
> 빌드부터 QEMU 부팅까지 검증했습니다.

실제 PC에서는 FAT32 USB에 `EFI/BOOT/BOOTX64.EFI`로 복사하면 부팅
메뉴에서 선택해 실행할 수 있습니다 (Secure Boot는 꺼야 할 수 있음).
PS/2 키보드가 없는 최신 노트북에서는 입력이 안 될 수 있습니다.

## 소스 구조

- `src/main.rs` — 로더, GOP 데스크톱/터미널 렌더링, 셸
- `src/kernel.rs` — GDT/IDT/인터럽트 스텁(global_asm), PIC/PIT,
  PS/2 키보드, 시리얼, 프레임·힙 할당자, RTC, 전원 제어
- `src/font.rs` — 직접 그린 5×7 비트맵 폰트
- `Makefile` — macOS/Linux 공용 빌드·실행 (GNU make 3.81 호환)
- `tools/mkesp.py` — mtools 없이 FAT16 ESP 이미지를 만드는 Python 스크립트

## 한계 (아직 없는 것)

- 가상 주소 공간은 여전히 identity 매핑 (KASLR·스택 가드 페이지 없음)
- APIC 대신 레거시 PIC, 유저 모드/프로세스 격리 없음 (커널 스레드만,
  단일 CPU, 태스크 스택 가드 페이지 없음 — 스택 하단 카나리로 감지만)
- 파일시스템 드라이버, 마우스 입력, 네트워크 없음
- 프레임 할당자는 4GiB까지의 물리 메모리만 관리

## 다음 단계 로드맵

커널 고위 주소 매핑 → APIC 타이머 → PS/2 마우스 →
ATA/NVMe 드라이버와 FAT 읽기 → 유저 모드와 시스템 콜 →
우선순위/멀티코어(SMP) 스케줄링
