# MuseOS 0.7.0 — Rust로 만든 진짜 커널

UEFI 펌웨어가 `BOOTX64.EFI`를 로드하면, 로더 단계에서 그래픽 모드와
메모리 맵을 확보한 뒤 **ExitBootServices로 펌웨어를 완전히 종료**하고
자체 커널로 기계를 인수합니다. 외부 크레이트는 하나도 쓰지 않습니다.

![MuseOS 부팅 화면](boot-screenshot-fat.png)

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
5. **유저 모드 (링 3)**: `syscall`/`sysret` 기반 시스템 콜과 프로세스별
   페이지 테이블. 유저 프로세스는 자기 코드/스택 페이지만 접근할 수 있고,
   커널 메모리·프레임버퍼·MMIO는 supervisor 전용으로 매핑돼 있어
   링 3에서 읽으려 하면 페이지 폴트로 그 태스크만 종료됩니다.
   컨텍스트 스위치 때 CR3, TSS.RSP0, syscall 커널 스택이 함께 교체됩니다.
6. **스토리지 (virtio-blk + FAT)**: PCI를 열거해 레거시 virtio-blk
   디바이스를 찾고, 폴링 방식 split virtqueue로 섹터를 읽어
   FAT12/16/32(읽기 전용, LFN·서브디렉터리·MBR 파티션 지원)를
   마운트합니다. 셸에서 `ls`/`cat`/`exec`으로 디스크 안의 ELF를
   링 3 프로세스로 실행할 수 있습니다.
7. **ELF 로더 + 유저 힙**: 커널이 ELF64(ET_EXEC/ET_DYN)를 직접 파싱·검증해
   세그먼트별 W^X 권한으로 매핑하고, argc/argv/envp/auxv를 스택에 얹어
   링 3으로 진입합니다. 유저 프로그램은 별도 Rust 크레이트
   (`userland/hello`, x86_64-unknown-none, 외부 크레이트 없음)로 빌드돼
   커널 이미지에 내장되며, `brk` 위에 free-list malloc/free 힙을
   구현해 힙 성장·병합·축소와 익명 `mmap`/`munmap`을 시연합니다.

## 명령어

`help` `about` `version` `info` `mem`(메모리 맵·프레임 통계)
`heap`(힙 통계 + alloc 데모) `uptime`(PIT 틱) `int3`(브레이크포인트
예외 핸들러 복구 테스트) `gfx` `time`(CMOS RTC) `echo` `clear`
`ps`(태스크 목록: 상태·틱·전환 횟수·진행 카운터)
`spawn`(데모 태스크 3개 시작: 바쁜 루프 alpha/beta + 1초마다 깨는 sleeper)
`kill <id>`(태스크 종료)
`user`(링 3 hello 프로그램: write/getpid/uptime/sleep/exit 시스템 콜)
`userbad`(링 3에서 커널 메모리 읽기 시도 → 폴트로 태스크만 종료)
`userbusy`(링 3 바쁜 루프: 선점 확인 + `kill` 대상)
`elf`(내장 hello.elf 실행: ELF 로더 + brk 힙 malloc/free + mmap 데모)
`elfbad`(손상된 ELF 3종이 로더 검증에서 거부되는지 확인)
`ls [경로]`(FAT 디스크 디렉터리 목록) `cat <파일>`(파일 출력)
`exec <파일> [인자...]`(디스크의 ELF를 링 3로 실행)
`reboot`(PS/2 컨트롤러 리셋)
`shutdown`(ACPI/QEMU 전원 포트)

선점 확인법: `spawn` 후 `ps`를 몇 번 실행하면, yield를 전혀 하지 않는
alpha/beta 양쪽의 PROGRESS 카운터가 모두 증가하고 sleeper가 1초마다
`[sleeper] wake`를 찍습니다. 그 와중에도 셸 입력은 계속 동작합니다.

스토리지 확인법: `make run`이 데이터 디스크(`disk.img`, FAT16)를
virtio-blk로 붙여 부팅합니다. 배너에 디스크 용량과 마운트된 FAT이
찍히고, `ls`로 HELLO.ELF/README.TXT/long-name.txt(LFN)/BIN을,
`cat README.TXT`로 파일 내용을, `exec HELLO.ELF`나
`exec BIN/HELLO.ELF`로 디스크에서 읽은 ELF 실행을 확인할 수
있습니다. 없는 파일이나 텍스트 파일 exec는 오류로 거부됩니다.

ELF 확인법: `elf`를 실행하면 Rust 유저 프로그램이 링 3에서
pid/argc/argv0를 찍고, malloc(100) → malloc(204800)으로 brk 힙을
키우고 체크섬을 검증한 뒤, free로 힙을 커널에 반납(brk 축소)하고,
mmap/munmap과 W+X mmap 거부까지 보여준 뒤 exit 코드 7로 종료합니다.
`elfbad`는 잘린 파일·잘못된 매직·W+X 세그먼트가 각각 거부 사유와
함께 표시됩니다.

유저 모드 확인법: `user`를 실행하면 링 3 프로그램이 시스템 콜만으로
pid/업타임을 찍고, 잘못된 포인터 write와 없는 시스템 콜이 각각
-14(EFAULT)/-38(ENOSYS)로 돌아오는 것까지 보여준 뒤 0.4초 간격으로
다섯 번 tick을 찍고 exit 코드 42로 종료합니다. `userbad`는 커널
메모리를 읽으려다 폴트로 죽고 셸은 멀쩡합니다. `ps`의 RING 열이
0(커널)/3(유저)을 구분합니다.

## 시스템 콜 ABI

`syscall` 명령 사용. `rax`=번호, `rdi`/`rsi`/`rdx`=인자,
반환값은 `rax`(음수면 -errno). 그 외 레지스터는 보존됩니다
(`rcx`/`r11`도 진입 스텁이 저장·복원).

| 번호 | 이름 | 인자 | 반환 |
|---|---|---|---|
| 0 | write | fd(1/2), buf, len(≤1024) | 쓴 바이트 수 / -9 EBADF / -14 EFAULT |
| 1 | getpid | - | 태스크 id |
| 2 | yield | - | 0 |
| 3 | sleep_ms | ms | 0 |
| 4 | exit | code | (돌아오지 않음) |
| 5 | uptime_ticks | - | 부팅 후 PIT 틱 |
| 6 | progress | - | `ps` PROGRESS 카운터 증가 후 값 |
| 7 | brk | 새 브레이크 주소(0=조회) | 새 브레이크 / 실패 시 기존 브레이크 |
| 8 | mmap | len, prot(1=R 2=W 4=X) | 주소 / -12 ENOMEM / -22 EINVAL(W+X 등) |
| 9 | munmap | addr, len | 0 / -22 EINVAL |

유저 포인터는 페이지 테이블을 직접 걸어 전 구간이 user 페이지인지
검증한 뒤 물리 주소로 복사합니다. 커널 포인터를 넘기면 폴트가 아니라
-EFAULT가 돌아옵니다.

유저 주소 공간 (프로세스별 PML4, 커널 매핑은 supervisor 전용으로 복제,
32MiB 윈도우):

- `0x8000000000`~ ELF 세그먼트 (text R-X, rodata R, data/bss RW+NX)
  또는 내장 asm 블롭 코드 페이지 (R-X)
- 이미지 끝 ~ +4MiB `brk` 힙 (RW, NX, 페이지 단위 성장/축소, 0으로 채움)
- `0x8010000000`~ 익명 `mmap` 영역 (스택 가드 전까지 bump 할당)
- `0x801FFB000` 가드 페이지 (미매핑)
- `0x801FFC000`~`0x8020000000` 스택 4페이지 (RW, NX, user)

ELF 로더 검증: ELF64/리틀엔디언/x86-64, ET_EXEC/ET_DYN(PIE는 로드
바이어스 재배치), PT_INTERP 거부, 프로그램 헤더·세그먼트 파일 범위,
filesz≤memsz, 정렬 합동, 유저 윈도우 안인지, W+X 세그먼트 거부,
진입점이 실행 가능 세그먼트 안인지, 세그먼트 겹침 거부. 어느 하나라도
어긋나면 패닉 없이 오류로 거부합니다 (`elfbad`로 확인 가능).
공유 페이지에 서로 다른 권한이 걸리면 역시 거부합니다.

치명적 CPU 예외(#PF/#GP/#DF 등)는 레지스터 덤프를 시리얼과 화면에
찍고 멈춥니다. 패닉도 마찬가지입니다. 단, 링 3에서 난 예외는 해당
유저 태스크만 종료하고 커널은 계속 돕니다.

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

- Rust (rustup) + 타깃 2개:
  `rustup target add x86_64-unknown-uefi x86_64-unknown-none`
  (뒤쪽은 유저랜드 ELF 빌드용)
- Python 3 — ESP 이미지 생성용 (표준 라이브러리만 사용, mtools 불필요)
- QEMU + UEFI 펌웨어
  - macOS: `brew install qemu` (edk2 펌웨어가 함께 설치됨)
  - Linux: `sudo apt install qemu-system-x86 ovmf`

```bash
make          # 유저랜드 ELF + 커널 빌드 + ESP/데이터 디스크 이미지 생성
make build    # BOOTX64.EFI만 빌드 (hello.elf 먼저 빌드)
make userland # 유저랜드 hello.elf만 빌드
make img      # ESP 이미지만 생성
make disk     # 데이터 디스크(disk.img, FAT16)만 생성
make run      # QEMU + UEFI 펌웨어로 부팅 (virtio-blk 데이터 디스크 포함)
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
  PS/2 키보드, 시리얼, 프레임·힙 할당자, RTC, 전원 제어,
  스케줄러, 유저 모드(syscall 진입 스텁, 프로세스별 페이지 테이블,
  ELF 매핑, brk/mmap, 내장 링 3 프로그램)
- `src/elf.rs` — ELF64 파서/검증 (매핑은 kernel.rs)
- `src/storage.rs` — PCI 열거, 레거시 virtio-blk 드라이버(폴링),
  FAT12/16/32 읽기 전용 파서 (LFN, 서브디렉터리, MBR 파티션)
- `userland/hello/` — 링 3 유저 프로그램 (Rust no_std, 자체 링커
  스크립트, syscall 래퍼, brk free-list 힙). 빌드 산출물
  `userland/hello.elf`는 커널에 내장되며 git에는 넣지 않습니다
- `src/font.rs` — 직접 그린 5×7 비트맵 폰트
- `Makefile` — macOS/Linux 공용 빌드·실행 (GNU make 3.81 호환)
- `tools/mkesp.py` — mtools 없이 FAT16 ESP 이미지를 만드는 Python 스크립트
- `tools/mkdisk.py` — 데이터 디스크(disk.img: HELLO.ELF, README.TXT,
  long-name.txt, BIN/)를 만드는 Python 스크립트

## 한계 (아직 없는 것)

- 가상 주소 공간은 여전히 identity 매핑 (KASLR·스택 가드 페이지 없음)
- APIC 대신 레거시 PIC, 단일 CPU, 태스크 스택 가드 페이지 없음
  (스택 하단 카나리로 감지만)
- 유저 프로그램은 내장 hello.elf와 디스크의 HELLO.ELF뿐
  (fork, 동적 링킹 없음). ELF는 정적 ET_EXEC/ET_DYN만,
  유저 힙은 brk 최대 4MiB, 파일 디스크립터는 콘솔 write만
- 스토리지는 레거시 virtio-blk(폴링) + FAT 읽기 전용만
  (쓰기, AHCI/NVMe/USB 스토리지, 현대 virtio 1.0 없음).
  `make run`은 `disable-modern=on`으로 레거시 인터페이스를 씁니다
- 마우스 입력, 네트워크 없음
- 프레임 할당자는 4GiB까지의 물리 메모리만 관리

## 다음 단계 로드맵

커널 고위 주소 매핑 → APIC 타이머 → PS/2 마우스 →
FAT 쓰기/open·read 시스템 콜 → fork/exec →
우선순위/멀티코어(SMP) 스케줄링
