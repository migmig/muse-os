# MuseOS 0.28.0 — Rust로 만든 진짜 커널

UEFI 펌웨어가 `BOOTX64.EFI`를 로드하면, 로더 단계에서 그래픽 모드와
메모리 맵을 확보한 뒤 **ExitBootServices로 펌웨어를 완전히 종료**하고
자체 커널로 기계를 인수합니다. 외부 크레이트는 하나도 쓰지 않습니다.

![MuseOS 네트워크 화면](boot-screenshot-net.png)

## 부팅 흐름

1. **로더 단계 (UEFI)**: COM1 시리얼 초기화 → GOP(그래픽 출력 프로토콜)
   탐색·모드 설정(1920×1080 이하 최대, 없으면 가장 작은 상위 모드) → ACPI RSDP 위치 확인 →
   GetMemoryMap + ExitBootServices (맵 키 재시도 루프 포함)
2. **커널 단계**: CPU별 자체 GDT+TSS(더블 폴트용 IST 스택), 공유 IDT
   (예외 + IRQ), ACPI MADT 파싱(RSDP→XSDT/RSDT→MADT)으로 CPU·Local
   APIC·IOAPIC 열거, Local APIC 타이머 100Hz(벡터 48, PIT로 캘리브레이션),
   키보드/마우스 IRQ는 IOAPIC 라우팅(8259 PIC는 마스크 오프),
   MADT가 없으면 PIC+PIT 단일 CPU로 폴백,
   PS/2 키보드(IRQ1, 스캔코드 셋 1), PS/2 마우스(IRQ12),
   물리 프레임 할당자,
   힙 할당자(`alloc`의 Vec/String/Box 동작), 자체 페이지 테이블,
   시리얼 커널 로그
3. **셸 + 창 관리자**: GOP 프레임버퍼에 그린 데스크톱에서 동작합니다.
   입력은 펌웨어 콘솔이 아니라 PS/2 인터럽트(키보드 IRQ1, 마우스
   IRQ12)와 USB HID(xHCI 폴링, 18번)에서 옵니다. 셸 창과 About 창을 타이틀 바 드래그로 옮기고,
   클릭으로 포커스/z-순서를 바꾸고, 빨강·노랑 점이나 작업 표시줄
   버튼으로 숨겼다 되돌릴 수 있습니다(초록 점은 셸 창 위치 초기화).
   렌더링은 배경 캐시 + 백버퍼 합성 + 더티 영역 blit이고, 커서는
   아래 픽셀을 저장/복원해 전체 화면을 다시 그리지 않습니다.
   작업 표시줄에는 창 버튼과 업타임이 매초 갱신됩니다.
4. **스케줄러 (SMP, 우선순위)**: 셸 자체가 태스크 0인 선점형
   스케줄러가 모든 온라인 CPU에서 돕니다. 전역 런큐 하나를
   스핀락으로 보호하는 방식이라(코어 ≤16, 태스크 ≤32에서는
   락이 병목이 아님) 마이그레이션은 공짜지만, 부하 분산은
   없습니다(16번의 우선순위 정책 참고). 각 CPU의 APIC
   타이머(100Hz)가 우선순위에 따라 강제 전환하고, 전역 틱 전진과
   sleeper 깨우기는 BSP만 맡은 뒤 유휴 CPU에 reschedule IPI를
   보냅니다. 태스크마다 32KiB 전용 커널 스택, `sleep`/`yield`/`kill`
   지원, CPU마다 고정된 idle 태스크가 `hlt`로 쉽니다. 컨텍스트
   스위치 중에는 스케줄러 락을 잡지 않습니다: 나가는 태스크는
   들어오는 태스크가 같은 CPU에서 최종 상태를 확정할 때까지
   Running으로 남아 다른 코어가 집어갈 수 없습니다.
5. **유저 모드 (링 3)**: `syscall`/`sysret` 기반 시스템 콜과 프로세스별
   페이지 테이블. 유저 프로세스는 자기 코드/스택 페이지만 접근할 수 있고,
   커널 메모리·프레임버퍼·MMIO는 supervisor 전용으로 매핑돼 있어
   링 3에서 읽으려 하면 페이지 폴트로 그 태스크만 종료됩니다.
   컨텍스트 스위치 때 CR3, TSS.RSP0, syscall 커널 스택이 함께 교체됩니다.
6. **스토리지 (virtio-blk/AHCI/NVMe + FAT)**: PCI를 열거해 레거시
   virtio-blk, AHCI(SATA), NVMe 디스크를 모두 찾고(전부 폴링,
   flush 포함, 19번) 그중 하나에 FAT12/16/32(LFN·서브디렉터리·
   슈퍼플로피/MBR/GPT 파티션 지원)를 마운트합니다. 셸에서 `ls`/`cat`/`exec`/`rm`/`mkdir`/`sync`을 쓸 수
   있고, 링 3 프로그램은 파일 시스템 콜로 직접 파일을 만들고
   쓰고 지웁니다. 쓴 내용은 디스크 이미지에 남아 재부팅 후에도
   보입니다.
7. **ELF 로더 + 유저 힙**: 커널이 ELF64(ET_EXEC/ET_DYN)를 직접 파싱·검증해
   세그먼트별 W^X 권한으로 매핑하고, argc/argv/envp/auxv를 스택에 얹어
   링 3으로 진입합니다. 유저 프로그램은 별도 Rust 크레이트
   (`userland/hello`, x86_64-unknown-none, 외부 크레이트 없음)로 빌드돼
   커널 이미지에 내장되며, `brk` 위에 free-list malloc/free 힙을
   구현해 힙 성장·병합·축소와 익명 `mmap`/`munmap`을 시연합니다.
8. **프로세스 (fork/exec/파이프) + 유저 셸**: `fork`는 주소 공간을
   COW로 공유하고(17번) fd 테이블을 상속하며,
   자식은 부모 레지스터 상태 그대로 `fork` 반환값 0으로 재개합니다.
   `execve`는 디스크의 ELF로 이미지를 교체하되 fd는 유지하고,
   실패하면 옛 이미지가 그대로 남습니다. `waitpid`는 좀비 슬롯에서
   종료 코드를 한 번만 회수합니다. 파이프는 4KiB 링 버퍼에
   reader/writer refcount를 달아 블로킹 read/write, 마지막 writer가
   닫히면 EOF, reader가 없으면 `-EPIPE`를 냅니다. 커널 셸에서 `sh`를
   치면 내장 유저 셸(`userland/sh`)이 포그라운드로 뜨고, 그 안에서
   `seq 20 | count` 같은 파이프라인과 `>`/`<` 리다이렉션이
   fork+dup2+exec+wait로 실제로 돕니다.
9. **musl libc (C 프로그램)**: 수정하지 않은 musl 1.2.5를 정적
   PIE(rcrt1 자체 재배치)로 링크한 진짜 C 프로그램이 돕니다.
   커널은 PT_DYNAMIC가 있는 ET_DYN 이미지를 Linux ABI 프로세스로
   표시하고, 그 프로세스의 syscall만 Linux x86_64 번호/시맨틱
   호환 레이어로 보냅니다(기존 Rust 유저랜드는 Muse ABI 그대로).
   TLS는 `arch_prctl(ARCH_SET_FS)` + 태스크별 FS 베이스 저장/복원,
   mallocng는 `mmap(PROT_NONE)`+`mprotect`, stdio는
   readv/writev/ioctl(TCGETS·TIOCGWINSZ)로 돕니다. auxv에는
   AT_PHDR/PHENT/PHNUM, AT_PAGESZ, AT_RANDOM(스택 카나리),
   AT_HWCAP, AT_ENTRY, uid/gid(전부 0)가 들어갑니다. 디스크의
   `helloc`(printf/malloc/TLS/time/uname/readdir, 검사 23개),
   `cfile`(stdio 파일 IO + fork/pipe/waitpid + WC exec, 검사
   18개), `wc`(C판 coreutils, `seq 20 | wc`),
   `netdemo`(소켓 검사 11개)가 데모입니다.
10. **네트워크 (virtio-net/e1000e/r8169 + TCP/IP)**: PCI에서 NIC를
   찾아(선택 규칙과 실기기 드라이버는 22·23번) 폴링하는 `netd` 커널 스레드가
   Ethernet/ARP/IPv4/ICMP, DHCP 클라이언트, UDP, DNS A 레코드
   해석(CNAME 추적 포함), TCP 클라이언트/서버를 직접 구현합니다.
   QEMU user networking(slirp)에서는 DHCP로 보통
   `10.0.2.15/24`, 게이트웨이 `10.0.2.2`, DNS `10.0.2.3`을 받고,
   DHCP가 끝내 실패하면 같은 값을 정적 폴백으로 쓰되 `net`
   명령에 `static fallback`이라고 정직하게 표시합니다. TCP는
   handshake, 순서 보장, 고정 RTO 재전송과 중복 ACK 기반 빠른
   재전송, FIN 종료, listen/accept를 지원하지만 혼잡 제어,
   윈도우 스케일링, SACK, 타임스탬프는 없습니다. 수신 체크섬이
   틀린 IP/TCP/UDP 패킷은 버립니다. NIC가 없으면 네트워크만
   비활성화되고 나머지 기능은 그대로 동작합니다.
11. **APIC + SMP (멀티코어)**: ACPI MADT에서 CPU/APIC를 열거해
   (하드코딩 없음, 최대 16코어) AP들을 INIT-SIPI-SIPI와 실모드→
   보호모드→롱모드 트램펄린(0x8000, 기동 후 언맵 + TLB shootdown
   IPI)으로 깨웁니다. CPU마다 GDT/TSS/DF 스택과 per-CPU 데이터가
   있고, syscall 진입은 CPU별 LSTAR 스텁 클론이 자기 per-CPU
   슬롯의 커널 스택으로 전환합니다(GS/swapgs 없음). IPI는
   reschedule(벡터 49), TLB shootdown(50, mprotect/munmap/트램펄린
   언맵에서 실제 사용), halt(253, 패닉/치명 예외/재부팅 시 다른
   코어 정지)를 씁니다. 동기화는 전부 인터럽트 오프 스핀락입니다:
   스케줄러(SCHED), 파이프(PIPE, 순서 SCHED→PIPE), 힙, 프레임,
   디스크/FAT, 네트워크, 콘솔/프레임버퍼, 시리얼(최내측, 유계 스핀).
   락을 잡은 채 잠들거나 IPI ack를 기다리지 않는 것이 규칙입니다.
   `make run` 기본이 `-smp 4`이고 `SMP=1`이면 단일 코어로
   부팅합니다(APIC 타이머/IOAPIC 경로는 그대로 탑니다).
12. **pthread 스레드**: 수정하지 않은 musl `pthread_create`가
   `clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|
   CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|
   CLONE_CHILD_CLEARTID)`로 진짜 스레드를 만듭니다. 프로세스는
   공유 객체(주소 공간·fd 테이블·brk/mmap 상태·프레임 소유권,
   프로세스 락으로 보호)이고 스레드는 그 위의 태스크입니다:
   같은 페이지 테이블, 스레드별 스택(musl이 mmap)과 TLS(FS
   베이스), `getpid`=tgid(리더 태스크 id), `gettid`=태스크 id.
   `futex`는 (tgid, 주소) 키의 실제 대기 큐로
   WAIT/WAIT_BITSET/WAKE/WAKE_BITSET/REQUEUE/CMP_REQUEUE와
   상대·절대(모노토닉/실시간) 타임아웃을 지원해 musl의
   mutex/condvar/rwlock/barrier가 그 위에서 돕니다. `exit`은
   스레드만, `exit_group`은 프로세스 전체를 종료하고, 종료 시
   clear_child_tid를 0으로 지우고 futex wake해서
   `pthread_join`과 musl 스레드 리스트 락 해제가 동작합니다.
   리더가 먼저 종료하면 좀비 공개를 마지막 스레드까지 미뤄
   tgid 재사용과 조기 waitpid 회수를 막습니다. 한 스레드의
   치명적 폴트는 프로세스 전체를 종료합니다(Linux의
   fatal signal to group 시맨틱, 핸들러가 없으므로).
   `execve`는 다른 스레드를 먼저 종료시키고(체크포인트:
   링 3 틱·시스템 콜 진입·futex/sleep 웨이크업) 이미지를
   교체하며 fd와 tgid는 유지합니다. 멀티스레드 `fork`는 호출
   스레드만 복사합니다. fd 테이블은 예약 슬롯 방식으로 동시
   open 경합을 막고 파일 오프셋은 델타로 갱신해 스레드 간
   공유 오프셋이 유지됩니다. 디스크의 `threads` 데모가
   병렬 합산·mutex 카운터(4×25000=100000)·condvar
   생산자/소비자·TLS 격리·barrier·detached·trylock EBUSY·
   timedwait ETIMEDOUT까지 17개 검사를 셉니다.

13. **동적 링킹 (ld-musl)**: PT_INTERP가 있는 동적 링크 musl
   프로그램이 실제로 돕니다. 커널 ELF 로더가 인터프리터 경로를
   디스크에서 찾아(경로 그대로 → `/lib/<basename>` → 루트
   `<basename>` 순, 대소문자 무시 LFN 매칭) 메인 이미지와 함께
   같은 주소 공간에 매핑합니다: 메인 이미지는 윈도우 시작,
   인터프리터는 +8MiB(`0x8000800000`), 진입점은 인터프리터
   엔트리이고 auxv에 AT_PHDR/PHENT/PHNUM(메인 프로그램),
   AT_BASE(인터프리터 로드 베이스), AT_ENTRY(메인 엔트리),
   AT_EXECFN, AT_SECURE=0, uid/gid가 들어갑니다. 인터프리터
   자체는 PT_INTERP 없는 동적 PIE여야 합니다. 디스크 `/LIB`에
   `ld-musl-x86_64.so.1`과 `libc.so`(같은 musl 빌드 산출물,
   각각 약 780KiB)와 직접 만든 `libfoo.so`가 LFN으로 들어갑니다.
   ld-musl은 DT_NEEDED를 자기 자신(libc.so)과
   LD_LIBRARY_PATH(기본값 /lib, execve envp로 변경 가능 — 14번)
   및 기본 경로
   `/lib:/usr/local/lib:/usr/lib`에서 해결하고, 공유 라이브러리를
   파일 `mmap(MAP_PRIVATE)` + `MAP_FIXED` 세그먼트 재매핑으로
   올립니다. 0.19.0부터 이 매핑은 페이지 캐시를 거치는
   수요 페이징입니다(17번): ld-musl이 실제로 만지는 페이지만
   폴트로 들어오고, 두 번째 실행은 캐시 히트로 디스크 읽기가
   줄어듭니다. 힌트 주소는 무시(bump 할당), 매핑당 상한
   4MiB, W^X 유지. st_ino는
   디렉터리 엔트리 위치에서 만들어 파일마다 다릅니다
   (ld-musl이 (st_dev, st_ino)로 이미 로드한 라이브러리를
   구분하므로 필수). 데모: `dynhello`(libc.so만 링크,
   printf/malloc + dlopen/dlsym/dlclose + 없는 라이브러리
   dlerror + 파일 mmap, 검사 16개), `dynfoo`(DT_NEEDED
   libfoo.so: PLT 호출·생성자·전역 변수 양방향·라이브러리 안
   TLS, 검사 7개), `dynbar`(기본 검색 경로 밖에 있는
   /ALT/libbar.so 링크: 기본 환경에서는 ld-musl 오류 메시지와
   종료 코드 127로 우아하게 실패하고 셸은 생존,
   LD_LIBRARY_PATH=/alt면 실행됨 — 14번).
14. **cwd/dirfd + execve envp**: 프로세스마다 현재 작업
   디렉터리(cwd)가 있습니다. 열린 파일/디렉터리 핸들이 연
   시점의 정규화된 절대 경로를 보유하므로 dirfd 상대 해석이
   되고, 모든 경로 인자는 cwd(또는 dirfd) 기준으로
   정규화됩니다(`.`/`..`/중복 슬래시 처리, 루트 위로는 못
   올라감, 경로 상한 255바이트). Linux 레이어는
   chdir/fchdir/getcwd와 openat/newfstatat/mkdirat/
   unlinkat(AT_REMOVEDIR 포함)/readlinkat/faccessat의 dirfd
   규칙(절대 경로는 dirfd 무시, AT_FDCWD는 cwd, 파일 fd는
   ENOTDIR, 없는 fd는 EBADF)을 정확히 따르고, rmdir(빈
   디렉터리만, 아니면 ENOTEMPTY)도 생겼습니다. cwd는 fork로
   상속되고 exec에서 유지되며 스레드가 공유합니다(CLONE_FS).
   execve의 envp는 실제로 전달됩니다: 호출자 변수가 키별로
   우선하고, 없는 키만 기본값 HOME=/, PATH=/, MUSEOS=0.20,
   LD_LIBRARY_PATH=/lib로 채우는 병합 규칙입니다(빈 값도
   "설정됨"으로 쳐서 LD_LIBRARY_PATH=면 ld-musl 기본 경로만
   사용). 상한은 argv 16개, env 32개·개당 512바이트,
   argv+env 합계 8KiB이며 넘으면 E2BIG로 거부하고 옛
   이미지를 유지합니다. 그래서 LD_LIBRARY_PATH=/alt로
   exec하면 /ALT/libbar.so를 찾아 dynbar가 실제로 돕니다.
   유저 셸에 `cd`/`pwd` 빌트인이 생겼고 `ls` 기본값이
   cwd(`.`)가 됐습니다. 데모 `paths`(musl 정적 PIE, 검사
   20개)가 chdir/getcwd 왕복, `..` 정규화와 루트 클램프,
   ENOENT/ENOTDIR/EBADF 음성 케이스, openat(dirfd)와
   `../` 탈출, fchdir, mkdir+unlinkat(AT_REMOVEDIR) 왕복,
   fork cwd 상속, envp 병합(자식 getenv 확인),
   LD_LIBRARY_PATH 변경으로 dynbar 성공/실패 전환, E2BIG를
   셉니다.

![MuseOS paths 화면](boot-screenshot-paths.png)

15. **posix_spawn + rename + 심볼릭 링크**: 수정하지 않은
   musl의 `posix_spawn`/`posix_spawnp`가 돕니다. musl은
   `clone(CLONE_VM|CLONE_VFORK|SIGCHLD)`로 자식을 만들고 그
   안에서 파일 액션(open/close/dup2/chdir/fchdir)과 속성
   (SETSID/SETPGROUP/SETSIGMASK/SETSIGDEF/RESETIDS)을 적용한
   뒤 execve하며, 실패는 CLOEXEC 파이프로 부모에 errno를
   돌려줍니다. 커널은 이 clone을 **준비된 스택 위에서 도는
   fork-copy**로 구현합니다 — 진짜 vfork처럼 주소 공간을
   공유하거나 부모를 멈추지 않으므로 자식의 쓰기가 부모에
   보이지 않는, 더 안전한 쪽으로의 의도적 차이입니다(자식은
   execve 전에 자기 스택/인자만 만지므로 musl 경로에서는
   차이가 드러나지 않습니다). 파일 액션 리다이렉션, envp,
   cwd 상속/addchdir, PATH 탐색(spawnp, 기본 PATH=/), 없는
   프로그램의 ENOENT 반환이 동작합니다. 세션/프로세스
   그룹/uid는 아직 없어 setsid/setpgid/setuid 계열은
   수용만 하고 0을 반환합니다(단일 사용자, uid 0).
   `rename`/`renameat`/`renameat2`(RENAME_NOREPLACE만;
   EXCHANGE/WHITEOUT는 EINVAL)는 같은 디렉터리/다른
   디렉터리 이동, 파일 덮어쓰기, 디렉터리 이동(내용과 `..`
   갱신 포함), 자기 하위로는 EINVAL, 파일→디렉터리 EISDIR,
   디렉터리→파일 ENOTDIR, 비어 있지 않은 디렉터리 덮어쓰기
   ENOTEMPTY를 따릅니다. 같은 디렉터리 rename은 기존 슬롯의
   이름만 바꿔서 **열린 fd가 계속 동작**하고, 다른 디렉터리로
   옮기면 열린 핸들은 다음 연산에서 NotFound가 됩니다
   (unlink-while-open과 같은 문서화된 한계; inode 캐시 없음).
   새 이름은 8.3만 되고, LFN 파일을 rename하면 긴 이름은
   버려집니다.
   **심볼릭 링크**는 FAT에 네이티브 개념이 없어 MuseOS
   전용 포맷으로 저장합니다: hidden+system 속성(0x26)의
   일반 파일에 `MUSELNK1\n` + 타깃 경로를 담은 것입니다.
   다른 OS에서 이 디스크를 열면 숨김 시스템 파일로 보일 뿐
   Windows 바로가기나 POSIX 심링크로 해석되지 않습니다.
   경로 해석은 중간/최종 컴포넌트의 링크를 따라가고(상대
   타깃은 링크의 부모 기준, 절대 타깃은 루트부터, 최대 8회
   후 ELOOP), `lstat`은 링크 자체(S_IFLNK, 크기=타깃 길이),
   `stat`은 타깃을 봅니다. `readlink`/`readlinkat`,
   `symlink`/`symlinkat`, O_NOFOLLOW(링크면 ELOOP),
   O_CREAT|O_EXCL(링크가 있으면 EEXIST), 끊긴 링크
   (lstat 성공/stat ENOENT, O_CREAT는 타깃 생성),
   unlink/rename은 링크 자체를 대상으로 하고 rename으로
   링크를 덮으면 링크만 교체됩니다. 하드 링크는 FAT에
   링크 카운트가 없어 `link`/`linkat`가 EPERM으로
   거부합니다. 유저 셸에 `mv`와 `ln -s` 빌트인이 생겼고
   `ls`가 `이름 -> 타깃`으로 링크를 표시합니다. 데모
   `spawn`(musl 정적 PIE, 검사 29개)이 위 전부와 음성
   케이스를 세고, `spawn verify`는 재부팅 뒤에도 링크와
   rename된 파일이 디스크에 남았는지 다시 확인합니다.

![MuseOS spawn 화면](boot-screenshot-spawn.png)

16. **커널 고위 주소 매핑 + 우선순위 스케줄링**: 커널이 더 이상
   identity 매핑(물리=가상)으로 돌지 않습니다. 주소 레이아웃은
   유저 윈도우 `0x8000000000`(32MiB, PML4[1]) /
   **direct map** `0xffff800000000000` + 물리 주소(RAM 전체와
   저위 4GiB MMIO·ACPI·LAPIC/IOAPIC, 프레임버퍼까지 2MiB
   페이지 RW+NX, 물리 0페이지는 미매핑) /
   **커널 이미지 별칭** `0xffffffff80000000`(PML4[511], PE
   섹션별 W^X)입니다. 부팅 시 로더가 페이지 테이블을 만들고
   PE 베이스 재배치(DIR64)를 별칭 주소로 다시 적용한 뒤
   (QEMU 기준 약 738개) 고위 스택으로 전환해 identity 매핑을
   완전히 버립니다. 이후 모든 물리 주소 접근은
   `phys_to_virt`/`virt_to_phys` 한 쌍으로 일원화됩니다:
   프레임 할당자, 페이지 테이블 조작(엔트리와 CR3는 물리 주소
   유지), virtio 디스크립터·링·DMA 버퍼(디바이스에는 물리
   주소, CPU는 direct map으로 접근), LAPIC/IOAPIC MMIO, ACPI
   테이블, 프레임버퍼, 힙, 태스크 커널 스택, fork 주소 공간
   복제, copy_from/to_user가 전부 그렇습니다. 유저 PML4는
   커널 절반(PML4[256..512], supervisor 전용)만 복제하고
   identity 매핑은 복제하지 않습니다. direct map 안의 커널
   이미지 범위도 섹션 권한을 강제해(NX) `.text`의 쓰기·실행
   별칭이 되지 않습니다. AP 트램펄린만 예외로, 기동 중에만
   0x8000(RX)/0x9000(RW+NX) identity 페이지를 매핑했다가
   언맵 + TLB shootdown으로 제거합니다. 재배치 정보가 없거나
   5단계 페이징이면 경고를 남기고 펌웨어 테이블 identity
   폴백으로 부팅합니다(이 폴백 경로는 이번 마일스톤에서
   강제 실행해 검증하지는 못했습니다). `info` 명령이 이미지
   베이스·direct map 범위·재배치 수를 찍습니다.
   **우선순위 스케줄링**: 태스크마다 nice(-20..19), 정책
   (SCHED_OTHER/FIFO/RR), RT 우선순위(1..99), CPU affinity
   마스크가 있고 fork/clone/exec에서 상속·유지됩니다
   (vruntime도 상속해, 혼자 돌던 부모를 자식이 굶기거나
   fork로 공정성 이득을 얻지 못합니다).
   SCHED_OTHER는 CFS식 가상 런타임(vruntime)입니다: 실제
   실행 시간을 TSC로 재서 `(1<<20)/weight(nice)` 비율로
   과금해(Linux 가중치 표; 틱 단위 과금이면 파이프를 폴링
   하려고 깬 태스크가 10ms를 통째로 청구받아 나중에
   굶습니다) 가장
   뒤처진 태스크를 고르므로 nice 가중치 비례로 CPU를 나누고,
   굶은 태스크는 vruntime이 계속 뒤처져 반드시 다음에
   선택됩니다(별도 에이징 불필요 — 기아 방지가 구조에
   내장). 잠에서 깨는 태스크는 최소 vruntime 근처로
   클램프돼(대략 nice 0 기준 4틱 분량의 신용만) 오래 잔
   태스크가 CPU를 독점하지 않습니다. SCHED_FIFO/RR은 엄격한
   우선순위입니다: RT 태스크가 OTHER보다 항상 먼저고, 높은
   RT 우선순위가 낮은 쪽을 선점하며, RR만 같은 우선순위
   사이에서 50ms 퀀텀으로 순환합니다(FIFO는 양보할 때까지).
   우선순위 상속도 RT 스로틀링도 없어서, 폭주하는 FIFO
   태스크는 낮은 우선순위를 무기한 굶길 수 있습니다(Linux
   기본 동작과 같은 위험, 문서화된 한계). affinity는 실제로
   강제됩니다: 마스크 밖 CPU에서는 선택되지 않고, 실행 중인
   태스크의 마스크를 바꾸면 마이그레이션합니다. Linux
   레이어에 getpriority/setpriority(20-nice 반환 규칙,
   PRIO_PROCESS만; 프로세스 그룹/uid가 없어 PRIO_PGRP/
   PRIO_USER는 EINVAL), sched_setscheduler/getscheduler/
   setparam/getparam(BATCH는 OTHER로, IDLE은 OTHER+nice 19로
   매핑, DEADLINE은 EINVAL), sched_get_priority_max/min,
   sched_rr_get_interval(50ms), sched_setattr/getattr(musl
   pthread가 실제로 쓰는 경로; musl의 sched_setscheduler
   래퍼 자체는 ENOSYS 스텁), 강제되는 sched_setaffinity/
   getaffinity가 생겼습니다. Muse ABI에도 setpriority(43)/
   getpriority(44)가 있습니다. 커널 셸 `ps`가 NI/POL 열을
   보여주고, `nice <n> <id>`로 태스크 nice를 바꾸며,
   `priodemo`가 CPU0에 고정한 nice -5/0/+5 바쁜 태스크
   3개의 진행 카운터를 비교합니다(가중치 3121:1024:335,
   이론비 약 9:3:1). 디스크의 `prio`(musl 정적 PIE, 검사
   28개)가 syscall 표면과 음성 케이스, fork 상속, affinity
   강제, CPU0 고정 2.5초 점유율 측정, RR이 nice -20
   OTHER를 굶기는 것까지 셉니다.

![MuseOS prio 화면](boot-screenshot-prio.png)

17. **페이지 캐시 + 수요 페이징**: 파일 데이터가 페이지 캐시를
   거쳐 폴트 기반으로 공급됩니다. 주소 공간은 VMA(매핑 영역
   기술자: 구간·권한·백킹) 목록으로 기술되고, exec는 ELF
   세그먼트(메인+인터프리터)를 복사하지 않고 VMA만 만듭니다.
   헤더 파싱용 첫 16KiB만 캐시를 통해 읽고, 텍스트/데이터/
   bss 페이지는 링 3이 만질 때 폴트 핸들러가 채웁니다
   (bss와 파일 끝을 걸치는 페이지는 0으로 채운 사본).
   익명 mmap/brk도 VMA만 만들고 페이지는 폴트 때 0으로
   채워지며, 메인 스택은 256KiB 예약 중 위쪽 4페이지만
   미리 매핑하고 나머지는 rsp 근처 폴트로 자랍니다.
   **페이지 캐시**는 (파일 식별자=디렉터리 엔트리 위치,
   페이지 인덱스) 키의 256페이지(1MiB) 캐시입니다. 프레임
   참조 카운트로 매핑과 공유하고, 축출은 매핑되지 않은
   페이지 중 LRU 근사(가장 오래 안 쓴 것, 깨끗한 페이지
   우선, 더티면 먼저 writeback)이며 전부 매핑 중이면
   상한을 넘겨 자랍니다(공유를 깨지 않음). `read`는 캐시를
   거쳐 읽어(채워 넣음) 아직 디스크에 안 간 MAP_SHARED
   쓰기가 보이고, `write`는 디스크에 write-through한 뒤
   캐시 페이지를 병합해 매핑 쪽에 즉시 보입니다.
   **MAP_SHARED**는 캐시 프레임 자체를 쓰기 가능하게
   매핑합니다: 다른 프로세스의 매핑과 read()에 즉시
   보이고, 디스크 반영은 writeback 지점(msync/fsync/
   close/munmap 표시 후, exec/exit, 축출)에서 일어납니다.
   msync는 항상 동기(MS_ASYNC도 동기 취급)이고 매핑 안 된
   범위면 ENOMEM입니다. **MAP_PRIVATE** 쓰기와 fork는
   COW입니다: 캐시/부모 프레임을 읽기 전용+COW 비트로
   공유하다 쓰기 폴트에서 사본을 뜹니다(유일 소유자면
   쓰기 가능으로 전환만). EOF를 완전히 지난 파일 페이지
   접근은 SIGBUS로 프로세스를 죽이고(핸들러가 있으면
   핸들러로 전달, 없으면 Muse ABI 종료 코드 135=128+7,
   wait4는 WIFSIGNALED/SIGBUS), 잘못된 주소/권한 폴트는
   SIGSEGV(Muse ABI 142)와 구분됩니다. 부분 마지막
   페이지는 EOF 뒤가 0으로 읽힙니다. PROT_NONE은 이제 실제로 폴트를 냅니다
   (U 비트를 꺼서; mprotect로 되올리면 내용 보존).
   커널의 유저 버퍼 복사도 폴트로 페이지를 들여오므로
   안 만진 매핑을 버퍼로 넘겨도 EFAULT가 아닙니다
   (EOF 뒤 공유 매핑 버퍼는 SIGBUS 대신 EFAULT — 문서화된
   차이). 관측은 커널 셸 `cache` 명령과 `/proc/vmstat`
   (cache_hits/misses/evictions/writebacks/disk_reads,
   demand/cow/sigbus 폴트 수)입니다. 데모 `pgcache`
   (musl 정적 PIE, 검사 31개)가 1MiB 매핑 중 4페이지만
   만져 demand 폴트 +4, 재접근 +0, 두 번째 매핑 캐시
   히트·디스크 +0, private COW 격리, 두 프로세스
   MAP_SHARED 가시성+exit writeback, fd write 일관성,
   EOF 뒤 SIGBUS 사망, fork COW, PROT_NONE SIGSEGV 사망, 2MiB
   스트리밍 축출, malloc 스파스 터치, 스택 성장을 셉니다.
   `pgcache verify`는 재부팅 뒤 공유 쓰기가 디스크에
   남았는지 확인합니다. 한계: 캐시 락을 디스크 IO 동안
   잡아 다른 CPU가 인터럽트 오프로 스핀하고(폴링 IO라
   유계), unlink/truncate는 더티 캐시 페이지를 버리며
   (POSIX식 유지 없음), 다른 디렉터리로 rename한 열린
   파일의 매핑 폴트는 실패할 수 있고(SIGBUS), 멀티스레드
   fork 중 형제 스레드가 옛 TLB로 쓰는 짧은 경합 창이
   있으며, readahead/swap/writeback 스로틀링은 없습니다.

![MuseOS pgcache 화면](boot-screenshot-pgcache.png)

18. **USB HID (xHCI)**: PCI에서 xHCI 컨트롤러(클래스 0x0C0330)를
   찾아 직접 구동합니다. 명령 링/이벤트 링, 디바이스 슬롯,
   주소 할당, 엔드포인트 설정을 구현했고 인터럽트는 쓰지
   않습니다 — `usbd` 커널 스레드가 10ms 간격으로 이벤트 링을
   폴링합니다(netd와 같은 방식). 루트 허브 포트에 붙은 HID
   부트 프로토콜 키보드/마우스를 열거해(디스크립터 파싱,
   SET_CONFIGURATION/SET_PROTOCOL(boot)/SET_IDLE) 인터럽트
   IN 리포트를 받습니다. 키보드는 수정자·Caps Lock(LED 출력
   리포트 포함)·호스트 측 키 반복(500ms 후 50ms 간격)까지
   디코딩해 PS/2와 같은 바이트 스트림으로 tty0 라인 규율에
   넣으므로 Ctrl-C/Z 같은 ISIG 문자도 동일하게 동작합니다.
   마우스는 PS/2와 같은 이벤트 링으로 들어가 창 드래그가
   됩니다. 핫플러그도 됩니다: 연결하면 열거하고, 뽑으면
   슬롯을 비활성화하고 프레임을 돌려줍니다. 펌웨어가 64비트
   BAR를 direct map 위쪽(예: QEMU는 768GiB)에 둔 경우에도
   레지스터 윈도우만 direct-map VA에 sparse하게 매핑해
   씁니다. 셸 `usb`(별칭 `lsusb`) 명령이 컨트롤러/디바이스
   목록과 리포트 카운터를 보여줍니다. (0.24.0에서 외부 허브
   뒤 디바이스와 USB 스토리지가 추가됐습니다 — 20번.)
   한계: HID 부트 프로토콜만(오디오·리포트 프로토콜 전용
   HID 없음), 폴링이라 입력 지연이 최대 약 10ms + 리포트
   간격만큼 있고, 방향키/F키는 PS/2 경로와 마찬가지로
   매핑하지 않습니다.

![MuseOS USB HID 화면](boot-screenshot-usb.png)

19. **실하드웨어 스토리지 (AHCI/NVMe)**: FAT 계층과 페이지 캐시는
   공통 `BlockDev` 인터페이스만 보고, 그 아래 드라이버는 부팅 때
   한 번 정해집니다. AHCI 드라이버는 PCI 클래스 0x010601
   컨트롤러의 ABAR를 매핑해 HBA 리셋, 포트별 명령 리스트/FIS
   설정, IDENTIFY(모델·LBA48 용량), READ/WRITE DMA EXT와
   FLUSH CACHE EXT를 슬롯 0 하나로 폴링 실행합니다(ATAPI 포트는
   시그니처로 걸러냅니다). NVMe 드라이버는 클래스 0x010802
   컨트롤러를 리셋·활성화하고 admin 큐로 Identify
   Controller/Namespace, Number of Queues, IO 큐 쌍 생성을 한 뒤
   PRP 전송(8KiB 초과는 PRP 리스트)으로 Read/Write/Flush를
   폴링 실행합니다. 둘 다 512바이트 논리 섹터만 지원하고,
   32KiB DMA 바운스 버퍼를 거칩니다. 마운트 대상 선택은
   결정적입니다: virtio-blk → NVMe → AHCI → USB 스토리지(0.24.0) 순으로 후보를 모으고,
   각 디스크의 FAT 볼륨(슈퍼플로피/MBR/GPT 파티션)을 루트
   디렉터리 마커로 점수 매겨(SH.ELF +60, README.TXT +40,
   EFI 디렉터리 -40) 가장 높은 볼륨을 마운트합니다. GPT의 EFI
   System Partition은 아예 마운트하지 않고, 음수 점수 볼륨
   (ESP 닮은 것)도 마운트하지 않습니다 — 부팅 ESP 자체가 FAT
   볼륨이라 같은 AHCI 컨트롤러에 데이터 디스크와 함께 있어도
   데이터 디스크가 이깁니다. 마커 없는 평범한 FAT 데이터
   디스크는 0점으로 마운트됩니다. 셸 `disks` 명령이 찾은
   디스크 전부(드라이버·모델·용량·볼륨·마운트 여부)를
   보여줍니다. `make run DISK=ahci|nvme|virtio|usb|usb-hub|none`으로 데이터
   디스크 연결 방식을 고를 수 있습니다(기본 virtio).
   한계: 전부 폴링(인터럽트 없음), AHCI는 NCQ 없이 슬롯 1개,
   NVMe는 IO 큐 1쌍·네임스페이스 1번만, TRIM/DSM 없음,
   512바이트 섹터만(4K 네이티브 디스크는 건너뜀), 마운트되는
   볼륨은 하나뿐이고 나머지 디스크는 목록에만 나옵니다.
   실하드웨어에서는 아직 검증하지 못했습니다(QEMU/TCG만).

![MuseOS 스토리지 화면](boot-screenshot-storage.png)

20. **USB 허브 + 대용량 스토리지**: 외부 USB 2.0 허브 뒤
   디바이스를 열거합니다. 허브 클래스 디스크립터로 포트 수·
   전원 지연·TT(트랜잭션 트랜슬레이터) 특성을 읽고, 포트별
   전원 인가·리셋·상태 변화 폴링으로 자식을 찾으며, xHCI
   route string과 슬롯 컨텍스트의 Hub/TT 필드를 설정합니다
   (고속 허브 뒤 풀/로우 스피드 자식의 TT 정보 포함, 중첩
   깊이 최대 5, 디바이스 동시 최대 16개). 허브 뒤 HID
   키보드/마우스는 루트 포트와 동일하게 동작합니다.
   대용량 스토리지는 BOT(Bulk-Only Transport) + SCSI
   (GET_MAX_LUN, TEST UNIT READY/REQUEST SENSE, INQUIRY,
   READ CAPACITY(10)/(16), READ/WRITE(10)/(16),
   SYNCHRONIZE CACHE)로 구동하고, 스톨 시 엔드포인트 리셋 +
   CLEAR_FEATURE, 단계 오류 시 BOT 리셋 복구를 합니다.
   USB 열거는 부팅 때 스토리지 마운트 전에 동기적으로
   끝나므로 USB 스틱이 기존 디스크 선택(마커 점수)에 후보로
   들어가고, USB 디스크만으로 부팅해 읽고 쓸 수 있습니다.
   디스크 IO는 호출자 컨텍스트에서 이벤트 링을 직접 펌프하는
   동기 폴링이라 `usbd` 스레드와 요청 큐 없이 맞물립니다
   (IO 중 도착한 HID 리포트도 그 펌프가 처리). 핫플러그:
   마운트된 스틱을 뽑으면 이후 IO가 오류로 돌아오고(패닉
   없음), 다시 꽂으면 페이지 캐시를 비우고 재마운트합니다.
   다른 드라이버(virtio/AHCI/NVMe) 볼륨이 마운트돼 있으면
   늦게 꽂은 스틱이 그걸 밀어내지 않습니다. 셸 `usb` 명령이
   허브 트리(깊이 들여쓰기·포트·슬롯·종류·용량)를,
   `disks`가 USB 디스크를 보여줍니다.
   `make run USB=hub|hub-only`(키보드/마우스를 허브 뒤에,
   hub-only는 PS/2 제거 포함), `DISK=usb`(루트 포트 스틱),
   `DISK=usb-hub`(허브 뒤 스틱)으로 구성을 고릅니다.
   한계: SuperSpeed 허브(USB 3.x 허브 클래스)는 미지원이고
   허브 상태 변화는 인터럽트 엔드포인트가 아니라 폴링으로
   봅니다. 복합 디바이스는 기능 하나만(허브 > 스토리지 >
   HID 우선순위), 스토리지 LUN은 0번만, 512바이트 블록만
   지원합니다. 허브 포트 16번 초과 자식은 route string
   니블 한계로 무시합니다. QEMU의 허브/스틱은 풀 스피드로
   붙어 고속 허브 뒤 TT 분할 트랜잭션 경로는 실기기에서
   검증하지 못했습니다.

![MuseOS USB 허브/스토리지 화면](boot-screenshot-usb-hub.png)

21. **실하드웨어 부팅 하드닝**: 실기기(PC/Intel Mac)에서 깨질
    만한 가정을 코드 감사로 제거했습니다. GOP는 1920×1080
    이하 모드가 없는 패널(2560×1440/4K 노트북)에서도 가장
    작은 상위 모드를 골라 스케일을 맞추고, 모드 설정이
    실패하면 다음 후보로 넘어갑니다. 메모리 맵 버퍼는
    256KiB, 저장 영역 상한은 512개로 늘렸고(실 펌웨어의
    수백 개 디스크립터 대응), RSDP 탐색은 경계 검사를
    합니다. COM1이 없는 기계에서는 시리얼 쓰기가 no-op가
    되고(스크래치 레지스터 프로브), 부트 로그는 32KiB
    링버퍼에 남아 셸 `dmesg`와 패닉 화면 꼬리로 볼 수
    있습니다. 로더 단계 진행은 화면에도 찍힙니다. PCI
    스캔은 전 버스(0..255)를 보고, 드라이버 타임아웃은
    스핀 횟수가 아니라 TSC 벽시계 기준입니다(빠른 실 CPU에서
    링크 트레이닝/스핀 디스크를 너무 일찍 포기하지 않음).
    AHCI는 명령 오류/타임아웃 시 COMRESET으로 포트를
    복구하고, NVMe는 MQES에 맞춰 큐 크기를 줄이고
    CAP.TO/MPSMIN/도어벨 매핑을 존중하며, xHCI는
    도어벨/런타임 레지스터가 64KiB 밖에 있어도 매핑하고
    PIT 틱이 안 와도 부팅이 멈추지 않습니다. x2APIC만
    나열된 MADT와 x2APIC 모드로 남은 LAPIC도 처리하고,
    프레임버퍼는 캐시 불가(PCD)로 매핑합니다.
    `make usb-img`가 GPT 이미지(ESP 파티션 + 데이터
    파티션)를 만들어 USB 스틱 하나로 부팅+마운트가
    됩니다. 절차와 펌웨어 설정(Secure Boot 끄기 등),
    실패 시 보고할 정보는
    [docs/REAL-HARDWARE.md](docs/REAL-HARDWARE.md)에 있습니다.
    한계: **실하드웨어에서는 아직 검증하지 못했습니다**
    (QEMU 실기기 흉내 매트릭스만). BOOTX64.EFI는 서명이
    없어 Secure Boot를 꺼야 하고, Apple Silicon Mac은
    아키텍처가 달라 부팅할 수 없습니다.

![MuseOS 실하드웨어 하드닝 화면](boot-screenshot-realhw.png)

22. **실기기 NIC 드라이버 (Intel e1000/e1000e)**: 네트워크
    송수신 경로가 enum 디스패치 뒤로 정리돼 IP 스택은
    드라이버를 모릅니다(스토리지 BlockDev와 같은 모양).
    선택 규칙은 virtio-net 우선, 없거나 초기화에 실패하면
    e1000 계열입니다. e1000 드라이버는 PCI에서 벤더 8086 +
    이더넷 클래스 + 알려진 디바이스 ID(82540EM·82545EM·
    82541·82547·82571·82572·82573·82574L·82575·82576·I350·
    82577·82578·82579·I217·I218·I219 계열)만 잡고, BAR0
    MMIO 매핑, 리셋, RAL/RAH에서 MAC 읽기(무효하면 EEPROM
    폴백), 레거시 RX/TX 디스크립터 링 64개씩, 링크 상태·
    속도 표시까지 폴링으로 동작합니다. PHY는 CTRL.SLU/ASDE
    자동 협상만 켜고 칩셋별 PHY 워크어라운드는 없습니다.
    QEMU `e1000e`(82574L)와 `e1000`(82540EM) 모델에서
    DHCP·ping·DNS·TCP HTTP·서버까지 검증했지만, 칩셋마다
    PHY 초기화와 errata가 달라(I219 등) 특정 실 PC에서
    링크가 되는지는 실기기 확인이 필요합니다.
    `NIC=e1000e make run`으로 QEMU에서 이 경로를 탑니다.

![MuseOS e1000e 네트워크 화면](boot-screenshot-e1000e.png)

23. **실기기 NIC 드라이버 (Realtek r8169 계열)**: RTL8111/
    8168(온보드 GbE, 디바이스 ID 8168)·8169·8161을 같은
    enum 디스패치에 얹었습니다. 선택 규칙은 virtio-net →
    e1000 계열 → r8169 계열 순이고, 앞 드라이버 초기화가
    실패하면 다음을 시도합니다. 드라이버는 MMIO BAR
    (8168은 64비트 BAR2 우선, 8169는 BAR1), 소프트 리셋,
    IDR0-5에서 MAC 읽기, C+ 모드 RX/TX 디스크립터 링
    64개씩(OWN/EOR/FS/LS, 256바이트 정렬), TxPoll 킥,
    PHYstatus 링크·속도 표시, PHYAR로 BMCR 자동 협상이
    꺼져 있으면 켜고 재시작하는 것까지 폴링으로 동작합니다.
    RX 필터는 유니캐스트+브로드캐스트만, 체크섬/VLAN
    오프로드는 끕니다. **QEMU에는 r8169 계열 모델이
    없습니다**(있는 건 인터페이스가 다른 구형 rtl8139뿐이라
    이 드라이버는 잡지 않고, 부팅 로그에 미지원이라고
    남깁니다). 그래서 드라이버 로직은 셸 `r8169test`로
    검증합니다: RAM에 만든 가짜 레지스터 블록을 시뮬레이터
    스레드가 하드웨어처럼 구동해(리셋 비트 클리어, PHYAR
    응답, TX 디스크립터 완료+프레임 캡처, RX 프레임 주입)
    초기화 순서·디스크립터 형식·링 랩·FCS 제거·에러
    프레임 드롭·죽은 하드웨어에서 TX 타임아웃까지 18개를
    검사합니다. 다만 칩셋별 PHY 펌웨어 패치(Linux r8169가
    대량으로 갖고 있는 것)는 없어서, 특정 실 PC에서 링크가
    되는지·속도가 제대로 나오는지는 실기기 확인이
    필요합니다. `NIC=r8169 make run`은 모델이 없다는
    안내와 함께 오류로 끝납니다(조용히 다른 NIC로 부팅하지
    않음). rtl8139(8139)·2.5GbE(8125) 등은 잡지 않습니다.

![MuseOS r8169test 화면](boot-screenshot-r8169.png)

24. **IPv6 듀얼스택**: 소켓 계층이 `IpAddr`(V4/V6) enum으로
    일반화돼 UDP/TCP 기계는 패밀리를 모르고, 패밀리별 코드
    (ARP/DHCPv4 vs NDP/SLAAC)만 따로 있습니다. 링크로컬
    주소는 EUI-64로 만들고 DAD(중복 주소 탐지)를 거치며,
    충돌이 감지되면 그 주소를 비활성화하고 로그를 남깁니다.
    NDP(NS/NA, solicited-node 멀티캐스트)가 ARP를 대체하고,
    RS를 보내 RA를 받아 SLAAC 전역 주소·기본 라우터·RDNSS
    DNS를 설정합니다. RA의 Managed 플래그가 켜져 있거나 RA가
    아예 오지 않으면 DHCPv6(IA_NA)로 폴백합니다. ICMPv6
    echo, UDP/TCP over IPv6(의사헤더 체크섬 포함),
    AF_INET6 소켓(bind/connect/sendto/recvfrom/accept,
    sockaddr_in6)이 musl 프로그램에서 동작합니다(v4-mapped
    주소는 없고 IPV6_V6ONLY는 항상 켜진 것과 같습니다).
    셸에 `ping6`, `net`의 IPv6 표시, `nslookup` AAAA 조회가
    생겼고, C 데모 `netdemo6`이 루프백 UDP6/TCP6 등 13개를
    검사합니다. QEMU slirp가 RA를 보내줘서 기본 구성에서
    `fec0::/64` SLAAC 주소가 잡히고 라우터(fe80::2)·호스트
    (fec0::2) ping6가 되며, 게스트 2대를 socket netdev로
    이어 링크로컬 ping6/TCP6/UDP6도 검증했습니다. DHCPv6는
    호스트 파이썬 피어와 Solicit/Advertise/Request/Reply를
    주고받아 검증했습니다. 한계: IPv6 확장 헤더와 단편화는
    드롭하고, 주소는 링크로컬 1개 + 전역 1개만, 프라이버시
    주소·소스 주소 선택 정책·라우터 수명 만료 처리는
    없습니다. 실기기 IPv6 네트워크에서는 아직 검증하지
    못했습니다.

![MuseOS IPv6 화면](boot-screenshot-ipv6.png)

## 명령어

`help` `about` `version` `info`(주소 레이아웃 포함) `mem`(메모리 맵·프레임 통계+캐시 카운터)
`cache`(페이지 캐시·폴트 카운터) `usb`(xHCI 컨트롤러·USB 디바이스 트리·리포트 카운터, 별칭 `lsusb`)
`disks`(블록 디바이스 목록: virtio-blk/AHCI/NVMe/USB 드라이버·모델·용량·볼륨·마운트 여부)
`dmesg`(부트 로그 링버퍼: 드라이버 탐색 결과·경고, 시리얼 없는 실기기용)
`heap`(힙 통계 + alloc 데모) `uptime`(APIC 타이머 틱, 폴백 시 PIT) `int3`(브레이크포인트
예외 핸들러 복구 테스트) `gfx` `mouse`(마우스·창 상태) `time`(CMOS RTC) `echo` `clear`
`ps`(태스크 목록: TGID·PGID·상태(stopped 포함)·실행 CPU·NI·POL·틱·전환 횟수·진행 카운터)
`priodemo`(CPU0 고정 nice -5/0/+5 바쁜 태스크 3개 진행량 비교)
`nice <n> <id>`(태스크 nice 변경, -20..19)
`cpu`(코어별 APIC ID·현재 태스크·틱·전환·IPI 카운터, 별칭 `smp`)
`smpdemo`(바쁜 커널 태스크 4개: 병렬 실행 증명)
`smpuser`(바쁜 링 3 태스크 4개)
`smpfile`(태스크 4개가 동시에 각자 파일 쓰기+검증, 2라운드)
`spawn`(데모 태스크 3개 시작: 바쁜 루프 alpha/beta + 1초마다 깨는 sleeper)
`kill <id>`(태스크 종료)
`user`(링 3 hello 프로그램: write/getpid/uptime/sleep/exit 시스템 콜)
`userbad`(링 3에서 커널 메모리 읽기 시도 → 폴트로 태스크만 종료)
`userbusy`(링 3 바쁜 루프: 선점 확인 + `kill` 대상)
`elf`(내장 hello.elf 실행: ELF 로더 + brk 힙 malloc/free + mmap 데모)
`elfbad`(손상된 ELF 3종이 로더 검증에서 거부되는지 확인)
`ls [경로]`(FAT 디스크 디렉터리 목록) `cat <파일>`(파일 출력)
`exec <파일> [인자...]`(디스크의 ELF를 링 3로 실행)
`sh`(유저 셸 포그라운드 실행: 파이프라인·리다이렉션·내장 명령,
`exit`로 커널 셸 복귀)
`rm <파일>`(파일 삭제) `mkdir <디렉터리>`(8.3 이름으로 생성)
`sync`(디스크 쓰기 flush)
`net`(드라이버·MAC·링크 상태/속도·IP/DHCP 상태와 프레임·체크섬 카운터) `netstat`(소켓 표)
`ping <호스트|IP>`(ICMP echo 4회) `ping6 <주소|호스트>`(ICMPv6 echo 4회) `nslookup <이름>`(DNS A+AAAA 조회)
`httpget <호스트> [포트] [경로]`(TCP HTTP GET 상태줄·바이트 수)
`nettest`(체크섬 known-answer와 잘못된 체크섬 패킷 드롭 검사)
`reboot`(PS/2 컨트롤러 리셋)
`shutdown`(ACPI/QEMU 전원 포트)

네트워크 확인법: `make run`은 기본으로 QEMU user networking과
레거시 `virtio-net-pci`를 붙입니다. `NIC=e1000e make run`이면
Intel 82574L 모델을 붙여 실기기 드라이버 경로를 탑니다.
r8169는 QEMU 모델이 없어 `NIC=r8169`는 안내 오류로 끝나고,
드라이버 검증은 부팅 후 셸 `r8169test`로 합니다
(`NIC=none`이면 NIC 없음). 부팅 배너와 `net`에서 DHCP
주소(보통 `10.0.2.15`, 게이트웨이 `10.0.2.2`, DNS `10.0.2.3`)를
확인하고, `ping 10.0.2.2`, `nslookup example.com`,
`httpget example.com`, `nettest`를 실행할 수 있습니다. 유저 셸의
`netdemo`는 수정하지 않은 musl의 `getaddrinfo()`와 BSD 소켓으로
UDP DNS, TCP HTTP GET, 루프백 listen/accept/echo, 닫힌 포트
`ECONNREFUSED`, NXDOMAIN까지 11개 검사를 셉니다.
`netdemo http <호스트> <포트> /`, `netdemo dns <이름>`,
`netdemo serve <포트>`(TCP 서버) 모드도 있습니다. 호스트에서
게스트 서버로 접속하려면 예를 들어
`NET=none make run QEMU_ARGS="-netdev user,id=net0,hostfwd=tcp::18080-:8080 -device virtio-net-pci,netdev=net0,disable-modern=on"`
로 실행한 뒤 게스트에서 `netdemo serve 8080`, 호스트에서
`curl http://127.0.0.1:18080/`를 사용합니다(e1000e로 하려면
`-device e1000e,netdev=net0`). NIC 없이 부팅하려면
`NET=none make run`입니다.

선점 확인법: `spawn` 후 `ps`를 몇 번 실행하면, yield를 전혀 하지 않는
alpha/beta 양쪽의 PROGRESS 카운터가 모두 증가하고 sleeper가 1초마다
`[sleeper] wake`를 찍습니다. 그 와중에도 셸 입력은 계속 동작합니다.

SMP 확인법: 부팅 로그에 `[smp] cpu1 online ...`부터
`[smp] 4 of 4 CPUs online`까지 찍힙니다. `cpu`를 실행하면 코어별
현재 태스크와 틱/IPI 카운터가 보이고, `smpdemo` 후 `cpu`를 두 번
실행하면 모든 코어의 TICKS가 함께 증가하며 `ps`에서 바쁜 태스크
4개가 서로 다른 CPU에서 running인 것이 보입니다. `smpuser`는
같은 일을 링 3 태스크로, `smpfile`은 디스크/힙/콘솔 락을 여러
코어에서 동시에 두드리며 파일 내용을 검증해 `4/4 workers PASS`를
찍습니다. 단일 코어로는 `SMP=1 make run`입니다.

스토리지 확인법: `make run`이 데이터 디스크(`disk.img`, FAT16)를
virtio-blk로 붙여 부팅합니다. `DISK=ahci make run`이면 AHCI(SATA),
`DISK=nvme make run`이면 NVMe로 같은 디스크를 붙입니다. 배너에
드라이버·모델·용량과 마운트된 FAT이 찍히고, `disks`로 찾은
디스크 전부(부팅 ESP 포함)와 마운트된 볼륨을 확인할 수 있습니다.
`ls`로 HELLO.ELF/FILEDEMO.ELF/README.TXT/long-name.txt(LFN)/BIN을,
`cat README.TXT`로 파일 내용을, `exec HELLO.ELF`나
`exec BIN/HELLO.ELF`로 디스크에서 읽은 ELF 실행을 확인할 수
있습니다. 없는 파일이나 텍스트 파일 exec는 오류로 거부됩니다.

파일 쓰기 확인법: `exec FILEDEMO.ELF`를 실행하면 링 3 프로그램이
README.TXT를 읽고, OUTPUT.TXT를 만들어 멀티 클러스터로 쓰고,
읽어서 바이트 단위로 검증하고, append/lseek/unlink/mkdir/getdents와
오류 경로(ENOENT/EBADF/EFAULT)까지 22개 검사를 통과한 뒤 종료합니다.
그다음 `ls`와 `cat OUTPUT.TXT`로 쓴 파일이 보이고, QEMU를 껐다
켜도(같은 disk.img) OUTPUT.TXT와 DEMODIR/INNER.TXT가 남아 있습니다.
다시 실행하면 기존 OUTPUT.TXT를 truncate하고 새로 씁니다.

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
0(커널)/3(유저)을, PPID 열이 fork 부모를 구분합니다.

프로세스/셸 확인법: `sh`를 실행하면 유저 셸 프롬프트(`sh$`)가 뜹니다.
`seq 20 | count`는 SEQ.ELF의 출력이 파이프로 COUNT.ELF에 흘러
`lines=20 bytes=51`을 찍고, `echo hello museos | upper | count`는
3단 파이프라인을, `echo hi > OUT.TXT` 후 `cat OUT.TXT`는
리다이렉션을 보여줍니다. `demo`는 이 장면들을 자동으로 돌리고,
`selftest`는 fork/wait 종료 코드, 메모리 격리, 파이프 EOF,
dup2+exec, 20000바이트 파이프 전송 체크섬, exec 실패 시 이미지
유지, `-EPIPE`/`-EBADF`/`-ECHILD`, 폴트 난 자식의 종료 코드
142 회수까지 14개 검사를 세어 통과 수를 찍습니다. 외부 명령은
디스크의 SEQ/COUNT/CAT/ECHO/UPPER.ELF(coreutils 멀티콜,
argv[0]로 분기)이며, `.ELF` 접미사와 대소문자는 생략 가능합니다.
`exit`를 치면 종료 코드와 함께 커널 셸로 돌아옵니다.

![MuseOS pthread 화면](boot-screenshot-threads.png)

스레드 확인법: `sh` 안에서 `threads`를 실행하면 musl pthread
데모가 17개 검사를 세어 `threads: 17/17 checks passed`를
찍습니다. 워커 4개의 tid와 실행 CPU가 찍히므로 `-smp 4`에서는
서로 다른 코어에서 도는 것이 보이고, mutex 카운터 최종값
100000과 condvar 순서 검사가 동기화 정확성을 증명합니다.
`SMP=1`에서도 같은 결과가 나와야 합니다.

동적 링킹 확인법: `sh` 안에서 `ls LIB`로
ld-musl-x86_64.so.1/libc.so/libfoo.so를 확인하고, `dynhello`가
`dynhello: PASS 16/16 checks passed`, `dynfoo`가
`dynfoo: PASS 7/7 checks passed`를 찍는지 봅니다. `dynbar`는
`Error loading shared library libbar.so: ...` 뒤에
`[sh] exit code 127`로 끝나고 셸 프롬프트가 돌아와야 합니다
(libbar.so는 /ALT에만 있어 기본 검색으로 못 찾음).

cwd/envp 확인법: `sh` 안에서 `paths`가
`paths: PASS 20/20 checks passed`를 찍는지 봅니다. 셸에서
`cd LIB` 후 `pwd`가 `/LIB`, `ls`가 ld-musl/libc/libfoo를
보여주고, `cd ..` 후 `pwd`가 `/`로 돌아오면 cwd가 동작하는
것입니다. 없는 디렉터리 `cd`는 errno를 찍고 cwd를 바꾸지
않습니다.

우선순위 확인법: 커널 셸에서 `info`로 고위 주소 레이아웃
(이미지 `0xffffffff80000000`, direct map `0xffff800000000000`,
identity 제거, 재배치 수)을 확인하고, `priodemo`를 실행하면
3초 뒤 nice -5/0/+5 진행 카운터가 대략 9:3:1로 갈립니다.
`ps`의 NI/POL 열과 `nice <n> <id>`도 확인하세요. 유저 셸의
`prio`는 `prio: PASS 28/28`을 찍고 점유율 카운터
(nice-5/0/+5)와 RT 카운터(OTHER nice-20 vs RR10)를 함께
보여줍니다. 카운터는 반복 횟수이며 벽시계 속도 주장이
아닙니다(QEMU TCG).

시그널/작업 제어 확인법: `sh` 안에서 `sigdemo`가
`sigdemo: PASS 27/27`을 찍는지 봅니다(핸들러 전달·siginfo,
마스크/pending, 정지/재개+waitpid 상태, SIGCHLD, alarm/
setitimer, EINTR/SA_RESTART, sigsuspend/sigwait, 프로세스
그룹 kill, setsid, SIGSEGV/SIGBUS 핸들러 복구, sigaltstack,
pthread_kill/pthread_cancel, robust mutex, exec 시 disposition
리셋). 셸 작업 제어는 `sleep 30 &` 후 `jobs`, `fg`로 앞으로
가져와 Ctrl-Z로 멈추고, `bg`로 재개, 다시 `fg` 후 Ctrl-C로
종료하는 흐름으로 확인합니다(Ctrl-C/Z/\는 tty0 라인 규율이
ISIG 설정에 따라 포그라운드 프로세스 그룹에
SIGINT/SIGTSTP/SIGQUIT를 보냅니다). `kill [-sig] <pid|%job>`
내장 명령도 있습니다.

tty/pty 확인법: 콘솔은 tty0입니다. 커널 셸과 `sh` 모두
canonical 라인 규율로 입력받아 백스페이스·Ctrl-U(줄 지우기)·
Ctrl-W(단어 지우기)·Ctrl-D(EOF)가 셸이 아닌 커널에서
동작하고, 에코도 라인 규율이 합니다. `sh` 안에서 `ttydemo`가
`ttydemo: PASS 45/45`를 찍는지 봅니다(termios 기본값·isatty·
윈도우 크기, posix_openpt/ptsname pty 쌍, canonical 편집과
에코 바이트열, TCSAFLUSH/tcflush, cfmakeraw raw 모드에서
Ctrl-C가 바이트로 전달되고 에코가 꺼지는 것, VMIN/VTIME,
O_NONBLOCK EAGAIN, OPOST/ONLCR, TIOCSWINSZ+SIGWINCH, pty
포그라운드 그룹 ISIG, pty로 실제 `sh` 구동(입력 주입→출력
캡처), 백그라운드 읽기 SIGTTIN·TOSTOP 쓰기 SIGTTOU 정지와
fg 후 재개, 마스터 닫힘 SIGHUP, 상대 닫힘 뒤 EIO, /dev/tty와
tcgetsid, 고아 정지 그룹 SIGHUP+SIGCONT).

![MuseOS tty/pty 화면](boot-screenshot-tty.png)

![MuseOS 시그널/작업 제어 화면](boot-screenshot-sigdemo.png)

페이지 캐시 확인법: 커널 셸 `cache`로 카운터를 보고,
`sh` 안에서 `dynhello`를 두 번 실행한 뒤 다시 `cache`를
보면 두 번째 실행 구간에서 disk_reads 증가가 첫 실행보다
작습니다(ld-musl/libc 페이지가 캐시에 남아 있음). `pgcache`는
`pgcache: PASS 31/31`을 찍고, 재부팅 뒤 `pgcache verify`가
공유 매핑 쓰기의 디스크 잔존을 확인합니다.

## 시스템 콜 ABI

`syscall` 명령 사용. `rax`=번호, `rdi`/`rsi`/`rdx`=인자,
반환값은 `rax`(음수면 -errno). 그 외 레지스터는 보존됩니다
(`rcx`/`r11`도 진입 스텁이 저장·복원).

| 번호 | 이름 | 인자 | 반환 |
|---|---|---|---|
| 0 | write | fd, buf, len | 쓴 바이트 수 / -9 EBADF / -14 EFAULT (fd 1/2 콘솔 ≤1024, 파일 fd는 FAT에 write-through) |
| 1 | getpid | - | 프로세스 id(tgid) |
| 2 | yield | - | 0 |
| 3 | sleep_ms | ms | 0 |
| 4 | exit | code | (돌아오지 않음) |
| 5 | uptime_ticks | - | 부팅 후 PIT 틱 |
| 6 | progress | - | `ps` PROGRESS 카운터 증가 후 값 |
| 7 | brk | 새 브레이크 주소(0=조회) | 새 브레이크 / 실패 시 기존 브레이크 |
| 8 | mmap | len, prot(1=R 2=W 4=X) | 주소 / -12 ENOMEM / -22 EINVAL(W+X 등) |
| 9 | munmap | addr, len | 0 / -22 EINVAL |
| 10 | open | path, flags | fd / -2 ENOENT / -17 EEXIST / -21 EISDIR / -24 EMFILE |
| 11 | read | fd, buf, len | 읽은 바이트 수 / -9 EBADF / -14 EFAULT / -21 EISDIR |
| 12 | close | fd | 0 / -9 EBADF |
| 13 | lseek | fd, offset, whence(0/1/2) | 새 오프셋 / -22 EINVAL / -29 ESPIPE |
| 14 | unlink | path | 0 / -2 ENOENT / -21 EISDIR |
| 15 | mkdir | path | 0 / -17 EEXIST / -22 EINVAL |
| 16 | stat | path, buf | 0 / -2 ENOENT. buf = {u64 size, u64 is_dir} |
| 17 | fstat | fd, buf | stat과 같은 구조체 |
| 18 | getdents | fd(디렉터리), buf, len | 64바이트 레코드들 {char name[48], u64 size, u64 is_dir}의 바이트 수 |
| 19 | fork | - | 부모: 자식 pid, 자식: 0 / -12 ENOMEM (주소 공간 COW 공유, fd 상속) |
| 20 | execve | path, argv(char* 배열, NULL 종료) | 성공 시 돌아오지 않음 / -2 ENOENT / -8 ENOEXEC (실패 시 옛 이미지 유지, fd 유지) |
| 22 | pipe | fds[2] | 0 / -23 ENFILE / -24 EMFILE (4KiB 링, 블로킹, EOF/EPIPE 규칙은 아래) |
| 23 | dup | old | 가장 낮은 빈 fd / -9 EBADF |
| 24 | dup2 | old, new | new / -9 EBADF (new는 먼저 닫힘) |
| 25 | getppid | - | 부모 태스크 id (0=커널이 띄움/재부모화됨) |
| 26 | socket | domain, type, protocol | fd / -errno (AF_INET, SOCK_STREAM/DGRAM) |
| 27 | connect | fd, sockaddr_in*, len | 0 / -errno (TCP 블로킹, UDP는 피어 설정) |
| 28 | bind | fd, sockaddr_in*, len | 0 / -errno |
| 29 | listen | fd, backlog | 0 / -errno |
| 30 | accept | fd, sockaddr_in*, len* | 새 fd / -errno |
| 31 | send | fd, buf, len | 보낸 바이트 수 / -errno |
| 32 | recv | fd, buf, len | 받은 바이트 수(0=EOF) / -errno |
| 33 | sendto | fd, buf, len, sockaddr_in*(r10), addrlen(r8) | 보낸 바이트 수 / -errno |
| 34 | recvfrom | fd, buf, len, sockaddr_in*(r10), len*(r8) | 받은 바이트 수 / -errno |
| 35 | shutdown | fd, how(0/1/2) | 0 / -errno |
| 36 | getsockname | fd, sockaddr_in*, len* | 0 / -errno |
| 37 | chdir | path | 0 / -2 ENOENT / -20 ENOTDIR (cwd 기준 상대 경로 가능) |
| 38 | getcwd | buf, len | cwd 바이트 수(NUL 없음) / -34 ERANGE |
| 39 | fchdir | fd(디렉터리) | 0 / -9 EBADF / -20 ENOTDIR |
| 40 | rename | old, new | 0 / -errno (cwd 기준, 링크 자체 대상) |
| 41 | symlink | target, linkpath | 0 / -errno |
| 42 | readlink | path, buf, len | 타깃 바이트 수 / -errno |
| 43 | setpriority | nice | 0 (자기 자신, -20..19로 클램프) |
| 44 | getpriority | - | 자기 nice |
| 45 | kill | pid(0=내 그룹, -1=전체, <-1=그룹), sig | 0 / -3 ESRCH / -22 EINVAL |
| 46 | sigaction | sig, handler(0=DFL, 1=IGN) | 0 / -22 EINVAL (Muse ABI는 DFL/IGN만) |
| 47 | setpgid | pid, pgid | 0 / -errno |
| 48 | getpgid | pid(0=자기) | pgid / -3 ESRCH |
| 49 | tcgetpgrp | - | 콘솔 포그라운드 pgid |
| 50 | tcsetpgrp | pgid | 0 / -22 EINVAL |
| 21 | waitpid | pid, status*, options(1=WNOHANG 2=WUNTRACED 4=WCONTINUED) | pid / -10 ECHILD. *status: 종료 코드(시그널 사망 128+sig), 정지 -(1000+sig), 재개 -2000 |

파일 fd 모델: 프로세스마다 fd 테이블 16개, 0/1/2는 콘솔
tty0(읽기 전용 stdin, 쓰기 전용 stdout/stderr)로 시작합니다.
tty fd는 방향이 강제되어 stdin에 쓰거나 stdout에서 읽으면
-EBADF입니다.
open 플래그는 Linux 값 그대로입니다: 접근 모드 하위 2비트
(0=O_RDONLY, 1=O_WRONLY, 2=O_RDWR), O_CREAT=64, O_EXCL=128,
O_TRUNC=512, O_APPEND=1024. 경로는 NUL 종료 문자열(최대 255바이트)이며
커널 포인터면 -EFAULT입니다. 새로 만드는 파일/디렉터리 이름은
8.3 형식만 됩니다(소문자는 대문자로 접힘, LFN 생성 없음).
파일 쓰기는 write-through입니다: 데이터 클러스터 → FAT 복사본 전부 →
디렉터리 엔트리 순으로 쓰고 virtio flush까지 마친 뒤 반환하므로,
close나 종료 시 따로 flush할 게 없습니다. 종료/kill 시 열린 fd는
전부 닫힙니다. 같은 파일을 두 fd로 열면 크기 변화는 다음 연산 때
디렉터리 엔트리를 다시 읽어 반영되지만, 열린 파일을 unlink하면
이후 연산은 -ENOENT입니다(POSIX식 유지 없음). 파이프 fd는
read/write/close/dup/dup2/fork 상속이 되고, lseek는 -ESPIPE입니다.
파이프 read는 비어 있고 writer가 남아 있으면 블로킹, 마지막
writer가 닫히면 0(EOF)을 반환합니다. write는 링이 차면 블로킹,
reader가 하나도 없으면 -EPIPE(-32)입니다(일부라도 썼으면 쓴 만큼
반환). 프로세스가 종료하면 fd가 그 자리에서 닫혀 파이프 상대에게
EOF/EPIPE가 전달됩니다. fork로 상속한 파일 fd는 오프셋이 복사본이라
부모·자식이 오프셋을 공유하지 않습니다(POSIX와 다름).
부모가 먼저 종료한 자식은 커널로 재부모화되어 wait 없이 슬롯이
재사용됩니다. execve는 디스크에 파일이 없을 때 내장 sh/hello로
폴백합니다. 모든 경로 인자는 프로세스 cwd 기준으로
해석되고(커널 셸만 루트 기준 고정), 슬래시 없는 execve
이름이 cwd에 없으면 루트에서도 찾아봅니다(PATH=/처럼
동작하는 Linux와의 차이 — `cd` 후에도 셸 외부 명령이
되게 하기 위함).

Linux 호환 레이어 (musl 프로세스 전용): read/write, open/openat,
close, stat/lstat/fstat/newfstatat(Linux struct stat 144바이트),
poll, lseek, mmap(익명 + 파일 MAP_PRIVATE COW/MAP_SHARED
캐시 공유, 수요 페이징, MAP_FIXED 교체 포함)/mprotect/
munmap/brk/msync(동기 writeback),
rt_sigaction/rt_sigreturn(핸들러 전달: 유저 스택에
siginfo/ucontext 프레임 + musl restorer, SA_SIGINFO/SA_RESTART/
SA_NODEFER/SA_RESETHAND/SA_ONSTACK/SA_NOCLDSTOP),
rt_sigprocmask(스레드별 마스크), rt_sigpending/rt_sigsuspend/
rt_sigtimedwait(sigwait)/rt_sigqueueinfo(값 미전달),
kill/tkill/tgkill(프로세스 그룹 대상 포함), alarm/setitimer/
getitimer(ITIMER_REAL), pause, sigaltstack,
setpgid/getpgid/getpgrp/setsid/getsid(실제 동작),
ioctl(TCGETS/TCSETS/TCSETSW/TCSETSF, TIOCGWINSZ/TIOCSWINSZ
(+SIGWINCH), TIOCGPGRP/TIOCSPGRP, TIOCSCTTY/TIOCNOTTY/TIOCGSID,
TIOCGPTN/TIOCSPTLCK/TIOCGPTLCK, TCFLSH/TCXONC/TCSBRK, FIONREAD,
TIOCOUTQ, TIOCSTI, FIONBIO; tty 아닌 fd는 ENOTTY),
pread/pwrite, readv/writev,
access/faccessat, pipe/pipe2, sched_yield, madvise, dup/dup2/dup3,
nanosleep, getpid(tgid)/getppid/gettid,
clone(CLONE_THREAD = pthread 스레드, SIGCHLD 형태 = fork,
CLONE_VM|CLONE_VFORK = posix_spawn 자식(fork-copy + 준비된
스택), 그 외 CLONE_VM 단독은 ENOSYS)/fork/vfork/execve(envp 전달·병합,
다른 스레드 종료 후 교체)/exit(스레드만)/exit_group(전체),
wait4(WNOHANG/WUNTRACED/WCONTINUED, Linux 상태 인코딩:
종료 코드<<8, 시그널 사망은 sig, 정지 (sig<<8)|0x7f, 재개
0xffff), uname("MuseOS 0.25.0"),
select, socket/connect/accept/accept4/sendto/recvfrom/sendmsg/
recvmsg/shutdown/bind/listen/getsockname/getpeername/
setsockopt/getsockopt(최소 옵션),
fcntl(최소), fsync/fdatasync(공유 매핑 더티 페이지 writeback),
getcwd/chdir/fchdir(프로세스별 cwd), mkdir/mkdirat/rmdir,
unlink/unlinkat(AT_REMOVEDIR), rename/renameat/
renameat2(RENAME_NOREPLACE), symlink/symlinkat/
readlink/readlinkat, link/linkat(EPERM — 하드 링크 없음),
setuid 계열(수용만, uid는 전부 0),
openat/newfstatat(AT_SYMLINK_NOFOLLOW 포함)/faccessat(dirfd 상대),
gettimeofday/time/clock_gettime/clock_getres(RTC+PIT, 10ms 입자),
getuid 계열(전부 0), sigaltstack/prctl(무시), arch_prctl(FS),
futex(실제 대기 큐: WAIT/WAIT_BITSET/WAKE/WAKE_BITSET/
REQUEUE/CMP_REQUEUE, 타임아웃, private 전용),
getpriority/setpriority(PRIO_PROCESS만),
sched_setscheduler/getscheduler/setparam/getparam/
get_priority_max/min/rr_get_interval, sched_setattr/getattr,
sched_setaffinity/getaffinity(실제 강제)/getcpu,
getdents64, set_tid_address(clear+ wake), set_robust_list(수용만),
prlimit64(스택 256KiB, fd 16개로 정직하게), getrandom(xorshift,
암호용 아님), /dev/null·/dev/zero, 커널이 현재 네트워크 설정으로
생성하는 /etc/resolv.conf와 /etc/hosts(musl `getaddrinfo()`용),
/proc/vmstat(캐시·폴트 카운터), /dev/console·/dev/tty0·
/dev/tty(제어 터미널)·/dev/ptmx·/dev/pts/N(pty 8쌍).
termios는 tcgetattr/tcsetattr(TCSANOW/TCSADRAIN/TCSAFLUSH),
cfmakeraw 수준 플래그, VMIN/VTIME, tcflush/tcdrain/tcsendbreak가
동작합니다. 제어 터미널은 setsid 후 슬레이브 열기(O_NOCTTY
없을 때)나 TIOCSCTTY로 획득합니다.
모르는 번호는 -ENOSYS를 반환하고 시리얼에 로그를 남깁니다.
환경 변수는 execve envp가 키별로 우선하고, 없는 키만
HOME=/, PATH=/, MUSEOS=0.25, LD_LIBRARY_PATH=/lib 기본값으로
채워집니다(envp가 NULL이면 기본값만; 상한 초과는 E2BIG).
mremap은 ENOMEM, ftruncate·membarrier(QUERY만
"지원 없음" 응답)·socketpair는 미지원입니다.

유저 포인터는 VMA로 검증하고 안 만진 페이지는 폴트로
들여온 뒤 물리 프레임을 direct map으로 복사합니다.
커널 포인터를 넘기면 폴트가 아니라 -EFAULT가 돌아옵니다.

유저 주소 공간 (프로세스별 PML4, 커널 절반 direct map+이미지
별칭은 supervisor 전용으로 복제, identity 매핑 없음, 32MiB 윈도우):

- `0x8000000000`~ ELF 세그먼트 (text R-X, rodata R, data/bss RW+NX)
  또는 내장 asm 블롭 코드 페이지 (R-X)
- 이미지 끝 ~ +4MiB `brk` 힙 (RW, NX, 페이지 단위 성장/축소, 0으로 채움;
  동적 프로그램은 인터프리터 영역 앞에서 멈춤)
- `0x8000800000`~ PT_INTERP 인터프리터(ld-musl) 이미지 (동적 프로그램만)
- `0x8010000000`~ `mmap` 영역 (익명 + 파일 MAP_PRIVATE COW/
  MAP_SHARED, 스택 가드 전까지 bump 할당, MAP_FIXED는
  기존 매핑 교체, 페이지는 수요 페이징)
- `0x801FFBF000` 가드 페이지 (미매핑)
- `0x801FFC0000`~`0x8020000000` 스택 예약 64페이지(256KiB,
  RW, NX, user; 위쪽 4페이지만 미리 매핑, 나머지는 성장 폴트)

ELF 로더 검증: ELF64/리틀엔디언/x86-64, ET_EXEC/ET_DYN(PIE는 로드
바이어스 재배치), PT_INTERP는 최대 1개·128바이트 이하의 인쇄 가능
ASCII 경로만 허용하고 인터프리터를 디스크에서 찾아 함께 매핑
(인터프리터가 또 PT_INTERP를 가지면 거부, 없으면 execve -ENOENT),
프로그램 헤더·세그먼트 파일 범위,
filesz≤memsz, 정렬 합동, 유저 윈도우 안인지, W+X 세그먼트 거부,
진입점이 실행 가능 세그먼트 안인지, 세그먼트 겹침 거부. 어느 하나라도
어긋나면 패닉 없이 오류로 거부합니다 (`elfbad`로 확인 가능).
공유 페이지에 서로 다른 권한이 걸리면 역시 거부합니다.

치명적 CPU 예외(#PF/#GP/#DF 등)는 레지스터 덤프를 시리얼과 화면에
찍고 멈춥니다. 패닉도 마찬가지입니다. 단, 링 3에서 난 예외는 해당
프로세스 전체(모든 스레드)를 종료하고 커널은 계속 돕니다.

## 메모리 보호

- **자체 4단계 페이지 테이블 + 고위 주소 매핑**: 커널 이미지는
  `0xffffffff80000000` 별칭에서 PE 섹션별로 `.text`=R-X,
  `.rdata`=R, `.data`=RW+NX로 실행되고, 물리 메모리는
  `0xffff800000000000` direct map(RW+NX, 이미지 범위는 섹션
  권한 강제)으로만 접근합니다. identity 매핑은 전환 직후
  제거되며(AP 트램펄린 기동 중에만 임시 매핑), 유저 PML4에도
  identity 매핑이 없습니다. 전환 중 인터럽트를 끈 상태에서
  재배치를 적용하는 동안만 identity `.rdata`가 쓰기 가능
  (NX 유지)한 짧은 구간이 있습니다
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
make userland # 유저랜드 ELF(hello/filedemo/sh/tools + C/musl)만 빌드
make c-userland # C + musl 데모만 빌드 (Linux x86_64 + gcc 필요)
make img      # ESP 이미지만 생성
make disk     # 데이터 디스크(disk.img, FAT16)만 생성
make usb-img  # muse-os-usb.img (GPT ESP+데이터, 실기기 USB 스틱용)
make run      # QEMU + UEFI 부팅 (데이터 디스크 virtio-blk + virtio-net + xHCI/USB HID, 기본 -smp 4)
DISK=ahci make run # 데이터 디스크를 AHCI(SATA)로 연결
DISK=nvme make run # 데이터 디스크를 NVMe로 연결 (DISK=none이면 데이터 디스크 없음)
DISK=usb make run  # 데이터 디스크를 USB 스틱으로 (DISK=usb-hub이면 허브 뒤 스틱)
SMP=1 make run    # 단일 코어 부팅
NET=none make run # NIC 없이 부팅
NIC=e1000e make run # Intel e1000e NIC (실기기 드라이버 경로, NIC=none도 가능)
# NIC=r8169는 QEMU 모델이 없어 안내 오류 (검증은 셸 r8169test)
USB=only make run # PS/2 컨트롤러 제거(i8042=off), USB 키보드/마우스만
USB=hub make run  # 키보드/마우스를 USB 허브 뒤에 (USB=hub-only는 PS/2 제거 포함)
USB=none make run # xHCI 없이 PS/2만
make clean    # 빌드 산출물 삭제
make help     # 도움말
```

`./build.sh`와 `./run.sh`도 그대로 쓸 수 있습니다 (내부적으로 make 호출).

C 프로그램(musl)은 `tools/build-musl.sh`가 빌드합니다: musl 1.2.5
릴리스를 내려받아 SHA-256을 검증하고, `userland/c/.musl/` 캐시에
한 번만 빌드한 뒤(git에 넣지 않음) 정적 PIE 데모와 동적 링크
데모를 함께 만듭니다. musl은 공유 라이브러리 포함으로 빌드해
`libc.so`(=ld-musl)를 디스크 `/LIB`에 넣고, 동적 데모는
`-dynamic-linker /lib/ld-musl-x86_64.so.1`로 링크합니다.
정적 PIE는 `musl-gcc -static-pie` 스펙이 항상 -dynamic-linker를
붙여 PT_INTERP가 생기므로 rcrt1.o로 직접 링크합니다. 직접 만든
`libfoo.so`도 함께 빌드해 `/LIB`에 넣고, `libbar.so`는
`/ALT`에만 넣어 기본 검색으로는 못 찾게 합니다(`dynbar`
누락 오류 경로 + LD_LIBRARY_PATH=/alt 성공 경로). Linux
x86_64 + gcc가 필요하고, 그 외 환경(macOS 등)에서는 경고 후
건너뛰어 커널·Rust 유저랜드만 빌드되며 디스크에 C ELF가 빠집니다
(macOS에서 C 빌드는 검증하지 못했습니다). musl 캐시를 지우려면
`make clean-musl`.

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

실제 PC/Intel Mac에서는 `make usb-img`로 만든 GPT 이미지를
USB 스틱에 써서 부팅 메뉴에서 선택합니다(Secure Boot는 꺼야
합니다 — 서명 없는 바이너리). 절차·설정·실패 시 보고할
정보는 [docs/REAL-HARDWARE.md](docs/REAL-HARDWARE.md) 참고.
PS/2가 없는 기계에서는 USB 키보드/마우스로 입력할 수
있습니다(외부 허브 경유 포함, 20번).
FAT 데이터 디스크는 virtio 없이 AHCI(SATA)·NVMe·USB 스틱의
슈퍼플로피/MBR/GPT 파티션에서도 마운트됩니다(19·20번).
실하드웨어에서는 아직 검증하지 못했습니다(QEMU/TCG만, 21번).

## 소스 구조

- `src/main.rs` — 로더, GOP 데스크톱/창 관리자(드래그·포커스·
  최소화, 백버퍼 합성, 커서 저장/복원), 터미널 렌더링, 셸
- `src/kernel.rs` — CPU별 GDT/TSS, 공유 IDT/인터럽트 스텁(global_asm),
  ACPI MADT 파싱, Local APIC/IOAPIC/IPI, AP 트램펄린, PIC/PIT 폴백,
  PS/2 키보드·마우스(IntelliMouse 휠 포함), 시리얼, 프레임·힙
  할당자, RTC, 전원 제어,
  SMP 스케줄러, 유저 모드(CPU별 syscall 진입 스텁, 프로세스별
  페이지 테이블, ELF 매핑, brk/mmap, 내장 링 3 프로그램)
- `src/elf.rs` — ELF64 파서/검증 (매핑은 kernel.rs)
- `src/storage.rs` — PCI 열거, BlockDev 추상화 아래 레거시
  virtio-blk·AHCI·NVMe 드라이버(전부 폴링, 읽기/쓰기/flush),
  디스크 선택(볼륨 스코어링), FAT12/16/32 파서+라이터 (LFN 읽기,
  서브디렉터리, 슈퍼플로피/MBR/GPT 파티션, 클러스터 할당/해제,
  파일 생성·성장·삭제, mkdir)
- `src/net.rs` — NIC enum 디스패치 아래 레거시 virtio-net
  (폴링 RX/TX virtqueue), Intel e1000/e1000e(MMIO, 레거시
  디스크립터 링, 폴링), Realtek r8169 계열(MMIO, C+
  디스크립터 링, 폴링, 가짜 레지스터 `r8169test` 포함)
  드라이버, Ethernet/ARP/IPv4/ICMP,
  DHCP, UDP/DNS, TCP 클라이언트/서버, 소켓 테이블과
  체크섬/드롭 카운터
- `userland/hello/` — 링 3 유저 프로그램 (Rust no_std, 자체 링커
  스크립트, syscall 래퍼, brk free-list 힙). 빌드 산출물
  `userland/hello.elf`는 커널에 내장되며 git에는 넣지 않습니다
- `userland/filedemo/` — 파일 시스템 콜 데모 (open/read/write/
  append/lseek/unlink/mkdir/getdents + 오류 경로 검증).
  `FILEDEMO.ELF`로 데이터 디스크에 들어갑니다
- `userland/sh/` — 유저 셸 (토크나이저, 내장 명령, 파이프라인·
  리다이렉션, `demo`/`selftest`). `userland/sh.elf`는 커널에
  내장되고 `SH.ELF`로 디스크에도 들어갑니다
- `userland/tools/` — coreutils 멀티콜 (seq/count/cat/echo/upper,
  argv[0] 분기). 디스크에 SEQ/COUNT/CAT/ECHO/UPPER.ELF로 복사됩니다
- `userland/c/` — C 데모 12개: 정적 PIE 9개
  (helloc/cfile/wc/netdemo/threads/paths/spawn/prio/pgcache)와 동적 링크 3개
  (dynhello/dynfoo/dynbar) + 공유 라이브러리 소스
  (foo.c/foo.h → libfoo.so, bar.c → /ALT에만 넣는
  libbar.so). 디스크에 HELLOC/CFILE/WC/NETDEMO/THREADS/
  PATHS/SPAWN/PRIO/PGCACHE/DYNHELLO/DYNFOO/DYNBAR.ELF와 LIB/(ld-musl-x86_64.so.1,
  libc.so, libfoo.so), ALT/libbar.so로 들어갑니다.
  빌드는 `tools/build-musl.sh` (다운로드+체크섬+캐시)
- `src/usb.rs` — xHCI 드라이버(폴링 명령/이벤트 링, 슬롯·
  엔드포인트 설정, 핫플러그) + HID 부트 키보드/마우스
  디코딩 (tty0/마우스 링으로 연결, `usbd` 스레드) +
  USB 2.0 허브 열거(route string·TT) + BOT/SCSI 대용량
  스토리지 (BlockDev 연동)
- `src/font.rs` — 직접 그린 5×7 비트맵 폰트
- `Makefile` — macOS/Linux 공용 빌드·실행 (GNU make 3.81 호환)
- `tools/mkesp.py` — mtools 없이 FAT16 ESP 이미지를 만드는 Python 스크립트
- `tools/mkusb.py` — GPT USB 스틱 이미지(ESP+데이터 파티션) 생성 (0.25.0)
- `docs/REAL-HARDWARE.md` — 실기기 부팅 체크리스트 (0.25.0)
- `tools/mkdisk.py` — 데이터 디스크(disk.img: HELLO/FILEDEMO/SH/
  SEQ/COUNT/CAT/ECHO/UPPER/HELLOC/CFILE/WC/NETDEMO/THREADS/
  PATHS/SPAWN/PRIO/PGCACHE/DYNHELLO/DYNFOO/DYNBAR.ELF, LIB/(ld-musl/libc/libfoo),
  ALT/libbar.so, README.TXT, long-name.txt, BIN/)를 만드는
  Python 스크립트

## 한계 (아직 없는 것)

- 커널은 고위 주소 매핑이지만 KASLR은 없고(고정 오프셋),
  direct map은 계산된 상한(최소 저위 4GiB + 프레임버퍼 끝,
  물리 주소 폭으로 캡)까지만 덮으며 ACPI 테이블은 direct
  map 안쪽까지 읽습니다. 태스크 스택 가드 페이지 없음 (스택 하단
  카나리로 감지만). 재배치 불가 시 identity 폴백 경로는
  이번 마일스톤에서 강제 검증하지 못했습니다
- 스케줄러는 전역 런큐 하나라 부하 분산이 없고(태스크는
  affinity 범위 안에서 자유롭게 마이그레이션), 우선순위
  상속과 RT 스로틀링이 없어 폭주하는 FIFO/RR 태스크가 낮은
  우선순위를 무기한 굶길 수 있습니다. SCHED_BATCH는
  OTHER, SCHED_IDLE은 OTHER+nice 19로 매핑되고
  SCHED_DEADLINE은 EINVAL입니다. getpriority/setpriority는
  PRIO_PROCESS만 지원합니다
- SMP는 xAPIC MMIO만 지원합니다(x2APIC 항목은 무시하고 로그를 남김).
  코어 상한 16개, APIC 타이머 캘리브레이션은 BSP에서 한 번 재서
  모든 코어가 같은 주파수라고 가정합니다. 키보드/마우스 IRQ는
  BSP로만 라우팅되고, 네트워크/디스크는 폴링이라 인터럽트 분산이
  없습니다. 아직 unsafe한 지점: 셸의 색상 지정(`set_color` 후
  출력 쌍)은 콘솔 락 밖이라 다른 태스크 출력과 색이 섞일 수 있는
  미용상의 경합이 있습니다. 키보드 입력은 tty0 라인 규율로
  들어가고 생산자는 BSP IRQ 하나입니다. GUI 상태 읽기의
  일부(`mouse` 명령 등)는 셸 태스크
  전용이라는 전제로 락 없이 읽습니다
- fork는 COW 공유입니다. 시그널 전달·프로세스 그룹/세션·
  작업 제어가 동작합니다(핸들러 없으면 치명 폴트 종료 코드
  142, EOF 뒤 파일 페이지 135 유지, wait4는 WIFSIGNALED로
  보고). 한계: 실시간 시그널(32..64)도 표준 시그널처럼
  합쳐지고 큐잉되지 않으며 sigqueue 값은 전달되지 않습니다.
  SA_RESTART 블로킹 호출은 핸들러를 호출 완료 뒤로 미룹니다
  (EINTR로 실패하지는 않음). poll/select는 EINTR을 반환하지
  않습니다. SA_NOCLDWAIT 자동 회수는 없습니다. 핸들러
  프레임은 XMM 상태를 저장하지 않습니다(호출자 저장 규약).
  setpgid의 자식 exec 추적은 없습니다.
  ELF는 ET_EXEC/ET_DYN(정적 PIE + PT_INTERP 동적 링크),
  메인/인터프리터 이미지 span 각 8MiB 상한, 유저 힙은 brk
  최대 4MiB.
  태스크 테이블 32개가 동시 프로세스 수 상한이고, 파이프는
  16개·각 4KiB입니다. 블로킹은 wait 큐가 아니라 10ms sleep 폴링이라
  파이프/tty 처리량에 타이머 입자가 묻습니다. 유저 셸은 따옴표·글롭·
  환경 변수가 없고(백그라운드 `&`·jobs/fg/bg/kill은 있음),
  `sh` 실행 중에는 커널 셸이 tty0 포그라운드를 양보합니다(마우스 창
  조작은 그 동안 멈춥니다)
- 스토리지는 레거시 virtio-blk/AHCI/NVMe/USB BOT(전부 폴링) +
  FAT12/16/32 읽기/쓰기입니다(현대 virtio 1.0 없음). 새로 만드는 이름은
  8.3만 되고 LFN 생성은 없습니다. 저널링이 없어 쓰기 도중 크래시가
  나면 볼륨이 깨질 수 있습니다. 디스크는 하나만 마운트하고,
  파일 크기 상한은 32MiB입니다.
  `make run`은 `disable-modern=on`으로 레거시 인터페이스를 씁니다
- tty는 콘솔 tty0 + pty 8쌍이 상한입니다. /proc/self/fd가
  없어 musl ttyname()은 동작하지 않습니다(ptsname은 동작).
  TCSADRAIN은 하드웨어 드레인을 기다리지 않습니다(출력은
  프레임버퍼 동기 쓰기거나 마스터 큐잉). VKILL/VWERASE의
  시각적 지우기는 최대 8칸까지만 그립니다. 패킷 모드
  (TIOCPKT)·모뎀 라인·보레이트 하드웨어 효과는 없고 cflag
  속도는 저장만 합니다. IXOFF 입력 흐름 제어는 상대에게
  알리지 않습니다. 커널 셸이 포그라운드인 동안(포그라운드
  그룹 0)에는 SIGTTIN/TOSTOP 게이트가 걸리지 않는 의도적
  예외가 있고, 커널이 직접 띄운 프로세스는 전부 콘솔을
  제어 터미널로 상속합니다(다중 세션 콘솔 모델 아님).
  마스터 닫힘 SIGHUP은 다음 타이머 틱 스윕에서 전달됩니다
- 입력은 PS/2 키보드/마우스와 USB HID(루트 포트·외부 허브
  뒤, 부트 프로토콜 키보드/마우스)입니다. USB 클래스는
  허브/HID/대용량 스토리지(BOT)만이고(SuperSpeed 허브·
  오디오·네트워크 클래스 없음), 입력은 10ms 폴링 스레드가
  처리합니다. 창은 셸+About
  2개 고정, 크기 조절·최대화 없음. 휠은 `mouse` 명령의
  wheel_total로만 집계되고 스크롤에는 연결되지 않았습니다
- musl은 전체가 아니라 위 Linux 호환 레이어 범위 안에서만 돕니다:
  pthread_kill/pthread_cancel과 robust mutex(owner 사망 시
  EOWNERDEAD)는 동작합니다.
  pthread_setschedparam은 sched_setattr 경로로 동작하지만
  우선순위 상속(PTHREAD_PRIO_INHERIT)은 없습니다. posix_spawn의
  vfork는 fork-copy라 자식 쓰기가 부모에 안 보이고 부모가
  멈추지 않으며(의도적 차이), uid는 수용만 합니다
  (세션/프로세스 그룹은 실제 동작). 심볼릭 링크는 MuseOS 전용 포맷(hidden+
  system 속성 파일 + MUSELNK1 매직)이라 다른 OS에서는
  링크로 안 보이고, 하드 링크는 EPERM입니다. 다른
  디렉터리로 rename한 열린 파일의 핸들은 다음 연산에서
  실패합니다. 가상
  /dev·/etc로는 chdir할 수 없으며(ENOENT), dirfd가 보유한
  경로는 그 디렉터리가 지워져도 갱신되지 않습니다. cwd
  대소문자는 입력한 표기 그대로 보고됩니다(FAT 조회는
  대소문자 무시). 파일 mmap은 매핑당 4MiB 상한과 힌트
  주소 무시, 실패한 MAP_FIXED는 교체된 옛 매핑을
  복원하지 않습니다. 페이지 캐시는 256페이지 소프트
  상한(LRU 근사, 매핑 중이면 초과 성장)이고 캐시 락을
  디스크 IO 동안 잡으며, unlink/truncate는 더티 캐시
  페이지를 버리고, readahead/swap은 없습니다. futex는 private
  전용이라 프로세스 간 공유 futex는 안 되고, 스레드 상한은
  태스크 테이블 32개를 셸·idle·netd와 나눠 쓰는 만큼입니다.
  비리더 스레드가 execve하면 tgid가 바뀌지 않습니다(Linux와
  다름). Muse ABI/Rust 유저랜드에는 스레드 API가 없습니다
  (C/musl 데모만).
  mmap은 bump 할당이라 munmap한 공간을 재사용하지 않고,
  유저 스택은 256KiB 예약까지만 자랍니다(rsp 근접 규칙).
  getrandom은 암호용이 아닙니다
- 네트워크는 단일 인터페이스(virtio-net/e1000/r8169 중
  하나)에서 IPv4+IPv6 듀얼스택입니다. 실기기 드라이버는
  둘 다 큐 1쌍·폴링만이고 체크섬/TSO 오프로드,
  칩셋별 PHY 워크어라운드/펌웨어 패치가 없습니다(멀티캐스트
  수신은 e1000 MPE/r8169 AM으로 열어 스택이 그룹을
  거릅니다). r8169는 QEMU 모델이 없어 가짜 레지스터
  시뮬레이션으로만 검증했고 실기기 미검증입니다.
  rtl8139·8125(2.5GbE) 등 다른 NIC는 미지원입니다.
  IPv6는 링크로컬+전역 주소 각 1개, 확장 헤더·단편화
  드롭, 프라이버시 주소와 라우터 수명 만료 처리 없음,
  v4-mapped 주소 없음(IPV6_V6ONLY 상시)입니다.
  IP 단편화/재조립, TLS, TCP 혼잡 제어·윈도우 스케일링·
  SACK·타임스탬프가 없고, 순서가 어긋난 TCP 데이터는 버려
  재전송을 유도합니다. 소켓은 최대 16개(포트 공간은
  패밀리 공용), TCP 송수신 버퍼는 각각 16KiB이며 블로킹
  대기는 10ms sleep 폴링입니다.
  `socketpair`와 `MSG_TRUNC` 보고는 미지원입니다.
- 프레임 할당자는 4GiB까지의 물리 메모리만 관리

## 다음 단계 로드맵

실하드웨어 부팅 검증 (스틱 부팅 + e1000e·r8169 링크 확인) / TLS
