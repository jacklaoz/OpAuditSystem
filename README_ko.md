<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <b>한국어</b> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — 크로스 플랫폼 커널 운영 감사 및 제로 트러스트 배스천

약 **22 MB 단일 정적 바이너리**(`CGO_ENABLED=0`, React 관리 콘솔 내장)로 **Linux**와 **FreeBSD / OpenBSD / NetBSD**(중앙 서버 및 호스트 Agent 모두)에서 네이티브로 실행되며, Docker·Python·Redis 등 외부 런타임 의존성이 전혀 없습니다.

> 전체 46개 장 운영·구성·`rules.yaml` 레퍼런스 매뉴얼: [docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 1. 핵심 기능 요약

### 1.1 호스트 커널 우회 방지 & 크로스 플랫폼 `HostSensor`
- **Linux (`eBPF CO-RE + BPF LSM`)**: 실행 전 동기 `-EPERM` 위험 명령 차단(`lsm/bprm_check_security`), VFS 민감 파일 보호(`file_open`, `path_unlink`/`rmdir`, `inode_rename`), 커널 TTY 세션 녹화(`fentry/pty_write`, `tty_do_resize`), 더블 버퍼 BPF Map 무중단 핫 리로드. 배스천을 우회한 직접 SSH 접속이나 리버스 셸도 차단·녹화.
- **FreeBSD / OpenBSD / NetBSD (순수 Go, `.ko` 커널 모듈 불필요)**:
  - **L1 (전체 BSD 공통)**: NAT 통과 리버스 SSH 터널(`yamux`/WebSocket), `sshd ForceCommand` PTY 래퍼 동기 차단(`exit 126`) + `SO_PEERCRED`/`LOCAL_PEERCRED` 검증 Unix 브리지, 인젝션 방지 `pf(4)` 배스천 전용 규칙 생성기.
  - **L2 (FreeBSD 심층 감사)**: 순수 Go OpenBSM 파서(`/dev/auditpipe` 실시간 `execve`·VFS 감시 및 선택적 `SIGKILL`) + `snp(4)` 커널 TTY 녹화.

### 1.2 BSD / Linux 네이티브 중앙 관리 서버 & 8개 언어 자동 적응 콘솔
- **FreeBSD / FreeBSD Jail / OpenBSD / NetBSD 및 Linux에서 단일 바이너리로 즉시 구동** (`systemd`·`rc.d` 서비스 스크립트 및 POSIX `sh` 설치 마법사 제공).
- **8개 언어 브라우저 자동 감지 UI**: 브라우저 언어에 따라 자동 전환(`zh-CN`, `zh-HK`, `zh-TW`, `en`, `fr`, `ja`, `ko`, `es`), 사용자 수동 선택 시 영구 저장.

### 1.3 멀티 프로토콜 배스천 & 운영 자동화
- **WebSSH & `:2222` 네이티브 SSH 게이트웨이**: 전체화면, 메뉴 접기, 16종 다크/라이트 테마, 실시간 글꼴 크기 조절, 유출 방지 워터마크, 실시간 모니터링 및 강제 종료, SFTP(업로드/다운로드/삭제) 세부 권한 제어 및 감사.
- **DB SQL 방화벽(MySQL / PostgreSQL / Redis)**, **Kubernetes Pod Exec**(`.cast.gz` 녹화), **Windows RDP(`guacd` `.guac.gz`) & Linux VNC(`.rfb.gz`)**.
- **다중 호스트 일괄 작업**(`rules.yaml` 사전 차단) 및 **SSH 비밀번호 / Ed25519 키 자동 교체**(신규 자격 증명 접속 검증 통과 후 원자적 DB 반영).

### 1.4 외부 검색 엔진 없는 전체 녹화 화면 전문 검색 (`0.1초` 점프 재생)
- **SQLite FTS5 (`trigram`)**(기본) 및 **MySQL 8.0 `FULLTEXT (ngram)`** 통합 역인덱스로 명령어·eBPF 이벤트·SQL 로그·모든 터미널 녹화 화면을 밀리초 단위로 검색.
- 로컬 및 S3/MinIO 아카이브 녹화의 ANSI/OSC 제어 코드를 비동기 정제해 오류 코드·IP 검색 후 해당 초로 즉시 점프·하이라이트 재생.

### 1.5 WireGuard 제로 트러스트 VPN 감사 & 거버넌스
- Curve25519 + PSK 일회성 `.conf`·오프라인 QR 발급(**서버에 클라이언트 개인키 미저장**), **Linux(`nftables`)** 및 **BSD(`if_wg`/`wg(4)` + `pf(4)`)** 네이티브 커널 동기화, `conntrack`/`pfctl -ss` 플로우와 녹화 자동 연계.
- **보안·스토리지**: TOTP MFA(30초 재전송 방지 + 8개 일회용 복구 코드 + 오프라인 QR), LDAP/AD, OIDC SSO, 개인 SSH 공개키, 세분화 RBAC. 설치 시 `SQLite (FTS5) + Local` / `MySQL (ngram) + Local` / `MySQL (ngram) + S3/MinIO` 선택 가능.

---

## 2. JumpServer 오픈소스 버전(CE)과 비교

| 항목 | OpAudit (`op-audit`) | JumpServer 오픈소스 (CE) | 평가 |
| :--- | :--- | :--- | :--- |
| **배포 구조 및 리소스** | **단일 ~22 MB 정적 바이너리**, Docker/Python/Redis 불필요, <100 MB RAM | 8~10개 컨테이너 구성, 최소 4~8 GB RAM | **OpAudit 압도적 경량** |
| **호스트 커널 우회 방지** | **Linux eBPF + BPF LSM (`-EPERM`)** · **FreeBSD OpenBSM + `snp(4)`** | **없음** (게이트웨이 프록시 전용, 직접 접속 감지 불가) | **OpAudit 독보적 강점** |
| **BSD 네이티브 서버 & Agent** | **FreeBSD / OpenBSD / NetBSD 서버·Agent 모두 네이티브 지원** | **미지원** | **OpAudit 독보적 강점** |
| **전체 녹화 화면 전문 검색** | **무의존 FTS5 `trigram` / MySQL `ngram` 내장**, 0.1초 점프 재생 | 명령 테이블 위주 (대규모 시 외부 ES 필요, 화면 전문 검색 없음) | **OpAudit 우위** |
| **WireGuard VPN 감사** | **기본 내장** (`nftables`/`pf(4)` 제로 트러스트 + 녹화 연계) | **없음** | **OpAudit 독보적 강점** |
| **기업 SSO 및 승인 워크플로우** | MFA + LDAP/AD + OIDC + 세분화 RBAC | SAML2/CAS + **로그인·위험 명령 승인 워크플로우** | **JumpServer 워크플로우 우수** |
| **DB 프록시 및 GUI 웹 재생** | DB SQL 콘솔 + K8s + RDP/VNC 녹화 아카이브 | Oracle/MSSQL 네이티브 프록시 + **웹 Canvas RDP 재생** | **JumpServer 생태계 광범위** |

---

## 3. 빠른 시작

```bash
make build                               # 로컬 빌드 ./op-audit
sh deploy/bsd/build-bsd-release.sh       # Linux + FreeBSD/OpenBSD/NetBSD 6종 교차 빌드
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Linux 설치 마법사 (systemd)
sudo sh deploy/bsd/install-bsd.sh        # BSD 설치 마법사 (rc.d)
# 수동 시작/중지 스크립트 및 부팅 자동 실행 차단:
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # 또는 start server / status / logs server / stop all
```

- **웹 콘솔**: `http://<서버IP>:8080` (초기 기본 계정: `admin / Admin@123456`, `viewer / Viewer@123456`)
- **상세 매뉴얼**: [docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
