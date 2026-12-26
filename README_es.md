<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <a href="README_fr.md">Français</a> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <b>Español</b>
</p>

# OpAudit (`op-audit`) — Plataforma Multiplataforma de Auditoría en Kernel y Bastión Zero-Trust

Un único binario estático de **~22 MB** (`CGO_ENABLED=0`, consola React integrada) que corre de forma nativa en **Linux** y **FreeBSD / OpenBSD / NetBSD** (tanto el servidor central como los agentes), sin dependencias de Docker, Python ni Redis.

> Manual completo de despliegue, configuración y reglas `rules.yaml` (46 secciones): [docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 1. Resumen de capacidades clave

### 1.1 Protección anti-evasión en Kernel (`HostSensor`)
- **Linux (`eBPF CO-RE + BPF LSM`)**: bloqueo síncrono `-EPERM` previo a la ejecución (`lsm/bprm_check_security`), protección de objetos VFS (`file_open`, `path_unlink`/`rmdir`, `inode_rename`), grabación TTY en kernel (`fentry/pty_write`, `tty_do_resize`) y recarga atómica en caliente (`SIGHUP` o distribución central). Intercepta incluso SSH directos y reverse shells.
- **FreeBSD / OpenBSD / NetBSD (Go puro, sin módulos `.ko`)**:
  - **L1 (todos los BSD)**: túnel SSH inverso (`yamux`/WebSocket) a través de NAT, wrapper PTY `sshd ForceCommand` con bloqueo síncrono (`exit 126`) + puente Unix verificado por `SO_PEERCRED`/`LOCAL_PEERCRED`, y generador seguro de anclas `pf(4)`.
  - **L2 (FreeBSD avanzado)**: analizador nativo OpenBSM sobre `/dev/auditpipe` (`execve` + VFS + `SIGKILL` opcional) y grabación TTY en kernel mediante `snp(4)`.

### 1.2 Servidor central nativo BSD y Linux + Consola en 8 idiomas
- Se ejecuta nativamente en **FreeBSD / FreeBSD Jail / OpenBSD / NetBSD** y **Linux** (scripts `systemd`, `rc.d` e instalador POSIX `sh`).
- **Consola Web en 8 idiomas con detección automática del navegador**: selecciona automáticamente `zh-CN`, `zh-HK`, `zh-TW`, `en`, `fr`, `ja`, `ko` o `es` según el navegador, con cambio manual persistente.

### 1.3 Bastión multiprotocolo y automatización
- **WebSSH y pasarela SSH `:2222`**: pantalla completa, menú ocultable, 16 temas claros/oscuros, zoom de fuente, marca de agua antifuga, supervisión en vivo con desconexión forzada y auditoría SFTP separada por acción (subida/descarga/borrado).
- **Cortafuegos SQL y consola Web (MySQL / PostgreSQL / Redis)**, **Kubernetes Pod Exec** (`.cast.gz`), **Windows RDP (`guacd` `.guac.gz`) y Linux VNC (`.rfb.gz`)**.
- **Operaciones por lotes** con cortacircuitos previo `rules.yaml` y **rotación atómica de contraseñas / claves SSH Ed25519** (verifica la conectividad antes de confirmar en BD).

### 1.4 Búsqueda global de texto completo sin dependencias y salto a `0,1 s`
- Índice invertido unificado **SQLite FTS5 (`trigram`)** (por defecto) y **MySQL 8.0 `FULLTEXT (ngram)`** sobre comandos, eventos eBPF, SQL y texto limpio extraído de todas las grabaciones (locales o en S3/MinIO).
- Permite buscar cualquier código de error o IP en milisegundos y saltar directamente al segundo exacto de reproducción con resaltado.

### 1.5 Auditoría VPN WireGuard Zero-Trust y gobernanza
- Claves Curve25519 + PSK con `.conf` y QR sin conexión (**el servidor nunca almacena la clave privada del cliente**), sincronización nativa en **Linux (`nftables`)** y **BSD (`if_wg`/`wg(4)` + `pf(4)`)**, y correlación automática de flujos (`conntrack` / `pfctl -ss`) con grabaciones.
- **Seguridad y Almacenamiento**: TOTP MFA (antirrepetición 30s + 8 códigos de recuperación + QR), LDAP/AD, OIDC SSO, claves SSH personales seguras, RBAC granular; 3 perfiles al instalar: `SQLite (FTS5) + Local`, `MySQL (ngram) + Local`, `MySQL (ngram) + S3/MinIO`.

---

## 2. Comparativa frente a JumpServer Open Source (CE)

| Dimensión | OpAudit (`op-audit`) | JumpServer Open Source (CE) | Resultado |
| :--- | :--- | :--- | :--- |
| **Huella y despliegue** | **1 binario estático ~22 MB**, sin Docker/Python/Redis, <100 MB RAM | 8–10 contenedores (Core/Koko/Lion/Celery/MySQL/Redis), 4–8 GB RAM | **OpAudit mucho más ligero** |
| **Anti-evasión en kernel** | **Linux eBPF + BPF LSM (`-EPERM`)**; **FreeBSD OpenBSM + `snp(4)`** | **Ninguno** (solo proxy; ciego al acceso directo a servidores) | **Ventaja única de OpAudit** |
| **Servidor y Agente nativos BSD** | **FreeBSD / OpenBSD / NetBSD nativos** (`wg(4)` + `pf(4)`) | **No soportado** | **Ventaja única de OpAudit** |
| **Búsqueda de pantalla multi-vídeo** | **FTS5 `trigram` / MySQL `ngram` integrado**, salto exacto `0,1 s` | Centrado en tabla de comandos (ES externo; sin búsqueda de pantalla) | **OpAudit lidera** |
| **Auditoría VPN WireGuard** | **Integrada** (`nftables`/`pf(4)` Zero-Trust + vínculo a grabaciones) | **Ninguna** | **Ventaja única de OpAudit** |
| **SSO extendido y aprobaciones** | MFA + LDAP/AD + OIDC + RBAC granular | SAML2/CAS + **flujos de aprobación por tickets** | **JumpServer más completo** |
| **BD nativas y reproductor RDP** | Consola SQL + K8s + archivo/descarga RDP/VNC | Proxies nativos Oracle/MSSQL + **reproductor Web RDP/VNC** | **JumpServer más amplio** |

---

## 3. Inicio rápido

```bash
make build                               # Compilación local ./op-audit
sh deploy/bsd/build-bsd-release.sh       # Compilación cruzada Linux + FreeBSD/OpenBSD/NetBSD
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Instalador Linux (systemd)
sudo sh deploy/bsd/install-bsd.sh        # Instalador BSD (rc.d)
# Arranque/parada manual bajo demanda y bloqueo en el inicio:
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # o start server / status / logs server / stop all
```

- **Consola Web**: `http://<ip-servidor>:8080` (cuentas iniciales: `admin / Admin@123456`, `viewer / Viewer@123456`).
- **Documentación completa**: [docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
