<p align="center">
  <a href="README.md">English</a> |
  <a href="README_cn.md">简体中文</a> |
  <a href="README_hk.md">繁體中文 (香港)</a> |
  <a href="README_tw.md">繁體中文 (台灣)</a> |
  <b>Français</b> |
  <a href="README_ja.md">日本語</a> |
  <a href="README_ko.md">한국어</a> |
  <a href="README_es.md">Español</a>
</p>

# OpAudit (`op-audit`) — Plateforme d’Audit Noyau Multiplateforme & Bastion Zero-Trust

Un seul binaire statique d’environ **22 Mo** (`CGO_ENABLED=0`, interface React embarquée), exécuté nativement sur **Linux** et **FreeBSD / OpenBSD / NetBSD** (serveur central et agents hôtes) — sans Docker, Python ni Redis.

> Manuel complet d’exploitation, configuration et règles `rules.yaml` (46 chapitres) : [docs/GUIDE.md](docs/GUIDE.md) · [docs/GUIDE.html](docs/GUIDE.html) · [docs/GUIDE.pdf](docs/GUIDE.pdf)

---

## 1. Synthèse des fonctionnalités clés

### 1.1 Anti-contournement au niveau du noyau (`HostSensor`)
- **Linux (`eBPF CO-RE + BPF LSM`)** : blocage synchrone `-EPERM` avant exécution (`lsm/bprm_check_security`), protection VFS (`file_open`, `path_unlink`/`rmdir`, `inode_rename`), enregistrement TTY noyau (`fentry/pty_write`, `tty_do_resize`) et rechargement atomique à chaud des règles (`SIGHUP` ou diffusion centrale). Capture même les connexions SSH directes et reverse shells.
- **FreeBSD / OpenBSD / NetBSD (pur Go, zéro module noyau `.ko`)** :
  - **L1 (tous BSD)** : tunnel SSH inversé (`yamux`/WebSocket) traversant le NAT, wrapper PTY `sshd ForceCommand` avec blocage synchrone (`exit 126`) + pont Unix authentifié par `SO_PEERCRED`/`LOCAL_PEERCRED`, et générateur sécurisé d’ancres `pf(4)`.
  - **L2 (FreeBSD avancé)** : analyseur binaire OpenBSM natif sur `/dev/auditpipe` (`execve` + VFS + `SIGKILL` optionnel) et capture TTY noyau `snp(4)`.

### 1.2 Serveur central natif BSD & Linux + Console 8 langues
- Fonctionne nativement sur **FreeBSD / FreeBSD Jail / OpenBSD / NetBSD** et **Linux** (`systemd` et `rc.d` natifs + installateur POSIX `sh`).
- **Interface Web multilingue (8 langues)** : adaptation automatique à la langue du navigateur (`zh-CN`, `zh-HK`, `zh-TW`, `en`, `fr`, `ja`, `ko`, `es`) avec choix manuel persistant.

### 1.3 Bastion multiprotocole & automatisation
- **WebSSH & passerelle SSH `:2222`** : plein écran, menu rétractable, 16 thèmes clair/sombre, zoom police, filigrane anti-fuite, supervision en direct & déconnexion forcée, audit SFTP granulaire (envoi / téléchargement / suppression).
- **Pare-feu SQL & Console Web (MySQL / PostgreSQL / Redis)**, **Kubernetes Pod Exec** (`.cast.gz`), **Windows RDP (`guacd` `.guac.gz`) & Linux VNC (`.rfb.gz`)**.
- **Exécution par lots** avec disjoncteur `rules.yaml` préalable et **rotation atomique des mots de passe / clés Ed25519 SSH** (vérification de connexion avant enregistrement en base).

### 1.4 Recherche plein texte globale sans dépendance & saut vidéo à `0,1 s`
- Index inversé unifié **SQLite FTS5 (`trigram`)** (par défaut) et **MySQL 8.0 `FULLTEXT (ngram)`** sur les commandes, événements eBPF, requêtes SQL et textes d’écran extraits des enregistrements (locaux ou archivés sur S3/MinIO).
- Localise instantanément un code d’erreur, une IP ou un mot-clé parmi toutes les vidéos et lance la lecture exactement à la seconde correspondante.

### 1.5 Audit VPN WireGuard Zero-Trust & gouvernance
- Émission unique `.conf` + QR hors ligne (**le serveur ne stocke jamais la clé privée client**), synchronisation noyau native **Linux (`nftables`)** et **BSD (`if_wg`/`wg(4)` + `pf(4)`)**, collecte `conntrack` et `pfctl -ss` corrélée automatiquement aux vidéos.
- **Sécurité & Stockage** : TOTP MFA (anti-rejeu 30s + 8 codes de secours + QR hors ligne), LDAP/AD, OIDC SSO, clés SSH personnelles fortes, RBAC fin par groupes/horaires ; 3 profils au choix : `SQLite (FTS5) + Local`, `MySQL (ngram) + Local`, `MySQL (ngram) + S3/MinIO`.

---

## 2. Comparaison avec JumpServer Open Source (CE)

| Critère | OpAudit (`op-audit`) | JumpServer Open Source (CE) | Bilan |
| :--- | :--- | :--- | :--- |
| **Empreinte de déploiement** | **1 binaire statique ~22 Mo**, sans Docker/Python/Redis, <100 Mo RAM | 8–10 conteneurs (Core/Koko/Lion/Celery/MySQL/Redis), 4–8 Go RAM | **OpAudit bien plus léger** |
| **Anti-contournement noyau** | **Linux eBPF + BPF LSM (`-EPERM`)** ; **FreeBSD OpenBSM + `snp(4)`** | **Aucun** (proxy uniquement ; aveugle aux accès directs) | **Avantage unique OpAudit** |
| **Serveur & Agent natifs BSD** | **FreeBSD / OpenBSD / NetBSD natifs** (`wg(4)` + `pf(4)`) | **Non pris en charge** | **Avantage unique OpAudit** |
| **Recherche écran multi-vidéos** | **FTS5 `trigram` / MySQL `ngram` intégré**, saut précis à `0,1 s` | Recherche commandes (ES externe requis ; pas de recherche écran intégrée) | **OpAudit en tête** |
| **Audit VPN WireGuard** | **Intégré** (`nftables`/`pf(4)` + corrélation flux → vidéo) | **Aucun** | **Avantage unique OpAudit** |
| **SSO étendu & Workflows** | MFA + LDAP/AD + OIDC + RBAC fin | SAML2/CAS/QR messagerie + **workflows d’approbation** | **JumpServer plus complet** |
| **Multiprotocole & Lecture RDP** | Console SQL + K8s + archivage RDP/VNC | Proxies natifs Oracle/MSSQL + **lecteur Web RDP/VNC** | **JumpServer plus riche** |

---

## 3. Démarrage rapide

```bash
make build                               # Compilation locale ./op-audit
sh deploy/bsd/build-bsd-release.sh       # Compilation croisée Linux + FreeBSD/OpenBSD/NetBSD
./op-audit -mode server -web-addr :8080 -ssh-gateway-addr :2222 -db ./audit.db -rules ./rules.yaml -records ./records
sudo bash deploy/install.sh              # Installateur Linux (systemd)
sudo sh deploy/bsd/install-bsd.sh        # Installateur BSD (rc.d)
# Contrôle manuel à la demande et masquage au démarrage :
sudo systemctl mask op-audit-server.service op-audit-agent.service
./scripts/op-audit-ctl.sh start all      # ou start server / status / logs server / stop all
```

- **Console Web** : `http://<ip-serveur>:8080` (comptes initiaux : `admin / Admin@123456`, `viewer / Viewer@123456`).
- **Manuel complet** : [docs/GUIDE.md](docs/GUIDE.md) | [docs/GUIDE.html](docs/GUIDE.html) | [docs/GUIDE.pdf](docs/GUIDE.pdf)
