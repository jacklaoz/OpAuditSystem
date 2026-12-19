import type { Locale } from './types'

type NonCNLocale = Exclude<Locale, 'zh-CN'>

// 按短语维度统一定义各语种翻译（按 key 长度降序编译，保证长短语优先精确匹配）
// 顺序: [zh-HK, zh-TW, en, fr, ja, ko, es]
type Tuple7 = [string, string, string, string, string, string, string]

const PHRASE_TABLE: Record<string, Tuple7> = {
  // ==================== 页面主标题与副标题 ====================
  '安全态势总览': ['安全態勢總覽', '安全態勢總覽', 'Security Posture Overview', 'Vue d’ensemble de la sécurité', 'セキュリティ態勢概要', '보안 현황 개요', 'Resumen de Postura de Seguridad'],
  '全局全文检索与跨录像搜屏': ['全局全文檢索與跨錄影搜屏', '全域全文搜尋與跨錄影搜畫面', 'Global Full-Text & Cross-Recording Screen Search', 'Recherche globale et recherche d’écran multi-vidéos', '横断全文検索・全録画画面サーチ', '전체 전문 검색 및 녹화 화면 검색', 'Búsqueda Global y de Pantalla Multi-Grabación'],
  '主机节点管理': ['伺服器節點管理', '主機節點管理', 'Host Node Management', 'Gestion des nœuds hôtes', 'ホストノード管理', '호스트 노드 관리', 'Gestión de Nodos Host'],
  '多协议审计与批量运维自动化': ['多協議審計與批量維運自動化', '多協定稽核與批次維運自動化', 'Multi-Protocol Audit & Batch Ops Automation', 'Audit multiprotocole et automatisation par lots', 'マルチプロトコル監査・一括運用自動化', '멀티 프로토콜 감사 및 일괄 작업 자동화', 'Auditoría Multiprotecolo y Operaciones por Lotes'],
  'WireGuard 零信任 VPN 审计与录像归因': ['WireGuard 零信任 VPN 審計與錄影歸因', 'WireGuard 零信任 VPN 稽核與錄影歸因', 'WireGuard Zero-Trust VPN Audit & Recording Attribution', 'Audit VPN WireGuard Zero-Trust et corrélation vidéo', 'WireGuard ゼロトラスト VPN 監査・録画紐付け', 'WireGuard 제로 트러스트 VPN 감사 및 녹화 연계', 'Auditoría VPN WireGuard Zero-Trust y Correlación'],
  '终端操作录像库': ['終端操作錄影庫', '終端操作錄影庫', 'Terminal Session Recordings', 'Bibliothèque d’enregistrements terminal', '端末操作録画ライブラリ', '터미널 세션 녹화 보관함', 'Biblioteca de Grabaciones de Terminal'],
  '审计日志中心': ['審計日誌中心', '稽核日誌中心', 'Audit Log Center', 'Centre de journaux d’audit', '監査ログセンター', '감사 로그 센터', 'Centro de Registros de Auditoría'],
  '拦截策略配置': ['封鎖策略設定', '阻斷原則設定', 'Blocking Policy Configuration', 'Configuration des règles de blocage', 'ブロックポリシー設定', '차단 정책 구성', 'Configuración de Políticas de Bloqueo'],
  '账号分级与权限治理': ['帳號分級與權限治理', '帳號分級與權限治理', 'Accounts, RBAC & Enterprise Auth', 'Comptes, RBAC et authentification', 'アカウント・RBAC・認証設定', '계정 · RBAC 및 인증 관리', 'Cuentas, RBAC y Autenticación'],
  '账号分级管理': ['帳號分級管理', '帳號分級管理', 'Account & Role Management', 'Gestion des comptes et rôles', 'アカウント権限管理', '계정 및 권한 관리', 'Gestión de Cuentas y Roles'],
  '后台操作审计': ['後台操作審計', '後台操作稽核', 'Admin Activity Audit Logs', 'Journal d’activité administrateur', '管理操作監査ログ', '관리자 작업 감사 로그', 'Auditoría de Actividad Admin'],

  // ==================== 全局搜索页 ====================
  '补全录像索引': ['補全錄影索引', '補齊錄影索引', 'Backfill Index', 'Compléter l’index', '未索引録画を補完', '녹화 인덱스 보완', 'Indexar Pendientes'],
  '全量重建索引': ['全量重建索引', '全量重建索引', 'Rebuild All Indexes', 'Reconstruire l’index', 'インデックス再構築', '전체 인덱스 재구축', 'Reconstruir Índices'],
  '录像全文索引覆盖': ['錄影全文索引覆蓋', '錄影全文索引涵蓋', 'Indexed Recordings', 'Couverture d’indexation', '録画インデックス網羅率', '녹화 인덱스 커버리지', 'Cobertura de Grabaciones'],
  '搜屏文本切片': ['搜屏文字切片', '搜畫面文字切片', 'Indexed Text Chunks', 'Segments texte indexés', '画面テキストチャンク', '화면 텍스트 청크', 'Fragmentos Indexados'],
  'SSH / K8s 命令索引': ['SSH / K8s 指令索引', 'SSH / K8s 指令索引', 'SSH / K8s Commands', 'Commandes SSH / K8s', 'SSH / K8s コマンド', 'SSH / K8s 명령어', 'Comandos SSH / K8s'],
  'eBPF 内核审计事件': ['eBPF 核心審計事件', 'eBPF 核心稽核事件', 'eBPF Kernel Events', 'Événements noyau eBPF', 'eBPF カーネルイベント', 'eBPF 커널 이벤트', 'Eventos Kernel eBPF'],
  '数据库 SQL 审计': ['數據庫 SQL 審計', '資料庫 SQL 稽核', 'Database SQL Audit', 'Audit SQL bases de données', 'データベース SQL 監査', 'DB SQL 감사', 'Auditoría SQL de BD'],
  '全文检索': ['全文檢索', '全文搜尋', 'Full-Text Search', 'Rechercher', '全文検索', '전문 검색', 'Buscar'],
  '快捷示例：': ['快捷範例：', '快速範例：', 'Quick examples:', 'Exemples :', 'クイック例：', '빠른 예시:', 'Ejemplos:'],
  '全部命中': ['全部命中', '全部符合', 'All Matches', 'Tous les résultats', 'すべて一致', '전체 결과', 'Todos'],
  '跨录像搜屏': ['跨錄影搜屏', '跨錄影搜畫面', 'Screen Recordings', 'Écrans enregistrés', '録画画面ヒット', '녹화 화면 검색', 'En Grabaciones'],
  'SSH / K8s 命令': ['SSH / K8s 指令', 'SSH / K8s 指令', 'SSH / K8s Commands', 'Commandes SSH / K8s', 'SSH / K8s コマンド', 'SSH / K8s 명령', 'Comandos SSH / K8s'],
  'eBPF 审计事件': ['eBPF 審計事件', 'eBPF 稽核事件', 'eBPF Audit Events', 'Événements eBPF', 'eBPF 監査イベント', 'eBPF 감사 이벤트', 'Eventos eBPF'],
  '数据库 SQL': ['數據庫 SQL', '資料庫 SQL', 'Database SQL', 'SQL Bases', 'DB SQL', 'DB SQL', 'SQL BD'],
  '直跳回放': ['直跳回放', '直跳回放', 'Jump & Play', 'Lire à cet instant', '該当秒へジャンプ再生', '해당 시점 재생', 'Saltar y Reproducir'],
  '全部录像来源': ['全部錄影來源', '全部錄影來源', 'All Sources', 'Toutes sources', '全録画ソース', '전체 녹화 소스', 'Todas las fuentes'],
  '全部接入协议': ['全部接入協議', '全部存取協定', 'All Protocols', 'Tous protocoles', '全プロトコル', '전체 프로토콜', 'Todos los protocolos'],
  '主机名 / IP 过滤': ['主機名 / IP 篩選', '主機名 / IP 篩選', 'Filter by host / IP', 'Filtrer hôte / IP', 'ホスト / IP で絞込', '호스트 / IP 필터', 'Filtrar host / IP'],
  '操作用户名过滤': ['操作用戶名篩選', '操作使用者篩選', 'Filter by username', 'Filtrer utilisateur', 'ユーザー名で絞込', '사용자 필터', 'Filtrar usuario'],
  '输入关键词即可毫秒级跨全站检索': ['輸入關鍵字即可毫秒級跨全站檢索', '輸入關鍵字即可毫秒級跨全站搜尋', 'Enter keywords for millisecond search across all logs & recordings', 'Saisissez un mot-clé pour rechercher dans tous les journaux et vidéos', 'キーワード入力で全録画・監査ログをミリ秒単位で横断検索', '키워드를 입력해 모든 녹화 화면과 감사 로그를 밀리초 단위로 검색하세요', 'Introduce palabras clave para buscar en grabaciones y auditorías'],

  // ==================== 仪表盘与存储状态 ====================
  '数据存储与对象归档状态': ['數據存儲與對象歸檔狀態', '資料儲存與物件歸檔狀態', 'Database & Object Storage Status', 'État base de données et stockage objet', 'DB・オブジェクトストレージ状態', 'DB 및 객체 스토리지 상태', 'Estado de BD y Almacenamiento'],
  '连通性自检': ['連通性自檢', '連線測試', 'Test Connection', 'Tester connexion', '接続テスト', '연결 테스트', 'Probar Conexión'],
  '补全归档至 S3': ['補全歸檔至 S3', '補齊歸檔至 S3', 'Backfill to S3', 'Archiver vers S3', 'S3 へ一括アーカイブ', 'S3로 일괄 아카이브', 'Archivar en S3'],
  '阻断事件': ['封鎖事件', '阻斷事件', 'Blocked Events', 'Événements bloqués', 'ブロックイベント', '차단 이벤트', 'Eventos Bloqueados'],
  '高危告警': ['高危告警', '高危告警', 'High-Risk Alerts', 'Alertes critiques', '高リスク警告', '고위험 경보', 'Alertas Críticas'],
  '终端录像': ['終端錄影', '終端錄影', 'Session Recordings', 'Enregistrements', 'セッション録画', '세션 녹화', 'Grabaciones'],
  '在线主机': ['在線主機', '線上主機', 'Online Hosts', 'Hôtes en ligne', 'オンラインホスト', '온라인 호스트', 'Hosts En Línea'],
  '最近安全审计事件': ['最近安全審計事件', '近期安全稽核事件', 'Recent Security Audit Events', 'Événements de sécurité récents', '最近のセキュリティ監査イベント', '최근 보안 감사 이벤트', 'Eventos Recientes de Seguridad'],
  '最近终端操作录像': ['最近終端操作錄影', '近期終端操作錄影', 'Recent Session Recordings', 'Enregistrements récents', '最近のセッション録画', '최근 세션 녹화', 'Grabaciones Recientes'],
  '查看全部': ['查看全部', '檢視全部', 'View All', 'Voir tout', 'すべて表示', '전체 보기', 'Ver Todo'],

  // ==================== 多协议与 WireGuard 页 ====================
  '数据库审计与 SQL 控制台': ['數據庫審計與 SQL 控制台', '資料庫稽核與 SQL 主控台', 'Database Audit & SQL Console', 'Audit BDD & Console SQL', 'DB 監査・SQL コンソール', 'DB 감사 및 SQL 콘솔', 'Auditoría BD y Consola SQL'],
  'Kubernetes Pod 终端审计': ['Kubernetes Pod 終端審計', 'Kubernetes Pod 終端稽核', 'Kubernetes Pod Exec Audit', 'Audit Kubernetes Pod Exec', 'Kubernetes Pod Exec 監査', 'Kubernetes Pod Exec 감사', 'Auditoría Kubernetes Pod Exec'],
  'Windows RDP / VNC 远程桌面': ['Windows RDP / VNC 遠端桌面', 'Windows RDP / VNC 遠端桌面', 'Windows RDP / VNC Desktop', 'Bureau distant RDP / VNC', 'Windows RDP / VNC デスクトップ', 'Windows RDP / VNC 원격 데스크톱', 'Escritorio Remoto RDP / VNC'],
  '多主机批量命令/脚本运维': ['多主機批量指令/腳本維運', '多主機批次指令/腳本維運', 'Multi-Host Batch Operations', 'Opérations par lots multi-hôtes', '複数ホスト一括コマンド実行', '다중 호스트 일괄 작업', 'Operaciones por Lotes'],
  '资产自动改密与密钥轮换': ['資產自動改密與密鑰輪換', '資產自動改密與金鑰輪換', 'Automated Credential Rotation', 'Rotation automatique des identifiants', '認証情報の自動ローテーション', '자격 증명 자동 교체', 'Rotación Automática de Credenciales'],
  '服务端网关配置': ['伺服器端網關設定', '伺服器端閘道設定', 'Gateway Configuration', 'Configuration passerelle', 'ゲートウェイ設定', '게이트웨이 설정', 'Configuración de Pasarela'],
  '客户端 Peer 与二维码签发': ['客戶端 Peer 與二維碼簽發', '用戶端 Peer 與 QR 碼簽發', 'Peers & QR Provisioning', 'Pairs et QR codes', 'Peer・QRコード発行', 'Peer 및 QR 발급', 'Peers y Códigos QR'],
  '零信任微隔离 ACL': ['零信任微隔離 ACL', '零信任微隔離 ACL', 'Zero-Trust Micro-Segmentation ACL', 'ACL Zero-Trust', 'ゼロトラスト ACL', '제로 트러스트 ACL', 'ACL Zero-Trust'],
  'VPN 访问流审计与录像归因': ['VPN 存取流審計與錄影歸因', 'VPN 存取流稽核與錄影歸因', 'VPN Flow Audit & Recording Links', 'Flux VPN et corrélation vidéo', 'VPN フロー監査・録画連携', 'VPN 플로우 감사 및 녹화 연계', 'Auditoría de Flujos VPN'],
  '立即同步至内核 WireGuard + 防火墙 (nftables / pf(4))': [
    '立即同步至核心 WireGuard + 防火牆 (nftables / pf(4))',
    '立即同步至核心 WireGuard + 防火牆 (nftables / pf(4))',
    'Sync Kernel WireGuard + Firewall (nftables / pf(4))',
    'Synchroniser WireGuard noyau + pare-feu (nftables / pf(4))',
    'カーネル WireGuard + FW (nftables / pf(4)) を即時同期',
    '커널 WireGuard + 방화벽 (nftables / pf(4)) 즉시 동기화',
    'Sincronizar WireGuard Kernel + Firewall (nftables / pf(4))',
  ],
  '预览/导出 wg0.conf + pf(4) / nftables 策略': [
    '預覽/匯出 wg0.conf + pf(4) / nftables 策略',
    '預覽/匯出 wg0.conf + pf(4) / nftables 原則',
    'Preview / Export wg0.conf + pf(4) / nftables',
    'Aperçu / Exporter wg0.conf + pf(4) / nftables',
    'wg0.conf + pf(4) / nftables をプレビュー・出力',
    'wg0.conf + pf(4) / nftables 미리보기 및 내보내기',
    'Ver / Exportar wg0.conf + pf(4) / nftables',
  ],

  // ==================== SSH 堡垒机 / 录像 / 审计 / 规则 / 用户通用标签 ====================
  '扫描磁盘录像': ['掃描磁碟錄影', '掃描磁碟錄影', 'Resync Disk Recordings', 'Resynchroniser disques', 'ディスク録画を再スキャン', '디스크 녹화 재동기화', 'Reescanear Grabaciones'],
  '仅看含阻断/告警': ['僅看含封鎖/告警', '僅看含阻斷/告警', 'Alerts / Blocks Only', 'Alertes / Blocages seuls', 'ブロック・警告のみ', '차단/경보만 보기', 'Solo Alertas / Bloqueos'],
  '导出 CSV': ['匯出 CSV', '匯出 CSV', 'Export CSV', 'Exporter CSV', 'CSV 出力', 'CSV 내보내기', 'Exportar CSV'],
  '下载 .cast.gz': ['下載 .cast.gz', '下載 .cast.gz', 'Download .cast.gz', 'Télécharger .cast.gz', '.cast.gz ダウンロード', '.cast.gz 다운로드', 'Descargar .cast.gz'],
  '全部主机节点': ['全部伺服器節點', '全部主機節點', 'All Host Nodes', 'Tous les hôtes', '全ホストノード', '전체 호스트 노드', 'Todos los nodos'],
  '全部状态': ['全部狀態', '全部狀態', 'All Statuses', 'Tous les statuts', '全ステータス', '전체 상태', 'Todos los estados'],
  '全部分组': ['全部分組', '全部分組', 'All Groups', 'Tous les groupes', '全グループ', '전체 그룹', 'Todos los grupos'],
  '全部风险级别': ['全部風險級別', '全部風險層級', 'All Risk Levels', 'Tous niveaux de risque', '全リスクレベル', '전체 위험 수준', 'Todos los niveles'],
  '全部操作类型': ['全部操作類型', '全部操作類型', 'All Action Types', 'Tous types d’actions', '全操作タイプ', '전체 작업 유형', 'Todas las acciones'],
  '主机 / 操作者': ['主機 / 操作者', '主機 / 操作者', 'Host / Operator', 'Hôte / Opérateur', 'ホスト / 操作者', '호스트 / 작업자', 'Host / Operador'],
  '终端与命名空间': ['終端與命名空間', '終端與命名空間', 'TTY & Namespace', 'TTY & Namespace', 'TTY / 名前空間', 'TTY 및 네임스페이스', 'TTY y Espacio de Nombres'],
  '开始时间': ['開始時間', '開始時間', 'Started At', 'Début', '開始時刻', '시작 시각', 'Inicio'],
  '时长 / 大小': ['時長 / 大小', '時長 / 大小', 'Duration / Size', 'Durée / Taille', '再生時間 / サイズ', '재생 시간 / 크기', 'Duración / Tamaño'],
  '安全风险标记': ['安全風險標記', '安全風險標記', 'Security Flags', 'Indicateurs de risque', 'セキュリティ検知', '보안 위험 표시', 'Indicadores de Riesgo'],
  '个人安全中心': ['個人安全中心', '個人安全中心', 'Personal Security Center', 'Centre de sécurité personnel', '個人セキュリティ設定', '개인 보안 센터', 'Centro de Seguridad Personal'],
  '个人 SSH 公钥': ['個人 SSH 公鑰', '個人 SSH 公鑰', 'Personal SSH Public Keys', 'Clés publiques SSH', '個人 SSH 公開鍵', '개인 SSH 공개키', 'Claves Públicas SSH'],
  'SFTP 文件管理器': ['SFTP 檔案管理器', 'SFTP 檔案管理員', 'SFTP File Manager', 'Gestionnaire SFTP', 'SFTP ファイルマネージャ', 'SFTP 파일 관리자', 'Gestor de Archivos SFTP'],
  '资产清单': ['資產清單', '資產清單', 'Asset Inventory', 'Inventaire d’actifs', '資産一覧', '자산 목록', 'Inventario de Activos'],
  '实时同屏监控': ['實時同屏監控', '即時同屏監控', 'Live Session Monitor', 'Surveillance en direct', 'リアルタイム監視', '실시간 세션 모니터링', 'Monitor en Vivo'],
  '命令审计': ['指令審計', '指令稽核', 'Command Audit', 'Audit des commandes', 'コマンド監査', '명령어 감사', 'Auditoría de Comandos'],
  '文件传输审计': ['檔案傳輸審計', '檔案傳輸稽核', 'File Transfer Audit', 'Audit transferts SFTP', 'ファイル転送監査', '파일 전송 감사', 'Auditoría SFTP'],
  '会话录像': ['會話錄影', '工作階段錄影', 'Session Recordings', 'Vidéos de session', 'セッション録画', '세션 녹화', 'Grabaciones'],
  '告警通知配置': ['告警通知設定', '告警通知設定', 'Alert Notifications', 'Notifications d’alerte', '通知チャネル設定', '알림 채널 설정', 'Notificaciones'],
  '用户组管理': ['用戶組管理', '使用者群組', 'User Groups', 'Groupes d’utilisateurs', 'ユーザーグループ', '사용자 그룹', 'Grupos de Usuarios'],
  '细粒度授权策略': ['細粒度授權策略', '細粒度授權原則', 'Fine-Grained RBAC Policies', 'Politiques RBAC fines', 'きめ細かい RBAC ポリシー', '세분화 RBAC 정책', 'Políticas RBAC Granulares'],
  '安全认证与 SSO (MFA / LDAP / OIDC)': [
    '安全認證與 SSO (MFA / LDAP / OIDC)',
    '安全驗證與 SSO (MFA / LDAP / OIDC)',
    'Security Auth & SSO (MFA / LDAP / OIDC)',
    'Authentification et SSO (MFA / LDAP / OIDC)',
    '認証・SSO 設定 (MFA / LDAP / OIDC)',
    '보안 인증 및 SSO (MFA / LDAP / OIDC)',
    'Autenticación y SSO (MFA / LDAP / OIDC)',
  ],

  // ==================== 常用动词、状态与分页 ====================
  '退出全屏': ['退出全屏', '離開全螢幕', 'Exit Fullscreen', 'Quitter plein écran', '全画面終了', '전체화면 종료', 'Salir pantalla completa'],
  '全屏': ['全屏', '全螢幕', 'Fullscreen', 'Plein écran', '全画面', '전체화면', 'Pantalla completa'],
  '展开菜单': ['展開選單', '展開選單', 'Show Menu', 'Afficher menu', 'メニュー表示', '메뉴 펼치기', 'Mostrar menú'],
  '隐藏菜单': ['隱藏選單', '隱藏選單', 'Hide Menu', 'Masquer menu', 'メニュー非表示', '메뉴 숨기기', 'Ocultar menú'],
  '保存配置': ['儲存設定', '儲存設定', 'Save Config', 'Enregistrer', '設定を保存', '설정 저장', 'Guardar Configuración'],
  '保存中...': ['儲存中...', '儲存中...', 'Saving...', 'Enregistrement...', '保存中...', '저장 중...', 'Guardando...'],
  '加载中...': ['載入中...', '載入中...', 'Loading...', 'Chargement...', '読み込み中...', '불러오는 중...', 'Cargando...'],
  '上一页': ['上一頁', '上一頁', 'Previous', 'Précédent', '前へ', '이전', 'Anterior'],
  '下一页': ['下一頁', '下一頁', 'Next', 'Suivant', '次へ', '다음', 'Siguiente'],
  '已归档': ['已歸檔', '已歸檔', 'Archived', 'Archivé', 'アーカイブ済', '보관됨', 'Archivado'],
  '已拦截': ['已封鎖', '已阻斷', 'Blocked', 'Bloqué', '遮断済', '차단됨', 'Bloqueado'],
  '已禁用': ['已停用', '已停用', 'Disabled', 'Désactivé', '無効', '비활성', 'Deshabilitado'],
  '待处置': ['待處置', '待處理', 'Open', 'En attente', '未対応', '미처리', 'Pendiente'],
  '已确认': ['已確認', '已確認', 'Acknowledged', 'Confirmé', '確認済', '확인됨', 'Confirmado'],
  '已处置': ['已處置', '已處理', 'Resolved', 'Résolu', '対応済', '처리 완료', 'Resuelto'],
  '误报忽略': ['誤報忽略', '誤報忽略', 'False Positive', 'Faux positif', '誤検知無視', '오탐 무시', 'Falso Positivo'],
  '复制命令': ['複製指令', '複製指令', 'Copy Command', 'Copier commande', 'コマンドをコピー', '명령어 복사', 'Copiar comando'],
  '已复制': ['已複製', '已複製', 'Copied', 'Copié', 'コピー済', '복사됨', 'Copiado'],
  '在线中': ['在線中', '連線中', 'Active', 'Actif', '接続中', '접속 중', 'Activo'],
  '已被踢断': ['已被踢斷', '已被強制中斷', 'Kicked', 'Déconnecté', '強制切断', '강제 종료됨', 'Desconectado'],
  '长期有效': ['長期有效', '永久有效', 'Never Expires', 'Permanent', '無期限', '무기한', 'Sin expiración'],
  '在线': ['在線', '線上', 'Online', 'En ligne', 'オンライン', '온라인', 'En línea'],
  '离线': ['離線', '離線', 'Offline', 'Hors ligne', 'オフライン', '오프라인', 'Desconectado'],
  '成功': ['成功', '成功', 'Success', 'Succès', '成功', '성공', 'Éxito'],
  '失败': ['失敗', '失敗', 'Failed', 'Échec', '失敗', '실패', 'Error'],
  '告警': ['告警', '告警', 'Alert', 'Alerte', '警告', '경보', 'Alerta'],
  '回放': ['回放', '回放', 'Replay', 'Rejouer', '再生', '재생', 'Reproducir'],
  '刷新': ['重新整理', '重新整理', 'Refresh', 'Actualiser', '更新', '새로고침', 'Actualizar'],
  '保存': ['儲存', '儲存', 'Save', 'Enregistrer', '保存', '저장', 'Guardar'],
  '取消': ['取消', '取消', 'Cancel', 'Annuler', 'キャンセル', '취소', 'Cancelar'],
  '关闭': ['關閉', '關閉', 'Close', 'Fermer', '閉じる', '닫기', 'Cerrar'],
  '删除': ['刪除', '刪除', 'Delete', 'Supprimer', '削除', '삭제', 'Eliminar'],
  '启用': ['啟用', '啟用', 'Enabled', 'Activé', '有効', '활성', 'Habilitado'],
  '开启': ['開啟', '開啟', 'Enable', 'Activer', 'オン', '켜기', 'Activar'],
  '操作': ['操作', '操作', 'Actions', 'Actions', '操作', '작업', 'Acciones'],
  '状态': ['狀態', '狀態', 'Status', 'Statut', '状態', '상태', 'Estado'],
  '时间': ['時間', '時間', 'Time', 'Date / Heure', '日時', '시간', 'Fecha / Hora'],
  '分组': ['分組', '群組', 'Group', 'Groupe', 'グループ', '그룹', 'Grupo'],
  '端口': ['連接埠', '連接埠', 'Port', 'Port', 'ポート', '포트', 'Puerto'],
  '密码': ['密碼', '密碼', 'Password', 'Mot de passe', 'パスワード', '비밀번호', 'Contraseña'],
  '详情': ['詳情', '詳情', 'Details', 'Détails', '詳細', '상세', 'Detalles'],
  '耗时': ['耗時', '耗時', 'Latency', 'Latence', '所要時間', '소요 시간', 'Latencia'],
  '动作': ['動作', '動作', 'Action', 'Action', 'アクション', '동작', 'Acción'],
  '认证方式': ['認證方式', '驗證方式', 'Auth Type', 'Méthode d’auth', '認証方式', '인증 방식', 'Autenticación'],
  '处置状态': ['處置狀態', '處理狀態', 'Resolution', 'Statut de traitement', '対応ステータス', '처리 상태', 'Estado'],
  'SIEM 与 Prometheus 集成': [
    'SIEM 與 Prometheus 整合',
    'SIEM 與 Prometheus 整合',
    'SIEM & Prometheus',
    'SIEM & Prometheus',
    'SIEM・Prometheus 連携',
    'SIEM 및 Prometheus 연동',
    'SIEM y Prometheus',
  ],
  '一键填充主流 IdP 模板:': [
    '一鍵填充主流 IdP 範本:',
    '一鍵套用主流 IdP 範本:',
    'Quick IdP Presets:',
    'Modèles IdP rapides :',
    '主要 IdP テンプレート:',
    '주요 IdP 프리셋:',
    'Plantillas IdP rápidas:',
  ],
  '自动同步 IdP 用户组到 RBAC': [
    '自動同步 IdP 使用者組至 RBAC',
    '自動同步 IdP 使用者群組至 RBAC',
    'Auto-sync IdP groups to RBAC',
    'Synchroniser automatiquement les groupes IdP vers RBAC',
    'IdP グループを RBAC へ自動同期',
    'IdP 그룹을 RBAC에 자동 동기화',
    'Sincronizar automáticamente grupos IdP a RBAC',
  ],
  '保存 SIEM 配置': [
    '儲存 SIEM 設定',
    '儲存 SIEM 設定',
    'Save SIEM Config',
    'Enregistrer SIEM',
    'SIEM 設定を保存',
    'SIEM 설정 저장',
    'Guardar config. SIEM',
  ],
  '测试 SIEM 连通': [
    '測試 SIEM 連通',
    '測試 SIEM 連線',
    'Test SIEM Sinks',
    'Tester la connexion SIEM',
    'SIEM 疎通テスト',
    'SIEM 연결 테스트',
    'Probar SIEM',
  ],
  '复制回调 URI': [
    '複製回調 URI',
    '複製回呼 URI',
    'Copy Callback URI',
    'Copier l’URI de rappel',
    'コールバック URI をコピー',
    '콜백 URI 복사',
    'Copiar URI de retorno',
  ],
  '已复制回调 URI': [
    '已複製回調 URI',
    '已複製回呼 URI',
    'Callback URI Copied',
    'URI de rappel copiée',
    'コールバック URI コピー済',
    '콜백 URI 복사됨',
    'URI de retorno copiada',
  ],
  '复制 /metrics 地址': [
    '複製 /metrics 位址',
    '複製 /metrics 位址',
    'Copy /metrics URL',
    'Copier l’URL /metrics',
    '/metrics URL をコピー',
    '/metrics 주소 복사',
    'Copiar URL /metrics',
  ],
  '邮件通知 (SMTP / SES / SendGrid)': [
    '郵件通知 (SMTP / SES / SendGrid)',
    '電子郵件通知 (SMTP / SES / SendGrid)',
    'Email (SMTP / SES / SendGrid)',
    'E-mail (SMTP / SES / SendGrid)',
    'メール通知 (SMTP / SES / SendGrid)',
    '이메일 알림 (SMTP / SES / SendGrid)',
    'Correo (SMTP / SES / SendGrid)',
  ],
}

const LOCALE_INDEX: Record<NonCNLocale, number> = {
  'zh-HK': 0,
  'zh-TW': 1,
  en: 2,
  fr: 3,
  ja: 4,
  ko: 5,
  es: 6,
}

export interface CompiledPhraseDict {
  exact: Map<string, string>
  ordered: Array<[string, string]>
}

const cache = new Map<NonCNLocale, CompiledPhraseDict>()

export function getPhraseDict(locale: Locale): CompiledPhraseDict | null {
  if (locale === 'zh-CN') return null
  const hit = cache.get(locale)
  if (hit) return hit

  const col = LOCALE_INDEX[locale]
  const exact = new Map<string, string>()
  const ordered: Array<[string, string]> = []
  const keys = Object.keys(PHRASE_TABLE).sort((a, b) => b.length - a.length)
  for (const k of keys) {
    const translated = PHRASE_TABLE[k][col]
    exact.set(k, translated)
    // 仅长度 >= 3 的短语参与子串替换，避免短词误伤动态拼接句
    if (k.length >= 3) {
      ordered.push([k, translated])
    }
  }
  const built = { exact, ordered }
  cache.set(locale, built)
  return built
}

const CJK_RE = /[\u4e00-\u9fff]/

export function translatePhraseText(raw: string, locale: Locale): string {
  if (locale === 'zh-CN' || !raw || !CJK_RE.test(raw)) {
    return raw
  }
  const dict = getPhraseDict(locale)
  if (!dict) return raw

  const trimmed = raw.trim()
  const exactHit = dict.exact.get(trimmed)
  if (exactHit !== undefined) {
    // 保留前后空白
    const lead = raw.slice(0, raw.indexOf(trimmed))
    const trail = raw.slice(raw.indexOf(trimmed) + trimmed.length)
    return lead + exactHit + trail
  }

  let cur = raw
  for (const [src, dst] of dict.ordered) {
    if (cur.includes(src)) {
      cur = cur.split(src).join(dst)
      if (!CJK_RE.test(cur)) break
    }
  }
  return cur
}
