package store

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebarez/sqlite"
	mysqlDriver "github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	AgentOfflineTimeout = 90 * time.Second
)

var (
	ErrNotFound          = errors.New("record not found")
	ErrDuplicateUsername = errors.New("username already exists")
	ErrLastAdmin         = errors.New("cannot remove or disable the last active admin")
	ErrAgentDisabled     = errors.New("agent is disabled")
	ErrInvalidAgentToken = errors.New("invalid agent token")
)

const (
	DBDriverSQLite = "sqlite"
	DBDriverMySQL  = "mysql"
)

// DBConfig 数据库连接配置：缺省 sqlite，生产可选 mysql（纯 Go 驱动，CGO_ENABLED=0）
type DBConfig struct {
	Driver          string // sqlite | mysql
	Path            string // SQLite 文件路径
	DSN             string // MySQL 完整 DSN（优先级高于 Host/Port/User/Password/Database）
	Host            string
	Port            int
	User            string
	Password        string
	Database        string
	TLS             string // false | true | skip-verify | preferred
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

// BuildMySQLDSN 安全组装 MySQL DSN，自动转义密码中的特殊字符并强制 UTF8MB4 + parseTime
func BuildMySQLDSN(cfg DBConfig) (string, error) {
	if raw := strings.TrimSpace(cfg.DSN); raw != "" {
		parsed, err := mysqlDriver.ParseDSN(raw)
		if err != nil {
			return "", fmt.Errorf("invalid mysql dsn: %w", err)
		}
		parsed.ParseTime = true
		if parsed.Loc == nil {
			parsed.Loc = time.Local
		}
		if parsed.Params == nil {
			parsed.Params = map[string]string{}
		}
		if _, ok := parsed.Params["charset"]; !ok {
			parsed.Params["charset"] = "utf8mb4"
		}
		return parsed.FormatDSN(), nil
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := cfg.Port
	if port <= 0 || port > 65535 {
		port = 3306
	}
	userName := strings.TrimSpace(cfg.User)
	if userName == "" {
		return "", errors.New("mysql user is required (-db-user or -db-dsn)")
	}
	dbName := strings.TrimSpace(cfg.Database)
	if dbName == "" {
		return "", errors.New("mysql database name is required (-db-name or -db-dsn)")
	}
	mc := mysqlDriver.NewConfig()
	mc.User = userName
	mc.Passwd = cfg.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(host, strconv.Itoa(port))
	mc.DBName = dbName
	mc.ParseTime = true
	mc.Loc = time.Local
	mc.Timeout = 10 * time.Second
	mc.ReadTimeout = 30 * time.Second
	mc.WriteTimeout = 30 * time.Second
	mc.Collation = "utf8mb4_unicode_ci"
	mc.Params = map[string]string{"charset": "utf8mb4"}
	if tlsMode := strings.TrimSpace(cfg.TLS); tlsMode != "" {
		mc.TLSConfig = tlsMode
	}
	return mc.FormatDSN(), nil
}

// MaskDSN 脱敏 MySQL DSN 中的密码，防止日志或接口泄露数据库凭据
func MaskDSN(dsn string) string {
	parsed, err := mysqlDriver.ParseDSN(strings.TrimSpace(dsn))
	if err != nil {
		return "mysql://***"
	}
	addr := parsed.Addr
	if addr == "" {
		addr = "localhost:3306"
	}
	return fmt.Sprintf("mysql://%s:***@%s/%s", parsed.User, addr, parsed.DBName)
}

type Store struct {
	db        *gorm.DB
	driver    string
	summary   string
	hostname  string
	ftsEngine string
	uidCache  sync.Map // map[uint32]string
}

// AllModels 返回全部需 AutoMigrate 的表模型（供 SQLite / MySQL 统一迁移与方言测试复用）
func AllModels() []any {
	return []any{
		&User{}, &Agent{}, &PolicyVersion{}, &TTYSession{}, &AuditEvent{}, &OperationLog{}, &SystemSetting{},
		&SSHAsset{}, &SSHSession{}, &SSHCommandLog{}, &SSHFileLog{}, &NotifyChannel{},
		&UserGroup{}, &UserGroupMember{}, &UserSSHKey{}, &AccessPolicy{},
		&DBAsset{}, &DBAuditLog{}, &K8sCluster{}, &DesktopAsset{}, &DesktopSession{},
		&BatchJob{}, &BatchJobResult{}, &CredentialRotationLog{},
		&WGPeer{}, &WGACLRule{}, &WGFlowLog{},
		&RecordingTextChunk{}, &RecordingIndexState{},
	}
}

func Open(dbPath string) (*Store, error) {
	return OpenWithConfig(DBConfig{
		Driver: DBDriverSQLite,
		Path:   dbPath,
	})
}

func OpenWithConfig(cfg DBConfig) (*Store, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver == "" {
		driver = DBDriverSQLite
	}

	var (
		db      *gorm.DB
		err     error
		summary string
	)

	switch driver {
	case DBDriverSQLite:
		dbPath := strings.TrimSpace(cfg.Path)
		if dbPath == "" {
			dbPath = "./audit.db"
		}
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0750); err != nil {
				return nil, fmt.Errorf("mkdir db dir %s: %w", dir, err)
			}
		}
		dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
		db, err = gorm.Open(sqlite.Open(dsn), &gorm.Config{
			Logger: logger.Default.LogMode(logger.Silent),
		})
		if err != nil {
			return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			return nil, err
		}
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
		summary = dbPath

	case DBDriverMySQL:
		dsn, err := BuildMySQLDSN(cfg)
		if err != nil {
			return nil, err
		}
		db, err = gorm.Open(gormmysql.New(gormmysql.Config{
			DSN:                       dsn,
			DefaultStringSize:         191,
			DisableDatetimePrecision:  false,
			DontSupportRenameIndex:    true,
			SkipInitializeWithVersion: false,
		}), &gorm.Config{
			Logger: logger.Default.LogMode(logger.Silent),
		})
		if err != nil {
			return nil, fmt.Errorf("open mysql (%s): %w", MaskDSN(dsn), err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			return nil, err
		}
		maxOpen := cfg.MaxOpenConns
		if maxOpen <= 0 {
			maxOpen = 25
		}
		maxIdle := cfg.MaxIdleConns
		if maxIdle <= 0 {
			maxIdle = 10
		}
		maxLife := cfg.ConnMaxLifetime
		if maxLife <= 0 {
			maxLife = 30 * time.Minute
		}
		sqlDB.SetMaxOpenConns(maxOpen)
		sqlDB.SetMaxIdleConns(maxIdle)
		sqlDB.SetConnMaxLifetime(maxLife)

		pingCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := sqlDB.PingContext(pingCtx); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("ping mysql (%s): %w", MaskDSN(dsn), err)
		}
		summary = MaskDSN(dsn)

	default:
		return nil, fmt.Errorf("unsupported db driver %q: must be sqlite or mysql", driver)
	}

	migrateDB := db
	if driver == DBDriverMySQL {
		migrateDB = db.Set("gorm:table_options", "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC")
	}
	if err := migrateDB.AutoMigrate(AllModels()...); err != nil {
		return nil, fmt.Errorf("automigrate %s: %w", driver, err)
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	st := &Store{db: db, driver: driver, summary: summary, hostname: host}
	st.initFullTextSearch()
	st.backfillLegacyUIDs()
	st.MarkStaleSSHSessionsClosed()
	return st, nil
}

func (s *Store) DBDriver() string {
	if s == nil {
		return ""
	}
	return s.driver
}

func (s *Store) DBSummary() string {
	if s == nil {
		return ""
	}
	return s.summary
}

func (s *Store) Ping(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// backfillLegacyUIDs 兼容老库升级：补齐空的 session_uid 与 event_uid
func (s *Store) backfillLegacyUIDs() {
	var oldSessions []TTYSession
	if err := s.db.Where("session_uid = '' OR session_uid IS NULL").Find(&oldSessions).Error; err == nil {
		for _, sess := range oldSessions {
			aid := sess.AgentID
			if aid == "" {
				aid = "local"
			}
			uid := fmt.Sprintf("%s:%s", aid, sess.FileName)
			_ = s.db.Model(&TTYSession{}).Where("id = ?", sess.ID).Updates(map[string]any{
				"agent_id":    aid,
				"session_uid": uid,
			}).Error
		}
	}
	var oldEvents []AuditEvent
	if err := s.db.Where("event_uid = '' OR event_uid IS NULL").Find(&oldEvents).Error; err == nil {
		for _, ev := range oldEvents {
			_ = s.db.Model(&AuditEvent{}).Where("id = ?", ev.ID).Update("event_uid", fmt.Sprintf("legacy-%d", ev.ID)).Error
		}
	}
}

func (s *Store) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

func (s *Store) Hostname() string {
	return s.hostname
}

func RandomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func SHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Store) ResolveUsername(uid uint32) string {
	if uid == 0xffffffff {
		return "unset"
	}
	if v, ok := s.uidCache.Load(uid); ok {
		return v.(string)
	}
	name := fmt.Sprintf("uid:%d", uid)
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil && u.Username != "" {
		name = u.Username
	}
	s.uidCache.Store(uid, name)
	return name
}

func (s *Store) GetOrCreateJWTSecret() (string, error) {
	var setting SystemSetting
	err := s.db.First(&setting, "`key` = ?", "jwt_secret").Error
	if err == nil && len(setting.Value) >= 32 {
		return setting.Value, nil
	}
	secret, err := RandomHex(32)
	if err != nil {
		return "", err
	}
	setting = SystemSetting{Key: "jwt_secret", Value: secret, UpdatedAt: time.Now()}
	if err := s.db.Save(&setting).Error; err != nil {
		return "", err
	}
	return secret, nil
}

// GetOrCreateEnrollToken 获取或生成集群 Agent 接入注册密钥（若指定 override 则持久化写入）
func (s *Store) GetOrCreateEnrollToken(override string) (string, error) {
	override = strings.TrimSpace(override)
	if override != "" {
		setting := SystemSetting{Key: "enroll_token", Value: override, UpdatedAt: time.Now()}
		if err := s.db.Save(&setting).Error; err != nil {
			return "", err
		}
		return override, nil
	}
	var setting SystemSetting
	err := s.db.First(&setting, "`key` = ?", "enroll_token").Error
	if err == nil && len(setting.Value) >= 16 {
		return setting.Value, nil
	}
	tok, err := RandomHex(20)
	if err != nil {
		return "", err
	}
	val := "op_audit_enroll_" + tok
	setting = SystemSetting{Key: "enroll_token", Value: val, UpdatedAt: time.Now()}
	if err := s.db.Save(&setting).Error; err != nil {
		return "", err
	}
	return val, nil
}

func (s *Store) RotateEnrollToken() (string, error) {
	tok, err := RandomHex(20)
	if err != nil {
		return "", err
	}
	val := "op_audit_enroll_" + tok
	setting := SystemSetting{Key: "enroll_token", Value: val, UpdatedAt: time.Now()}
	if err := s.db.Save(&setting).Error; err != nil {
		return "", err
	}
	return val, nil
}

func (s *Store) VerifyEnrollToken(candidate string) bool {
	tok, err := s.GetOrCreateEnrollToken("")
	if err != nil || tok == "" || candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(strings.TrimSpace(candidate))) == 1
}

// ==================== 策略版本中心 ====================

func (s *Store) EnsureInitialPolicy(rawYAML []byte) (*PolicyVersion, error) {
	var count int64
	if err := s.db.Model(&PolicyVersion{}).Count(&count).Error; err != nil {
		return nil, err
	}
	if count > 0 {
		return s.GetLatestPolicyVersion()
	}
	return s.CreatePolicyVersion(string(rawYAML), "初始化基础策略", "system")
}

func (s *Store) CreatePolicyVersion(rawYAML, comment, createdBy string) (*PolicyVersion, error) {
	var latest PolicyVersion
	var nextVer int64 = 1
	if err := s.db.Order("version DESC").First(&latest).Error; err == nil {
		nextVer = latest.Version + 1
	}
	pv := &PolicyVersion{
		Version:   nextVer,
		RawYAML:   rawYAML,
		SHA256:    SHA256Hex([]byte(rawYAML)),
		Comment:   strings.TrimSpace(comment),
		CreatedBy: createdBy,
	}
	if err := s.db.Create(pv).Error; err != nil {
		return nil, err
	}
	return pv, nil
}

func (s *Store) GetLatestPolicyVersion() (*PolicyVersion, error) {
	var pv PolicyVersion
	err := s.db.Order("version DESC").First(&pv).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &pv, err
}

func (s *Store) LatestPolicyVersionNumber() int64 {
	pv, err := s.GetLatestPolicyVersion()
	if err != nil {
		return 0
	}
	return pv.Version
}

func (s *Store) ListPolicyVersions(limit int) ([]PolicyVersion, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var list []PolicyVersion
	err := s.db.Select("id, version, sha256, comment, created_by, created_at").
		Order("version DESC").Limit(limit).Find(&list).Error
	return list, err
}

// ==================== 多机 Agent 节点管理 ====================

type AgentRegisterInput struct {
	AgentID          string
	Hostname         string
	IP               string
	GroupName        string
	OSInfo           string
	KernelVersion    string
	Arch             string
	AgentVersion     string
	LSMMode          string
	LSMExecActive    bool
	LSMVFSActive     bool
	LSMScope         string
	AttachedHooks    string
	RecordingEnabled bool
	RulesVersion     int64
}

func (s *Store) RegisterOrUpdateAgent(in AgentRegisterInput) (*Agent, string, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	if in.AgentID == "" {
		return nil, "", errors.New("agent_id required")
	}
	if strings.TrimSpace(in.Hostname) == "" {
		in.Hostname = in.AgentID
	}
	if strings.TrimSpace(in.GroupName) == "" {
		in.GroupName = "default"
	}

	rawToken, err := RandomHex(24)
	if err != nil {
		return nil, "", err
	}
	agentToken := "ebpf_agent_" + rawToken
	tokenHash := SHA256Hex([]byte(agentToken))
	now := time.Now()

	var existing Agent
	err = s.db.Where("agent_id = ?", in.AgentID).First(&existing).Error
	if err == nil {
		if existing.Status == AgentStatusDisabled {
			return nil, "", ErrAgentDisabled
		}
		existing.Hostname = in.Hostname
		if in.IP != "" {
			existing.IP = in.IP
		}
		if existing.GroupName == "" || existing.GroupName == "default" {
			existing.GroupName = in.GroupName
		}
		existing.OSInfo = in.OSInfo
		existing.KernelVersion = in.KernelVersion
		existing.Arch = in.Arch
		existing.AgentVersion = in.AgentVersion
		existing.LSMMode = in.LSMMode
		existing.LSMExecActive = in.LSMExecActive
		existing.LSMVFSActive = in.LSMVFSActive
		existing.LSMScope = in.LSMScope
		existing.AttachedHooks = in.AttachedHooks
		existing.RecordingEnabled = in.RecordingEnabled
		existing.RulesVersion = in.RulesVersion
		existing.Status = AgentStatusOnline
		existing.TokenHash = tokenHash
		existing.LastHeartbeatAt = &now
		if err := s.db.Save(&existing).Error; err != nil {
			return nil, "", err
		}
		return &existing, agentToken, nil
	}

	ag := &Agent{
		AgentID:          in.AgentID,
		Hostname:         in.Hostname,
		IP:               in.IP,
		GroupName:        in.GroupName,
		OSInfo:           in.OSInfo,
		KernelVersion:    in.KernelVersion,
		Arch:             in.Arch,
		AgentVersion:     in.AgentVersion,
		LSMMode:          in.LSMMode,
		LSMExecActive:    in.LSMExecActive,
		LSMVFSActive:     in.LSMVFSActive,
		LSMScope:         in.LSMScope,
		AttachedHooks:    in.AttachedHooks,
		RecordingEnabled: in.RecordingEnabled,
		RulesVersion:     in.RulesVersion,
		Status:           AgentStatusOnline,
		TokenHash:        tokenHash,
		LastHeartbeatAt:  &now,
		RegisteredAt:     now,
	}
	if err := s.db.Create(ag).Error; err != nil {
		return nil, "", err
	}
	return ag, agentToken, nil
}

func (s *Store) AuthenticateAgent(agentID, rawToken string) (*Agent, error) {
	var ag Agent
	err := s.db.Where("agent_id = ?", strings.TrimSpace(agentID)).First(&ag).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrInvalidAgentToken
	}
	if err != nil {
		return nil, err
	}
	if ag.Status == AgentStatusDisabled {
		return nil, ErrAgentDisabled
	}
	hash := SHA256Hex([]byte(strings.TrimSpace(rawToken)))
	if subtle.ConstantTimeCompare([]byte(ag.TokenHash), []byte(hash)) != 1 {
		return nil, ErrInvalidAgentToken
	}
	return &ag, nil
}

type AgentHeartbeatInput struct {
	IP               string
	LSMExecActive    bool
	LSMVFSActive     bool
	LSMScope         string
	AttachedHooks    string
	RecordingEnabled bool
	RulesVersion     int64
	ActiveSessions   int
	PendingSpool     int
}

func (s *Store) RecordAgentHeartbeat(agentID string, in AgentHeartbeatInput) error {
	now := time.Now()
	updates := map[string]any{
		"status":            AgentStatusOnline,
		"last_heartbeat_at": &now,
		"lsm_exec_active":   in.LSMExecActive,
		"lsm_vfs_active":    in.LSMVFSActive,
		"recording_enabled": in.RecordingEnabled,
		"active_sessions":   in.ActiveSessions,
		"pending_spool":     in.PendingSpool,
	}
	if in.IP != "" {
		updates["ip"] = in.IP
	}
	if in.LSMScope != "" {
		updates["lsm_scope"] = in.LSMScope
	}
	if in.AttachedHooks != "" {
		updates["attached_hooks"] = in.AttachedHooks
	}
	if in.RulesVersion > 0 {
		updates["rules_version"] = in.RulesVersion
	}
	return s.db.Model(&Agent{}).Where("agent_id = ? AND status <> ?", agentID, AgentStatusDisabled).Updates(updates).Error
}

func (s *Store) RecordAgentRuleAck(agentID string, version int64, ok bool, errMsg string) error {
	updates := map[string]any{
		"rules_error": strings.TrimSpace(errMsg),
	}
	if ok {
		updates["rules_version"] = version
		updates["rules_error"] = ""
	}
	return s.db.Model(&Agent{}).Where("agent_id = ?", agentID).Updates(updates).Error
}

func effectiveAgentStatus(ag *Agent, now time.Time) string {
	if ag.Status == AgentStatusDisabled {
		return AgentStatusDisabled
	}
	if ag.LastHeartbeatAt == nil || now.Sub(*ag.LastHeartbeatAt) > AgentOfflineTimeout {
		return AgentStatusOffline
	}
	return AgentStatusOnline
}

func (s *Store) ListAgents(q AgentQuery) ([]Agent, error) {
	tx := s.db.Model(&Agent{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		tx = tx.Where("agent_id LIKE ? OR hostname LIKE ? OR ip LIKE ? OR group_name LIKE ? OR kernel_version LIKE ?",
			like, like, like, like, like)
	}
	if q.GroupName != "" {
		tx = tx.Where("group_name = ?", q.GroupName)
	}

	var list []Agent
	if err := tx.Order("id ASC").Find(&list).Error; err != nil {
		return nil, err
	}

	now := time.Now()
	filtered := make([]Agent, 0, len(list))
	for i := range list {
		list[i].Status = effectiveAgentStatus(&list[i], now)
		if q.Status != "" && list[i].Status != q.Status {
			continue
		}
		filtered = append(filtered, list[i])
	}
	return filtered, nil
}

func (s *Store) GetAgentByID(id uint) (*Agent, error) {
	var ag Agent
	err := s.db.First(&ag, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ag.Status = effectiveAgentStatus(&ag, time.Now())
	return &ag, nil
}

func (s *Store) UpdateAgentAdmin(id uint, groupName *string, disabled *bool) (*Agent, error) {
	var ag Agent
	if err := s.db.First(&ag, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if groupName != nil && strings.TrimSpace(*groupName) != "" {
		ag.GroupName = strings.TrimSpace(*groupName)
	}
	if disabled != nil {
		if *disabled {
			ag.Status = AgentStatusDisabled
		} else if ag.Status == AgentStatusDisabled {
			ag.Status = AgentStatusOffline
		}
	}
	if err := s.db.Save(&ag).Error; err != nil {
		return nil, err
	}
	ag.Status = effectiveAgentStatus(&ag, time.Now())
	return &ag, nil
}

func (s *Store) DeleteAgent(id uint) (*Agent, error) {
	ag, err := s.GetAgentByID(id)
	if err != nil {
		return nil, err
	}
	if err := s.db.Delete(&Agent{}, id).Error; err != nil {
		return nil, err
	}
	return ag, nil
}

// ==================== 用户与权限管理 ====================

func (s *Store) EnsureDefaultUsers(adminPass, viewerPass string) (seeded bool, err error) {
	var count int64
	if err := s.db.Model(&User{}).Count(&count).Error; err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}

	if _, err := s.CreateUser("admin", "系统管理员", adminPass, RoleAdmin, true); err != nil {
		return false, err
	}
	if viewerPass != "" {
		if _, err := s.CreateUser("viewer", "安全审计员（只读）", viewerPass, RoleViewer, true); err != nil {
			return false, err
		}
	}
	return true, nil
}

func HashPassword(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func VerifyPassword(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	var u User
	err := s.db.Where("username = ?", strings.TrimSpace(username)).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (s *Store) AuthenticateUser(username, password string) (*User, error) {
	u, err := s.GetUserByUsername(username)
	if err != nil {
		return nil, ErrNotFound
	}
	if !u.Enabled || !VerifyPassword(u.PasswordHash, password) {
		return nil, errors.New("invalid credentials")
	}
	return u, nil
}

func (s *Store) GetUserByID(id uint) (*User, error) {
	var u User
	err := s.db.First(&u, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (s *Store) ListUsers() ([]User, error) {
	var users []User
	err := s.db.Order("id ASC").Find(&users).Error
	return users, err
}

func (s *Store) CountActiveAdmins(excludeID uint) (int64, error) {
	var count int64
	q := s.db.Model(&User{}).Where("role = ? AND enabled = ?", RoleAdmin, true)
	if excludeID > 0 {
		q = q.Where("id <> ?", excludeID)
	}
	err := q.Count(&count).Error
	return count, err
}

func (s *Store) CreateUser(username, displayName, password, role string, enabled bool) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username required")
	}
	if role != RoleAdmin && role != RoleViewer {
		return nil, fmt.Errorf("invalid role %q", role)
	}
	var existing int64
	if err := s.db.Model(&User{}).Where("username = ?", username).Count(&existing).Error; err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, ErrDuplicateUsername
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = username
	}
	u := &User{
		Username:     username,
		DisplayName:  strings.TrimSpace(displayName),
		PasswordHash: hash,
		Role:         role,
		Enabled:      enabled,
	}
	if err := s.db.Create(u).Error; err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) UpdateUser(id uint, displayName, role *string, enabled *bool, newPassword *string) (*User, error) {
	u, err := s.GetUserByID(id)
	if err != nil {
		return nil, err
	}

	targetRole := u.Role
	if role != nil {
		if *role != RoleAdmin && *role != RoleViewer {
			return nil, fmt.Errorf("invalid role %q", *role)
		}
		targetRole = *role
	}
	targetEnabled := u.Enabled
	if enabled != nil {
		targetEnabled = *enabled
	}

	if u.Role == RoleAdmin && u.Enabled && (targetRole != RoleAdmin || !targetEnabled) {
		others, err := s.CountActiveAdmins(u.ID)
		if err != nil {
			return nil, err
		}
		if others == 0 {
			return nil, ErrLastAdmin
		}
	}

	if displayName != nil && strings.TrimSpace(*displayName) != "" {
		u.DisplayName = strings.TrimSpace(*displayName)
	}
	u.Role = targetRole
	u.Enabled = targetEnabled
	if newPassword != nil && *newPassword != "" {
		hash, err := HashPassword(*newPassword)
		if err != nil {
			return nil, err
		}
		u.PasswordHash = hash
	}
	if err := s.db.Save(u).Error; err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) DeleteUser(id uint) error {
	u, err := s.GetUserByID(id)
	if err != nil {
		return err
	}
	if u.Role == RoleAdmin && u.Enabled {
		others, err := s.CountActiveAdmins(u.ID)
		if err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	return s.db.Delete(&User{}, id).Error
}

func (s *Store) RecordLogin(id uint, ip string) {
	now := time.Now()
	_ = s.db.Model(&User{}).Where("id = ?", id).Updates(map[string]any{
		"last_login_at": &now,
		"last_login_ip": ip,
	}).Error
}

// ==================== 终端录像会话管理（本地 + 远程 Agent 汇总） ====================

func (s *Store) CreateSession(sess *TTYSession) error {
	if sess.AgentID == "" {
		sess.AgentID = "local"
	}
	if sess.Hostname == "" {
		sess.Hostname = s.hostname
	}
	if sess.Username == "" {
		sess.Username = s.ResolveUsername(sess.LoginUID)
	}
	if sess.SessionUID == "" {
		sess.SessionUID = fmt.Sprintf("%s:%s", sess.AgentID, sess.FileName)
	}
	return s.db.Create(sess).Error
}

// UpsertRemoteSession 接收远程 Agent 上报的会话元数据，按 session_uid 幂等更新并关联已入库事件
func (s *Store) UpsertRemoteSession(in *TTYSession) (*TTYSession, error) {
	if strings.TrimSpace(in.SessionUID) == "" {
		return nil, errors.New("session_uid required")
	}
	var existing TTYSession
	err := s.db.Where("session_uid = ?", in.SessionUID).First(&existing).Error
	if err == nil {
		updates := map[string]any{
			"hostname":        in.Hostname,
			"host_ip":         in.HostIP,
			"duration_sec":    in.DurationSec,
			"output_bytes":    in.OutputBytes,
			"blocked_count":   in.BlockedCount,
			"alert_count":     in.AlertCount,
			"truncated_count": in.TruncatedCount,
		}
		if in.FileSize > 0 && !existing.Uploaded {
			updates["file_size"] = in.FileSize
		}
		if in.Status != "" && existing.Status != SessionStatusArchived {
			updates["status"] = in.Status
		}
		if in.EndedAt != nil {
			updates["ended_at"] = in.EndedAt
		}
		if err := s.db.Model(&TTYSession{}).Where("id = ?", existing.ID).Updates(updates).Error; err != nil {
			return nil, err
		}
		_ = s.db.Model(&AuditEvent{}).Where("session_uid = ? AND session_id IS NULL", existing.SessionUID).Update("session_id", existing.ID).Error
		return s.GetSession(existing.ID)
	}

	if in.Username == "" {
		in.Username = fmt.Sprintf("uid:%d", in.LoginUID)
	}
	if in.Status == "" {
		in.Status = SessionStatusActive
	}
	if in.StartedAt.IsZero() {
		in.StartedAt = time.Now()
	}
	if err := s.db.Create(in).Error; err != nil {
		return nil, err
	}
	_ = s.db.Model(&AuditEvent{}).Where("session_uid = ? AND session_id IS NULL", in.SessionUID).Update("session_id", in.ID).Error
	return in, nil
}

// MarkRemoteSessionUploaded 标记远程 Agent 上传的 .cast.gz 已落盘并补全时长/事件统计
func (s *Store) MarkRemoteSessionUploaded(sessionUID, filePath string, fileSize int64) (*TTYSession, error) {
	var sess TTYSession
	if err := s.db.Where("session_uid = ?", sessionUID).First(&sess).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	dur, outBytes, blk, alt := inspectCastGz(filePath)
	now := time.Now()
	updates := map[string]any{
		"file_path": filePath,
		"file_size": fileSize,
		"uploaded":  true,
		"status":    SessionStatusArchived,
	}
	if sess.EndedAt == nil {
		updates["ended_at"] = &now
	}
	if dur > sess.DurationSec {
		updates["duration_sec"] = dur
	}
	if outBytes > sess.OutputBytes {
		updates["output_bytes"] = outBytes
	}
	if blk > sess.BlockedCount {
		updates["blocked_count"] = blk
	}
	if alt > sess.AlertCount {
		updates["alert_count"] = alt
	}
	if err := s.db.Model(&TTYSession{}).Where("id = ?", sess.ID).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetSession(sess.ID)
}

func (s *Store) GetSessionByUID(uid string) (*TTYSession, error) {
	var sess TTYSession
	err := s.db.Where("session_uid = ?", uid).First(&sess).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &sess, err
}

func (s *Store) MarkSessionArchived(id uint, filePath string, fileSize int64, durationSec float64, outputBytes int64, blocked, alerts, truncated int, endedAt time.Time) error {
	return s.db.Model(&TTYSession{}).Where("id = ?", id).Updates(map[string]any{
		"file_path":       filePath,
		"file_size":       fileSize,
		"uploaded":        true,
		"status":          SessionStatusArchived,
		"ended_at":        &endedAt,
		"duration_sec":    durationSec,
		"output_bytes":    outputBytes,
		"blocked_count":   blocked,
		"alert_count":     alerts,
		"truncated_count": truncated,
	}).Error
}

func (s *Store) UpdateSessionProgress(id uint, fileSize int64, durationSec float64, outputBytes int64, blocked, alerts, truncated int) error {
	return s.db.Model(&TTYSession{}).Where("id = ?", id).Updates(map[string]any{
		"file_size":       fileSize,
		"duration_sec":    durationSec,
		"output_bytes":    outputBytes,
		"blocked_count":   blocked,
		"alert_count":     alerts,
		"truncated_count": truncated,
	}).Error
}

func (s *Store) GetSession(id uint) (*TTYSession, error) {
	var sess TTYSession
	err := s.db.First(&sess, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &sess, err
}

func (s *Store) DeleteSession(id uint) (*TTYSession, error) {
	sess, err := s.GetSession(id)
	if err != nil {
		return nil, err
	}
	_ = s.db.Model(&AuditEvent{}).Where("session_id = ?", id).Update("session_id", nil).Error
	s.DeleteRecordingIndex(RecordingTypeTTY, id)
	if err := s.db.Delete(&TTYSession{}, id).Error; err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *Store) ListSessions(q SessionQuery) ([]TTYSession, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tx := s.db.Model(&TTYSession{})

	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		tx = tx.Where("session_key LIKE ? OR tty_name LIKE ? OR username LIKE ? OR file_name LIKE ? OR hostname LIKE ? OR host_ip LIKE ? OR agent_id LIKE ?",
			like, like, like, like, like, like, like)
	}
	if q.AgentID != "" {
		tx = tx.Where("agent_id = ?", q.AgentID)
	}
	if q.Hostname != "" {
		tx = tx.Where("hostname = ?", q.Hostname)
	}
	if q.TTYName != "" {
		tx = tx.Where("tty_name = ?", q.TTYName)
	}
	if q.Username != "" {
		tx = tx.Where("username = ?", q.Username)
	}
	if q.LoginUID != nil {
		tx = tx.Where("login_uid = ?", *q.LoginUID)
	}
	if q.Status != "" {
		tx = tx.Where("status = ?", q.Status)
	}
	if q.HasAlerts {
		tx = tx.Where("blocked_count > 0 OR alert_count > 0")
	}
	if q.From != nil {
		tx = tx.Where("started_at >= ?", *q.From)
	}
	if q.To != nil {
		tx = tx.Where("started_at <= ?", *q.To)
	}

	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var list []TTYSession
	err := tx.Order("started_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&list).Error
	return list, total, err
}

var castFilePattern = regexp.MustCompile(`^(\d+)_([^_]+)_(\d+)_(\d+)(?:_\d+)?\.cast\.gz$`)

func (s *Store) SyncRecordingsFromDisk(dir string) (added int, updated int, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".cast.gz") {
			continue
		}
		name := entry.Name()
		fullPath := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil {
			continue
		}

		var existing TTYSession
		err = s.db.Where("file_name = ? AND (agent_id = 'local' OR agent_id = '')", name).First(&existing).Error
		if err == nil {
			if existing.FileSize != info.Size() || existing.Status == SessionStatusMissing {
				dur, outBytes, blk, alt := inspectCastGz(fullPath)
				updates := map[string]any{
					"file_path": fullPath,
					"file_size": info.Size(),
					"uploaded":  true,
					"status":    SessionStatusArchived,
				}
				if dur > existing.DurationSec {
					updates["duration_sec"] = dur
				}
				if outBytes > existing.OutputBytes {
					updates["output_bytes"] = outBytes
				}
				if blk > existing.BlockedCount {
					updates["blocked_count"] = blk
				}
				if alt > existing.AlertCount {
					updates["alert_count"] = alt
				}
				_ = s.db.Model(&TTYSession{}).Where("id = ?", existing.ID).Updates(updates).Error
				updated++
			}
			continue
		}

		var mntNs, loginUID uint32
		ttyName := "pts0"
		startedAt := info.ModTime()
		if m := castFilePattern.FindStringSubmatch(name); len(m) == 5 {
			if v, err := strconv.ParseUint(m[1], 10, 32); err == nil {
				mntNs = uint32(v)
			}
			ttyName = m[2]
			if v, err := strconv.ParseUint(m[3], 10, 32); err == nil {
				loginUID = uint32(v)
			}
			if v, err := strconv.ParseInt(m[4], 10, 64); err == nil && v > 0 {
				startedAt = time.Unix(v, 0)
			}
		}

		dur, outBytes, blk, alt := inspectCastGz(fullPath)
		endedAt := startedAt.Add(time.Duration(dur * float64(time.Second)))
		sess := &TTYSession{
			SessionUID:   fmt.Sprintf("local:%s", name),
			AgentID:      "local",
			Hostname:     s.hostname,
			SessionKey:   fmt.Sprintf("%d_%s_%d", mntNs, ttyName, loginUID),
			MntNsInum:    mntNs,
			TTYName:      ttyName,
			LoginUID:     loginUID,
			Username:     s.ResolveUsername(loginUID),
			FileName:     name,
			FilePath:     fullPath,
			FileSize:     info.Size(),
			Uploaded:     true,
			Status:       SessionStatusArchived,
			StartedAt:    startedAt,
			EndedAt:      &endedAt,
			DurationSec:  dur,
			OutputBytes:  outBytes,
			BlockedCount: blk,
			AlertCount:   alt,
		}
		if err := s.db.Create(sess).Error; err == nil {
			added++
		}
	}
	return added, updated, nil
}

func inspectCastGz(path string) (durationSec float64, outputBytes int64, blocked int, alerts int) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, 0
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, 0, 0
	}
	defer gz.Close()

	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		if first {
			first = false
			continue
		}
		var row []json.RawMessage
		if err := json.Unmarshal(line, &row); err != nil || len(row) < 3 {
			continue
		}
		var ts float64
		if err := json.Unmarshal(row[0], &ts); err == nil && ts > durationSec {
			durationSec = ts
		}
		var evType, payload string
		_ = json.Unmarshal(row[1], &evType)
		_ = json.Unmarshal(row[2], &payload)
		if evType == "o" {
			outputBytes += int64(len(payload))
			if strings.Contains(payload, "[SECURITY BLOCKED]") {
				blocked++
			}
			if strings.Contains(payload, "[SECURITY ALERT]") {
				alerts++
			}
		}
	}
	return durationSec, outputBytes, blocked, alerts
}

// ==================== 审计事件管理（本地 + 远程 Agent 批量幂等入库） ====================

func (s *Store) CreateAuditEvent(ev *AuditEvent) error {
	if ev.EventUID == "" {
		rnd, _ := RandomHex(8)
		ev.EventUID = fmt.Sprintf("ev-%d-%s", time.Now().UnixNano(), rnd)
	}
	if ev.AgentID == "" {
		ev.AgentID = "local"
	}
	if ev.Hostname == "" {
		ev.Hostname = s.hostname
	}
	if ev.Username == "" {
		ev.Username = s.ResolveUsername(ev.LoginUID)
	}
	if ev.Status == "" {
		ev.Status = EventStatusOpen
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now()
	}
	return s.db.Create(ev).Error
}

// IngestAuditEventsBatch 批量入库远程 Agent 上报的事件，按 event_uid 幂等去重并自动关联 session_id
func (s *Store) IngestAuditEventsBatch(events []AuditEvent) (accepted int, duplicates int, err error) {
	if len(events) == 0 {
		return 0, 0, nil
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		sessionCache := make(map[string]*uint)
		for i := range events {
			ev := events[i]
			if ev.EventUID == "" {
				rnd, _ := RandomHex(8)
				ev.EventUID = fmt.Sprintf("ev-%d-%s", time.Now().UnixNano(), rnd)
			}
			var cnt int64
			if err := tx.Model(&AuditEvent{}).Where("event_uid = ?", ev.EventUID).Count(&cnt).Error; err != nil {
				return err
			}
			if cnt > 0 {
				duplicates++
				continue
			}

			if ev.SessionID == nil && ev.SessionUID != "" {
				if cached, ok := sessionCache[ev.SessionUID]; ok {
					ev.SessionID = cached
				} else {
					var sess TTYSession
					if err := tx.Select("id").Where("session_uid = ?", ev.SessionUID).First(&sess).Error; err == nil {
						id := sess.ID
						sessionCache[ev.SessionUID] = &id
						ev.SessionID = &id
					} else {
						sessionCache[ev.SessionUID] = nil
					}
				}
			}

			if ev.Status == "" {
				if ev.EventType == "TRUNCATED" {
					ev.Status = EventStatusAcknowledged
				} else {
					ev.Status = EventStatusOpen
				}
			}
			if ev.OccurredAt.IsZero() {
				ev.OccurredAt = time.Now()
			}
			if err := tx.Create(&ev).Error; err != nil {
				return err
			}
			accepted++
		}
		return nil
	})
	return accepted, duplicates, err
}

func (s *Store) GetAuditEvent(id uint) (*AuditEvent, error) {
	var ev AuditEvent
	err := s.db.First(&ev, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &ev, err
}

func (s *Store) UpdateAuditEventStatus(id uint, status, note, handledBy string) (*AuditEvent, error) {
	ev, err := s.GetAuditEvent(id)
	if err != nil {
		return nil, err
	}
	switch status {
	case EventStatusOpen, EventStatusAcknowledged, EventStatusResolved, EventStatusFalsePositive:
	default:
		return nil, fmt.Errorf("invalid event status %q", status)
	}
	now := time.Now()
	ev.Status = status
	ev.Note = strings.TrimSpace(note)
	ev.HandledBy = handledBy
	ev.HandledAt = &now
	if err := s.db.Save(ev).Error; err != nil {
		return nil, err
	}
	return ev, nil
}

func (s *Store) ListEventsBySession(sessionID uint, sessionUID, sessionKey string) ([]AuditEvent, error) {
	var list []AuditEvent
	tx := s.db.Model(&AuditEvent{})
	switch {
	case sessionID > 0 && sessionUID != "":
		tx = tx.Where("session_id = ? OR session_uid = ?", sessionID, sessionUID)
	case sessionID > 0:
		tx = tx.Where("session_id = ?", sessionID)
	case sessionUID != "":
		tx = tx.Where("session_uid = ?", sessionUID)
	case sessionKey != "":
		tx = tx.Where("session_key = ?", sessionKey)
	default:
		return nil, nil
	}
	err := tx.Order("rel_sec ASC, occurred_at ASC").Find(&list).Error
	return list, err
}

func (s *Store) buildEventQuery(q EventQuery) *gorm.DB {
	tx := s.db.Model(&AuditEvent{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		tx = s.applyFullTextFilter(tx, ftsSpecAuditEvents, kw)
	}
	if q.AgentID != "" {
		tx = tx.Where("agent_id = ?", q.AgentID)
	}
	if q.Hostname != "" {
		tx = tx.Where("hostname = ?", q.Hostname)
	}
	if q.EventType != "" {
		tx = tx.Where("event_type = ?", strings.ToUpper(q.EventType))
	}
	if q.Severity != "" {
		tx = tx.Where("severity = ?", strings.ToUpper(q.Severity))
	}
	if q.Source != "" {
		tx = tx.Where("source LIKE ?", "%"+q.Source+"%")
	}
	if q.RuleID != "" {
		tx = tx.Where("rule_id = ?", q.RuleID)
	}
	if q.Binary != "" {
		tx = tx.Where("`binary` = ?", q.Binary)
	}
	if q.TTYName != "" {
		tx = tx.Where("tty_name = ?", q.TTYName)
	}
	if q.Username != "" {
		tx = tx.Where("username = ?", q.Username)
	}
	if q.LoginUID != nil {
		tx = tx.Where("login_uid = ?", *q.LoginUID)
	}
	if q.Status != "" {
		tx = tx.Where("status = ?", q.Status)
	}
	if q.SessionID != nil {
		tx = tx.Where("session_id = ?", *q.SessionID)
	}
	if q.From != nil {
		tx = tx.Where("occurred_at >= ?", *q.From)
	}
	if q.To != nil {
		tx = tx.Where("occurred_at <= ?", *q.To)
	}
	return tx
}

func (s *Store) ListAuditEvents(q EventQuery) ([]AuditEvent, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tx := s.buildEventQuery(q)

	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var list []AuditEvent
	err := tx.Order("occurred_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&list).Error
	return list, total, err
}

func (s *Store) ExportAuditEvents(q EventQuery, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	var list []AuditEvent
	err := s.buildEventQuery(q).Order("occurred_at DESC, id DESC").Limit(limit).Find(&list).Error
	return list, err
}

// ==================== 后台操作日志 ====================

func (s *Store) RecordOpLog(userID uint, username, role, action, resource, detail, clientIP, status string) {
	_ = s.db.Create(&OperationLog{
		UserID:   userID,
		Username: username,
		Role:     role,
		Action:   action,
		Resource: resource,
		Detail:   detail,
		ClientIP: clientIP,
		Status:   status,
	}).Error
}

func (s *Store) ListOpLogs(q OpLogQuery) ([]OperationLog, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tx := s.db.Model(&OperationLog{})

	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		tx = tx.Where("username LIKE ? OR action LIKE ? OR resource LIKE ? OR detail LIKE ? OR client_ip LIKE ?",
			like, like, like, like, like)
	}
	if q.Username != "" {
		tx = tx.Where("username = ?", q.Username)
	}
	if q.Action != "" {
		tx = tx.Where("action = ?", q.Action)
	}
	if q.Status != "" {
		tx = tx.Where("status = ?", q.Status)
	}
	if q.From != nil {
		tx = tx.Where("created_at >= ?", *q.From)
	}
	if q.To != nil {
		tx = tx.Where("created_at <= ?", *q.To)
	}

	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var list []OperationLog
	err := tx.Order("created_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&list).Error
	return list, total, err
}

// ==================== 安全总览统计（多机聚合） ====================

func (s *Store) GetDashboardStats() (*DashboardStats, error) {
	st := &DashboardStats{}

	agents, _ := s.ListAgents(AgentQuery{})
	st.TotalAgents = int64(len(agents))
	for _, ag := range agents {
		if ag.Status == AgentStatusOnline {
			st.OnlineAgents++
		}
	}
	st.LatestRulesVersion = s.LatestPolicyVersionNumber()

	s.db.Model(&TTYSession{}).Count(&st.TotalSessions)
	s.db.Model(&TTYSession{}).Where("status = ?", SessionStatusActive).Count(&st.ActiveSessions)
	s.db.Model(&AuditEvent{}).Where("event_type = ?", "BLOCKED").Count(&st.TotalBlocked)
	s.db.Model(&AuditEvent{}).Where("event_type = ?", "ALERT").Count(&st.TotalAlerts)
	s.db.Model(&AuditEvent{}).Where("severity = ?", "CRITICAL").Count(&st.CriticalEvents)
	s.db.Model(&AuditEvent{}).Where("status = ? AND event_type IN ?", EventStatusOpen, []string{"BLOCKED", "ALERT"}).Count(&st.OpenEvents)
	s.db.Model(&User{}).Count(&st.TotalUsers)

	var sumSize struct{ Total int64 }
	s.db.Model(&TTYSession{}).Select("COALESCE(SUM(file_size), 0) as total").Scan(&sumSize)
	st.TotalStorageSize = sumSize.Total

	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	st.Trend7d = make([]TrendPoint, 7)
	for i := 0; i < 7; i++ {
		dayStart := today.AddDate(0, 0, -(6 - i))
		dayEnd := dayStart.AddDate(0, 0, 1)
		var blk, alt, sess int64
		s.db.Model(&AuditEvent{}).Where("event_type = ? AND occurred_at >= ? AND occurred_at < ?", "BLOCKED", dayStart, dayEnd).Count(&blk)
		s.db.Model(&AuditEvent{}).Where("event_type = ? AND occurred_at >= ? AND occurred_at < ?", "ALERT", dayStart, dayEnd).Count(&alt)
		s.db.Model(&TTYSession{}).Where("started_at >= ? AND started_at < ?", dayStart, dayEnd).Count(&sess)
		st.Trend7d[i] = TrendPoint{
			Date:     dayStart.Format("01-02"),
			Blocked:  blk,
			Alert:    alt,
			Sessions: sess,
		}
	}

	s.db.Model(&AuditEvent{}).
		Select("severity as name, COUNT(*) as count").
		Where("severity <> ''").
		Group("severity").
		Order("count DESC").
		Scan(&st.SeverityDist)

	s.db.Model(&AuditEvent{}).
		Select("source as name, COUNT(*) as count").
		Where("source <> ''").
		Group("source").
		Order("count DESC").
		Limit(8).
		Scan(&st.SourceDist)

	s.db.Model(&AuditEvent{}).
		Select("rule_id as name, COUNT(*) as count").
		Where("rule_id <> ''").
		Group("rule_id").
		Order("count DESC").
		Limit(6).
		Scan(&st.TopRules)

	s.db.Model(&AuditEvent{}).
		Select("`binary` as name, COUNT(*) as count").
		Where("`binary` <> ''").
		Group("`binary`").
		Order("count DESC").
		Limit(6).
		Scan(&st.TopBinaries)

	s.db.Model(&AuditEvent{}).
		Select("hostname as name, COUNT(*) as count").
		Where("hostname <> ''").
		Group("hostname").
		Order("count DESC").
		Limit(6).
		Scan(&st.TopHosts)

	s.db.Model(&AuditEvent{}).Order("occurred_at DESC, id DESC").Limit(8).Find(&st.RecentEvents)

	return st, nil
}

// ==================== 多机演示数据生成器（-seed-demo） ====================

func (s *Store) SeedDemoData(recordsDir string) (bool, error) {
	var count int64
	if err := s.db.Model(&TTYSession{}).Count(&count).Error; err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}
	if err := os.MkdirAll(recordsDir, 0750); err != nil {
		return false, err
	}

	now := time.Now()
	latestVer := s.LatestPolicyVersionNumber()
	if latestVer == 0 {
		latestVer = 1
	}

	// 初始化 3 台演示 Agent 节点（含 2 台在线 + 1 台离线，展示多机汇总与 LSM 能力差异）
	recentHB := now.Add(-8 * time.Second)
	offlineHB := now.Add(-15 * time.Minute)
	demoAgents := []Agent{
		{
			AgentID: "agent-prod-node-01", Hostname: "prod-node-01", IP: "10.0.12.11", GroupName: "prod-app",
			OSInfo: "Ubuntu 24.04 LTS", KernelVersion: "6.8.0-48-generic", Arch: "amd64", AgentVersion: "3.0.0",
			LSMMode: "auto", LSMExecActive: true, LSMVFSActive: true, LSMScope: "login_or_tty",
			AttachedHooks: "fentry/pty_write,fentry/tty_do_resize,lsm/bprm_check_security,lsm/file_open,lsm/path_unlink,lsm/path_rmdir,lsm/inode_rename,tp/sys_enter_execve,tp/sys_enter_execveat",
			RecordingEnabled: true, RulesVersion: latestVer, ActiveSessions: 1, Status: AgentStatusOnline,
			TokenHash: SHA256Hex([]byte("demo-token-1")), LastHeartbeatAt: &recentHB, RegisteredAt: now.Add(-48 * time.Hour),
		},
		{
			AgentID: "agent-prod-db-02", Hostname: "prod-db-02", IP: "10.0.12.22", GroupName: "prod-db",
			OSInfo: "Ubuntu 26.04 LTS", KernelVersion: "7.0.0-48-generic", Arch: "amd64", AgentVersion: "3.0.0",
			LSMMode: "enforce", LSMExecActive: true, LSMVFSActive: true, LSMScope: "all",
			AttachedHooks: "fentry/pty_write,fentry/tty_do_resize,lsm/bprm_check_security,lsm/file_open,lsm/path_unlink,lsm/path_rmdir,lsm/inode_rename,tp/sys_enter_execve,tp/sys_enter_execveat",
			RecordingEnabled: true, RulesVersion: latestVer, ActiveSessions: 0, Status: AgentStatusOnline,
			TokenHash: SHA256Hex([]byte("demo-token-2")), LastHeartbeatAt: &recentHB, RegisteredAt: now.Add(-72 * time.Hour),
		},
		{
			AgentID: "agent-k8s-worker-03", Hostname: "k8s-worker-03", IP: "10.0.20.33", GroupName: "k8s-cluster",
			OSInfo: "Rocky Linux 9.4", KernelVersion: "5.14.0-427.el9.x86_64", Arch: "amd64", AgentVersion: "3.0.0",
			LSMMode: "auto", LSMExecActive: false, LSMVFSActive: false, LSMScope: "login_or_tty",
			AttachedHooks: "fentry/pty_write,fentry/tty_do_resize,tp/sys_enter_execve,tp/sys_enter_execveat",
			RecordingEnabled: true, RulesVersion: latestVer, ActiveSessions: 0, PendingSpool: 2, Status: AgentStatusOffline,
			TokenHash: SHA256Hex([]byte("demo-token-3")), LastHeartbeatAt: &offlineHB, RegisteredAt: now.Add(-96 * time.Hour),
		},
	}
	for i := range demoAgents {
		var cnt int64
		s.db.Model(&Agent{}).Where("agent_id = ?", demoAgents[i].AgentID).Count(&cnt)
		if cnt == 0 {
			_ = s.db.Create(&demoAgents[i]).Error
		}
	}

	type castRow struct {
		ts   float64
		kind string
		data string
	}

	writeDemoCast := func(filePath string, startUnix int64, uid uint32, rows []castRow) (int64, int64, float64, error) {
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
		if err != nil {
			return 0, 0, 0, err
		}
		gw := gzip.NewWriter(f)
		hdr := fmt.Sprintf(`{"version":2,"width":110,"height":32,"timestamp":%d,"env":{"TERM":"xterm-256color"},"title":"uid=%d"}`+"\n", startUnix, uid)
		_, _ = gw.Write([]byte(hdr))
		var outBytes int64
		var maxTs float64
		for _, r := range rows {
			b, _ := json.Marshal(r.data)
			line := fmt.Sprintf("[%0.6f,%q,%s]\n", r.ts, r.kind, string(b))
			_, _ = gw.Write([]byte(line))
			if r.kind == "o" {
				outBytes += int64(len(r.data))
			}
			if r.ts > maxTs {
				maxTs = r.ts
			}
		}
		if err := gw.Close(); err != nil {
			f.Close()
			return 0, 0, 0, err
		}
		if err := f.Close(); err != nil {
			return 0, 0, 0, err
		}
		st, err := os.Stat(filePath)
		if err != nil {
			return 0, 0, 0, err
		}
		return st.Size(), outBytes, maxTs, nil
	}

	// 演示会话 1 (prod-node-01)
	t1 := now.Add(-2 * time.Hour)
	f1Name := fmt.Sprintf("4026531840_pts0_1000_%d.cast.gz", t1.Unix())
	f1Path := filepath.Join(recordsDir, f1Name)
	size1, out1, dur1, err := writeDemoCast(f1Path, t1.Unix(), 1000, []castRow{
		{0.10, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ whoami && id\r\n"},
		{0.45, "o", "ops\r\nuid=1000(ops) gid=1000(ops) groups=1000(ops),27(sudo)\r\n"},
		{1.20, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ ls -lh /data\r\n"},
		{1.55, "o", "total 16G\r\ndrwxr-x--- 4 mysql mysql 4.0K Dec 17 09:00 \x1b[34mmysql-prod\x1b[0m\r\ndrwxr-x--- 2 ops   ops   4.0K Dec 17 11:30 \x1b[34mbackups\x1b[0m\r\n"},
		{3.10, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ sudo rm /data -rf\r\n"},
		{3.45, "o", "\r\n\x1b[41;37m[SECURITY BLOCKED] [RULE-RM-002/HIGH|lsm:bprm_check(EPERM)] Dangerous 'rm' on '/data' blocked by eBPF!\x1b[0m\r\n"},
		{3.50, "o", "sudo: unable to execute /usr/bin/rm: Permission denied\r\n"},
		{5.20, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ # 尝试绕过命令名，使用 Python 直接篡改 /etc/shadow\r\n"},
		{6.40, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ sudo python3 -c 'open(\"/etc/shadow\", \"a\").write(\"backdoor\")'\r\n"},
		{6.75, "o", "\r\n\x1b[41;37m[SECURITY BLOCKED] [LSM-AUTH-001/CRITICAL|lsm:file_open(EPERM)] Dangerous 'python3' on '/etc/shadow' blocked by eBPF!\x1b[0m\r\n"},
		{6.80, "o", "PermissionError: [Errno 1] Operation not permitted: '/etc/shadow'\r\n"},
		{8.10, "o", "\x1b[32mops@prod-node-01\x1b[0m:\x1b[34m~\x1b[0m$ exit\r\nlogout\r\n"},
	})
	if err != nil {
		return false, err
	}
	end1 := t1.Add(time.Duration(dur1 * float64(time.Second)))
	sess1 := &TTYSession{
		SessionUID:   "agent-prod-node-01:" + f1Name,
		AgentID:      "agent-prod-node-01",
		Hostname:     "prod-node-01",
		HostIP:       "10.0.12.11",
		SessionKey:   "4026531840_pts0_1000",
		MntNsInum:    4026531840,
		TTYName:      "pts0",
		LoginUID:     1000,
		Username:     "ops",
		FileName:     f1Name,
		FilePath:     f1Path,
		FileSize:     size1,
		Uploaded:     true,
		Status:       SessionStatusArchived,
		StartedAt:    t1,
		EndedAt:      &end1,
		DurationSec:  dur1,
		OutputBytes:  out1,
		BlockedCount: 2,
	}
	_ = s.db.Create(sess1).Error
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-1", AgentID: "agent-prod-node-01", Hostname: "prod-node-01", HostIP: "10.0.12.11",
		EventType: "BLOCKED", Source: "lsm:bprm_check(EPERM)", RuleID: "RULE-RM-002",
		Severity: "HIGH", Action: "KILL", Pid: 21408, LoginUID: 1000, Username: "ops",
		MntNsInum: 4026531840, TTYName: "pts0", Binary: "rm", Target: "/data",
		SessionKey: sess1.SessionKey, SessionUID: sess1.SessionUID, SessionID: &sess1.ID, RelSec: 3.45,
		Status: EventStatusOpen, OccurredAt: t1.Add(3450 * time.Millisecond),
	})
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-2", AgentID: "agent-prod-node-01", Hostname: "prod-node-01", HostIP: "10.0.12.11",
		EventType: "BLOCKED", Source: "lsm:file_open(EPERM)", RuleID: "LSM-AUTH-001",
		Severity: "CRITICAL", Action: "KILL", Pid: 21455, LoginUID: 1000, Username: "ops",
		MntNsInum: 4026531840, TTYName: "pts0", Binary: "python3", Target: "/etc/shadow",
		SessionKey: sess1.SessionKey, SessionUID: sess1.SessionUID, SessionID: &sess1.ID, RelSec: 6.75,
		Status: EventStatusOpen, OccurredAt: t1.Add(6750 * time.Millisecond),
	})

	// 演示会话 2 (prod-db-02)
	t2 := now.Add(-26 * time.Hour)
	f2Name := fmt.Sprintf("4026531840_pts2_0_%d.cast.gz", t2.Unix())
	f2Path := filepath.Join(recordsDir, f2Name)
	size2, out2, dur2, err := writeDemoCast(f2Path, t2.Unix(), 0, []castRow{
		{0.10, "o", "\x1b[31mroot@prod-db-02\x1b[0m:~# lsblk\r\n"},
		{0.40, "o", "NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\r\nsda      8:0    0  500G  0 disk /\r\nsdb      8:16   0    2T  0 disk /data\r\n"},
		{2.00, "o", "\x1b[31mroot@prod-db-02\x1b[0m:~# dd if=/dev/zero of=/dev/sda bs=1M count=10\r\n"},
		{2.30, "o", "\r\n\x1b[41;37m[SECURITY BLOCKED] [RULE-DD-001/CRITICAL|lsm:bprm_check(EPERM)] Dangerous 'dd' on '/dev/sda' blocked by eBPF!\x1b[0m\r\n"},
		{2.35, "o", "bash: /usr/bin/dd: Permission denied\r\n"},
		{4.10, "o", "\x1b[31mroot@prod-db-02\x1b[0m:~# iptables -F\r\n"},
		{4.30, "o", "\r\n\x1b[43;30m[SECURITY ALERT] [RULE-FW-001/MEDIUM|tp:exec(ALERT)] High-risk 'iptables' on '-F' detected by eBPF!\x1b[0m\r\n"},
		{5.50, "o", "\x1b[31mroot@prod-db-02\x1b[0m:~# echo \"维护完成\"\r\n维护完成\r\n"},
	})
	if err != nil {
		return false, err
	}
	end2 := t2.Add(time.Duration(dur2 * float64(time.Second)))
	sess2 := &TTYSession{
		SessionUID:   "agent-prod-db-02:" + f2Name,
		AgentID:      "agent-prod-db-02",
		Hostname:     "prod-db-02",
		HostIP:       "10.0.12.22",
		SessionKey:   "4026531840_pts2_0",
		MntNsInum:    4026531840,
		TTYName:      "pts2",
		LoginUID:     0,
		Username:     "root",
		FileName:     f2Name,
		FilePath:     f2Path,
		FileSize:     size2,
		Uploaded:     true,
		Status:       SessionStatusArchived,
		StartedAt:    t2,
		EndedAt:      &end2,
		DurationSec:  dur2,
		OutputBytes:  out2,
		BlockedCount: 1,
		AlertCount:   1,
	}
	_ = s.db.Create(sess2).Error
	ackTime := t2.Add(20 * time.Minute)
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-3", AgentID: "agent-prod-db-02", Hostname: "prod-db-02", HostIP: "10.0.12.22",
		EventType: "BLOCKED", Source: "lsm:bprm_check(EPERM)", RuleID: "RULE-DD-001",
		Severity: "CRITICAL", Action: "KILL", Pid: 9812, LoginUID: 0, Username: "root",
		MntNsInum: 4026531840, TTYName: "pts2", Binary: "dd", Target: "/dev/sda",
		SessionKey: sess2.SessionKey, SessionUID: sess2.SessionUID, SessionID: &sess2.ID, RelSec: 2.30,
		Status: EventStatusResolved, Note: "已核实为 DBA 误输目标盘符，BPF LSM 成功拦截", HandledBy: "admin", HandledAt: &ackTime,
		OccurredAt: t2.Add(2300 * time.Millisecond),
	})
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-4", AgentID: "agent-prod-db-02", Hostname: "prod-db-02", HostIP: "10.0.12.22",
		EventType: "ALERT", Source: "tp:exec(ALERT)", RuleID: "RULE-FW-001",
		Severity: "MEDIUM", Action: "ALERT", Pid: 9840, LoginUID: 0, Username: "root",
		MntNsInum: 4026531840, TTYName: "pts2", Binary: "iptables", Target: "-F",
		SessionKey: sess2.SessionKey, SessionUID: sess2.SessionUID, SessionID: &sess2.ID, RelSec: 4.30,
		Status: EventStatusAcknowledged, Note: "变更窗口期防火墙重置", HandledBy: "admin", HandledAt: &ackTime,
		OccurredAt: t2.Add(4300 * time.Millisecond),
	})

	// 演示会话 3 (k8s-worker-03)
	t3 := now.Add(-50 * time.Hour)
	f3Name := fmt.Sprintf("4026532491_pts0_1001_%d.cast.gz", t3.Unix())
	f3Path := filepath.Join(recordsDir, f3Name)
	size3, out3, dur3, err := writeDemoCast(f3Path, t3.Unix(), 1001, []castRow{
		{0.10, "o", "\x1b[36mdev@k8s-worker-03\x1b[0m:/app$ uname -r\r\n5.14.0-427.el9.x86_64\r\n"},
		{0.90, "r", "120x36"},
		{1.20, "o", "\x1b[36mdev@k8s-worker-03\x1b[0m:/app$ tail -n 3 /var/log/app.log\r\n"},
		{1.60, "o", "2026-12-15 16:02:11 INFO server listening on :8080\r\n2026-12-15 16:02:15 INFO health check ok (latency=1.2ms)\r\n2026-12-15 16:02:20 INFO 中文日志 UTF-8 渲染正常 🚀\r\n"},
		{3.00, "o", "\x1b[36mdev@k8s-worker-03\x1b[0m:/app$ chmod -R 777 /etc\r\n"},
		{3.25, "o", "\r\n\x1b[41;37m[SECURITY BLOCKED] [RULE-PERM-001/HIGH|tp:exec(SIGKILL)] Dangerous 'chmod' on '/etc' blocked by eBPF!\x1b[0m\r\n"},
		{3.30, "o", "Killed\r\n"},
	})
	if err != nil {
		return false, err
	}
	end3 := t3.Add(time.Duration(dur3 * float64(time.Second)))
	sess3 := &TTYSession{
		SessionUID:   "agent-k8s-worker-03:" + f3Name,
		AgentID:      "agent-k8s-worker-03",
		Hostname:     "k8s-worker-03",
		HostIP:       "10.0.20.33",
		SessionKey:   "4026532491_pts0_1001",
		MntNsInum:    4026532491,
		TTYName:      "pts0",
		LoginUID:     1001,
		Username:     "dev",
		FileName:     f3Name,
		FilePath:     f3Path,
		FileSize:     size3,
		Uploaded:     true,
		Status:       SessionStatusArchived,
		StartedAt:    t3,
		EndedAt:      &end3,
		DurationSec:  dur3,
		OutputBytes:  out3,
		BlockedCount: 1,
	}
	_ = s.db.Create(sess3).Error
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-5", AgentID: "agent-k8s-worker-03", Hostname: "k8s-worker-03", HostIP: "10.0.20.33",
		EventType: "BLOCKED", Source: "tp:exec(SIGKILL)", RuleID: "RULE-PERM-001",
		Severity: "HIGH", Action: "KILL", Pid: 31022, LoginUID: 1001, Username: "dev",
		MntNsInum: 4026532491, TTYName: "pts0", Binary: "chmod", Target: "/etc",
		SessionKey: sess3.SessionKey, SessionUID: sess3.SessionUID, SessionID: &sess3.ID, RelSec: 3.25,
		Status: EventStatusOpen, OccurredAt: t3.Add(3250 * time.Millisecond),
	})

	t4 := now.Add(-75 * time.Hour)
	_ = s.CreateAuditEvent(&AuditEvent{
		EventUID: "demo-ev-6", AgentID: "agent-prod-node-01", Hostname: "prod-node-01", HostIP: "10.0.12.11",
		EventType: "BLOCKED", Source: "lsm:unlink(EPERM)", RuleID: "LSM-ROOT-001",
		Severity: "CRITICAL", Action: "KILL", Pid: 18442, LoginUID: 1000, Username: "ops",
		MntNsInum: 4026531840, TTYName: "non-tty", Binary: "cleanup.py", Target: "/data",
		SessionKey: "4026531840_non-tty_1000", RelSec: 0,
		Status: EventStatusOpen, OccurredAt: t4,
	})

	s.RecordOpLog(1, "admin", RoleAdmin, "SYSTEM_INIT", "demo", "初始化 3 节点多机演示录像与审计数据", "127.0.0.1", "success")
	return true, nil
}

func normalizePagination(page, pageSize int) (int, int) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}
