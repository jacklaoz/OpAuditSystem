package store

import "time"

const (
	RecordingTypeTTY = "tty"
	RecordingTypeSSH = "ssh"

	RecordingIndexStatusIndexed = "indexed"
	RecordingIndexStatusEmpty   = "empty"
	RecordingIndexStatusError   = "error"

	FTSEngineSQLiteTrigram = "sqlite_fts5_trigram"
	FTSEngineMySQLNgram    = "mysql_fulltext_ngram"
	FTSEngineMySQLFulltext = "mysql_fulltext"
	FTSEngineLikeFallback  = "like_fallback"
)

// RecordingTextChunk 终端录像纯文本切片（去 ANSI 控制符后按时间/行数分块，供 SQLite FTS5 trigram / MySQL ngram 全文搜屏并精确跳秒）
type RecordingTextChunk struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	SessionType string    `gorm:"size:16;not null;index:idx_rtc_sess,priority:1" json:"session_type"` // tty | ssh
	SessionID   uint      `gorm:"not null;index:idx_rtc_sess,priority:2" json:"session_id"`
	SessionUID  string    `gorm:"size:64;index" json:"session_uid"`
	ChunkSeq    int       `gorm:"not null;index:idx_rtc_sess,priority:3" json:"chunk_seq"`
	StartSec    float64   `gorm:"not null" json:"start_sec"`
	EndSec      float64   `gorm:"not null" json:"end_sec"`
	AgentID     string    `gorm:"size:64;index" json:"agent_id"`
	Host        string    `gorm:"size:128;index" json:"host"`
	AssetName   string    `gorm:"size:128" json:"asset_name"`
	Username    string    `gorm:"size:64;index" json:"username"`
	Protocol    string    `gorm:"size:32;index" json:"protocol"` // ebpf_tty | webssh | ssh_gateway | k8s_exec
	Content     string    `gorm:"type:text;not null" json:"content"`
	LineTimes   string    `gorm:"type:text" json:"-"` // 逗号分隔，与 Content 按 \n 分割后的每一行一一对应相对秒数
	RecordedAt  time.Time `gorm:"index" json:"recorded_at"`
	IndexedAt   time.Time `json:"indexed_at"`
}

func (RecordingTextChunk) TableName() string {
	return "recording_text_chunks"
}

// RecordingIndexState 记录每场录像的全文索引状态，用于增量补全、避免零输出录像重复解压
type RecordingIndexState struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	SessionType string    `gorm:"size:16;not null;uniqueIndex:uniq_ris_sess,priority:1" json:"session_type"`
	SessionID   uint      `gorm:"not null;uniqueIndex:uniq_ris_sess,priority:2" json:"session_id"`
	SessionUID  string    `gorm:"size:64;index" json:"session_uid"`
	FileSize    int64     `json:"file_size"`
	ChunkCount  int       `json:"chunk_count"`
	CharCount   int       `json:"char_count"`
	Status      string    `gorm:"size:16;index" json:"status"` // indexed | empty | error
	LastError   string    `gorm:"size:255" json:"last_error"`
	IndexedAt   time.Time `gorm:"index" json:"indexed_at"`
}

func (RecordingIndexState) TableName() string {
	return "recording_index_states"
}
