#ifndef __TTY_REC_H
#define __TTY_REC_H

#define MAX_CHUNK_SIZE       1024
#define MAX_CHUNKS_PER_CALL  8      // 单次 pty_write 最多切分 8KB
#define TTY_NAME_LEN         32

// 单会话限流参数：512 KB/s，允许 1 MB 突发
#define RATE_BYTES_PER_SEC   (512ULL * 1024ULL)
#define BURST_BYTES          (1024ULL * 1024ULL)

// 高危命令审计与拦截配置
#define MAX_ARGS_CHECK       16     // 检查 execve/execveat 前 15 个参数 (argv[1..15])
#define MAX_ARG_LEN          64     // 单个参数最大读取/归一化长度
#define MAX_BIN_LEN          32     // 命令 basename 最大长度
#define MAX_RULE_ID_LEN      24     // 规则 ID 最大长度
#define MAX_CMD_RULES        32     // 每套规则槽最多支持 32 条命令规则
#define MAX_TARGET_RULES     64     // 每套规则槽最多支持 64 条目标路径规则
#define MAX_TARGETS_PER_RULE 16     // 单条内核命令规则最多关联 16 条目标路径（超限时 Go 侧自动拆分）
#define MAX_VFS_RULES        32     // 每套规则槽最多支持 32 条 BPF LSM VFS 对象防护规则
#define MAX_EXEMPT_COMMS     16     // 每套规则槽最多支持 16 个 VFS 防护豁免进程名
#define MAX_EXEC_EXEMPTIONS  16     // 每套规则槽最多支持 16 条命令级受控豁免（调用方 exe + 命令 + 目标）
#define TASK_COMM_LEN_BPF    16
#define RULE_BANKS           2      // 双缓冲规则槽，实现 SIGHUP 原子无撕裂热更新

// 路径归一化与 CWD/Dentry 解析配置
#define MAX_CWD_DEPTH        10     // 向上追溯 dentry 最大深度
#define MAX_CWD_SEG_LEN      32     // 单级目录名最大长度
#define MAX_JOINED_PATH      128    // 可执行文件路径及 CWD/VFS 路径最大长度

enum event_type {
    EVENT_TTY_WRITE   = 1,
    EVENT_TTY_RESIZE  = 2,
    EVENT_TRUNCATED   = 3,          // 触发限流或单次写入超限时的截断提示事件
    EVENT_CMD_BLOCKED = 4,          // 拦截到高危命令或高危 VFS 操作（SIGKILL 或 LSM -EPERM）
    EVENT_CMD_ALERT   = 5,          // 检测到高危命令或高危 VFS 操作（仅审计告警，不阻断）
};

enum event_source {
    SRC_TP_EXEC        = 1,         // Tracepoint (execve/execveat) + SIGKILL/ALERT
    SRC_LSM_EXEC       = 2,         // BPF LSM bprm_check_security + -EPERM/ALERT
    SRC_LSM_VFS_OPEN   = 3,         // BPF LSM file_open (写打开) + -EPERM/ALERT
    SRC_LSM_VFS_UNLINK = 4,         // BPF LSM path_unlink / inode_unlink + -EPERM/ALERT
    SRC_LSM_VFS_RMDIR  = 5,         // BPF LSM path_rmdir / inode_rmdir + -EPERM/ALERT
    SRC_LSM_VFS_RENAME = 6,         // BPF LSM inode_rename + -EPERM/ALERT
};

enum rule_action {
    ACTION_NONE  = 0,
    ACTION_ALERT = 1,
    ACTION_KILL  = 2,
};

enum binary_match_mode {
    BIN_MATCH_EXACT  = 0,           // 精确匹配 basename，如 "rm"
    BIN_MATCH_PREFIX = 1,           // 前缀匹配 basename，如 "mkfs." 匹配 "mkfs.ext4"
};

enum target_match_mode {
    TARGET_MATCH_EXACT       = 0,   // 精确匹配规范化路径及其 "/*" 通配（不误杀子目录或同前缀路径）
    TARGET_MATCH_PATH_PREFIX = 1,   // 路径边界前缀匹配（"/data" 匹配 "/data" 及 "/data/..."，不误杀 "/database"）
    TARGET_MATCH_RAW_PREFIX  = 2,   // 字符串前缀匹配（"/dev/sd" 匹配 "/dev/sda"、"/dev/sda1"）
};

enum rule_severity {
    SEV_LOW      = 1,
    SEV_MEDIUM   = 2,
    SEV_HIGH     = 3,
    SEV_CRITICAL = 4,
};

enum lsm_scope_mode {
    LSM_SCOPE_TTY_ONLY     = 0,     // 仅对关联 TTY 的交互式进程生效
    LSM_SCOPE_LOGIN_OR_TTY = 1,     // 对交互式 TTY 或具有有效 loginuid 的登录会话生效（默认）
    LSM_SCOPE_ALL          = 2,     // 对全主机进程生效
};

// 命令规则条件标志位
#define RULE_FLAG_REQUIRE_RECURSIVE (1U << 0) // 需携带 -r / -R / --recursive
#define RULE_FLAG_REQUIRE_FORCE     (1U << 1) // 需携带 -f / --force
#define RULE_FLAG_REQUIRE_FLUSH     (1U << 2) // 需携带 -F / --flush（或子命令 "flush"）
#define RULE_FLAG_ANY_TARGET        (1U << 3) // 无需匹配特定目标路径（命中命令+标志即触发）
#define RULE_FLAG_MATCH_DD_OF       (1U << 4) // 仅提取并匹配 dd 的 "of=<path>" 参数

#define RULE_REQ_FLAGS_MASK (RULE_FLAG_REQUIRE_RECURSIVE | RULE_FLAG_REQUIRE_FORCE | RULE_FLAG_REQUIRE_FLUSH)

// VFS 防护操作位掩码
#define VFS_OP_WRITE   (1U << 0)    // file_open 写/截断/追加打开
#define VFS_OP_UNLINK  (1U << 1)    // unlink / rmdir 删除文件或目录
#define VFS_OP_RENAME  (1U << 2)    // rename 移动或覆写受保护对象

// 运行时全局配置（由用户态 Go Agent 启动及 SIGHUP 原子更新，24 字节自然对齐）
struct runtime_config {
    __u32 active_bank;              // 0..3: 当前生效规则槽：0 或 1
    __u32 recording_enabled;        // 4..7: 1=开启录像, 0=暂停录像
    __u32 lsm_exec_active;          // 8..11: 1=已挂载 bprm_check_security (-EPERM), 0=降级 SIGKILL
    __u32 lsm_vfs_enabled;          // 12..15: 1=开启 VFS 对象级防护, 0=关闭
    __u32 lsm_scope;                // 16..19: enum lsm_scope_mode
    __u32 pad;                      // 20..23
};

// 会话唯一标识 (容器隔离 + 终端名)
struct session_key {
    __u32 mnt_ns_inum;
    char  tty_name[TTY_NAME_LEN];
};

// 单会话令牌桶状态
struct rate_limit_state {
    __u64 last_ns;
    __u64 tokens;
    __u8  truncated_sent;
    __u8  pad[7];
};

// 命令级规则（存放在 cmd_rules_map，总大小 72 字节，无隐式填充）
struct cmd_rule {
    char  binary[MAX_BIN_LEN];      // 0..31: 命令 basename 或前缀
    char  rule_id[MAX_RULE_ID_LEN]; // 32..55: 规则 ID（如 "RULE-RM-001"）
    __u16 binary_len;               // 56..57
    __u16 target_start;             // 58..59: 本 bank 内 target_rules 起始偏移
    __u16 target_count;             // 60..61: 关联的目标规则数 (<= MAX_TARGETS_PER_RULE)
    __u8  binary_match;             // 62: enum binary_match_mode
    __u8  action;                   // 63: enum rule_action (0 表示空槽)
    __u8  severity;                 // 64: enum rule_severity
    __u8  pad[3];                   // 65..67
    __u32 flags;                    // 68..71: RULE_FLAG_* 位掩码
};

// 目标路径规则（存放在 target_rules_map，总大小 72 字节，无隐式填充）
struct target_rule {
    char  path[MAX_ARG_LEN];        // 0..63: 已规范化的受保护路径
    __u16 len;                      // 64..65: 路径有效长度 (不含 '\0')
    __u8  match_mode;               // 66: enum target_match_mode
    __u8  pad[5];                   // 67..71
};

// BPF LSM VFS 对象防护规则（存放在 vfs_rules_map，总大小 96 字节，无隐式填充）
struct vfs_rule {
    char  path[MAX_ARG_LEN];        // 0..63: 已规范化的受保护对象路径
    char  rule_id[MAX_RULE_ID_LEN]; // 64..87: 规则 ID（如 "LSM-DEV-001"）
    __u16 len;                      // 88..89: 路径有效长度
    __u8  match_mode;               // 90: enum target_match_mode
    __u8  ops_mask;                 // 91: VFS_OP_* 位掩码
    __u8  action;                   // 92: enum rule_action (0 表示空槽)
    __u8  severity;                 // 93: enum rule_severity
    __u8  pad[2];                   // 94..95
};

// BPF LSM VFS 豁免进程名（存放在 exempt_comms_map，总大小 20 字节）
struct exempt_comm {
    char  comm[TASK_COMM_LEN_BPF];  // 0..15: task->comm
    __u32 len;                      // 16..19: 有效长度（0 表示空槽）
};

// 命令级受控豁免（存放在 exec_exemptions_map，总大小 168 字节，无隐式填充）
// 必须同时匹配调用方真实可执行文件绝对路径 (mm->exe_file)、目标命令与单个目标参数
struct exec_exemption {
    char  caller_path[MAX_ARG_LEN]; // 0..63: 调用方可执行文件绝对路径（如 "/usr/bin/dpkg"）
    char  target[MAX_ARG_LEN];      // 64..127: 豁免的目标路径（已规范化）
    char  binary[MAX_BIN_LEN];      // 128..159: 目标命令 basename 或前缀（如 "rm"）
    __u16 caller_len;               // 160..161: caller_path 有效长度（0 表示空槽）
    __u16 target_len;               // 162..163: target 有效长度
    __u8  binary_len;               // 164: binary 有效长度
    __u8  binary_match;             // 165: enum binary_match_mode
    __u8  target_mode;              // 166: enum target_match_mode
    __u8  pad;                      // 167
};

// sys_enter_execve -> lsm/bprm_check_security 协同裁决记录（总大小 136 字节）
struct pending_exec_verdict {
    __u64 ts_ns;                     // 0..7: 写入时间戳（用于过期防护）
    char  rule_id[MAX_RULE_ID_LEN];  // 8..31
    char  binary[MAX_BIN_LEN];       // 32..63
    char  target[MAX_ARG_LEN];       // 64..127
    __u8  action;                    // 128
    __u8  severity;                  // 129
    __u8  pad[6];                    // 130..135
};

// EVENT_CMD_BLOCKED / EVENT_CMD_ALERT 填充在 tty_event.data 中的结构化负载 (总大小 124 字节)
struct cmd_event_payload {
    char  rule_id[MAX_RULE_ID_LEN]; // 0..23
    char  binary[MAX_BIN_LEN];      // 24..55
    char  target[MAX_ARG_LEN];      // 56..119
    __u8  action;                   // 120
    __u8  severity;                 // 121
    __u8  source;                   // 122: enum event_source
    __u8  pad;                      // 123
};

// RingBuf 传输事件 (总大小 1088 字节，8 字节自然对齐)
struct tty_event {
    __u64 ts_ns;
    __u32 type;
    __u32 pid;
    __u32 loginuid;
    __u32 mnt_ns_inum;
    char  tty_name[TTY_NAME_LEN];
    __u16 cols;
    __u16 rows;
    __u32 data_len;
    __u8  data[MAX_CHUNK_SIZE];
};

#endif
