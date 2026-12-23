// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "tty_rec.h"

#define TTY_DRIVER_TYPE_PTY 0x0004
#define PTY_TYPE_SLAVE      0x0002
#define SIGKILL             9
#define EPERM_BPF           1

// Linux UAPI open(2) 写意图标志位
#define O_WRONLY_BPF        00000001
#define O_RDWR_BPF          00000002
#define O_TRUNC_BPF         00001000
#define O_APPEND_BPF        00002000
#define OPEN_WRITE_MASK     (O_WRONLY_BPF | O_RDWR_BPF | O_TRUNC_BPF | O_APPEND_BPF)

char LICENSE[] SEC("license") = "GPL";

// 8MB 环形缓冲区
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} rb SEC(".maps");

// 运行时全局配置 (双缓冲切换 + 录像开关 + LSM 模式与作用域)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct runtime_config);
} runtime_cfg_map SEC(".maps");

// 单会话令牌桶 Map (LRU 自动回收旧会话)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct session_key);
    __type(value, struct rate_limit_state);
} rl_map SEC(".maps");

// 命令级规则表 (双缓冲: bank 0 = [0..31], bank 1 = [32..63])
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_BANKS * MAX_CMD_RULES);
    __type(key, __u32);
    __type(value, struct cmd_rule);
} cmd_rules_map SEC(".maps");

// 目标路径规则表 (双缓冲: bank 0 = [0..63], bank 1 = [64..127])
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_BANKS * MAX_TARGET_RULES);
    __type(key, __u32);
    __type(value, struct target_rule);
} target_rules_map SEC(".maps");

// BPF LSM VFS 对象防护规则表 (双缓冲: bank 0 = [0..31], bank 1 = [32..63])
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_BANKS * MAX_VFS_RULES);
    __type(key, __u32);
    __type(value, struct vfs_rule);
} vfs_rules_map SEC(".maps");

// BPF LSM VFS 防护豁免进程名表 (双缓冲: bank 0 = [0..15], bank 1 = [16..31])
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_BANKS * MAX_EXEMPT_COMMS);
    __type(key, __u32);
    __type(value, struct exempt_comm);
} exempt_comms_map SEC(".maps");

// 命令级受控豁免表 (双缓冲: bank 0 = [0..15], bank 1 = [16..31])
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, RULE_BANKS * MAX_EXEC_EXEMPTIONS);
    __type(key, __u32);
    __type(value, struct exec_exemption);
} exec_exemptions_map SEC(".maps");

// sys_enter_execve/execveat -> lsm/bprm_check_security 协同裁决表 (key = pid_tgid)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct pending_exec_verdict);
} pending_exec_verdict_map SEC(".maps");

// Per-CPU Tracepoint 工作区（避免 eBPF 512 字节栈限制及变长栈偏移）
struct exec_scratch {
    char  filename[MAX_JOINED_PATH];
    char  bin_name[MAX_BIN_LEN];
    char  raw_arg[MAX_ARG_LEN];
    char  joined[MAX_JOINED_PATH];
    char  norm_arg[MAX_ARG_LEN];
    char  cwd[MAX_JOINED_PATH];
    char  cwd_segs[MAX_CWD_DEPTH][MAX_CWD_SEG_LEN];
    char  first_arg[MAX_ARG_LEN];
    char  matched_target[MAX_ARG_LEN];
    char  matched_rule_id[MAX_RULE_ID_LEN];
    char  norm_targets[MAX_ARGS_CHECK][MAX_ARG_LEN];
    char  dd_of_target[MAX_ARG_LEN];
    char  caller_exe[MAX_JOINED_PATH];
    struct pending_exec_verdict pending_verdict;
    __u8  seg_pos[16];
    __u32 norm_out_len;
    __u32 norm_depth;
    __u32 norm_extra_depth;
    __u32 norm_cur_start;
    __u32 norm_seg_len;
    __u32 norm_dots;
    __u32 cwd_len;
    __u32 bin_len;
    __u32 caller_exe_len;
    __u32 seen_flags;
    __u32 num_norm_targets;
    __u8  cwd_resolved;        // 0=未解析, 1=成功, 2=超深/超长放弃
    __u8  caller_exe_resolved; // 0=未解析, 1=成功, 2=超深/超长/无 exe_file
    __u8  has_dd_of;
    __u8  best_action;         // ACTION_NONE / ACTION_ALERT / ACTION_KILL
    __u8  best_severity;
    __u8  pad_ex[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct exec_scratch);
} exec_scratch_map SEC(".maps");

// Per-CPU BPF LSM 独立工作区（与 Tracepoint 工作区隔离，支持无锁路径解析与规则匹配）
struct lsm_scratch {
    char  vfs_path[MAX_JOINED_PATH];
    char  segs[MAX_CWD_DEPTH][MAX_CWD_SEG_LEN];
    char  bprm_fn[MAX_JOINED_PATH];
    char  bprm_base[MAX_BIN_LEN];
    char  real_bin[MAX_BIN_LEN];
    char  comm[TASK_COMM_LEN_BPF];
    char  matched_rule_id[MAX_RULE_ID_LEN];
    char  event_bin[MAX_BIN_LEN];
    char  event_target[MAX_ARG_LEN];
    struct pending_exec_verdict verdict_copy;
    __u64 walk_dir_dentry;
    __u64 walk_dir_mnt;
    __u64 walk_child_dentry;
    __u8  best_action;
    __u8  best_severity;
    __u8  pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lsm_scratch);
} lsm_scratch_map SEC(".maps");

// ==================== 运行时配置与公共辅助 ====================

static __always_inline struct runtime_config *get_runtime_cfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&runtime_cfg_map, &zero);
}

static __always_inline bool is_recording_enabled(void)
{
    struct runtime_config *cfg = get_runtime_cfg();
    if (!cfg)
        return true;
    return cfg->recording_enabled != 0;
}

static __always_inline __u32 get_active_bank(void)
{
    struct runtime_config *cfg = get_runtime_cfg();
    if (!cfg)
        return 0;
    return cfg->active_bank & 1U;
}

static __always_inline bool is_lsm_exec_active(void)
{
    struct runtime_config *cfg = get_runtime_cfg();
    return cfg && cfg->lsm_exec_active != 0;
}

static __always_inline bool is_lsm_vfs_enabled(void)
{
    struct runtime_config *cfg = get_runtime_cfg();
    return cfg && cfg->lsm_vfs_enabled != 0;
}

static __always_inline bool lsm_scope_matches(void)
{
    struct runtime_config *cfg = get_runtime_cfg();
    __u32 scope = cfg ? cfg->lsm_scope : LSM_SCOPE_LOGIN_OR_TTY;
    if (scope == LSM_SCOPE_ALL)
        return true;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, tty) != NULL)
        return true;

    if (scope == LSM_SCOPE_TTY_ONLY)
        return false;

    // LSM_SCOPE_LOGIN_OR_TTY: 已登录会话（SSH/sudo/su/登录派生的后台任务），不干扰无 loginuid 系统守护进程
    __u32 loginuid = BPF_CORE_READ(task, loginuid.val);
    return loginuid != 0xffffffffU;
}

static __always_inline bool is_pty_slave(struct tty_struct *tty)
{
    unsigned short type    = BPF_CORE_READ(tty, driver, type);
    unsigned short subtype = BPF_CORE_READ(tty, driver, subtype);
    return (type == TTY_DRIVER_TYPE_PTY && subtype == PTY_TYPE_SLAVE);
}

static __always_inline void fill_common_meta(struct tty_event *e, struct tty_struct *tty, __u64 now)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e->ts_ns       = now;
    e->pid         = bpf_get_current_pid_tgid() >> 32;
    e->loginuid    = BPF_CORE_READ(task, loginuid.val);
    e->mnt_ns_inum = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);

    if (tty) {
        bpf_core_read_str(&e->tty_name, sizeof(e->tty_name), &tty->name);
    } else {
        struct tty_struct *curr_tty = BPF_CORE_READ(task, signal, tty);
        if (curr_tty) {
            bpf_core_read_str(&e->tty_name, sizeof(e->tty_name), &curr_tty->name);
        } else {
            __builtin_memcpy(e->tty_name, "non-tty", 8);
        }
    }
}

// 全局子程序：直接从 exec_scratch 提交 RingBuf 事件（避免调用者栈帧膨胀）
__noinline __u32 emit_exec_event(__u32 source)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || sc->best_action == ACTION_NONE)
        return 0;

    struct tty_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = (sc->best_action == ACTION_KILL) ? EVENT_CMD_BLOCKED : EVENT_CMD_ALERT;
    fill_common_meta(e, NULL, bpf_ktime_get_ns());
    e->cols     = 0;
    e->rows     = 0;
    e->data_len = sizeof(struct cmd_event_payload);

    struct cmd_event_payload *p = (struct cmd_event_payload *)e->data;
    __builtin_memcpy(p->rule_id, sc->matched_rule_id, MAX_RULE_ID_LEN);
    __builtin_memcpy(p->binary, sc->bin_name, MAX_BIN_LEN);
    __builtin_memcpy(p->target, sc->matched_target, MAX_ARG_LEN);
    p->action   = sc->best_action;
    p->severity = sc->best_severity;
    p->source   = (__u8)source;
    p->pad      = 0;

    bpf_ringbuf_submit(e, 0);
    return 1;
}

// 全局子程序：将 execve/execveat 裁决写入 pending_exec_verdict_map 供 lsm/bprm_check_security 同步拒绝
__noinline __u32 store_pending_exec_verdict(__u64 pid_tgid)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    sc->pending_verdict.ts_ns    = bpf_ktime_get_ns();
    sc->pending_verdict.action   = sc->best_action;
    sc->pending_verdict.severity = sc->best_severity;
    __builtin_memcpy(sc->pending_verdict.rule_id, sc->matched_rule_id, MAX_RULE_ID_LEN);
    __builtin_memcpy(sc->pending_verdict.binary, sc->bin_name, MAX_BIN_LEN);
    __builtin_memcpy(sc->pending_verdict.target, sc->matched_target, MAX_ARG_LEN);
    bpf_map_update_elem(&pending_exec_verdict_map, &pid_tgid, &sc->pending_verdict, BPF_ANY);
    return 1;
}

static __always_inline void emit_truncated(struct tty_struct *tty, __u64 now)
{
    struct tty_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return;

    e->type = EVENT_TRUNCATED;
    fill_common_meta(e, tty, now);
    e->cols     = 0;
    e->rows     = 0;
    e->data_len = 0;
    bpf_ringbuf_submit(e, 0);
}

// 令牌桶限流检查
static __always_inline bool check_rate_limit(struct tty_struct *tty, __u64 now, __u64 cost)
{
    struct session_key key = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    key.mnt_ns_inum = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    bpf_core_read_str(&key.tty_name, sizeof(key.tty_name), &tty->name);

    struct rate_limit_state *st = bpf_map_lookup_elem(&rl_map, &key);
    if (!st) {
        struct rate_limit_state init = {
            .last_ns        = now,
            .tokens         = BURST_BYTES > cost ? (BURST_BYTES - cost) : 0,
            .truncated_sent = 0,
        };
        bpf_map_update_elem(&rl_map, &key, &init, BPF_ANY);
        return true;
    }

    if (now > st->last_ns) {
        __u64 delta = now - st->last_ns;
        if (delta > 10000000000ULL)
            delta = 10000000000ULL;

        __u64 added = (delta * RATE_BYTES_PER_SEC) / 1000000000ULL;
        if (added > 0) {
            st->tokens += added;
            if (st->tokens > BURST_BYTES)
                st->tokens = BURST_BYTES;
            st->last_ns = now;
        }
    }

    if (st->tokens < cost) {
        if (!st->truncated_sent) {
            st->truncated_sent = 1;
            emit_truncated(tty, now);
        }
        return false;
    }

    st->tokens -= cost;
    st->truncated_sent = 0;
    return true;
}

// ==================== 1. 终端录像 Hook ====================

SEC("fentry/pty_write")
int BPF_PROG(trace_pty_write, struct tty_struct *tty, const unsigned char *buf, unsigned long c)
{
    if (!tty || !buf || (long)c <= 0)
        return 0;

    if (!is_recording_enabled())
        return 0;

    if (!is_pty_slave(tty))
        return 0;

    __u32 total = c > 0x7fffffffUL ? 0x7fffffffU : (__u32)c;
    __u64 now = bpf_ktime_get_ns();
    if (!check_rate_limit(tty, now, total))
        return 0;

    __u32 offset = 0;

    for (int i = 0; i < MAX_CHUNKS_PER_CALL; i++) {
        if (offset >= total)
            break;

        __u32 remain = total - offset;
        __u32 chunk_len = remain > MAX_CHUNK_SIZE ? MAX_CHUNK_SIZE : remain;
        if (chunk_len == 0)
            break;

        struct tty_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
        if (!e)
            break;

        e->type = EVENT_TTY_WRITE;
        fill_common_meta(e, tty, now);
        e->cols     = 0;
        e->rows     = 0;
        e->data_len = chunk_len;

        if (bpf_probe_read_kernel(e->data, chunk_len, buf + offset) != 0) {
            bpf_ringbuf_discard(e, 0);
            break;
        }

        bpf_ringbuf_submit(e, 0);
        offset += chunk_len;
    }

    if (offset < total) {
        emit_truncated(tty, now);
    }

    return 0;
}

SEC("fentry/tty_do_resize")
int BPF_PROG(trace_tty_resize, struct tty_struct *tty, struct winsize *ws)
{
    if (!tty || !ws)
        return 0;

    if (!is_recording_enabled())
        return 0;

    if (!is_pty_slave(tty))
        return 0;

    struct tty_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = EVENT_TTY_RESIZE;
    fill_common_meta(e, tty, bpf_ktime_get_ns());
    e->cols     = BPF_CORE_READ(ws, ws_col);
    e->rows     = BPF_CORE_READ(ws, ws_row);
    e->data_len = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ==================== 2. 多命令高危检测与拦截引擎 (Tracepoint) ====================

// 反向扫描末尾最多 MAX_BIN_LEN 字节定位最后一个 '/'，再单次 helper 拷贝 basename（零状态爆炸）
__noinline __u32 extract_basename(__u32 fn_len)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || fn_len == 0)
        return 0;

    if (fn_len >= MAX_JOINED_PATH)
        fn_len = MAX_JOINED_PATH - 1;

    __u32 start = 0;
    bool found = false;
    for (__u32 step = 0; step < MAX_BIN_LEN; step++) {
        if (step >= fn_len)
            break;
        __u32 pos = (fn_len - 1 - step) & (MAX_JOINED_PATH - 1);
        if (sc->filename[pos] == '/') {
            start = (pos + 1) & (MAX_JOINED_PATH - 1);
            found = true;
            break;
        }
    }
    if (!found && fn_len >= MAX_BIN_LEN)
        return 0;
    if (start >= fn_len || start >= MAX_JOINED_PATH - 1)
        return 0;

    long n = bpf_probe_read_kernel_str(sc->bin_name, MAX_BIN_LEN, &sc->filename[start]);
    if (n <= 1)
        return 0;
    return (__u32)(n - 1);
}

__noinline __u32 match_one_binary_rule(__u32 idx, __u32 bin_len)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || idx >= RULE_BANKS * MAX_CMD_RULES)
        return 0;

    struct cmd_rule *rule = bpf_map_lookup_elem(&cmd_rules_map, &idx);
    if (!rule || rule->action == ACTION_NONE || rule->binary_len == 0)
        return 0;

    __u32 rlen = rule->binary_len;
    if (rlen >= MAX_BIN_LEN)
        rlen = MAX_BIN_LEN - 1;

    if (rule->binary_match == BIN_MATCH_EXACT && bin_len != rlen)
        return 0;
    if (rule->binary_match == BIN_MATCH_PREFIX && bin_len < rlen)
        return 0;

    for (__u32 j = 0; j < MAX_BIN_LEN - 1; j++) {
        if (j >= rlen)
            break;
        if (sc->bin_name[j] != rule->binary[j])
            return 0;
    }
    return 1;
}

__noinline __u32 match_binary_rules(__u32 bank, __u32 bin_len)
{
    if (bin_len == 0)
        return 0;

    __u32 base = (bank & 1U) * MAX_CMD_RULES;
    __u32 mask = 0;

    for (__u32 r = 0; r < MAX_CMD_RULES; r++) {
        if (match_one_binary_rule(base + r, bin_len)) {
            mask |= (1U << r);
        }
    }

    return mask;
}

__noinline __u32 resolve_cwd(void)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    if (sc->cwd_resolved != 0)
        return sc->cwd_resolved == 1 ? 1 : 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct dentry *dentry = BPF_CORE_READ(task, fs, pwd.dentry);
    struct vfsmount *vfsmnt = BPF_CORE_READ(task, fs, pwd.mnt);
    struct dentry *root_dentry = BPF_CORE_READ(task, fs, root.dentry);
    struct vfsmount *root_mnt = BPF_CORE_READ(task, fs, root.mnt);

    if (!dentry || !vfsmnt) {
        sc->cwd_resolved = 2;
        return 0;
    }

    __u32 depth = 0;
    bool reached_root = false;
    __u64 mnt_off = bpf_core_field_offset(struct mount, mnt);

    for (__u32 step = 0; step < MAX_CWD_DEPTH + 4; step++) {
        if (!dentry || !vfsmnt)
            break;
        if (dentry == root_dentry && vfsmnt == root_mnt) {
            reached_root = true;
            break;
        }

        struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
        struct dentry *d_parent = BPF_CORE_READ(dentry, d_parent);

        if (dentry == mnt_root || dentry == d_parent) {
            struct mount *mnt = (struct mount *)((const char *)vfsmnt - mnt_off);
            struct mount *mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
            if (!mnt_parent || mnt_parent == mnt) {
                reached_root = true;
                break;
            }
            dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
            vfsmnt = (struct vfsmount *)((const char *)mnt_parent + mnt_off);
            continue;
        }

        if (depth >= MAX_CWD_DEPTH)
            break;

        const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
        if (!name_ptr)
            break;

        long n = bpf_probe_read_kernel_str(sc->cwd_segs[depth], MAX_CWD_SEG_LEN, name_ptr);
        if (n <= 1)
            break;

        depth++;
        dentry = d_parent;
    }

    if (!reached_root) {
        sc->cwd_resolved = 2;
        return 0;
    }

    if (depth == 0) {
        sc->cwd[0] = '/';
        sc->cwd[1] = '\0';
        sc->cwd_len = 1;
        sc->cwd_resolved = 1;
        return 1;
    }

    __u32 pos = 0;
    for (__u32 i = 0; i < MAX_CWD_DEPTH; i++) {
        if (i >= depth)
            break;
        __u32 seg_idx = depth - 1 - i;
        if (seg_idx >= MAX_CWD_DEPTH)
            break;

        if (pos >= MAX_ARG_LEN) {
            sc->cwd_resolved = 2;
            return 0;
        }
        sc->cwd[pos++] = '/';

        // pos <= MAX_ARG_LEN (64), MAX_CWD_SEG_LEN = 32 -> 64 + 32 = 96 < MAX_JOINED_PATH (128)
        if (pos > MAX_ARG_LEN) {
            sc->cwd_resolved = 2;
            return 0;
        }
        long n = bpf_probe_read_kernel_str(&sc->cwd[pos], MAX_CWD_SEG_LEN, sc->cwd_segs[seg_idx]);
        if (n <= 1) {
            sc->cwd_resolved = 2;
            return 0;
        }
        pos += (__u32)(n - 1);
        if (pos >= MAX_ARG_LEN) {
            sc->cwd_resolved = 2;
            return 0;
        }
    }

    if (pos >= MAX_ARG_LEN)
        pos = MAX_ARG_LEN - 1;
    sc->cwd[pos] = '\0';
    sc->cwd_len = pos;
    sc->cwd_resolved = 1;
    return 1;
}

// 单字节状态机步进（无循环全局子程序，使外层 128 步循环校验器开销从 >1M 指令降至 ~600 指令）
// 返回 1 继续，返回 0 遇到 '\0' 结束
__noinline __u32 normalize_step_char(__u32 idx)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    __u64 uidx = (__u64)(idx & (MAX_JOINED_PATH - 1));
    char ch = sc->joined[uidx];
    if (ch == '/' || ch == '\0') {
        if (sc->norm_seg_len == 1 && sc->norm_dots == 1) {
            sc->norm_out_len = sc->norm_cur_start;
        } else if (sc->norm_seg_len == 2 && sc->norm_dots == 2) {
            sc->norm_out_len = sc->norm_cur_start;
            if (sc->norm_extra_depth > 0) {
                sc->norm_extra_depth--;
            } else if (sc->norm_depth > 0) {
                __u64 d = (__u64)((sc->norm_depth - 1) & 15U);
                sc->norm_depth = (__u32)d;
                __u32 prev = sc->seg_pos[d];
                sc->norm_out_len = prev < MAX_ARG_LEN ? prev : 0;
            }
        } else if (sc->norm_seg_len > 0) {
            __u32 d = sc->norm_depth;
            if (d < 16) {
                __u64 ud = (__u64)(d & 15U);
                asm volatile("" : "+r"(ud));
                ud &= 15ULL;
                sc->seg_pos[ud] = (__u8)(sc->norm_cur_start < MAX_ARG_LEN ? sc->norm_cur_start : MAX_ARG_LEN - 1);
                sc->norm_depth = d + 1;
            } else {
                sc->norm_extra_depth++;
            }
        }
        sc->norm_seg_len   = 0;
        sc->norm_dots      = 0;
        sc->norm_cur_start = sc->norm_out_len;
        return ch == '\0' ? 0 : 1;
    }

    __u32 out = sc->norm_out_len;
    if (sc->norm_seg_len == 0) {
        sc->norm_cur_start = out;
        if (out < MAX_ARG_LEN - 1) {
            __u64 uo = (__u64)out;
            asm volatile("" : "+r"(uo));
            uo &= (MAX_ARG_LEN - 1);
            sc->norm_arg[uo] = '/';
            out++;
        }
    }
    if (out < MAX_ARG_LEN - 1) {
        __u64 uo = (__u64)out;
        asm volatile("" : "+r"(uo));
        uo &= (MAX_ARG_LEN - 1);
        sc->norm_arg[uo] = ch;
        out++;
    }
    sc->norm_out_len = out;

    if (ch == '.' && sc->norm_dots < 3)
        sc->norm_dots++;
    else
        sc->norm_dots = 3;
    sc->norm_seg_len++;
    return 1;
}

__noinline __u32 normalize_and_store_arg(__u32 is_dd_of)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    __u32 src_off = is_dd_of ? 3 : 0;
    if (src_off >= MAX_ARG_LEN - 1)
        return 0;

    char first = sc->raw_arg[src_off];
    if (first == '\0')
        return 0;

    // 1. 使用单次 helper 构造待规范化输入串 sc->joined（无逐字符内嵌循环）
    __u32 jpos = 0;
    if (first == '/') {
        long n = bpf_probe_read_kernel_str(sc->joined, MAX_ARG_LEN, &sc->raw_arg[src_off]);
        if (n <= 1)
            return 0;
        jpos = (__u32)(n - 1);
    } else if (resolve_cwd()) {
        long c = bpf_probe_read_kernel_str(sc->joined, MAX_ARG_LEN, sc->cwd);
        if (c > 1)
            jpos = (__u32)(c - 1);
        if (jpos < MAX_ARG_LEN) {
            sc->joined[jpos & (MAX_ARG_LEN - 1)] = '/';
            jpos++;
            long a = bpf_probe_read_kernel_str(&sc->joined[jpos & (MAX_ARG_LEN - 1)], MAX_ARG_LEN, &sc->raw_arg[src_off]);
            if (a > 1)
                jpos += (__u32)(a - 1);
        }
    } else {
        long n = bpf_probe_read_kernel_str(sc->joined, MAX_ARG_LEN, &sc->raw_arg[src_off]);
        if (n <= 1)
            return 0;
        jpos = (__u32)(n - 1);
    }
    if (jpos >= MAX_JOINED_PATH)
        jpos = MAX_JOINED_PATH - 1;
    sc->joined[jpos & (MAX_JOINED_PATH - 1)] = '\0';

    // 2. 路径规范化到 sc->norm_arg
    __u32 out_len = 0;
    if (sc->joined[0] == '/') {
        sc->norm_out_len     = 0;
        sc->norm_depth       = 0;
        sc->norm_extra_depth = 0;
        sc->norm_cur_start   = 0;
        sc->norm_seg_len     = 0;
        sc->norm_dots        = 0;

        for (__u32 i = 0; i < MAX_JOINED_PATH; i++) {
            if (!normalize_step_char(i))
                break;
        }
        out_len = sc->norm_out_len;
        if (out_len == 0) {
            sc->norm_arg[0] = '/';
            out_len = 1;
        }
    } else {
        long n = bpf_probe_read_kernel_str(sc->norm_arg, MAX_ARG_LEN, sc->joined);
        if (n > 1)
            out_len = (__u32)(n - 1);
    }

    if (out_len >= MAX_ARG_LEN)
        out_len = MAX_ARG_LEN - 1;
    sc->norm_arg[out_len & (MAX_ARG_LEN - 1)] = '\0';

    if (is_dd_of) {
        __builtin_memcpy(sc->dd_of_target, sc->norm_arg, MAX_ARG_LEN);
        sc->has_dd_of = 1;
        return 1;
    }

    __u32 slot = sc->num_norm_targets;
    if (slot < MAX_ARGS_CHECK) {
        __builtin_memcpy(sc->norm_targets[slot], sc->norm_arg, MAX_ARG_LEN);
        sc->num_norm_targets = slot + 1;
    }
    return 1;
}

__noinline __u32 parse_option_flags(void)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    if (sc->raw_arg[0] != '-')
        return 0;

    if (sc->raw_arg[1] == '-') {
        if (sc->raw_arg[2] == 'r' && sc->raw_arg[3] == 'e' && sc->raw_arg[4] == 'c' &&
            sc->raw_arg[5] == 'u' && sc->raw_arg[6] == 'r' && sc->raw_arg[7] == 's' &&
            sc->raw_arg[8] == 'i' && sc->raw_arg[9] == 'v' && sc->raw_arg[10] == 'e' &&
            sc->raw_arg[11] == '\0') {
            sc->seen_flags |= RULE_FLAG_REQUIRE_RECURSIVE;
            return 1;
        }
        if (sc->raw_arg[2] == 'f' && sc->raw_arg[3] == 'o' && sc->raw_arg[4] == 'r' &&
            sc->raw_arg[5] == 'c' && sc->raw_arg[6] == 'e' && sc->raw_arg[7] == '\0') {
            sc->seen_flags |= RULE_FLAG_REQUIRE_FORCE;
            return 1;
        }
        if (sc->raw_arg[2] == 'f' && sc->raw_arg[3] == 'l' && sc->raw_arg[4] == 'u' &&
            sc->raw_arg[5] == 's' && sc->raw_arg[6] == 'h' && sc->raw_arg[7] == '\0') {
            sc->seen_flags |= RULE_FLAG_REQUIRE_FLUSH;
            return 1;
        }
        return 1;
    }

    if (sc->raw_arg[1] == '\0')
        return 0;

    for (__u32 k = 1; k < 16; k++) {
        char ch = sc->raw_arg[k];
        if (ch == '\0')
            break;
        if (ch == 'r' || ch == 'R')
            sc->seen_flags |= RULE_FLAG_REQUIRE_RECURSIVE;
        else if (ch == 'f')
            sc->seen_flags |= RULE_FLAG_REQUIRE_FORCE;
        else if (ch == 'F')
            sc->seen_flags |= RULE_FLAG_REQUIRE_FLUSH;
    }
    return 1;
}

__noinline __u32 match_single_target_rule(__u32 target_idx, __u32 norm_idx, __u32 use_dd_of)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    if (target_idx >= RULE_BANKS * MAX_TARGET_RULES)
        return 0;

    struct target_rule *tr = bpf_map_lookup_elem(&target_rules_map, &target_idx);
    if (!tr || tr->len == 0)
        return 0;

    char *arg;
    if (use_dd_of) {
        arg = sc->dd_of_target;
    } else {
        if (norm_idx >= MAX_ARGS_CHECK)
            return 0;
        arg = sc->norm_targets[norm_idx];
    }

    __u32 rlen = tr->len;
    if (rlen >= MAX_ARG_LEN)
        rlen = MAX_ARG_LEN - 1;

    for (__u32 j = 0; j < MAX_ARG_LEN - 1; j++) {
        if (j >= rlen)
            break;
        if (arg[j] != tr->path[j])
            return 0;
    }

    if (tr->match_mode == TARGET_MATCH_RAW_PREFIX)
        return 1;

    if (rlen == 1 && tr->path[0] == '/') {
        if (tr->match_mode == TARGET_MATCH_EXACT) {
            if (arg[1] == '\0')
                return 1;
            if (arg[1] == '*' && arg[2] == '\0')
                return 1;
            return 0;
        }
        return 1;
    }

    char next_ch = arg[rlen];
    if (tr->match_mode == TARGET_MATCH_EXACT) {
        if (next_ch == '\0')
            return 1;
        if (rlen <= MAX_ARG_LEN - 3 && next_ch == '/' &&
            arg[rlen + 1] == '*' && arg[rlen + 2] == '\0')
            return 1;
        return 0;
    }

    if (next_ch == '\0' || next_ch == '/')
        return 1;

    return 0;
}

// 复用 sc->cwd_segs 解析调用方 task->mm->exe_file 的真实绝对路径（仅在 argv 解析完成后调用）
__noinline __u32 resolve_caller_exe(void)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    if (sc->caller_exe_resolved != 0)
        return sc->caller_exe_resolved == 1 ? 1 : 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (!exe) {
        sc->caller_exe_resolved = 2;
        return 0;
    }

    struct dentry *dentry = BPF_CORE_READ(exe, f_path.dentry);
    struct vfsmount *vfsmnt = BPF_CORE_READ(exe, f_path.mnt);
    struct dentry *root_dentry = BPF_CORE_READ(task, fs, root.dentry);
    struct vfsmount *root_mnt = BPF_CORE_READ(task, fs, root.mnt);
    if (!dentry || !vfsmnt) {
        sc->caller_exe_resolved = 2;
        return 0;
    }

    __u32 depth = 0;
    bool reached_root = false;
    __u64 mnt_off = bpf_core_field_offset(struct mount, mnt);

    for (__u32 step = 0; step < MAX_CWD_DEPTH + 4; step++) {
        if (!dentry || !vfsmnt)
            break;
        if (dentry == root_dentry && vfsmnt == root_mnt) {
            reached_root = true;
            break;
        }

        struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
        struct dentry *d_parent = BPF_CORE_READ(dentry, d_parent);

        if (dentry == mnt_root || dentry == d_parent) {
            struct mount *mnt = (struct mount *)((const char *)vfsmnt - mnt_off);
            struct mount *mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
            if (!mnt_parent || mnt_parent == mnt) {
                reached_root = true;
                break;
            }
            dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
            vfsmnt = (struct vfsmount *)((const char *)mnt_parent + mnt_off);
            continue;
        }

        if (depth >= MAX_CWD_DEPTH)
            break;

        const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
        if (!name_ptr)
            break;

        long n = bpf_probe_read_kernel_str(sc->cwd_segs[depth], MAX_CWD_SEG_LEN, name_ptr);
        if (n <= 1)
            break;

        depth++;
        dentry = d_parent;
    }

    if (!reached_root || depth == 0) {
        sc->caller_exe_resolved = 2;
        return 0;
    }

    __u32 pos = 0;
    for (__u32 i = 0; i < MAX_CWD_DEPTH; i++) {
        if (i >= depth)
            break;
        __u32 seg_idx = depth - 1 - i;
        if (seg_idx >= MAX_CWD_DEPTH)
            break;

        if (pos >= MAX_ARG_LEN) {
            sc->caller_exe_resolved = 2;
            return 0;
        }
        sc->caller_exe[pos++] = '/';

        // pos <= MAX_ARG_LEN (64), MAX_CWD_SEG_LEN = 32 -> 64 + 32 = 96 < MAX_JOINED_PATH (128)
        if (pos > MAX_ARG_LEN) {
            sc->caller_exe_resolved = 2;
            return 0;
        }
        long n = bpf_probe_read_kernel_str(&sc->caller_exe[pos], MAX_CWD_SEG_LEN, sc->cwd_segs[seg_idx]);
        if (n <= 1) {
            sc->caller_exe_resolved = 2;
            return 0;
        }
        pos += (__u32)(n - 1);
        if (pos >= MAX_ARG_LEN) {
            sc->caller_exe_resolved = 2;
            return 0;
        }
    }

    if (pos >= MAX_ARG_LEN) {
        sc->caller_exe_resolved = 2;
        return 0;
    }
    sc->caller_exe[pos] = '\0';
    sc->caller_exe_len = pos;
    sc->caller_exe_resolved = 1;
    return 1;
}

__noinline __u32 match_one_exec_exemption(__u32 idx, __u32 norm_idx, __u32 use_dd_of)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || idx >= RULE_BANKS * MAX_EXEC_EXEMPTIONS)
        return 0;

    struct exec_exemption *ex = bpf_map_lookup_elem(&exec_exemptions_map, &idx);
    if (!ex || ex->caller_len == 0 || ex->binary_len == 0 || ex->target_len == 0)
        return 0;

    // 1. 严格匹配调用方真实可执行文件路径（防 prctl 伪造 comm 或同名脚本绕过）
    __u32 clen = ex->caller_len;
    if (clen >= MAX_ARG_LEN || sc->caller_exe_len != clen)
        return 0;
    for (__u32 j = 0; j < MAX_ARG_LEN - 1; j++) {
        if (j >= clen)
            break;
        if (sc->caller_exe[j] != ex->caller_path[j])
            return 0;
    }
    if (sc->caller_exe[clen] != '\0')
        return 0;

    // 2. 匹配目标命令 basename
    __u32 blen = ex->binary_len;
    if (blen >= MAX_BIN_LEN)
        return 0;
    if (ex->binary_match == BIN_MATCH_EXACT && sc->bin_len != blen)
        return 0;
    if (ex->binary_match == BIN_MATCH_PREFIX && sc->bin_len < blen)
        return 0;
    for (__u32 j = 0; j < MAX_BIN_LEN - 1; j++) {
        if (j >= blen)
            break;
        if (sc->bin_name[j] != ex->binary[j])
            return 0;
    }

    // 3. 严格匹配当前单个目标参数（exact 模式不允许 /* 通配；禁止同命令行夹带其他目标）
    char *arg;
    if (use_dd_of) {
        arg = sc->dd_of_target;
    } else {
        if (norm_idx >= MAX_ARGS_CHECK)
            return 0;
        arg = sc->norm_targets[norm_idx];
    }

    __u32 tlen = ex->target_len;
    if (tlen >= MAX_ARG_LEN)
        return 0;
    for (__u32 j = 0; j < MAX_ARG_LEN - 1; j++) {
        if (j >= tlen)
            break;
        if (arg[j] != ex->target[j])
            return 0;
    }

    if (ex->target_mode == TARGET_MATCH_RAW_PREFIX)
        return 1;
    if (tlen == 1 && ex->target[0] == '/') {
        if (ex->target_mode == TARGET_MATCH_EXACT)
            return arg[1] == '\0' ? 1 : 0;
        return 1;
    }

    char next_ch = arg[tlen];
    if (ex->target_mode == TARGET_MATCH_EXACT)
        return next_ch == '\0' ? 1 : 0;
    return (next_ch == '\0' || next_ch == '/') ? 1 : 0;
}

__noinline __u32 is_exec_target_exempted(__u32 bank, __u32 norm_idx, __u32 use_dd_of)
{
    if (!resolve_caller_exe())
        return 0;

    __u32 base = (bank & 1U) * MAX_EXEC_EXEMPTIONS;
    for (__u32 i = 0; i < MAX_EXEC_EXEMPTIONS; i++) {
        if (match_one_exec_exemption(base + i, norm_idx, use_dd_of))
            return 1;
    }
    return 0;
}

__noinline __u32 check_targets_for_one_arg(__u32 t_base, __u32 target_start, __u32 cnt, __u32 norm_idx, __u32 use_dd_of)
{
    __u32 bank = t_base ? 1U : 0U;
    for (__u32 t = 0; t < MAX_TARGETS_PER_RULE; t++) {
        if (t >= cnt)
            break;
        __u32 tidx = t_base + target_start + t;
        if (match_single_target_rule(tidx, norm_idx, use_dd_of)) {
            if (is_exec_target_exempted(bank, norm_idx, use_dd_of))
                return 0;
            return 1;
        }
    }
    return 0;
}

__noinline __u32 check_rule_targets(__u32 bank, __u32 target_start, __u32 target_count, __u32 is_dd_of)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || target_count == 0)
        return 0;

    __u32 t_base = (bank & 1U) * MAX_TARGET_RULES;
    __u32 cnt = target_count > MAX_TARGETS_PER_RULE ? MAX_TARGETS_PER_RULE : target_count;

    if (is_dd_of) {
        if (!sc->has_dd_of)
            return 0;
        if (check_targets_for_one_arg(t_base, target_start, cnt, 0, 1))
            return 0xff;
        return 0;
    }

    __u32 nargs = sc->num_norm_targets;
    if (nargs > MAX_ARGS_CHECK)
        nargs = MAX_ARGS_CHECK;

    for (__u32 a = 0; a < MAX_ARGS_CHECK; a++) {
        if (a >= nargs)
            break;
        if (check_targets_for_one_arg(t_base, target_start, cnt, a, 0))
            return a + 1;
    }
    return 0;
}

__noinline __u32 evaluate_matched_rules(__u32 bank, __u32 matched_mask)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc || matched_mask == 0)
        return ACTION_NONE;

    __u32 base = (bank & 1U) * MAX_CMD_RULES;

    for (__u32 r = 0; r < MAX_CMD_RULES; r++) {
        if (!(matched_mask & (1U << r)))
            continue;

        __u32 idx = base + r;
        struct cmd_rule *rule = bpf_map_lookup_elem(&cmd_rules_map, &idx);
        if (!rule || rule->action == ACTION_NONE)
            continue;

        __u32 req = rule->flags & RULE_REQ_FLAGS_MASK;
        if ((sc->seen_flags & req) != req)
            continue;

        if (rule->action < sc->best_action)
            continue;
        if (rule->action == sc->best_action && rule->severity <= sc->best_severity)
            continue;

        bool hit = false;
        __u32 hit_res = 0;
        if (rule->flags & RULE_FLAG_ANY_TARGET) {
            hit = true;
        } else {
            __u32 is_dd = (rule->flags & RULE_FLAG_MATCH_DD_OF) ? 1 : 0;
            hit_res = check_rule_targets(bank, rule->target_start, rule->target_count, is_dd);
            if (hit_res != 0)
                hit = true;
        }

        if (hit) {
            sc->best_action   = rule->action;
            sc->best_severity = rule->severity;
            __builtin_memcpy(sc->matched_rule_id, rule->rule_id, MAX_RULE_ID_LEN);

            if (rule->flags & RULE_FLAG_ANY_TARGET) {
                __builtin_memcpy(sc->matched_target, sc->first_arg, MAX_ARG_LEN);
            } else if (hit_res == 0xff) {
                __builtin_memcpy(sc->matched_target, sc->dd_of_target, MAX_ARG_LEN);
            } else {
                __u32 aidx = hit_res - 1;
                if (aidx < MAX_ARGS_CHECK) {
                    __builtin_memcpy(sc->matched_target, sc->norm_targets[aidx], MAX_ARG_LEN);
                }
            }
        }
    }

    return sc->best_action;
}

static __always_inline int handle_exec(const char *filename, const char *const *argv)
{
    __u32 zero = 0;
    struct exec_scratch *sc = bpf_map_lookup_elem(&exec_scratch_map, &zero);
    if (!sc)
        return 0;

    long fn_len = 0;
    if (filename) {
        fn_len = bpf_probe_read_user_str(sc->filename, MAX_JOINED_PATH, filename);
    }

    if (fn_len <= 1) {
        if (!argv)
            return 0;
        const char *argv0 = NULL;
        if (bpf_probe_read_user(&argv0, sizeof(argv0), &argv[0]) != 0 || !argv0)
            return 0;
        fn_len = bpf_probe_read_user_str(sc->filename, MAX_JOINED_PATH, argv0);
        if (fn_len <= 1)
            return 0;
    }

    __u32 bin_len = extract_basename((__u32)(fn_len - 1));
    if (bin_len == 0)
        return 0;

    __u32 bank = get_active_bank();
    __u32 matched_mask = match_binary_rules(bank, bin_len);
    if (matched_mask == 0)
        return 0;

    sc->cwd_resolved        = 0;
    sc->caller_exe_resolved = 0;
    sc->cwd_len             = 0;
    sc->bin_len             = bin_len;
    sc->caller_exe_len      = 0;
    sc->seen_flags          = 0;
    sc->num_norm_targets   = 0;
    sc->has_dd_of          = 0;
    sc->best_action        = ACTION_NONE;
    sc->best_severity      = 0;
    sc->first_arg[0]       = '\0';
    sc->matched_target[0]  = '\0';
    sc->matched_rule_id[0] = '\0';

    if (argv) {
        bool end_of_opts = false;
        for (int i = 1; i < MAX_ARGS_CHECK; i++) {
            const char *arg_ptr = NULL;
            if (bpf_probe_read_user(&arg_ptr, sizeof(arg_ptr), &argv[i]) != 0 || !arg_ptr)
                break;

            long alen = bpf_probe_read_user_str(sc->raw_arg, MAX_ARG_LEN, arg_ptr);
            if (alen <= 1)
                continue;

            if (i == 1) {
                __builtin_memcpy(sc->first_arg, sc->raw_arg, MAX_ARG_LEN);
            }

            if (!end_of_opts && sc->raw_arg[0] == '-') {
                if (sc->raw_arg[1] == '-' && sc->raw_arg[2] == '\0') {
                    end_of_opts = true;
                    continue;
                }
                if (parse_option_flags())
                    continue;
            }

            if (sc->raw_arg[0] == 'f' && sc->raw_arg[1] == 'l' && sc->raw_arg[2] == 'u' &&
                sc->raw_arg[3] == 's' && sc->raw_arg[4] == 'h' && sc->raw_arg[5] == '\0') {
                sc->seen_flags |= RULE_FLAG_REQUIRE_FLUSH;
            }

            if (sc->raw_arg[0] == 'o' && sc->raw_arg[1] == 'f' && sc->raw_arg[2] == '=') {
                normalize_and_store_arg(1);
                continue;
            }

            normalize_and_store_arg(0);
        }
    }

    __u32 action = evaluate_matched_rules(bank, matched_mask);
    if (action == ACTION_NONE)
        return 0;

    // BPF LSM 已激活时，将 KILL 裁决交由 lsm/bprm_check_security 同步返回 -EPERM；
    // 未启用 BPF LSM 时降级发送 SIGKILL，确保旧内核开箱即用。
    if (action == ACTION_KILL && is_lsm_exec_active()) {
        store_pending_exec_verdict(bpf_get_current_pid_tgid());
        return 0;
    }

    if (action == ACTION_KILL) {
        bpf_send_signal(SIGKILL);
    }

    emit_exec_event(SRC_TP_EXEC);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve_guard(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename = (const char *)ctx->args[0];
    const char *const *argv = (const char *const *)ctx->args[1];
    return handle_exec(filename, argv);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int trace_execveat_guard(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename = (const char *)ctx->args[1];
    const char *const *argv = (const char *const *)ctx->args[2];
    return handle_exec(filename, argv);
}

// ==================== 3. BPF LSM 同步拦截与 VFS 对象级防护 ====================

// 反向扫描提取 lsc->bprm_fn 的 basename 到 lsc->bprm_base
__noinline __u32 lsm_extract_bprm_base(__u32 fn_len)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc || fn_len == 0)
        return 0;

    if (fn_len >= MAX_JOINED_PATH)
        fn_len = MAX_JOINED_PATH - 1;

    __u32 start = 0;
    bool found = false;
    for (__u32 step = 0; step < MAX_BIN_LEN; step++) {
        if (step >= fn_len)
            break;
        __u32 pos = (fn_len - 1 - step) & (MAX_JOINED_PATH - 1);
        if (lsc->bprm_fn[pos] == '/') {
            start = (pos + 1) & (MAX_JOINED_PATH - 1);
            found = true;
            break;
        }
    }
    if (!found && fn_len >= MAX_BIN_LEN)
        return 0;
    if (start >= fn_len || start >= MAX_JOINED_PATH - 1)
        return 0;

    long n = bpf_probe_read_kernel_str(lsc->bprm_base, MAX_BIN_LEN, &lsc->bprm_fn[start]);
    if (n <= 1)
        return 0;
    return (__u32)(n - 1);
}

// 校验 lsc->verdict_copy.binary 是否与 bprm_base 或 real_bin 一致（防止陈旧裁决误伤）
__noinline __u32 lsm_verdict_matches_bprm(void)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    bool eq_base = true;
    for (__u32 i = 0; i < MAX_BIN_LEN; i++) {
        char a = lsc->verdict_copy.binary[i];
        char b = lsc->bprm_base[i];
        if (a != b) {
            eq_base = false;
            break;
        }
        if (a == '\0')
            break;
    }
    if (eq_base)
        return 1;

    bool eq_real = true;
    for (__u32 i = 0; i < MAX_BIN_LEN; i++) {
        char a = lsc->verdict_copy.binary[i];
        char b = lsc->real_bin[i];
        if (a != b) {
            eq_real = false;
            break;
        }
        if (a == '\0')
            break;
    }
    return eq_real ? 1 : 0;
}

__noinline __u32 lsm_match_one_bprm_alias(__u32 idx, __u32 real_len)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc || idx >= RULE_BANKS * MAX_CMD_RULES)
        return 0;

    struct cmd_rule *rule = bpf_map_lookup_elem(&cmd_rules_map, &idx);
    if (!rule || rule->action == ACTION_NONE || rule->binary_len == 0)
        return 0;
    if (!(rule->flags & RULE_FLAG_ANY_TARGET))
        return 0;
    if ((rule->flags & RULE_REQ_FLAGS_MASK) != 0)
        return 0;

    __u32 rlen = rule->binary_len;
    if (rlen >= MAX_BIN_LEN)
        rlen = MAX_BIN_LEN - 1;
    if (rule->binary_match == BIN_MATCH_EXACT && real_len != rlen)
        return 0;
    if (rule->binary_match == BIN_MATCH_PREFIX && real_len < rlen)
        return 0;

    for (__u32 j = 0; j < MAX_BIN_LEN - 1; j++) {
        if (j >= rlen)
            break;
        if (lsc->real_bin[j] != rule->binary[j])
            return 0;
    }
    return 1;
}

// 当通过软链接或 /proc/self/fd 执行无目标/无标志依赖的高危命令时，在 bprm 层兜底拦截/告警
__noinline __u32 lsm_match_bprm_alias_rule(__u32 bank)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return ACTION_NONE;

    bool same = true;
    __u32 real_len = 0;
    for (__u32 i = 0; i < MAX_BIN_LEN - 1; i++) {
        char a = lsc->real_bin[i];
        char b = lsc->bprm_base[i];
        if (a != b)
            same = false;
        if (a == '\0')
            break;
        real_len = i + 1;
    }
    if (same || real_len == 0)
        return ACTION_NONE;

    lsc->best_action        = ACTION_NONE;
    lsc->best_severity      = 0;
    lsc->matched_rule_id[0] = '\0';

    __u32 base = (bank & 1U) * MAX_CMD_RULES;
    for (__u32 r = 0; r < MAX_CMD_RULES; r++) {
        __u32 idx = base + r;
        if (!lsm_match_one_bprm_alias(idx, real_len))
            continue;
        struct cmd_rule *rule = bpf_map_lookup_elem(&cmd_rules_map, &idx);
        if (!rule)
            continue;
        if (rule->action < lsc->best_action)
            continue;
        if (rule->action == lsc->best_action && rule->severity <= lsc->best_severity)
            continue;
        lsc->best_action   = rule->action;
        lsc->best_severity = rule->severity;
        __builtin_memcpy(lsc->matched_rule_id, rule->rule_id, MAX_RULE_ID_LEN);
    }

    return lsc->best_action;
}

__noinline __u32 lsm_match_one_exempt(__u32 idx)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc || idx >= RULE_BANKS * MAX_EXEMPT_COMMS)
        return 0;

    struct exempt_comm *ec = bpf_map_lookup_elem(&exempt_comms_map, &idx);
    if (!ec || ec->len == 0)
        return 0;

    for (__u32 j = 0; j < TASK_COMM_LEN_BPF; j++) {
        char a = lsc->comm[j];
        char b = ec->comm[j];
        if (a != b)
            return 0;
        if (a == '\0')
            break;
    }
    return 1;
}

// 检查当前进程 comm 是否在 VFS 豁免名单内（如 passwd/useradd/visudo）
__noinline __u32 lsm_is_exempt_comm(__u32 bank)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    if (bpf_get_current_comm(lsc->comm, sizeof(lsc->comm)) != 0)
        return 0;

    __u32 base = (bank & 1U) * MAX_EXEMPT_COMMS;
    for (__u32 i = 0; i < MAX_EXEMPT_COMMS; i++) {
        if (lsm_match_one_exempt(base + i))
            return 1;
    }

    return 0;
}

// 统一解析 (dir_dentry + dir_mnt + child_dentry) 或纯 dentry 到 lsc->vfs_path
__noinline __u32 lsm_resolve_path_child(__u32 has_mnt)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct dentry *root_dentry = BPF_CORE_READ(task, fs, root.dentry);
    struct vfsmount *root_mnt = BPF_CORE_READ(task, fs, root.mnt);

    __u32 depth = 0;
    bool reached_root = false;

    if (has_mnt) {
        struct dentry *child = (struct dentry *)lsc->walk_child_dentry;
        struct dentry *dentry = (struct dentry *)lsc->walk_dir_dentry;
        struct vfsmount *vfsmnt = (struct vfsmount *)lsc->walk_dir_mnt;
        if (!child || !dentry || !vfsmnt)
            return 0;

        const unsigned char *cname = BPF_CORE_READ(child, d_name.name);
        if (!cname)
            return 0;
        if (bpf_probe_read_kernel_str(lsc->segs[0], MAX_CWD_SEG_LEN, cname) <= 1)
            return 0;
        depth = 1;

        __u64 mnt_off = bpf_core_field_offset(struct mount, mnt);
        for (__u32 step = 0; step < MAX_CWD_DEPTH + 2; step++) {
            if (!dentry || !vfsmnt)
                break;
            if (dentry == root_dentry && vfsmnt == root_mnt) {
                reached_root = true;
                break;
            }
            struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
            struct dentry *d_parent = BPF_CORE_READ(dentry, d_parent);
            if (dentry == mnt_root || dentry == d_parent) {
                struct mount *mnt = (struct mount *)((const char *)vfsmnt - mnt_off);
                struct mount *mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
                if (!mnt_parent || mnt_parent == mnt) {
                    reached_root = true;
                    break;
                }
                dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
                vfsmnt = (struct vfsmount *)((const char *)mnt_parent + mnt_off);
                continue;
            }
            if (depth >= MAX_CWD_DEPTH)
                break;
            const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
            if (!name_ptr)
                break;
            if (bpf_probe_read_kernel_str(lsc->segs[depth], MAX_CWD_SEG_LEN, name_ptr) <= 1)
                break;
            depth++;
            dentry = d_parent;
        }
    } else {
        struct dentry *dentry = (struct dentry *)lsc->walk_child_dentry;
        if (!dentry)
            return 0;

        for (__u32 step = 0; step < MAX_CWD_DEPTH; step++) {
            if (!dentry)
                break;
            struct dentry *d_parent = BPF_CORE_READ(dentry, d_parent);
            if (dentry == root_dentry || dentry == d_parent) {
                reached_root = true;
                break;
            }
            const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);
            if (!name_ptr)
                break;
            if (bpf_probe_read_kernel_str(lsc->segs[depth], MAX_CWD_SEG_LEN, name_ptr) <= 1)
                break;
            depth++;
            dentry = d_parent;
        }
    }

    if (!reached_root)
        return 0;

    if (depth == 0) {
        lsc->vfs_path[0] = '/';
        lsc->vfs_path[1] = '\0';
        return 1;
    }

    // 线性拼接各路径段（每次单次 helper 调用拷贝，彻底消除嵌套循环校验器状态爆炸）
    __u32 pos = 0;
    for (__u32 i = 0; i < MAX_CWD_DEPTH; i++) {
        if (i >= depth)
            break;
        __u32 seg_idx = depth - 1 - i;
        if (seg_idx >= MAX_CWD_DEPTH)
            break;

        if (pos >= MAX_ARG_LEN)
            return 0;
        lsc->vfs_path[pos++] = '/';

        // pos <= MAX_ARG_LEN (64), MAX_CWD_SEG_LEN = 32 -> 64 + 32 = 96 < MAX_JOINED_PATH (128)
        if (pos > MAX_ARG_LEN)
            return 0;
        long n = bpf_probe_read_kernel_str(&lsc->vfs_path[pos], MAX_CWD_SEG_LEN, lsc->segs[seg_idx]);
        if (n <= 1)
            return 0;
        pos += (__u32)(n - 1);
        if (pos >= MAX_JOINED_PATH)
            return 0;
    }

    if (pos >= MAX_JOINED_PATH)
        pos = MAX_JOINED_PATH - 1;
    lsc->vfs_path[pos] = '\0';
    return 1;
}

// 匹配单条 VFS 防护规则
__noinline __u32 match_single_vfs_rule(__u32 rule_idx)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc || rule_idx >= RULE_BANKS * MAX_VFS_RULES)
        return 0;

    struct vfs_rule *vr = bpf_map_lookup_elem(&vfs_rules_map, &rule_idx);
    if (!vr || vr->len == 0)
        return 0;

    __u32 rlen = vr->len;
    if (rlen >= MAX_ARG_LEN)
        rlen = MAX_ARG_LEN - 1;

    for (__u32 j = 0; j < MAX_ARG_LEN - 1; j++) {
        if (j >= rlen)
            break;
        if (lsc->vfs_path[j] != vr->path[j])
            return 0;
    }

    if (vr->match_mode == TARGET_MATCH_RAW_PREFIX)
        return 1;

    if (rlen == 1 && vr->path[0] == '/') {
        if (vr->match_mode == TARGET_MATCH_EXACT)
            return lsc->vfs_path[1] == '\0' ? 1 : 0;
        return 1;
    }

    char next_ch = lsc->vfs_path[rlen];
    if (vr->match_mode == TARGET_MATCH_EXACT)
        return next_ch == '\0' ? 1 : 0;

    // TARGET_MATCH_PATH_PREFIX
    return (next_ch == '\0' || next_ch == '/') ? 1 : 0;
}

// 评估当前 lsc->vfs_path 是否命中对应操作位 (VFS_OP_*) 的防护规则
__noinline __u32 evaluate_vfs_rules(__u32 bank, __u32 op_bit)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return ACTION_NONE;

    lsc->best_action        = ACTION_NONE;
    lsc->best_severity      = 0;
    lsc->matched_rule_id[0] = '\0';

    __u32 base = (bank & 1U) * MAX_VFS_RULES;
    for (__u32 r = 0; r < MAX_VFS_RULES; r++) {
        __u32 idx = base + r;
        struct vfs_rule *vr = bpf_map_lookup_elem(&vfs_rules_map, &idx);
        if (!vr || vr->action == ACTION_NONE || (vr->ops_mask & op_bit) == 0)
            continue;

        if (vr->action < lsc->best_action)
            continue;
        if (vr->action == lsc->best_action && vr->severity <= lsc->best_severity)
            continue;

        if (match_single_vfs_rule(idx)) {
            lsc->best_action   = vr->action;
            lsc->best_severity = vr->severity;
            __builtin_memcpy(lsc->matched_rule_id, vr->rule_id, MAX_RULE_ID_LEN);
        }
    }

    return lsc->best_action;
}

// 全局子程序：直接从 lsm_scratch 提交 RingBuf 事件（零栈数组，所有 LSM Hook 复用）
__noinline __u32 emit_lsm_event(__u32 source, __u32 from_vfs)
{
    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc || lsc->best_action == ACTION_NONE)
        return 0;

    struct tty_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = (lsc->best_action == ACTION_KILL) ? EVENT_CMD_BLOCKED : EVENT_CMD_ALERT;
    fill_common_meta(e, NULL, bpf_ktime_get_ns());
    e->cols     = 0;
    e->rows     = 0;
    e->data_len = sizeof(struct cmd_event_payload);

    struct cmd_event_payload *p = (struct cmd_event_payload *)e->data;
    __builtin_memcpy(p->rule_id, lsc->matched_rule_id, MAX_RULE_ID_LEN);

    if (from_vfs) {
        __builtin_memset(p->binary, 0, MAX_BIN_LEN);
        __builtin_memcpy(p->binary, lsc->comm, TASK_COMM_LEN_BPF);
        __builtin_memcpy(p->target, lsc->vfs_path, MAX_ARG_LEN);
        p->target[MAX_ARG_LEN - 1] = '\0';
    } else {
        __builtin_memcpy(p->binary, lsc->event_bin, MAX_BIN_LEN);
        __builtin_memcpy(p->target, lsc->event_target, MAX_ARG_LEN);
    }

    p->action   = lsc->best_action;
    p->severity = lsc->best_severity;
    p->source   = (__u8)source;
    p->pad      = 0;

    bpf_ringbuf_submit(e, 0);
    return 1;
}

static __always_inline int enforce_vfs_verdict(__u32 action, __u8 source)
{
    if (action == ACTION_NONE)
        return 0;

    emit_lsm_event(source, 1);

    if (action == ACTION_KILL)
        return -EPERM_BPF;
    return 0;
}

// 3A. BPF LSM 同步命令阻断 Hook（接收 execve/execveat 裁决并同步返回 -EPERM，同时兜底软链别名）
SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_bprm_check, struct linux_binprm *bprm, int ret)
{
    if (ret != 0 || !bprm)
        return ret;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    const char *fn_ptr = BPF_CORE_READ(bprm, filename);
    lsc->bprm_fn[0]   = '\0';
    lsc->bprm_base[0] = '\0';
    lsc->real_bin[0]  = '\0';

    if (fn_ptr) {
        long n = bpf_probe_read_kernel_str(lsc->bprm_fn, MAX_JOINED_PATH, fn_ptr);
        if (n > 1) {
            lsm_extract_bprm_base((__u32)(n - 1));
        }
    }

    const unsigned char *real_name = BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name);
    if (real_name) {
        bpf_probe_read_kernel_str(lsc->real_bin, MAX_BIN_LEN, real_name);
    }

    // 1. 检查来自 sys_enter_execve/execveat 的同步阻断裁决
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct pending_exec_verdict *v = bpf_map_lookup_elem(&pending_exec_verdict_map, &pid_tgid);
    if (v) {
        __builtin_memcpy(&lsc->verdict_copy, v, sizeof(lsc->verdict_copy));
        bpf_map_delete_elem(&pending_exec_verdict_map, &pid_tgid);

        __u64 now = bpf_ktime_get_ns();
        if (now >= lsc->verdict_copy.ts_ns &&
            (now - lsc->verdict_copy.ts_ns) < 2000000000ULL &&
            lsm_verdict_matches_bprm()) {
            lsc->best_action   = lsc->verdict_copy.action;
            lsc->best_severity = lsc->verdict_copy.severity;
            __builtin_memcpy(lsc->matched_rule_id, lsc->verdict_copy.rule_id, MAX_RULE_ID_LEN);
            __builtin_memcpy(lsc->event_bin, lsc->verdict_copy.binary, MAX_BIN_LEN);
            __builtin_memcpy(lsc->event_target, lsc->verdict_copy.target, MAX_ARG_LEN);
            emit_lsm_event(SRC_LSM_EXEC, 0);
            return -EPERM_BPF;
        }
    }

    // 2. 仅针对主可执行文件（排除 shebang 解释器二次调用）检查软链/fd 别名兜底
    const char *interp_ptr = BPF_CORE_READ(bprm, interp);
    if (fn_ptr && interp_ptr && fn_ptr == interp_ptr) {
        __u32 bank = get_active_bank();
        __u32 action = lsm_match_bprm_alias_rule(bank);
        if (action != ACTION_NONE) {
            __builtin_memcpy(lsc->event_bin, lsc->real_bin, MAX_BIN_LEN);
            __builtin_memcpy(lsc->event_target, lsc->bprm_fn, MAX_ARG_LEN - 1);
            lsc->event_target[MAX_ARG_LEN - 1] = '\0';
            emit_lsm_event(SRC_LSM_EXEC, 0);
            if (action == ACTION_KILL)
                return -EPERM_BPF;
        }
    }

    return 0;
}

// 3B. BPF LSM file_open 写打开防护（原生 bpf_d_path，拦截重定向/Python/改名二进制写块设备与关键配置）
SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file, int ret)
{
    if (ret != 0 || !file)
        return ret;

    // 极速路径：放行所有只读打开（占系统 open 95%+）
    unsigned int f_flags = BPF_CORE_READ(file, f_flags);
    if (!(f_flags & OPEN_WRITE_MASK))
        return 0;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    long plen = bpf_d_path(&file->f_path, lsc->vfs_path, MAX_JOINED_PATH);
    if (plen <= 1)
        return 0;

    __u32 action = evaluate_vfs_rules(bank, VFS_OP_WRITE);
    return enforce_vfs_verdict(action, SRC_LSM_VFS_OPEN);
}

// 3C. BPF LSM path_unlink 挂载感知删除防护（CONFIG_SECURITY_PATH=y 优先挂载）
SEC("lsm/path_unlink")
int BPF_PROG(lsm_path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
    if (ret != 0 || !dir || !dentry)
        return ret;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    lsc->walk_dir_dentry   = (__u64)BPF_CORE_READ(dir, dentry);
    lsc->walk_dir_mnt      = (__u64)BPF_CORE_READ(dir, mnt);
    lsc->walk_child_dentry = (__u64)dentry;

    if (!lsm_resolve_path_child(1))
        return 0;

    __u32 action = evaluate_vfs_rules(bank, VFS_OP_UNLINK);
    return enforce_vfs_verdict(action, SRC_LSM_VFS_UNLINK);
}

// 3D. BPF LSM path_rmdir 挂载感知目录删除防护（CONFIG_SECURITY_PATH=y 优先挂载）
SEC("lsm/path_rmdir")
int BPF_PROG(lsm_path_rmdir, const struct path *dir, struct dentry *dentry, int ret)
{
    if (ret != 0 || !dir || !dentry)
        return ret;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    lsc->walk_dir_dentry   = (__u64)BPF_CORE_READ(dir, dentry);
    lsc->walk_dir_mnt      = (__u64)BPF_CORE_READ(dir, mnt);
    lsc->walk_child_dentry = (__u64)dentry;

    if (!lsm_resolve_path_child(1))
        return 0;

    __u32 action = evaluate_vfs_rules(bank, VFS_OP_UNLINK);
    return enforce_vfs_verdict(action, SRC_LSM_VFS_RMDIR);
}

// 3E. BPF LSM inode_unlink 删除防护（CONFIG_SECURITY_PATH=n 内核自动回退挂载）
SEC("lsm/inode_unlink")
int BPF_PROG(lsm_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
    if (ret != 0 || !dentry)
        return ret;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    lsc->walk_child_dentry = (__u64)dentry;
    if (!lsm_resolve_path_child(0))
        return 0;

    __u32 action = evaluate_vfs_rules(bank, VFS_OP_UNLINK);
    return enforce_vfs_verdict(action, SRC_LSM_VFS_UNLINK);
}

// 3F. BPF LSM inode_rmdir 目录删除防护（CONFIG_SECURITY_PATH=n 内核自动回退挂载）
SEC("lsm/inode_rmdir")
int BPF_PROG(lsm_inode_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
    if (ret != 0 || !dentry)
        return ret;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    lsc->walk_child_dentry = (__u64)dentry;
    if (!lsm_resolve_path_child(0))
        return 0;

    __u32 action = evaluate_vfs_rules(bank, VFS_OP_UNLINK);
    return enforce_vfs_verdict(action, SRC_LSM_VFS_RMDIR);
}

// 3G. BPF LSM inode_rename 移动/覆写防护（防 mv /etc/shadow /tmp/x 或 mv /tmp/evil /etc/shadow）
SEC("lsm/inode_rename")
int BPF_PROG(lsm_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry, int ret)
{
    if (ret != 0)
        return ret;

    if (!is_lsm_vfs_enabled() || !lsm_scope_matches())
        return 0;

    __u32 bank = get_active_bank();
    if (lsm_is_exempt_comm(bank))
        return 0;

    __u32 zero = 0;
    struct lsm_scratch *lsc = bpf_map_lookup_elem(&lsm_scratch_map, &zero);
    if (!lsc)
        return 0;

    if (old_dentry) {
        lsc->walk_child_dentry = (__u64)old_dentry;
        if (lsm_resolve_path_child(0)) {
            __u32 action = evaluate_vfs_rules(bank, VFS_OP_RENAME);
            int rc = enforce_vfs_verdict(action, SRC_LSM_VFS_RENAME);
            if (rc != 0)
                return rc;
        }
    }

    if (new_dentry) {
        lsc->walk_child_dentry = (__u64)new_dentry;
        if (lsm_resolve_path_child(0)) {
            __u32 action = evaluate_vfs_rules(bank, VFS_OP_RENAME);
            int rc = enforce_vfs_verdict(action, SRC_LSM_VFS_RENAME);
            if (rc != 0)
                return rc;
        }
    }

    return 0;
}
