#ifndef FILETRACE_H
#define FILETRACE_H

#ifndef NULL
#define NULL ((void *)0)
#endif

#define EVENT_PATH_CAP 512
#define EVENT_PATH_PAD (EVENT_PATH_CAP + 8)
#define EVENT_MAX_PAYLOAD (EVENT_PATH_CAP * 2)
#define EVENT_MAX_WALK_STEPS 32
#define EVENT_MAX_COMP_LEN 255

#define MAX_CMD_LEN 32

#define AUDIT_UID_UNSET 0xFFFFFFFFU
#define AUDIT_SID_UNSET 0xFFFFFFFFU
#define EVENT_TTY_LEN 32
#define PINFO_CMDLINE_CAP 512

#define PF_NAME_LEN 64

struct pf_name_key {
    char name[PF_NAME_LEN];
};

enum pf_stat_idx {
    PF_STAT_LOOKUP = 0,
    PF_STAT_HIT,
    PF_STAT_DROP,
    PF_STAT_BYPASS,
    PF_STAT_RB_OUTPUT,
    PF_STAT_RB_FAIL,
    PF_STAT_MAX,
};

#ifndef S_IFMT
#define S_IFMT  00170000
#endif

#ifndef S_IFREG
#define S_IFREG 0100000
#endif

#ifndef S_IFDIR
#define S_IFDIR 0040000
#endif

#ifndef S_IFLNK
#define S_IFLNK 0120000
#endif

#define PF_KTHREAD 0x00200000

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

enum event_path_status {
    EVENT_PATH_UNSET = 0,
    EVENT_PATH_OK = 1,
    EVENT_PATH_TRUNCATED = 2,
    EVENT_PATH_ERROR = 3,
    EVENT_PATH_OUT_OF_ROOT = 4,
};

enum event_path_flags {
    EVENT_PATH_F_REV_COMPS = 0, /* [u8 len][bytes...] in reverse ancestor order */
    EVENT_PATH_F_RAW = 1,       /* forward raw path bytes (absolute syscall arg) */
    EVENT_PATH_F_BASE_REL = 2,  /* [0..base_len) rev comps + [base_len..len) relative raw bytes */
};

struct event_path_meta {
    unsigned short offset;
    unsigned short len;
    unsigned short base_len;
    unsigned char status;
    unsigned char flags;
};

struct root_cfg {
    unsigned long long root_mnt;
    unsigned long long root_dentry;
    unsigned int mnt_ns_inum;
    unsigned int initialized;
};

struct event {
    unsigned int pid;
    unsigned int ppid;
    // start_boottime of the emitting process's thread group leader; lets
    // user space tell this process apart from a later process that reuses
    // the same PID. 0 means unknown and disables generation validation.
    unsigned long long start_time;
    unsigned long long parent_start_time;
    unsigned int exec_id;
    char cmd[16];
    char pcmd[16];
    unsigned long i_ino;
    int flag;
    unsigned int uid;
    unsigned int gid;
    unsigned int loginuid;
    unsigned int sessionid;
    char tty[EVENT_TTY_LEN];
    struct event_path_meta path;
    struct event_path_meta old_path;
    unsigned int payload_len;
    char payload[EVENT_MAX_PAYLOAD];
};

#define EVENT_HDR_SIZE (__builtin_offsetof(struct event, payload))

//save parent process info
struct pinfo_t {
    unsigned int ppid;      // parent pid
    unsigned int exec_id;   // latest self_exec_id seen for this pid
    // Generation of this process and of its parent: user space compares the
    // former with the event's start_time to reject an entry left behind by a
    // process whose PID has since been recycled.
    unsigned long long start_time;
    unsigned long long parent_start_time;
    char comm[MAX_CMD_LEN]; //pid command
};

struct exec_key {
    unsigned int pid;
    unsigned int exec_id;
};

struct exec_audit_t {
    unsigned long long start_time;        // 0 when inherited via fork
    unsigned long long inherited_pstart;  // parent start_boottime when is_fork == 1
    unsigned int inherited_ppid;          // parent tgid when is_fork == 1
    unsigned short exe_len;
    unsigned short cmdline_len;
    unsigned char exe_status;
    unsigned char cmdline_truncated;
    unsigned char is_fork;
    unsigned char pad;
    char exe[EVENT_PATH_CAP];
    char cmdline[PINFO_CMDLINE_CAP];
};

enum syscall_flag {
    SYS_unlinkat = 0,
    SYS_copy_file_range,
    SYS_rename,
    SYS_renameat,
    SYS_renameat2,
    SYS_write,
    SYS_truncate,
    SYS_chmod,
    SYS_chown,
    SYS_NR_MAX
};

static const char *nr_map[] = {
    "sys_enter_unlinkat",        // SYS_unlinkat = 0
    "sys_enter_copy_file_range", // SYS_copy_file_range = 1
    "sys_enter_rename",          // SYS_rename = 2
    "sys_enter_renameat",        // SYS_renameat = 3
    "sys_enter_renameat2",       // SYS_renameat2 = 4
    "sys_enter_write",           // SYS_write = 5
    "sys_enter_truncate",        // SYS_truncate = 6
    "sys_enter_chmod",           // SYS_chmod = 7
    "sys_enter_chown"            // SYS_chown = 8
};
#ifdef __cplusplus
static_assert(sizeof(nr_map) / sizeof(nr_map[0]) == SYS_NR_MAX,
              "nr_map size must match SYS_NR_MAX");
static_assert(sizeof(struct pf_name_key) == PF_NAME_LEN,
              "pf_name_key size must be 64 bytes");
#endif
#endif // FILETRACE_H
