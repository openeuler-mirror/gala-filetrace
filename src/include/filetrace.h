#ifndef FILETRACE_H
#define FILETRACE_H

#include <linux/version.h>

#ifndef NULL
#define NULL ((void *)0)
#endif

#define MAX_DEPTH 4
#define MAX_DIRNAME_LEN 16
#define MAX_FILENAME_LEN 64
#define MAX_CMD_LEN 32
#define MAX_TASK_COMM_LEN 32
#define ARGSIZE 16
#define MAX_ARGS 4
#define MAX_ARGS_COUNT 20 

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

#ifndef S_ISREG
#define S_ISREG(m)  (((m) & 00170000) == 0100000)
#endif
#define PF_KTHREAD 0x00200000

#define AT_FDCWD -100
struct event {
    unsigned int pid;
    unsigned int ppid;
    // start_boottime of the emitting process's thread group leader; lets
    // user space tell this process apart from a later process that reuses
    // the same PID. 0 means unknown and disables generation validation.
    unsigned long long start_time;
    char cmd[16];
    char pcmd[16];
    unsigned long i_ino;
    char filename[MAX_FILENAME_LEN];
    char dir1[MAX_DIRNAME_LEN];
    char dir2[MAX_DIRNAME_LEN];
    char dir3[MAX_DIRNAME_LEN];
    char dir4[MAX_DIRNAME_LEN];

    char oldfilename[MAX_FILENAME_LEN];
    char odir1[MAX_DIRNAME_LEN];
    char odir2[MAX_DIRNAME_LEN];
    char odir3[MAX_DIRNAME_LEN];
    char odir4[MAX_DIRNAME_LEN];
    int flag;
    unsigned int uid,gid;
};

//save parent process info
struct pinfo_t {
    unsigned int pid;       // parent pid
    // Generation of this process and of its parent: user space compares the
    // former with the event's start_time to reject an entry left behind by a
    // process whose PID has since been recycled.
    unsigned long long start_time;
    unsigned long long parent_start_time;
    char comm[MAX_CMD_LEN]; //pid command
    // No argv[] slots: the exec hooks only ever captured comm. A
    // sched_process_exec entry (which has no argv in its tracepoint ctx)
    // overwrites the sys_enter_execve one, and ARGSIZE (16) would truncate
    // most real paths anyway, so any argument fields here stayed empty.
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
#endif
#endif // FILETRACE_H
