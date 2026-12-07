#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "filetrace.h"

char _license[] SEC("license") = "GPL";

// Set by user space before the BPF object is loaded. Events emitted by the
// tracer itself must not be sent back to user space, otherwise logging while
// handling an event can recursively generate more file events.
const volatile __u32 self_tgid = 0;

// Process info used to rebuild the process tree of an event. Entries are kept
// after the process exits so a short-lived process (sh -c, cp, ...) can still
// be resolved when user space consumes the event later; each entry carries the
// process start_time so a recycled PID is rejected instead of reusing stale
// command/ancestry data. LRU eviction bounds a host that never execs again.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u32);
    __type(value, struct pinfo_t);
    __uint(max_entries, 8192);
} exec_map SEC(".maps");

// Define a ring buffer map for events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB ring buffer
} events SEC(".maps");

static __always_inline struct event* bpf_create_ringbuf(void)
{
    __u32 current_tgid = bpf_get_current_pid_tgid() >> 32;
    if (self_tgid != 0 && current_tgid == self_tgid) {
        return NULL;
    }

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
    if (!e) {
        return NULL;
    }
    __builtin_memset(e, 0, sizeof(struct event));
    return e;
}

// Generation of a process keyed by tgid: use the thread group leader's
// start_boottime. task->start_boottime is per-thread and /proc/<tgid>/stat
// reports the leader's value, so both sides of the comparison agree.
//
// start_boottime is resolved through CO-RE: bpf_core_field_exists() is
// checked against the *running* kernel's BTF at load time, so a kernel
// without the field degrades to "unknown" (0) instead of reading at a
// wrong offset and failing every generation comparison.
static __always_inline unsigned long long leader_start_boottime(struct task_struct *leader)
{
    if (!bpf_core_field_exists(leader->start_boottime)) {
        return 0;
    }
    unsigned long long start = 0;
    if (bpf_core_read(&start, sizeof(start), &leader->start_boottime) < 0) {
        // 0 means unknown: user space then skips generation validation
        // instead of dropping the whole process tree.
        return 0;
    }
    return start;
}

// Generation of an arbitrary task (e.g. the real_parent), which may be any
// thread of its process: resolve the group leader first.
static __always_inline unsigned long long task_start_boottime(struct task_struct *t)
{
    struct task_struct *leader = NULL;
    if (bpf_core_read(&leader, sizeof(leader), &t->group_leader) < 0 ||
        !leader) {
        leader = t;
    }
    return leader_start_boottime(leader);
}

// Generation of the current task. When this thread already is the group
// leader - the common single-threaded case for the hot syscall hooks -
// the tid/tgid pair from bpf_get_current_pid_tgid() proves it without the
// extra group_leader dereference.
static __always_inline unsigned long long current_start_boottime(struct task_struct *t)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    if ((u32)pid_tgid == (u32)(pid_tgid >> 32)) {
        return leader_start_boottime(t);
    }
    return task_start_boottime(t);
}

// Walk up to MAX_DEPTH levels of dentry->d_parent starting from `dentry`,
// storing each parent directory name into e->dir1..dir4 (nearest parent
// first). User space rebuilds the full path as /dir4/dir3/dir2/dir1/filename.
static __always_inline void fill_parent_dirs(struct event *e, struct dentry *dentry)
{
    struct dentry *d_parent;
    #pragma unroll
    for (int i = 0; i < MAX_DEPTH; i++)
    {
        bpf_probe_read(&d_parent, sizeof(d_parent), &dentry->d_parent);
        if (d_parent == dentry) {
            break;
        }
        struct qstr parent_name;
        // zero-init so a failed read cannot leave a garbage name pointer
        __builtin_memset(&parent_name, 0, sizeof(parent_name));
        bpf_probe_read(&parent_name, sizeof(parent_name), &d_parent->d_name);
        if(i == 0){
            bpf_probe_read_str(&e->dir1, sizeof(e->dir1), parent_name.name);
        }else if(i == 1){
            bpf_probe_read_str(&e->dir2, sizeof(e->dir2), parent_name.name);
        }else if(i == 2){
            bpf_probe_read_str(&e->dir3, sizeof(e->dir3), parent_name.name);
        }else if(i == 3){
            bpf_probe_read_str(&e->dir4, sizeof(e->dir4), parent_name.name);
        }
        dentry = d_parent;
    }
}

// Resolve the base directory dentry for a *at() syscall: AT_FDCWD means
// "relative to the process CWD", any other non-negative value is a directory
// fd. Returns NULL when the base cannot be resolved, in which case the caller
// leaves the dir fields empty.
static __always_inline struct dentry *resolve_base_dentry(struct task_struct *t, int dfd)
{
    struct dentry *base = NULL;
    if (dfd == AT_FDCWD) {
        struct fs_struct *fs = NULL;
        struct path pwd;
        __builtin_memset(&pwd, 0, sizeof(pwd));
        bpf_probe_read(&fs, sizeof(fs), &t->fs);
        if (!fs) {
            return NULL;
        }
        bpf_probe_read(&pwd, sizeof(pwd), &fs->pwd);
        bpf_probe_read(&base, sizeof(base), &pwd.dentry);
    } else {
        if (dfd < 0) {
            return NULL;
        }
        struct files_struct *files = NULL;
        struct fdtable *fdt = NULL;
        struct file **fd_array = NULL;
        struct file *file = NULL;
        struct path fpath;
        bpf_probe_read(&files, sizeof(files), &t->files);
        if (!files) {
            return NULL;
        }
        bpf_probe_read(&fdt, sizeof(fdt), &files->fdt);
        if (!fdt) {
            return NULL;
        }
        bpf_probe_read(&fd_array, sizeof(fd_array), &fdt->fd);
        if (!fd_array) {
            return NULL;
        }
        bpf_probe_read(&file, sizeof(file), &fd_array[dfd]);
        if (!file) {
            return NULL;
        }
        __builtin_memset(&fpath, 0, sizeof(fpath));
        bpf_probe_read(&fpath, sizeof(fpath), &file->f_path);
        bpf_probe_read(&base, sizeof(base), &fpath.dentry);
    }
    return base;
}

// Store the name of `dentry` itself into the first field and then walk up to
// MAX_DEPTH-1 parents into the remaining ones. Used for *at() syscalls whose
// pathname is relative to a base directory: unlike fill_parent_dirs() — which
// starts from the *file* dentry and therefore skips it — the base directory
// here is itself part of the path.
static __always_inline void fill_dentry_chain(char *d1, char *d2, char *d3,
                                              char *d4, struct dentry *dentry)
{
    if (!dentry) {
        return;
    }
    struct qstr name = {};
    bpf_probe_read(&name, sizeof(name), &dentry->d_name);
    bpf_probe_read_str(d1, MAX_DIRNAME_LEN, name.name);

    struct dentry *d_parent;
    #pragma unroll
    for (int i = 0; i < MAX_DEPTH - 1; i++)
    {
        if (bpf_probe_read(&d_parent, sizeof(d_parent), &dentry->d_parent) < 0) {
            break;
        }
        if (d_parent == dentry) {
            break;
        }
        // Clear the scratch qstr before every read: a failed read must not
        // reuse the previous iteration's dentry name. The helper does zero
        // dst on error, but do not depend on that implicit behaviour.
        __builtin_memset(&name, 0, sizeof(name));
        if (bpf_probe_read(&name, sizeof(name), &d_parent->d_name) < 0) {
            break;
        }
        if (i == 0) {
            bpf_probe_read_str(d2, MAX_DIRNAME_LEN, name.name);
        } else if (i == 1) {
            bpf_probe_read_str(d3, MAX_DIRNAME_LEN, name.name);
        } else if (i == 2) {
            bpf_probe_read_str(d4, MAX_DIRNAME_LEN, name.name);
        }
        dentry = d_parent;
    }
}

// Destination-side dir1..dir4 chain for a rename.
static __always_inline void fill_dir_chain(struct event *e, struct dentry *dentry)
{
    fill_dentry_chain(e->dir1, e->dir2, e->dir3, e->dir4, dentry);
}

// Source-side odir1..odir4 chain for a rename.
static __always_inline void fill_odir_chain(struct event *e, struct dentry *dentry)
{
    fill_dentry_chain(e->odir1, e->odir2, e->odir3, e->odir4, dentry);
}

//for rm command
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int enter_unlinkat(const struct trace_event_raw_sys_enter *ctx)
{
    struct task_struct* t;
    struct task_struct* p;

    struct event *e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }
    e->flag = SYS_unlinkat;

    t = (struct task_struct*)bpf_get_current_task();
    bpf_probe_read(&e->pid, sizeof(e->pid), &t->tgid);
    e->start_time = current_start_boottime(t);
    bpf_probe_read(&e->cmd, sizeof(e->cmd), &t->comm);
    bpf_probe_read(&p, sizeof(p), &t->real_parent);
    bpf_probe_read(&e->ppid, sizeof(e->ppid), &p->tgid);
    bpf_probe_read(&e->pcmd, sizeof(e->pcmd), &p->comm);

    // Without uid/gid every rm is attributed to root in the published
    // JSON and in the exporter labels.
    u64 uid_gid = bpf_get_current_uid_gid();
    e->uid = (u32)uid_gid;
    e->gid = (u32)(uid_gid >> 32);

    // 对于 unlinkat(int dfd, const char *pathname, int flags)
    // args[0]: dfd (int)
    // args[1]: pathname (const char *)
    // args[2]: flags (int)
    const char *pathname_ptr = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), pathname_ptr);
    // A relative pathname is resolved against its base directory (dfd, or the
    // CWD when dfd is AT_FDCWD). Store that chain in dir1..dir4 so user space
    // can rebuild the full path; absolute pathnames carry their own path and
    // need no base directory.
    if (e->filename[0] != '/') {
        int dfd = (__s32)ctx->args[0];
        fill_dir_chain(e, resolve_base_dentry(t, dfd));
    }
    #ifdef GALA_DEBUG
    bpf_printk("unlinkat detected: pid=%u, ppid=%u, file='%s'\n", e->pid, e->ppid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Fill an event for the destination file of a copy operation: pid/ppid/cmd,
// inode and the path rebuilt from the dentry chain (dir1..dir4 hold the parent
// directories, filename the basename). Shared by the fd based and the file
// based capture paths below.
static __always_inline struct event *create_file_event(struct file *file, int flag)
{
    struct event *e = bpf_create_ringbuf();
    if (!e) {
        return NULL;
    }
    e->flag = flag;

    u64 uid_gid = bpf_get_current_uid_gid();
    u32 uid = (u32)uid_gid;         // low 32 bit is UID
    u32 gid = (u32)(uid_gid >> 32); // high 32 bit is GID
    bpf_probe_read(&e->uid, sizeof(e->uid), &uid);
    bpf_probe_read(&e->gid, sizeof(e->gid), &gid);

    struct task_struct *t = (struct task_struct*)bpf_get_current_task();
    struct task_struct *p = NULL;

    //fill pid cmd ppid pcmd
    e->start_time = current_start_boottime(t);
    bpf_probe_read(&e->pid, sizeof(e->pid), &t->tgid);
    bpf_probe_read(&e->cmd, sizeof(e->cmd), &t->comm);
    bpf_probe_read(&p, sizeof(p), &t->real_parent);
    if (p) {
        bpf_probe_read(&e->ppid, sizeof(e->ppid), &p->tgid);
        bpf_probe_read(&e->pcmd, sizeof(e->pcmd), &p->comm);
    }

    if (!file) {
        bpf_ringbuf_discard(e, 0);
        return NULL;
    }

    //get file ino from struct file
    struct inode *inode = NULL;
    bpf_probe_read(&inode, sizeof(inode), &file->f_inode);
    if (!inode) {
        bpf_ringbuf_discard(e, 0);
        return NULL;
    }
    bpf_probe_read(&e->i_ino, sizeof(inode->i_ino), &inode->i_ino);

    umode_t mode = 0;
    bpf_probe_read(&mode, sizeof(mode), &inode->i_mode);
    // a copy only modifies regular files (the VFS rejects anything else), so
    // skip pipes, sockets and devices instead of reporting them
    if ((mode & S_IFMT) != S_IFREG) {
        bpf_ringbuf_discard(e, 0);
        return NULL;
    }

    //get filename from struct file
    struct path path;
    struct dentry *dentry = NULL;
    struct qstr pathname;
    __builtin_memset(&path, 0, sizeof(path));
    __builtin_memset(&pathname, 0, sizeof(pathname));
    bpf_probe_read(&path, sizeof(path), &file->f_path);
    bpf_probe_read(&dentry, sizeof(dentry), &path.dentry);
    if (!dentry) {
        bpf_ringbuf_discard(e, 0);
        return NULL;
    }
    bpf_probe_read(&pathname, sizeof(pathname), &dentry->d_name);

    fill_parent_dirs(e, dentry);

    bpf_probe_read_str((void*)&e->filename, sizeof(e->filename), (const void*)pathname.name);
    return e;
}

//for copy command
// copy_file_range(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out, size_t len, unsigned int flags)
// args[0]: fd_in (int)
// args[1]: off_in (loff_t *)
// args[2]: fd_out (int)
// args[3]: off_out (loff_t *)
// args[4]: len (size_t)
// args[5]: flags (unsigned int)

// Both capture paths are compiled in and user space enables exactly one of
// them at startup based on the *running* kernel (see filetrace.cpp), so the
// probe still works when the build headers and the running kernel differ.
//
// vfs_copy_file_range() is also called from kernel threads (e.g. nfsd), where
// the current task is not the process that asked for the copy. Skip those so
// the event is not attributed to a bogus kworker/nfsd pid.
// ssize_t vfs_copy_file_range(struct file *file_in, loff_t pos_in,
//                             struct file *file_out, loff_t pos_out,
//                             size_t len, unsigned int flags)
SEC("fentry/vfs_copy_file_range")
int BPF_PROG(trace_copy_file_range, struct file *file_in, __u64 pos_in,
             struct file *file_out, __u64 pos_out, __u64 len, __u32 flags)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    unsigned int tflags = 0;
    bpf_probe_read(&tflags, sizeof(tflags), &t->flags);
    if (tflags & PF_KTHREAD) {
        return 0;
    }

    struct event *e = create_file_event(file_out, SYS_copy_file_range);
    if (!e) {
        return 0;
    }
    #ifdef GALA_DEBUG
    bpf_printk("copy_file_range detected: PID=%u, PPID=%u, file='%s'\n", e->pid, e->ppid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Fallback for kernels where the fd table is reachable from task_struct.
SEC("tracepoint/syscalls/sys_enter_copy_file_range")
int copy_file_range(const struct trace_event_raw_sys_enter *ctx)
{
    int fd = (__s32)ctx->args[2];
    // A negative fd would index fd_array[] out of bounds and could yield a
    // bogus non-NULL struct file *, just like the write() path. Reject it
    // before walking the fd table, consistent with resolve_base_dentry().
    // No ringbuf record is reserved yet here, so a plain return suffices.
    if (fd < 0) {
        return 0;
    }
    struct task_struct *t = (struct task_struct*)bpf_get_current_task();

    // Match the fentry variant: vfs_copy_file_range() is also reached from
    // kernel threads (e.g. nfsd), where the current task is not the process
    // that requested the copy. Do not attribute those events to a kworker.
    unsigned int tflags = 0;
    bpf_probe_read(&tflags, sizeof(tflags), &t->flags);
    if (tflags & PF_KTHREAD) {
        return 0;
    }

    struct files_struct *f = NULL;
    struct fdtable *fdt = NULL;
    struct file **fd_array = NULL;
    struct file *file = NULL;
    bpf_probe_read(&f, sizeof(f), &t->files);
    if (f) {
        bpf_probe_read(&fdt, sizeof(fdt), &f->fdt);
    }
    if (fdt) {
        bpf_probe_read(&fd_array, sizeof(fd_array), &fdt->fd);
    }
    if (fd_array) {
        bpf_probe_read(&file, sizeof(file), &fd_array[fd]);
    }

    struct event *e = create_file_event(file, SYS_copy_file_range);
    if (!e) {
        return 0;
    }
    #ifdef GALA_DEBUG
    bpf_printk("copy_file_range detected: PID=%u, PPID=%u, file='%s'\n", e->pid, e->ppid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}

static __always_inline int handle_rename(struct event *e,
                                         const char *oldfilename_ptr,
                                         const char *filename_ptr,
                                         int olddfd,
                                         int newdfd)
{
    struct task_struct* t;
    struct task_struct* p;
    u64 uid_gid = bpf_get_current_uid_gid();
    u32 uid = (u32)uid_gid;
    u32 gid = (u32)(uid_gid >> 32);
    bpf_probe_read(&e->uid, sizeof(e->uid), &uid);
    bpf_probe_read(&e->gid, sizeof(e->gid), &gid);

    t = (struct task_struct*)bpf_get_current_task();
    //bpf_probe_read(&e->pid, sizeof(e->pid), &t->tgid);
    unsigned long pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;  // 获取 tgid（用户空间 PID）
    bpf_get_current_comm(&e->cmd, sizeof(e->cmd));
    e->start_time = current_start_boottime(t);
    bpf_probe_read(&p, sizeof(p), &t->real_parent);
    bpf_probe_read(&e->ppid, sizeof(e->ppid), &p->tgid);
    bpf_probe_read(&e->pcmd, sizeof(e->pcmd), &p->comm);

    // A failed read leaves the corresponding string empty; user space then
    // cannot match that side and (for a rename) falls back to the other one.
    if (bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename_ptr) < 0) {
        e->filename[0] = '\0';
    }
    if (bpf_probe_read_user_str(&e->oldfilename, sizeof(e->oldfilename), oldfilename_ptr) < 0) {
        e->oldfilename[0] = '\0';
    }

    // For *at() variants (and the plain rename, whose paths are relative to
    // the CWD) fill the matching directory chain so user space can rebuild
    // the absolute old/new path. Absolute pathnames carry their own path and
    // need no base directory; an empty pathname has nothing to resolve.
    if (e->oldfilename[0] != '\0' && e->oldfilename[0] != '/') {
        fill_odir_chain(e, resolve_base_dentry(t, olddfd));
    }
    if (e->filename[0] != '\0' && e->filename[0] != '/') {
        fill_dir_chain(e, resolve_base_dentry(t, newdfd));
    }
    #ifdef GALA_DEBUG
    bpf_printk("rename detected: handle_rename pid=%u, ppid=%u, cmd=%s\n", e->pid, e->ppid, e->cmd);
    bpf_printk("Process calling handle_rename newfilename:%s\n", e->filename);
    bpf_printk("Process calling handle_rename oldfilename:%s\n", e->oldfilename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}

//for sed command
// rename(const char *oldpath, const char *newpath)
// args[0]: oldpath (const char *)
// args[1]: newpath (const char *)
// Use __TARGET_ARCH_x86 which is passed via -D flag by the Makefile
#ifdef __TARGET_ARCH_x86
SEC("tracepoint/syscalls/sys_enter_rename")
int rename(const struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }
    e->flag = SYS_rename;

    return handle_rename(e,
                         (const char *)ctx->args[0],
                         (const char *)ctx->args[1],
                         AT_FDCWD,
                         AT_FDCWD);
}
#endif
// renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath)
// args[0]: olddirfd (int)
// args[1]: oldpath (const char *)
// args[2]: newdirfd (int)
// args[3]: newpath (const char *)
SEC("tracepoint/syscalls/sys_enter_renameat")
int renameat(const struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }
    e->flag = SYS_renameat;

    return handle_rename(e,
                         (const char *)ctx->args[1],
                         (const char *)ctx->args[3],
                         (__s32)ctx->args[0],
                         (__s32)ctx->args[2]);
}
//for move
/*  move oldfile newfile
    f == newfile
    #mv /tmp/hosts /etc/hosts
    f == oldfile
    #mv /tmp/hosts /etc
    #mv /etc/hosts /tmp/hosts
    #mv /etc/hosts /tmp/
*/
SEC("tracepoint/syscalls/sys_enter_renameat2")
int renameat2(const struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }

    e->flag = SYS_renameat2;

    return handle_rename(e,
                         (const char *)ctx->args[1],
                         (const char *)ctx->args[3],
                         (__s32)ctx->args[0],
                         (__s32)ctx->args[2]);
}
// execve(const char *pathname, char *const argv[], char *const envp[])
// args[0]: pathname (const char *)
SEC("tracepoint/syscalls/sys_enter_execve")
int enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct pinfo_t p = {};
    unsigned int pid;
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    //bpf_probe_read(&pid, sizeof(pid), &t->pid);
    unsigned long pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid >> 32; 
    struct task_struct *p_parent;
    bpf_probe_read(&p_parent, sizeof(p_parent), &t->real_parent);
    bpf_probe_read(&p.pid, sizeof(p.pid), &p_parent->tgid);
    p.start_time = current_start_boottime(t);
    p.parent_start_time = task_start_boottime(p_parent);

    bpf_get_current_comm(&p.comm, sizeof(p.comm));
    #ifdef GALA_DEBUG
    bpf_printk("sys_enter_execve detected: pid=%u, ppid=%u, comm=%s\n", pid, p.pid, p.comm);
    #endif
    bpf_map_update_elem(&exec_map, &pid, &p, BPF_ANY);
    return 0;

}
SEC("tracepoint/sched/sched_process_exec")
int sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct pinfo_t p = {};
    unsigned int pid;
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    //bpf_probe_read(&pid, sizeof(pid), &t->pid);
    unsigned long pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid >> 32;  // 获取 tgid（用户空间 PID
    struct task_struct *p_parent;
    bpf_probe_read(&p_parent, sizeof(p_parent), &t->real_parent);
    bpf_probe_read(&p.pid, sizeof(p.pid), &p_parent->tgid);
    p.start_time = current_start_boottime(t);
    p.parent_start_time = task_start_boottime(p_parent);

    bpf_get_current_comm(&p.comm, sizeof(p.comm));
    #ifdef GALA_DEBUG
    bpf_printk("sched_process_exec detected: pid=%u, ppid=%u, comm=%s\n", pid, p.pid, p.comm);
    #endif
    bpf_map_update_elem(&exec_map, &pid, &p, BPF_ANY);
    return 0;
}

// Both write capture paths are compiled in and user space enables exactly one
// of them at startup based on the *running* kernel (see filetrace.cpp), so the
// probe still works when the build headers and the running kernel differ.
//
// Capture writes without resolving an fd: hook the VFS permission check
// (invoked with MAY_WRITE for write operations), which already hands us the
// backing struct file *. We then walk dentry->d_parent to rebuild the path,
// exactly like the other handlers.
#ifndef MAY_WRITE
#define MAY_WRITE 2
#endif

SEC("fentry/security_file_permission")
int BPF_PROG(trace_write, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;

    struct task_struct* t;
    struct task_struct* p;
    struct event *e;

    t = (struct task_struct*)bpf_get_current_task();
    // Skip kernel threads: security_file_permission() is also reached from
    // e.g. nfsd, where the current task is not the writer to report.
    unsigned int tflags = 0;
    bpf_probe_read(&tflags, sizeof(tflags), &t->flags);
    if (tflags & PF_KTHREAD) {
        return 0;
    }

    e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }
    e->flag = SYS_write;

    u64 uid_gid = bpf_get_current_uid_gid();
    u32 uid = (u32)uid_gid;
    u32 gid = (u32)(uid_gid >> 32);
    e->uid = uid;
    e->gid = gid;
    e->start_time = current_start_boottime(t);

    unsigned long pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    bpf_get_current_comm(&e->cmd, sizeof(e->cmd));
    bpf_probe_read(&p, sizeof(p), &t->real_parent);
    bpf_probe_read(&e->ppid, sizeof(e->ppid), &p->tgid);
    bpf_probe_read(&e->pcmd, sizeof(e->pcmd), &p->comm);

    // Only regular files are interesting (skip pipes/sockets/devices)
    struct inode *inode = NULL;
    bpf_probe_read(&inode, sizeof(inode), &file->f_inode);
    if (!inode) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    umode_t mode = 0;
    bpf_probe_read(&mode, sizeof(mode), &inode->i_mode);
    if ((mode & S_IFMT) != S_IFREG)
    {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_probe_read(&e->i_ino, sizeof(inode->i_ino), &inode->i_ino);

    //get filename from struct file
    struct path path;
    struct dentry *dentry = NULL;
    struct qstr pathname;
    bpf_probe_read(&path, sizeof(path), &file->f_path);
    bpf_probe_read(&dentry, sizeof(dentry), &path.dentry);
    if (!dentry) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_probe_read(&pathname, sizeof(pathname), &dentry->d_name);

    fill_parent_dirs(e, dentry);

    bpf_probe_read_str((void*)&e->filename, sizeof(e->filename), (const void*)pathname.name);
    #ifdef GALA_DEBUG
    bpf_printk("sys_enter_write detected: pid=%u, ppid=%u, file='%s'\n", e->pid, e->ppid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}
// Fallback for kernels where the fd table is reachable from task_struct.
/*for vim echo ...
write(int fd, const void *buf, size_t count)
args[0]: fd (int)
args[1]: buf (const void *)
args[2]: count (size_t)*/
SEC("tracepoint/syscalls/sys_enter_write")
int write(const struct trace_event_raw_sys_enter *ctx)
{
    struct task_struct* t;
    struct task_struct* p;
    t = (struct task_struct*)bpf_get_current_task();
    //skip kernel threads
    unsigned int flags;
    bpf_probe_read(&flags, sizeof(flags), &t->flags);
    if (flags & PF_KTHREAD) 
    {
        return 0; 
    }

    struct event *e;
    e = bpf_create_ringbuf();
    if(!e) {
        return 0;
    }
    e->flag = SYS_write;

    u64 uid_gid = bpf_get_current_uid_gid();
    u32 uid = (u32)uid_gid;         // low 32 bit is UID
    u32 gid = (u32)(uid_gid >> 32); // high 32 bit is GID
    bpf_probe_read(&e->uid, sizeof(e->uid), &uid);
    bpf_probe_read(&e->gid, sizeof(e->gid), &gid);
    int fd = (__s32)ctx->args[0];
    // A negative fd would index fd_array[] out of bounds and could yield a
    // bogus non-NULL struct file * that slips past the checks below. Reject
    // it before walking the fd table, consistent with resolve_base_dentry().
    if (fd < 0) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    e->start_time = current_start_boottime(t);

    //get file struct from task_struct
    struct files_struct *f = NULL;
    struct fdtable *fdt = NULL;
    struct file **fd_array = NULL;
    struct file *file = NULL;
    bpf_probe_read(&f, sizeof(f), &t->files);
    if (f) {
        bpf_probe_read(&fdt, sizeof(fdt), &f->fdt);
    }
    if (fdt) {
        bpf_probe_read(&fd_array, sizeof(fd_array), &fdt->fd);
    }
    if (fd_array) {
        bpf_probe_read(&file, sizeof(file), &fd_array[fd]);
    }
    // A NULL file (invalid fd, raced close, or a failed probe read along the
    // chain) cannot yield an inode or a dentry: discard the reserved event
    // instead of cascading failed reads through file->f_inode etc.
    if (!file) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    //fill pid cmd ppid pcmd
    //bpf_probe_read(&e->pid, sizeof(e->pid), &t->tgid);
    unsigned long pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;  // 获取 tgid（用户空间 PID）
    bpf_probe_read(&e->cmd, sizeof(e->cmd), &t->comm);
    bpf_probe_read(&p, sizeof(p), &t->real_parent);
    bpf_probe_read(&e->ppid, sizeof(e->ppid), &p->tgid);
    bpf_probe_read(&e->pcmd, sizeof(e->pcmd), &p->comm);

    //get file ino from struct file
    struct inode *inode = NULL;
    bpf_probe_read(&inode, sizeof(inode), &file->f_inode);
    if (!inode) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_probe_read(&e->i_ino, sizeof(inode->i_ino), &inode->i_ino);

    umode_t mode = 0;
    bpf_probe_read(&mode, sizeof(mode), &inode->i_mode);
    //fixme mode is not always correct, in different kernel versions or architectures
    if ((mode & S_IFMT) != S_IFREG)
    {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    //get filename from struct file
    struct path path;
    struct dentry *dentry = NULL;
    struct qstr pathname;
    bpf_probe_read(&path, sizeof(path), &file->f_path);
    bpf_probe_read(&dentry, sizeof(dentry), &path.dentry);
    if (!dentry) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_probe_read(&pathname, sizeof(pathname), &dentry->d_name);

    fill_parent_dirs(e, dentry);

    bpf_probe_read_str((void*)&e->filename, sizeof(e->filename), (const void*)pathname.name);
    #ifdef GALA_DEBUG
    bpf_printk("sys_enter_write detected: pid=%u, ppid=%u, file='%s'\n", e->pid, e->ppid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
    return 0;
}

#ifndef ATTR_MODE
#define ATTR_MODE      (1 << 0)
#endif
#ifndef ATTR_UID
#define ATTR_UID       (1 << 1)
#endif
#ifndef ATTR_GID
#define ATTR_GID       (1 << 2)
#endif
#ifndef ATTR_SIZE
#define ATTR_SIZE      (1 << 3)
#endif
#ifndef ATTR_KILL_SUID
#define ATTR_KILL_SUID (1 << 11)
#endif
#ifndef ATTR_KILL_SGID
#define ATTR_KILL_SGID (1 << 12)
#endif

static __always_inline void emit_dentry_event(struct task_struct *t,
                                              struct dentry *dentry,
                                              struct inode *inode,
                                              int flag)
{
    unsigned long ino = 0;
    struct qstr dname = {};
    if (bpf_core_read(&ino, sizeof(ino), &inode->i_ino) < 0) {
        return;
    }
    if (bpf_core_read(&dname, sizeof(dname), &dentry->d_name) < 0 || !dname.name) {
        return;
    }

    struct event *e = bpf_create_ringbuf();
    if (!e) {
        return;
    }
    e->flag = flag;

    u64 uid_gid = bpf_get_current_uid_gid();
    e->uid = (u32)uid_gid;
    e->gid = (u32)(uid_gid >> 32);
    e->pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    e->start_time = current_start_boottime(t);
    bpf_get_current_comm(&e->cmd, sizeof(e->cmd));

    struct task_struct *p = NULL;
    if (bpf_core_read(&p, sizeof(p), &t->real_parent) == 0 && p) {
        bpf_core_read(&e->ppid, sizeof(e->ppid), &p->tgid);
        bpf_core_read(&e->pcmd, sizeof(e->pcmd), &p->comm);
    }

    e->i_ino = ino;
    fill_parent_dirs(e, dentry);
    if (bpf_probe_read_str(&e->filename, sizeof(e->filename), dname.name) < 0) {
        bpf_ringbuf_discard(e, 0);
        return;
    }

    #ifdef GALA_DEBUG
    bpf_printk("notify_change detected: flag=%d, pid=%u, file='%s'\n",
               flag, e->pid, e->filename);
    #endif
    bpf_ringbuf_submit(e, 0);
}

static __always_inline int handle_notify_change(struct dentry *dentry, struct iattr *attr)
{
    if (!dentry || !attr) {
        return 0;
    }
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    if (!t) {
        return 0;
    }
    unsigned int tflags = 0;
    if (bpf_core_read(&tflags, sizeof(tflags), &t->flags) < 0 ||
        (tflags & PF_KTHREAD)) {
        return 0;
    }

    unsigned int ia_valid = 0;
    if (bpf_core_read(&ia_valid, sizeof(ia_valid), &attr->ia_valid) < 0) {
        return 0;
    }

    bool is_truncate = (ia_valid & ATTR_SIZE) != 0;
    bool is_chown = (ia_valid & (ATTR_UID | ATTR_GID)) != 0;
    // Exclude kernel-internal SUID/SGID stripping during writes/chowns.
    bool is_chmod = (ia_valid & ATTR_MODE) != 0 &&
                    !(ia_valid & (ATTR_KILL_SUID | ATTR_KILL_SGID));
    if (!is_truncate && !is_chown && !is_chmod) {
        return 0;
    }

    struct inode *inode = NULL;
    if (bpf_core_read(&inode, sizeof(inode), &dentry->d_inode) < 0 || !inode) {
        return 0;
    }
    umode_t mode = 0;
    if (bpf_core_read(&mode, sizeof(mode), &inode->i_mode) < 0) {
        return 0;
    }
    umode_t ft = mode & S_IFMT;

    if (is_truncate && ft == S_IFREG) {
        emit_dentry_event(t, dentry, inode, SYS_truncate);
    }
    if (ft == S_IFREG || ft == S_IFDIR || ft == S_IFLNK) {
        if (is_chmod) {
            emit_dentry_event(t, dentry, inode, SYS_chmod);
        }
        if (is_chown) {
            emit_dentry_event(t, dentry, inode, SYS_chown);
        }
    }
    return 0;
}

// Linux >= 5.12 added a userns/idmap first argument to notify_change();
// void * avoids depending on struct mnt_idmap on older build headers.
SEC("fentry/notify_change")
int BPF_PROG(trace_notify_change, void *idmap, struct dentry *dentry, struct iattr *attr)
{
    return handle_notify_change(dentry, attr);
}

SEC("kprobe/notify_change")
int kprobe_notify_change_v2(struct pt_regs *ctx)
{
    struct dentry *dentry = (struct dentry *)PT_REGS_PARM2(ctx);
    struct iattr *attr = (struct iattr *)PT_REGS_PARM3(ctx);
    return handle_notify_change(dentry, attr);
}

SEC("kprobe/notify_change")
int kprobe_notify_change_v1(struct pt_regs *ctx)
{
    struct dentry *dentry = (struct dentry *)PT_REGS_PARM1(ctx);
    struct iattr *attr = (struct iattr *)PT_REGS_PARM2(ctx);
    return handle_notify_change(dentry, attr);
}
