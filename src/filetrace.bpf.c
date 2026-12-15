#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "filetrace.h"

char _license[] SEC("license") = "GPL";

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "=r"(var) : "0"(var))
#endif

// Set by user space before the BPF object is loaded. Events emitted by the
// tracer itself must not be sent back to user space, otherwise logging while
// handling an event can recursively generate more file events.
const volatile __u32 self_tgid = 0;

// Mount namespace inode and root fd of the tracer process, injected before
// load so file events from other mount namespaces or chroots are filtered out.
const volatile __u32 self_mnt_ns_inum = 0;
const volatile __u32 init_root_fd = 0;

struct event_scratch {
    struct event ev;
    // Tail safety padding required by the Linux 5.10 BPF verifier, which sums
    // the upper bounds of offset and length independently during helper checks.
    // Never transmitted over the ring buffer.
    char verifier_pad[EVENT_PATH_PAD];
};

struct exec_audit_scratch {
    struct exec_audit_t audit;
    char verifier_pad[EVENT_PATH_PAD];
};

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

// One-entry map holding the tracer's sampled (root_mnt, root_dentry) baseline.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct root_cfg);
    __uint(max_entries, 1);
} root_cfg_map SEC(".maps");

// Per-CPU scratch buffer for assembling variable-length events before
// submitting only the active bytes via bpf_ringbuf_output().
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct event_scratch);
    __uint(max_entries, 1);
} event_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct exec_key);
    __type(value, struct exec_audit_t);
    __uint(max_entries, 8192);
} exec_audit_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct exec_audit_scratch);
    __uint(max_entries, 1);
} audit_scratch_map SEC(".maps");

// Read-only zero template (never written) used to clear audit_scratch_map
// completely without hitting BPF verifier memset/loop limits.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct exec_audit_t);
    __uint(max_entries, 1);
} zero_audit_map SEC(".maps");

// Define a ring buffer map for events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB ring buffer
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} pf_enabled_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct pf_name_key);
    __type(value, __u8);
    __uint(max_entries, 4096);
} pf_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, PF_STAT_MAX);
} pf_stats SEC(".maps");

static __always_inline struct mount *real_mount(struct vfsmount *mnt)
{
    return container_of(mnt, struct mount, mnt);
}

// One-shot startup probe: user space holds open("/", O_PATH | O_CLOEXEC) and
// triggers fcntl(root_fd, F_GETFD) once before detaching this probe.
SEC("tracepoint/syscalls/sys_enter_fcntl")
int init_sample_root(const struct trace_event_raw_sys_enter *ctx)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (self_tgid == 0 || tgid != self_tgid) {
        return 0;
    }

    __u32 fd = (__u32)ctx->args[0];
    if (fd != init_root_fd) {
        return 0;
    }

    __u32 key = 0;
    struct root_cfg *cfg = bpf_map_lookup_elem(&root_cfg_map, &key);
    if (!cfg || cfg->initialized) {
        return 0;
    }

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct fs_struct *fs = BPF_CORE_READ(t, fs);
    if (!fs) {
        return 0;
    }

    struct vfsmount *root_mnt = BPF_CORE_READ(fs, root.mnt);
    struct dentry *root_dentry = BPF_CORE_READ(fs, root.dentry);

    // Cross-check against the held O_PATH root fd so we know the fd keeps
    // both mount and dentry references alive for the daemon's lifetime.
    struct files_struct *files = BPF_CORE_READ(t, files);
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    if (!fd_array || bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]) < 0 || !file) {
        return 0;
    }

    struct vfsmount *fd_mnt = BPF_CORE_READ(file, f_path.mnt);
    struct dentry *fd_dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!root_mnt || !root_dentry || root_mnt != fd_mnt || root_dentry != fd_dentry) {
        return 0;
    }

    struct nsproxy *nsproxy = BPF_CORE_READ(t, nsproxy);
    struct mnt_namespace *mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
    __u32 inum = BPF_CORE_READ(mnt_ns, ns.inum);

    cfg->root_mnt = (__u64)root_mnt;
    cfg->root_dentry = (__u64)root_dentry;
    cfg->mnt_ns_inum = inum;
    cfg->initialized = 1;
    return 0;
}

// Enforce self-filtering and caller view isolation (same mount namespace and
// same fs->root as the tracer).
static __always_inline bool bpf_is_target_task(struct task_struct *t,
                                               struct root_cfg **out_cfg)
{
    __u32 current_tgid = bpf_get_current_pid_tgid() >> 32;
    if (self_tgid != 0 && current_tgid == self_tgid) {
        return false;
    }

    __u32 key = 0;
    struct root_cfg *cfg = bpf_map_lookup_elem(&root_cfg_map, &key);
    if (!cfg || !cfg->initialized) {
        return false;
    }

    struct nsproxy *nsproxy = BPF_CORE_READ(t, nsproxy);
    struct mnt_namespace *mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
    __u32 inum = BPF_CORE_READ(mnt_ns, ns.inum);
    if (self_mnt_ns_inum != 0 && inum != self_mnt_ns_inum) {
        return false;
    }

    struct fs_struct *fs = BPF_CORE_READ(t, fs);
    struct vfsmount *cur_root_mnt = BPF_CORE_READ(fs, root.mnt);
    struct dentry *cur_root_dentry = BPF_CORE_READ(fs, root.dentry);
    if ((__u64)cur_root_mnt != cfg->root_mnt || (__u64)cur_root_dentry != cfg->root_dentry) {
        return false;
    }

    *out_cfg = cfg;
    return true;
}

static __always_inline struct event *bpf_acquire_scratch(void)
{
    __u32 key = 0;
    struct event_scratch *sc = bpf_map_lookup_elem(&event_scratch_map, &key);
    if (!sc) {
        return NULL;
    }
    __builtin_memset(&sc->ev, 0, EVENT_HDR_SIZE);
    return &sc->ev;
}

static __always_inline struct event *bpf_acquire_event(struct task_struct *t,
                                                       struct root_cfg **out_cfg)
{
    if (!bpf_is_target_task(t, out_cfg)) {
        return NULL;
    }
    return bpf_acquire_scratch();
}

struct seqcount___core {
    unsigned int sequence;
} __attribute__((preserve_access_index));

struct seqcount_spinlock___core {
    struct seqcount___core seqcount;
} __attribute__((preserve_access_index));

struct dentry___post510 {
    struct seqcount_spinlock___core d_seq;
} __attribute__((preserve_access_index));

struct dentry___pre510 {
    struct seqcount___core d_seq;
} __attribute__((preserve_access_index));

static __always_inline int pf_read_dentry_seq(struct dentry *dentry, unsigned int *seq)
{
    struct dentry___post510 *d_post = (struct dentry___post510 *)dentry;
    if (bpf_core_field_exists(d_post->d_seq.seqcount.sequence)) {
        return bpf_core_read(seq, sizeof(*seq), &d_post->d_seq.seqcount.sequence);
    }
    struct dentry___pre510 *d_pre = (struct dentry___pre510 *)dentry;
    if (bpf_core_field_exists(d_pre->d_seq.sequence)) {
        return bpf_core_read(seq, sizeof(*seq), &d_pre->d_seq.sequence);
    }
    return -1;
}

static __always_inline void pf_stat_inc(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&pf_stats, &idx);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline bool pf_should_emit(struct vfsmount *mnt,
                                           struct dentry *dentry,
                                           const struct root_cfg *cfg)
{
    __u32 enabled_key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&pf_enabled_map, &enabled_key);
    if (!enabled || !*enabled) {
        return true;
    }
    if (!mnt || !dentry) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    if (cfg && (__u64)mnt == cfg->root_mnt && (__u64)dentry == cfg->root_dentry) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    struct dentry *mnt_root = NULL;
    if (bpf_core_read(&mnt_root, sizeof(mnt_root), &mnt->mnt_root) < 0 || !mnt_root) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    unsigned int seq1 = 0;
    if (pf_read_dentry_seq(dentry, &seq1) < 0 || (seq1 & 1)) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    struct dentry *d_parent = NULL;
    if (bpf_core_read(&d_parent, sizeof(d_parent), &dentry->d_parent) < 0 || !d_parent) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    if (dentry == mnt_root || dentry == d_parent) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    struct qstr q = {};
    if (bpf_core_read(&q, sizeof(q), &dentry->d_name) < 0 || !q.name ||
        q.len == 0 || q.len >= PF_NAME_LEN) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    struct pf_name_key k = {};
    long n = bpf_probe_read_kernel_str(k.name, sizeof(k.name), q.name);
    if (n != (long)(q.len + 1)) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    asm volatile("" ::: "memory");
    unsigned int seq2 = 0;
    if (pf_read_dentry_seq(dentry, &seq2) < 0 || seq1 != seq2) {
        pf_stat_inc(PF_STAT_BYPASS);
        return true;
    }

    pf_stat_inc(PF_STAT_LOOKUP);
    if (bpf_map_lookup_elem(&pf_names, &k)) {
        pf_stat_inc(PF_STAT_HIT);
        return true;
    }

    pf_stat_inc(PF_STAT_DROP);
    return false;
}

static __always_inline void bpf_submit_event(struct event *e)
{
    __u32 plen = e->payload_len;
    if (plen > EVENT_MAX_PAYLOAD) {
        plen = EVENT_MAX_PAYLOAD;
    }
    barrier_var(plen);
    __u64 out_sz = EVENT_HDR_SIZE + (plen & (EVENT_MAX_PAYLOAD - 1));
    if (plen == EVENT_MAX_PAYLOAD) {
        out_sz = EVENT_HDR_SIZE + EVENT_MAX_PAYLOAD;
    }
    pf_stat_inc(PF_STAT_RB_OUTPUT);
    if (bpf_ringbuf_output(&events, e, out_sz, 0) != 0) {
        pf_stat_inc(PF_STAT_RB_FAIL);
    }
}

// Generation of a process keyed by tgid: use the thread group leader's
// start_boottime. task->start_boottime is per-thread and /proc/<tgid>/stat
// reports the leader's value, so both sides of the comparison agree.
static __always_inline unsigned long long leader_start_boottime(struct task_struct *leader)
{
    if (!bpf_core_field_exists(leader->start_boottime)) {
        return 0;
    }
    unsigned long long start = 0;
    if (bpf_core_read(&start, sizeof(start), &leader->start_boottime) < 0) {
        return 0;
    }
    return start;
}

// Generation of an arbitrary task (e.g. the real_parent), which may be any
// thread of its process: resolve the group leader first.
static __always_inline unsigned long long task_start_boottime(struct task_struct *t)
{
    struct task_struct *leader = NULL;
    if (bpf_core_read(&leader, sizeof(leader), &t->group_leader) < 0 || !leader) {
        leader = t;
    }
    return leader_start_boottime(leader);
}

// Generation of the current task.
static __always_inline unsigned long long current_start_boottime(struct task_struct *t)
{
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    if ((u32)pid_tgid == (u32)(pid_tgid >> 32)) {
        return leader_start_boottime(t);
    }
    return task_start_boottime(t);
}

struct kuid_t___audit {
    unsigned int val;
} __attribute__((preserve_access_index));

struct task_struct___audit {
    struct kuid_t___audit loginuid;
    unsigned int sessionid;
} __attribute__((preserve_access_index));

static __always_inline void fill_task_common(struct event *e, struct task_struct *t)
{
    u64 uid_gid = bpf_get_current_uid_gid();
    e->uid = (u32)uid_gid;
    e->gid = (u32)(uid_gid >> 32);

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->start_time = current_start_boottime(t);
    __u32 exec_id = 0;
    if (bpf_core_read(&exec_id, sizeof(exec_id), &t->self_exec_id) == 0) {
        e->exec_id = exec_id;
    }
    bpf_get_current_comm(&e->cmd, sizeof(e->cmd));

    e->loginuid = AUDIT_UID_UNSET;
    e->sessionid = AUDIT_SID_UNSET;
    struct task_struct___audit *ta = (struct task_struct___audit *)t;
    if (bpf_core_field_exists(ta->loginuid.val)) {
        __u32 val = 0;
        if (bpf_core_read(&val, sizeof(val), &ta->loginuid.val) == 0) {
            e->loginuid = val;
        }
    }
    if (bpf_core_field_exists(ta->sessionid)) {
        __u32 sid = 0;
        if (bpf_core_read(&sid, sizeof(sid), &ta->sessionid) == 0) {
            e->sessionid = sid;
        }
    }

    struct signal_struct *sig = NULL;
    if (bpf_core_read(&sig, sizeof(sig), &t->signal) == 0 && sig) {
        struct tty_struct *tty = NULL;
        if (bpf_core_read(&tty, sizeof(tty), &sig->tty) == 0 && tty) {
            bpf_core_read_str(e->tty, sizeof(e->tty), &tty->name);
        }
    }

    struct task_struct *p = NULL;
    if (bpf_core_read(&p, sizeof(p), &t->real_parent) == 0 && p) {
        bpf_core_read(&e->ppid, sizeof(e->ppid), &p->tgid);
        bpf_core_read(&e->pcmd, sizeof(e->pcmd), &p->comm);
        e->parent_start_time = task_start_boottime(p);
    }
}

// Walk (mnt, dentry) across mount boundaries up to (root_mnt, root_dentry),
// appending reverse path components as [u8 len][bytes...] into dst[0..cap-1].
// Caller guarantees dst has EVENT_PATH_CAP + EVENT_PATH_PAD writable bytes.
static __always_inline __u8 walk_path_reverse(struct vfsmount *mnt,
                                              struct dentry *dentry,
                                              struct vfsmount *root_mnt,
                                              struct dentry *root_dentry,
                                              char *dst,
                                              __u16 *out_len)
{
    __u32 pos = 0;
    *out_len = 0;

    if (!mnt || !dentry) {
        return EVENT_PATH_ERROR;
    }

    for (int i = 0; i < EVENT_MAX_WALK_STEPS; i++) {
        if (dentry == root_dentry && mnt == root_mnt) {
            *out_len = (__u16)pos;
            return EVENT_PATH_OK;
        }

        struct dentry *mnt_root = NULL;
        if (bpf_core_read(&mnt_root, sizeof(mnt_root), &mnt->mnt_root) < 0 || !mnt_root) {
            return EVENT_PATH_ERROR;
        }

        struct dentry *d_parent = NULL;
        if (bpf_core_read(&d_parent, sizeof(d_parent), &dentry->d_parent) < 0 || !d_parent) {
            return EVENT_PATH_ERROR;
        }

        if (dentry == mnt_root || dentry == d_parent) {
            struct mount *m = real_mount(mnt);
            struct mount *m_parent = NULL;
            struct dentry *m_mp = NULL;
            if (bpf_core_read(&m_parent, sizeof(m_parent), &m->mnt_parent) < 0 || !m_parent) {
                return EVENT_PATH_ERROR;
            }
            if (m_parent == m) {
                return EVENT_PATH_OUT_OF_ROOT;
            }
            if (bpf_core_read(&m_mp, sizeof(m_mp), &m->mnt_mountpoint) < 0 || !m_mp) {
                return EVENT_PATH_ERROR;
            }
            dentry = m_mp;
            mnt = &m_parent->mnt;
            continue;
        }

        struct qstr d_name = {};
        if (bpf_core_read(&d_name, sizeof(d_name), &dentry->d_name) < 0 || !d_name.name) {
            return EVENT_PATH_ERROR;
        }

        __u32 len = d_name.len;
        if (len == 0 || len > EVENT_MAX_COMP_LEN) {
            return EVENT_PATH_TRUNCATED;
        }

        if (pos >= EVENT_PATH_CAP - 1) {
            return EVENT_PATH_TRUNCATED;
        }
        if (len > EVENT_PATH_CAP - 1 - pos) {
            return EVENT_PATH_TRUNCATED;
        }

        __u32 hdr_pos = pos;
        barrier_var(hdr_pos);
        hdr_pos &= (EVENT_PATH_CAP - 1);
        dst[hdr_pos] = (char)len;

        __u32 safe_pos = hdr_pos + 1;
        barrier_var(safe_pos);
        safe_pos &= (EVENT_PATH_CAP - 1);
        __u32 safe_len = len;
        barrier_var(safe_len);
        safe_len &= 0xff;
        if (safe_len == 0 || safe_pos + safe_len > EVENT_PATH_CAP) {
            return EVENT_PATH_TRUNCATED;
        }

        if (bpf_probe_read_kernel(&dst[safe_pos], safe_len, d_name.name) < 0) {
            return EVENT_PATH_ERROR;
        }

        pos = safe_pos + safe_len;
        dentry = d_parent;
    }

    return EVENT_PATH_TRUNCATED;
}

// Resolve the base directory (mnt, dentry) for a *at() syscall: AT_FDCWD
// resolves against process CWD; any non-negative dfd resolves via fd_array.
static __always_inline int resolve_base_path(struct task_struct *t, int dfd,
                                             struct vfsmount **out_mnt,
                                             struct dentry **out_dentry)
{
    *out_mnt = NULL;
    *out_dentry = NULL;

    if (dfd == AT_FDCWD) {
        struct fs_struct *fs = BPF_CORE_READ(t, fs);
        if (!fs) {
            return -1;
        }
        *out_mnt = BPF_CORE_READ(fs, pwd.mnt);
        *out_dentry = BPF_CORE_READ(fs, pwd.dentry);
    } else {
        if (dfd < 0) {
            return -1;
        }
        struct files_struct *files = BPF_CORE_READ(t, files);
        struct fdtable *fdt = BPF_CORE_READ(files, fdt);
        struct file **fd_array = BPF_CORE_READ(fdt, fd);
        struct file *file = NULL;
        if (!fd_array || bpf_probe_read_kernel(&file, sizeof(file), &fd_array[dfd]) < 0 || !file) {
            return -1;
        }
        *out_mnt = BPF_CORE_READ(file, f_path.mnt);
        *out_dentry = BPF_CORE_READ(file, f_path.dentry);
    }

    if (!*out_mnt || !*out_dentry) {
        return -1;
    }
    return 0;
}

// Populate one syscall pathname slot (absolute raw string or base_rev + rel).
// start_off must be <= EVENT_PATH_CAP so dst has at least EVENT_PATH_CAP +
// EVENT_PATH_PAD bytes available in event_scratch.
static __always_inline void fill_user_path_slot(struct event *e,
                                                struct event_path_meta *meta,
                                                struct task_struct *t,
                                                int dfd,
                                                const char *user_ptr,
                                                struct root_cfg *cfg)
{
    meta->offset = 0;
    meta->len = 0;
    meta->base_len = 0;
    meta->flags = EVENT_PATH_F_RAW;
    meta->status = EVENT_PATH_UNSET;

    if (!user_ptr) {
        meta->status = EVENT_PATH_ERROR;
        return;
    }

    char first = 0;
    if (bpf_probe_read_user(&first, 1, user_ptr) < 0) {
        meta->status = EVENT_PATH_ERROR;
        return;
    }
    if (first == '\0') {
        meta->status = EVENT_PATH_UNSET;
        return;
    }

    __u32 start_off = e->payload_len;
    if (start_off > EVENT_PATH_CAP) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }
    barrier_var(start_off);
    if (start_off > EVENT_PATH_CAP) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }
    char *dst = e->payload + start_off;

    if (first == '/') {
        // bpf_probe_read_user_str() counts the NUL terminator in both size and
        // return value, so read EVENT_PATH_CAP + 2 bytes to tell an exact
        // EVENT_PATH_CAP-byte path (n == EVENT_PATH_CAP + 1) from truncation.
        long n = bpf_probe_read_user_str(dst, EVENT_PATH_CAP + 2, user_ptr);
        if (n < 0) {
            meta->status = EVENT_PATH_ERROR;
            return;
        }
        if (n <= 1) {
            meta->status = EVENT_PATH_UNSET;
            return;
        }
        if (n > EVENT_PATH_CAP + 1) {
            meta->status = EVENT_PATH_TRUNCATED;
            return;
        }
        __u16 str_len = (__u16)(n - 1);
        meta->offset = (__u16)start_off;
        meta->len = str_len;
        meta->base_len = 0;
        meta->flags = EVENT_PATH_F_RAW;
        meta->status = EVENT_PATH_OK;
        e->payload_len = start_off + str_len;
        return;
    }

    // Relative pathname: resolve base directory first, then append raw rel arg.
    struct vfsmount *base_mnt = NULL;
    struct dentry *base_dentry = NULL;
    if (resolve_base_path(t, dfd, &base_mnt, &base_dentry) < 0) {
        meta->status = EVENT_PATH_ERROR;
        return;
    }

    __u16 base_len = 0;
    __u8 st = walk_path_reverse(base_mnt, base_dentry,
                                (struct vfsmount *)cfg->root_mnt,
                                (struct dentry *)cfg->root_dentry,
                                dst, &base_len);
    if (st != EVENT_PATH_OK) {
        meta->status = st;
        return;
    }

    if (base_len >= EVENT_PATH_CAP) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }
    __u32 safe_base = base_len;
    barrier_var(safe_base);
    safe_base &= (EVENT_PATH_CAP - 1);
    if (safe_base >= EVENT_PATH_CAP) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }

    __u32 rem = EVENT_PATH_CAP - safe_base;
    __u32 read_len = rem + 2;
    barrier_var(read_len);
    if (read_len < 3 || read_len > EVENT_PATH_CAP + 2) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }

    long n = bpf_probe_read_user_str(dst + safe_base, read_len, user_ptr);
    if (n < 0) {
        meta->status = EVENT_PATH_ERROR;
        return;
    }
    if (n <= 1) {
        meta->status = EVENT_PATH_UNSET;
        return;
    }
    if ((__u32)n >= read_len) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }
    __u32 rel_len = (__u32)(n - 1);
    if (safe_base + rel_len > EVENT_PATH_CAP) {
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }

    meta->offset = (__u16)start_off;
    meta->base_len = (__u16)safe_base;
    meta->len = (__u16)(safe_base + rel_len);
    meta->flags = EVENT_PATH_F_BASE_REL;
    meta->status = EVENT_PATH_OK;
    e->payload_len = start_off + safe_base + rel_len;
}

// Common path for VFS file-based hooks (write & copy_file_range).
static __always_inline int emit_file_event(struct file *file, int flag)
{
    if (!file) {
        return 0;
    }

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    unsigned int tflags = 0;
    bpf_core_read(&tflags, sizeof(tflags), &t->flags);
    if (tflags & PF_KTHREAD) {
        return 0;
    }

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) {
        return 0;
    }
    umode_t mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & S_IFMT) != S_IFREG) {
        return 0;
    }

    struct root_cfg *cfg = NULL;
    if (!bpf_is_target_task(t, &cfg)) {
        return 0;
    }

    struct vfsmount *f_mnt = NULL;
    struct dentry *f_dentry = NULL;
    bpf_core_read(&f_mnt, sizeof(f_mnt), &file->f_path.mnt);
    bpf_core_read(&f_dentry, sizeof(f_dentry), &file->f_path.dentry);
    if (!pf_should_emit(f_mnt, f_dentry, cfg)) {
        return 0;
    }

    struct event *e = bpf_acquire_scratch();
    if (!e) {
        return 0;
    }

    e->flag = flag;
    fill_task_common(e, t);
    bpf_core_read(&e->i_ino, sizeof(e->i_ino), &inode->i_ino);

    __u16 data_len = 0;
    __u8 status = walk_path_reverse(f_mnt, f_dentry,
                                    (struct vfsmount *)cfg->root_mnt,
                                    (struct dentry *)cfg->root_dentry,
                                    e->payload, &data_len);
    e->path.offset = 0;
    e->path.len = (status == EVENT_PATH_OK) ? data_len : 0;
    e->path.base_len = 0;
    e->path.flags = EVENT_PATH_F_REV_COMPS;
    e->path.status = status;
    e->payload_len = e->path.len;

    bpf_submit_event(e);
    return 0;
}

// Common path for security_path_{truncate,chmod,chown} hooks, which receive
// const struct path * (carrying both vfsmount and dentry) so cross-mount and
// bind-mount paths reconstruct identically to write/copy_file_range.
static __always_inline int emit_path_event(const struct path *path,
                                           int flag,
                                           bool allow_dir_lnk)
{
    if (!path) {
        return 0;
    }

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    unsigned int tflags = 0;
    if (bpf_core_read(&tflags, sizeof(tflags), &t->flags) < 0 ||
        (tflags & PF_KTHREAD)) {
        return 0;
    }

    struct vfsmount *mnt = BPF_CORE_READ(path, mnt);
    struct dentry *dentry = BPF_CORE_READ(path, dentry);
    if (!mnt || !dentry) {
        return 0;
    }

    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (!inode) {
        return 0;
    }
    umode_t mode = BPF_CORE_READ(inode, i_mode);
    umode_t ftype = mode & S_IFMT;
    if (allow_dir_lnk) {
        if (ftype != S_IFREG && ftype != S_IFDIR && ftype != S_IFLNK) {
            return 0;
        }
    } else {
        if (ftype != S_IFREG) {
            return 0;
        }
    }

    struct root_cfg *cfg = NULL;
    if (!bpf_is_target_task(t, &cfg)) {
        return 0;
    }
    if (!pf_should_emit(mnt, dentry, cfg)) {
        return 0;
    }

    struct event *e = bpf_acquire_scratch();
    if (!e) {
        return 0;
    }

    e->flag = flag;
    fill_task_common(e, t);
    bpf_core_read(&e->i_ino, sizeof(e->i_ino), &inode->i_ino);

    __u16 data_len = 0;
    __u8 status = walk_path_reverse(mnt, dentry,
                                    (struct vfsmount *)cfg->root_mnt,
                                    (struct dentry *)cfg->root_dentry,
                                    e->payload, &data_len);
    e->path.offset = 0;
    e->path.len = (status == EVENT_PATH_OK) ? data_len : 0;
    e->path.base_len = 0;
    e->path.flags = EVENT_PATH_F_REV_COMPS;
    e->path.status = status;
    e->payload_len = e->path.len;

    bpf_submit_event(e);
    return 0;
}

// Lookup struct file * from current task's fd table.
static __always_inline struct file *lookup_task_file(struct task_struct *t, int fd)
{
    if (fd < 0) {
        return NULL;
    }
    struct files_struct *files = BPF_CORE_READ(t, files);
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    if (!fd_array || bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]) < 0) {
        return NULL;
    }
    return file;
}

// for rm command
SEC("tracepoint/syscalls/sys_enter_unlinkat")
int enter_unlinkat(const struct trace_event_raw_sys_enter *ctx)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct root_cfg *cfg = NULL;
    struct event *e = bpf_acquire_event(t, &cfg);
    if (!e) {
        return 0;
    }

    e->flag = SYS_unlinkat;
    fill_task_common(e, t);

    int dfd = (__s32)ctx->args[0];
    const char *pathname_ptr = (const char *)ctx->args[1];
    fill_user_path_slot(e, &e->path, t, dfd, pathname_ptr, cfg);

    bpf_submit_event(e);
    return 0;
}

// for copy command (kernel >= 6.6)
SEC("fentry/vfs_copy_file_range")
int BPF_PROG(trace_copy_file_range, struct file *file_in, __u64 pos_in,
             struct file *file_out, __u64 pos_out, __u64 len, __u32 flags)
{
    return emit_file_event(file_out, SYS_copy_file_range);
}

// Fallback for kernels where the fd table is reachable from task_struct.
SEC("tracepoint/syscalls/sys_enter_copy_file_range")
int copy_file_range(const struct trace_event_raw_sys_enter *ctx)
{
    int fd = (__s32)ctx->args[2];
    if (fd < 0) {
        return 0;
    }
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct file *file = lookup_task_file(t, fd);
    return emit_file_event(file, SYS_copy_file_range);
}

static __always_inline int handle_rename(int flag,
                                         const char *oldfilename_ptr,
                                         const char *filename_ptr,
                                         int olddfd,
                                         int newdfd)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct root_cfg *cfg = NULL;
    struct event *e = bpf_acquire_event(t, &cfg);
    if (!e) {
        return 0;
    }

    e->flag = flag;
    fill_task_common(e, t);

    // Fill destination path first (offset 0, <= EVENT_PATH_CAP), then source
    // path right after it (offset <= EVENT_PATH_CAP, total <= 2 * EVENT_PATH_CAP).
    fill_user_path_slot(e, &e->path, t, newdfd, filename_ptr, cfg);
    fill_user_path_slot(e, &e->old_path, t, olddfd, oldfilename_ptr, cfg);

    bpf_submit_event(e);
    return 0;
}

#ifdef __TARGET_ARCH_x86
SEC("tracepoint/syscalls/sys_enter_rename")
int rename(const struct trace_event_raw_sys_enter *ctx)
{
    return handle_rename(SYS_rename,
                         (const char *)ctx->args[0],
                         (const char *)ctx->args[1],
                         AT_FDCWD,
                         AT_FDCWD);
}
#endif

SEC("tracepoint/syscalls/sys_enter_renameat")
int renameat(const struct trace_event_raw_sys_enter *ctx)
{
    return handle_rename(SYS_renameat,
                         (const char *)ctx->args[1],
                         (const char *)ctx->args[3],
                         (__s32)ctx->args[0],
                         (__s32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int renameat2(const struct trace_event_raw_sys_enter *ctx)
{
    return handle_rename(SYS_renameat2,
                         (const char *)ctx->args[1],
                         (const char *)ctx->args[3],
                         (__s32)ctx->args[0],
                         (__s32)ctx->args[2]);
}

// sched_process_exec maintains the process ancestry cache (exec_map) and
// per-exec-instance exe/cmdline snapshot (exec_audit_map); intentionally
// unfiltered by mount namespace so parent attribution stays intact.
SEC("tracepoint/sched/sched_process_exec")
int sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 exec_id = 0;
    bpf_core_read(&exec_id, sizeof(exec_id), &t->self_exec_id);
    unsigned long long start_time = current_start_boottime(t);

    struct pinfo_t p = {};
    struct task_struct *p_parent = NULL;
    if (bpf_core_read(&p_parent, sizeof(p_parent), &t->real_parent) == 0 && p_parent) {
        bpf_core_read(&p.ppid, sizeof(p.ppid), &p_parent->tgid);
        p.parent_start_time = task_start_boottime(p_parent);
    }
    p.exec_id = exec_id;
    p.start_time = start_time;
    bpf_get_current_comm(&p.comm, sizeof(p.comm));
    bpf_map_update_elem(&exec_map, &pid, &p, BPF_ANY);

    __u32 scratch_key = 0;
    struct exec_audit_scratch *sc = bpf_map_lookup_elem(&audit_scratch_map, &scratch_key);
    struct exec_audit_t *zero = bpf_map_lookup_elem(&zero_audit_map, &scratch_key);
    if (!sc || !zero) {
        return 0;
    }
    if (bpf_probe_read_kernel(&sc->audit, sizeof(sc->audit), zero) < 0) {
        return 0;
    }

    struct exec_audit_t *audit = &sc->audit;
    audit->start_time = start_time;

    struct mm_struct *mm = BPF_CORE_READ(t, mm);
    if (mm) {
        struct file *exe_file = BPF_CORE_READ(mm, exe_file);
        struct fs_struct *fs = BPF_CORE_READ(t, fs);
        if (exe_file && fs) {
            struct vfsmount *exe_mnt = BPF_CORE_READ(exe_file, f_path.mnt);
            struct dentry *exe_dentry = BPF_CORE_READ(exe_file, f_path.dentry);
            struct vfsmount *root_mnt = BPF_CORE_READ(fs, root.mnt);
            struct dentry *root_dentry = BPF_CORE_READ(fs, root.dentry);
            if (exe_mnt && exe_dentry && root_mnt && root_dentry) {
                __u16 exe_len = 0;
                __u8 status = walk_path_reverse(exe_mnt, exe_dentry,
                                                root_mnt, root_dentry,
                                                audit->exe, &exe_len);
                audit->exe_status = status;
                audit->exe_len = (status == EVENT_PATH_OK) ? exe_len : 0;
            }
        }

        unsigned long arg_start = BPF_CORE_READ(mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(mm, arg_end);
        if (arg_start != 0 && arg_end > arg_start) {
            unsigned long raw_len = arg_end - arg_start;
            __u32 copy_len = 0;
            if (raw_len > PINFO_CMDLINE_CAP) {
                audit->cmdline_truncated = 1;
                copy_len = PINFO_CMDLINE_CAP;
            } else {
                copy_len = (__u32)raw_len;
            }
            barrier_var(copy_len);
            if (copy_len > 0 && copy_len <= PINFO_CMDLINE_CAP) {
                if (bpf_probe_read_user(audit->cmdline, copy_len, (const void *)arg_start) == 0) {
                    audit->cmdline_len = (__u16)copy_len;
                } else {
                    audit->cmdline_truncated = 0;
                }
            }
        }
    }

    struct exec_key key = {
        .pid = pid,
        .exec_id = exec_id,
    };
    bpf_map_update_elem(&exec_audit_map, &key, audit, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int sched_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    __u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 child_pid = (__u32)ctx->child_pid;
    if (child_pid == 0 || child_pid == parent_tgid) {
        return 0;
    }

    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    __u32 parent_exec_id = 0;
    bpf_core_read(&parent_exec_id, sizeof(parent_exec_id), &t->self_exec_id);

    struct exec_key parent_key = {
        .pid = parent_tgid,
        .exec_id = parent_exec_id,
    };
    struct exec_audit_t *parent_audit = bpf_map_lookup_elem(&exec_audit_map, &parent_key);
    if (!parent_audit) {
        return 0;
    }

    __u32 scratch_key = 0;
    struct exec_audit_scratch *sc = bpf_map_lookup_elem(&audit_scratch_map, &scratch_key);
    if (!sc) {
        return 0;
    }
    if (bpf_probe_read_kernel(&sc->audit, sizeof(sc->audit), parent_audit) < 0) {
        return 0;
    }

    sc->audit.start_time = 0;
    sc->audit.is_fork = 1;
    sc->audit.inherited_ppid = parent_tgid;
    sc->audit.inherited_pstart = current_start_boottime(t);

    struct exec_key child_key = {
        .pid = child_pid,
        .exec_id = parent_exec_id,
    };
    bpf_map_update_elem(&exec_audit_map, &child_key, &sc->audit, BPF_ANY);
    return 0;
}

#ifndef MAY_WRITE
#define MAY_WRITE 2
#endif

SEC("fentry/security_file_permission")
int BPF_PROG(trace_write, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE)) {
        return 0;
    }
    return emit_file_event(file, SYS_write);
}

SEC("tracepoint/syscalls/sys_enter_write")
int write(const struct trace_event_raw_sys_enter *ctx)
{
    int fd = (__s32)ctx->args[0];
    if (fd < 0) {
        return 0;
    }
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct file *file = lookup_task_file(t, fd);
    return emit_file_event(file, SYS_write);
}

// Truncate / chmod / chown hooks via security_path_* (CONFIG_SECURITY_PATH=y).
// Unlike notify_change(), these hooks receive const struct path * (vfsmount +
// dentry) with a stable ABI across 5.10 and 6.6.
SEC("fentry/security_path_truncate")
int BPF_PROG(trace_path_truncate, const struct path *path)
{
    return emit_path_event(path, SYS_truncate, false);
}

// Linux >= 6.2 split ftruncate() and open(O_TRUNC) into security_file_truncate().
SEC("fentry/security_file_truncate")
int BPF_PROG(trace_file_truncate, struct file *file)
{
    return emit_file_event(file, SYS_truncate);
}

SEC("fentry/security_path_chmod")
int BPF_PROG(trace_path_chmod, const struct path *path)
{
    return emit_path_event(path, SYS_chmod, true);
}

SEC("fentry/security_path_chown")
int BPF_PROG(trace_path_chown, const struct path *path)
{
    return emit_path_event(path, SYS_chown, true);
}

SEC("kprobe/security_path_truncate")
int kprobe_path_truncate(struct pt_regs *ctx)
{
    const struct path *path = (const struct path *)PT_REGS_PARM1(ctx);
    return emit_path_event(path, SYS_truncate, false);
}

SEC("kprobe/security_file_truncate")
int kprobe_file_truncate(struct pt_regs *ctx)
{
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    return emit_file_event(file, SYS_truncate);
}

SEC("kprobe/security_path_chmod")
int kprobe_path_chmod(struct pt_regs *ctx)
{
    const struct path *path = (const struct path *)PT_REGS_PARM1(ctx);
    return emit_path_event(path, SYS_chmod, true);
}

SEC("kprobe/security_path_chown")
int kprobe_path_chown(struct pt_regs *ctx)
{
    const struct path *path = (const struct path *)PT_REGS_PARM1(ctx);
    return emit_path_event(path, SYS_chown, true);
}
