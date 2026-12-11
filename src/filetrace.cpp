#include <iostream>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <vector>
#include <linux/bpf.h>
#include <getopt.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#include "event_path.hpp"
#include "filetrace.skel.h"
#include "filetrace.h"
#include "post.hpp"
#include "stats.hpp"
#include "tui.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>

using namespace std;

static struct filetrace_bpf *skel;
PostData *postdata_i = nullptr;
static TraceStats *tui_stats = nullptr;   // set in TUI mode
static std::atomic<bool> tui_running{true};
static std::atomic<bool> g_reload_requested{false};
static std::atomic<TuiApp *> g_tui{nullptr}; // published before the poller starts
static std::atomic<uint64_t> g_invalid_events{0};
static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    (void)level;
    //trace libbpf messages to stderr
    #ifdef GALA_DEBUG
    vfprintf(stderr, format, args);
    #else
    (void)format;
    (void)args;
    #endif
    return 0;
}

// The copy_file_range and write probes each come in two variants: an fentry
// program used on kernels >= 6.6 (where the fd table can no longer be resolved
// from task_struct) and the sys_enter tracepoint used before that. Both are
// built into the object; pick the one matching the kernel we are actually
// running on instead of the kernel headers the binary was built against.
static bool running_kernel_at_least(int want_major, int want_minor)
{
    struct utsname info;
    if (uname(&info) != 0) {
        return false;
    }
    int major = 0;
    int minor = 0;
    if (std::sscanf(info.release, "%d.%d", &major, &minor) != 2) {
        return false;
    }
    return major > want_major || (major == want_major && minor >= want_minor);
}

enum class PathAttrProbe {
    None,
    Fentry,
    Kprobe,
};

static PathAttrProbe choose_path_attr_probe(bool has_security_path_hooks,
                                            bool kernel_at_least_6_6)
{
    if (!has_security_path_hooks) {
        return PathAttrProbe::None;
    }
    return kernel_at_least_6_6 ? PathAttrProbe::Fentry : PathAttrProbe::Kprobe;
}

static void query_security_attr_btf_available(bool *has_sec_path, bool *has_sec_file_truncate)
{
    *has_sec_path = false;
    *has_sec_file_truncate = false;
    struct btf *vmlinux_btf = btf__load_vmlinux_btf();
    if (libbpf_get_error(vmlinux_btf)) {
        return;
    }
    *has_sec_path = btf__find_by_name_kind(vmlinux_btf, "security_path_truncate", BTF_KIND_FUNC) > 0 &&
                    btf__find_by_name_kind(vmlinux_btf, "security_path_chmod", BTF_KIND_FUNC) > 0 &&
                    btf__find_by_name_kind(vmlinux_btf, "security_path_chown", BTF_KIND_FUNC) > 0;
    *has_sec_file_truncate = btf__find_by_name_kind(vmlinux_btf, "security_file_truncate", BTF_KIND_FUNC) > 0;
    btf__free(vmlinux_btf);
}

static void select_kernel_version_probes(struct filetrace_bpf *skel)
{
    bool use_fentry = running_kernel_at_least(6, 6);
    bpf_program__set_autoload(skel->progs.trace_copy_file_range, use_fentry);
    bpf_program__set_autoload(skel->progs.copy_file_range, !use_fentry);
    bpf_program__set_autoload(skel->progs.trace_write, use_fentry);
    bpf_program__set_autoload(skel->progs.write, !use_fentry);

    bool has_sec_path = false;
    bool has_sec_file_truncate = false;
    query_security_attr_btf_available(&has_sec_path, &has_sec_file_truncate);
    PathAttrProbe attr_probe = choose_path_attr_probe(has_sec_path, use_fentry);
    if (attr_probe == PathAttrProbe::None) {
        std::cerr << "Warning: security_path_{truncate,chmod,chown} BTF unavailable "
                     "(CONFIG_SECURITY_PATH disabled?), disabling truncate/chmod/chown probes."
                  << std::endl;
    }
    bool use_attr_fentry = (attr_probe == PathAttrProbe::Fentry);
    bool use_attr_kprobe = (attr_probe == PathAttrProbe::Kprobe);
    bpf_program__set_autoload(skel->progs.trace_path_truncate, use_attr_fentry);
    bpf_program__set_autoload(skel->progs.trace_path_chmod, use_attr_fentry);
    bpf_program__set_autoload(skel->progs.trace_path_chown, use_attr_fentry);
    bpf_program__set_autoload(skel->progs.kprobe_path_truncate, use_attr_kprobe);
    bpf_program__set_autoload(skel->progs.kprobe_path_chmod, use_attr_kprobe);
    bpf_program__set_autoload(skel->progs.kprobe_path_chown, use_attr_kprobe);

    PathAttrProbe file_trunc_probe = choose_path_attr_probe(has_sec_file_truncate, use_fentry);
    bpf_program__set_autoload(skel->progs.trace_file_truncate,
                              file_trunc_probe == PathAttrProbe::Fentry);
    bpf_program__set_autoload(skel->progs.kprobe_file_truncate,
                              file_trunc_probe == PathAttrProbe::Kprobe);
}

static bool is_optional_attr_program(const struct filetrace_bpf *skel,
                                     const struct bpf_program *prog)
{
    return prog == skel->progs.trace_path_truncate ||
           prog == skel->progs.trace_file_truncate ||
           prog == skel->progs.trace_path_chmod ||
           prog == skel->progs.trace_path_chown ||
           prog == skel->progs.kprobe_path_truncate ||
           prog == skel->progs.kprobe_file_truncate ||
           prog == skel->progs.kprobe_path_chmod ||
           prog == skel->progs.kprobe_path_chown;
}

// Attach loaded programs individually so an optional security_path_* attach
// failure logs a warning without breaking core filetrace monitoring.
// init_sample_root is skipped here because it is attached and detached once
// during startup baseline sampling. Compatible with libbpf 0.8+.
static int attach_bpf_programs(struct filetrace_bpf *skel)
{
    const struct bpf_object_skeleton *s = skel->skeleton;
    for (int i = 0; i < s->prog_cnt; ++i) {
        struct bpf_program *prog = *s->progs[i].prog;
        if (!bpf_program__autoload(prog) || prog == skel->progs.init_sample_root) {
            continue;
        }
        struct bpf_link *link = bpf_program__attach(prog);
        long err = libbpf_get_error(link);
        if (!link || err != 0) {
            int err_no = err ? static_cast<int>(-err) : errno;
            if (is_optional_attr_program(skel, prog)) {
                std::cerr << "Warning: failed to attach optional probe '"
                          << s->progs[i].name << "' (" << strerror(err_no)
                          << "), continuing without truncate/chmod/chown monitoring."
                          << std::endl;
                continue;
            }
            std::cerr << "Failed to attach eBPF program '" << s->progs[i].name
                      << "': " << strerror(err_no) << std::endl;
            return err_no ? -err_no : -1;
        }
        *s->progs[i].link = link;
    }
    return 0;
}

static void sig_handler(int sig)
{
    (void)sig;
    // std::cout / std::cerr are not async-signal-safe: they may take an
    // internal lock already held by the interrupted thread and deadlock.
    // Use write() instead; the atomic flag stores below are signal-safe.
    static const char msg[] = "Signal received: Exiting BPF program.\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    // Only stop the loops here. Destroying skel from the signal handler
    // would race ring_buffer__poll on the poller thread (UAF) and leak
    // the ringbuf; cleanup happens on the main thread after the join.
    tui_running = false;
    TuiApp *tui = g_tui.load(std::memory_order_acquire);
    if (tui) {
        tui->request_stop();
    }
}

static void sighup_handler(int /*sig*/)
{
    g_reload_requested.store(true, std::memory_order_release);
}

static bool process_pending_reload()
{
    if (!g_reload_requested.exchange(false, std::memory_order_acq_rel)) {
        return false;
    }
    if (postdata_i != nullptr) {
        postdata_i->reload_config();
    }
    return true;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (postdata_i == nullptr && tui_stats == nullptr) {
        std::cerr << "PostData and TUI stats instances are both null, stopping event handling." << std::endl;
        return -1;
    }
    struct event ev;
    if (!validate_event_record(data, data_sz, &ev)) {
        uint64_t dropped = g_invalid_events.fetch_add(1, std::memory_order_relaxed) + 1;
        if (dropped <= 5 || (dropped & (dropped - 1)) == 0) {
            std::cerr << "Received invalid event record (size=" << data_sz
                      << ", dropped=" << dropped << "), skipping." << std::endl;
        }
        return 0;
    }

    if (tui_stats) {
        // TUI mode: aggregate into the stats layer. The rebuilt path is
        // mapped onto the most specific configured monitor path, so
        // overlapping configs (/etc and /etc/nginx) attribute the event to
        // the deepest match rather than to the first entry in config order.
        // Unmatched (or unrebuildable) paths count as dropped in on_event.
        tui_stats->on_event(ev, TraceStats::match_monitor_path(tui_stats->monitor_paths(),
                                                               TraceStats::event_path(ev)));
        return 0;
    }

    postdata_i->process_event(ev);
    return 0;
}

int main(int argc, char **argv)
{
    int err;
    struct ring_buffer *ringbuf = NULL;
    std::string config_file = "/etc/gala-filetrace/gala-filetrace.json";
    std::string file_path;
    bool verbose = false;
    bool tui_mode = false;
    int refresh_ms = 1000;
    int opt;
    while ((opt = getopt(argc, argv, "c:f:tr:")) != -1) {
        switch (opt) {
            case 'c':
                config_file = optarg;
                break;
            case 't':
                tui_mode = true;
                break;
            case 'r': {
                // same strict parse as filetrace-tui: reject junk and
                // overflow instead of letting atoi() truncate, then clamp
                // into the documented range so the value is safe to use
                // as a divisor and as the getch() timeout
                char *end = nullptr;
                errno = 0;
                long val = strtol(optarg, &end, 10);
                if (errno == ERANGE || end == optarg || *end != '\0' ||
                    val <= 0) {
                    std::cerr << "Warning: invalid refresh interval '"
                              << optarg << "', using 1000ms" << std::endl;
                    val = 1000;
                } else if (val < MIN_REFRESH_MS || val > MAX_REFRESH_MS) {
                    long clamped = val < MIN_REFRESH_MS ? MIN_REFRESH_MS
                                                        : MAX_REFRESH_MS;
                    std::cerr << "Warning: refresh interval " << val
                              << "ms out of range [" << MIN_REFRESH_MS << ", "
                              << MAX_REFRESH_MS << "], using " << clamped
                              << "ms" << std::endl;
                    val = clamped;
                }
                refresh_ms = (int)val;
                break;
            }
            case 'f':
                file_path = optarg;
                if (file_path.length() > 0 && file_path[0] != '/') {
                    std::cerr << "Error: File path must be absolute." << std::endl;
                    return 1;
                }
                if(!std::ifstream(file_path).good()) {
                    std::cerr << "Error: File path does not exist or is not accessible." << std::endl;
                    return 1;
                }
                verbose = true;
                break;
            default:
                std::cerr << "Usage: " << argv[0]
                          << " [-c <config_file>] [-f <file_path>] [-t [-r refresh_ms]]"
                          << std::endl;
                return 1;
        }
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    if (!tui_mode) {
        struct sigaction sa{};
        sa.sa_handler = sighup_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        if (sigaction(SIGHUP, &sa, nullptr) != 0) {
            std::cerr << "Warning: failed to install SIGHUP handler: "
                      << strerror(errno) << std::endl;
        }
    } else {
        signal(SIGHUP, sig_handler);
    }

    libbpf_set_print(libbpf_print_fn);

    // Hold an O_PATH fd to our own "/" for the entire process lifetime so the
    // sampled (root_mnt, root_dentry) pointers stay pinned in the kernel.
    struct ScopedFd {
        int fd = -1;
        ~ScopedFd() {
            if (fd >= 0) {
                close(fd);
            }
        }
    } root_fd_guard;

    root_fd_guard.fd = open("/", O_PATH | O_CLOEXEC);
    if (root_fd_guard.fd < 0) {
        std::cerr << "Failed to open root directory '/': " << strerror(errno) << std::endl;
        return 1;
    }

    struct stat mnt_ns_st;
    if (stat("/proc/self/ns/mnt", &mnt_ns_st) != 0) {
        std::cerr << "Failed to stat /proc/self/ns/mnt: " << strerror(errno) << std::endl;
        return 1;
    }

    // Open the skeleton first so the tracer's TGID, mount namespace inode, and
    // root fd can be written to rodata before the BPF object is loaded.
    skel = filetrace_bpf__open();
    if (!skel)
    {
        std::cerr << "Failed to open eBPF skeleton!" << std::endl;
        std::cerr << "Error: " << strerror(errno) << std::endl;
        return errno;
    }
    skel->rodata->self_tgid = static_cast<__u32>(getpid());
    skel->rodata->self_mnt_ns_inum = static_cast<__u32>(mnt_ns_st.st_ino);
    skel->rodata->init_root_fd = static_cast<__u32>(root_fd_guard.fd);
    select_kernel_version_probes(skel);
    err = filetrace_bpf__load(skel);
    if (err)
    {
        std::cerr << "Failed to load eBPF skeleton: " << strerror(-err) << std::endl;
        filetrace_bpf__destroy(skel);
        return err;
    }

    // Sample the tracer's (root_mnt, root_dentry) baseline via the one-shot
    // init probe, then immediately detach it. Fail closed if sampling fails.
    {
        struct bpf_link *init_link = bpf_program__attach(skel->progs.init_sample_root);
        long init_err = libbpf_get_error(init_link);
        if (!init_link || init_err != 0) {
            int init_err_no = init_err ? static_cast<int>(-init_err) : errno;
            std::cerr << "Failed to attach init_sample_root probe: "
                      << strerror(init_err_no) << std::endl;
            filetrace_bpf__destroy(skel);
            return 1;
        }
        (void)fcntl(root_fd_guard.fd, F_GETFD);
        bpf_link__destroy(init_link);

        __u32 key = 0;
        struct root_cfg cfg = {};
        if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.root_cfg_map), &key, &cfg) != 0 ||
            !cfg.initialized) {
            std::cerr << "Failed to initialize tracer root baseline (fail closed)." << std::endl;
            filetrace_bpf__destroy(skel);
            return 1;
        }
    }

    //init PostData instance
    if (!tui_mode) {
        postdata_i = new PostData(skel, config_file, verbose, file_path);
        if (!postdata_i)
        {
            std::cerr << "Failed to create PostData instance!" << std::endl;
            filetrace_bpf__destroy(skel);
            return -ENOMEM;
        }
    }
    // Attach the eBPF programs to their hooks (init_sample_root is skipped)
    err = attach_bpf_programs(skel);
    if (err)
    {
        delete postdata_i;
        filetrace_bpf__destroy(skel);
        return err;
    }
    ringbuf = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!ringbuf) 
    {
        err = -errno;
        std::cerr << "Error: " << strerror(errno) << std::endl;
        delete postdata_i;
        filetrace_bpf__destroy(skel);
        return err;
    }

    std::cout << "eBPF program attached, press Ctrl+C to exit." << std::endl;

    if (tui_mode) {
        // TUI mode: load config_list, feed stats from a polling thread
        // and run the UI on the main thread.
        std::vector<std::string> paths;
        try {
            std::ifstream f(config_file);
            json cfg = json::parse(f);
            if (cfg.contains("config_list") && cfg["config_list"].is_array()) {
                paths = cfg["config_list"].get<std::vector<std::string>>();
            }
        } catch (const std::exception &e) {
            std::cerr << "Failed to parse " << config_file << ": " << e.what() << std::endl;
        }
        if (paths.empty()) {
            std::cerr << "No config_list entries; nothing to monitor." << std::endl;
            ring_buffer__free(ringbuf);
            filetrace_bpf__destroy(skel);
            return 1;
        }
        TraceStats stats(paths);
        tui_stats = &stats;

        // Construct the UI and publish g_tui BEFORE starting the poller:
        // the poller reads g_tui on error, so it must observe a fully
        // constructed object (release store pairs with the acquire loads).
        TuiOptions topts;
        topts.refresh_ms = refresh_ms;
        TuiApp tui(stats, topts);
        g_tui.store(&tui, std::memory_order_release);

        std::thread poller([ringbuf]() {
            while (tui_running) {
                int rc = ring_buffer__poll(ringbuf, 100);
                if (rc < 0 && rc != -EINTR) {
                    std::cerr << "ring_buffer__poll error: " << strerror(-rc) << std::endl;
                    tui_running = false;
                    // stop the UI too: leaving it running would freeze on
                    // stale data until the user quits
                    TuiApp *tui = g_tui.load(std::memory_order_acquire);
                    if (tui) {
                        tui->request_stop();
                    }
                }
            }
        });

        // a signal delivered during setup (before the UI existed) only set
        // tui_running — never call run() in that case, or the UI would
        // block forever waiting for a stop that has already been consumed
        if (tui_running.load()) {
            tui.run();                // blocks until the user quits
        }
        g_tui.store(nullptr, std::memory_order_release);

        tui_running = false;
        poller.join();
        tui_stats = nullptr;
        ring_buffer__free(ringbuf);
        filetrace_bpf__destroy(skel);
        return 0;
    }

    // Poll the ring buffer for events
    while (tui_running)
    {
        process_pending_reload();
        err = ring_buffer__poll(ringbuf, 100);
        if (err == -EINTR) {
            process_pending_reload();
            continue;
        }
        if (err < 0) {
            std::cerr << "Error: " << strerror(errno) << "("<< errno <<")"<< std::endl;
            break;
        }
    }
    if (!tui_running) {
        // graceful signal shutdown, not a polling failure
        err = 0;
    }

    if (ringbuf)
    {
        ring_buffer__free(ringbuf);
    }
    delete postdata_i;
    filetrace_bpf__destroy(skel);
    return err;
}
