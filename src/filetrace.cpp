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

#include "bpf_prefilter_backend.hpp"
#include "cli_config.hpp"
#include "event_path.hpp"
#include "filetrace_runtime.hpp"
#include "filetrace.skel.h"
#include "filetrace.h"
#include "post.hpp"
#include "prefilter.hpp"
#include "stats.hpp"
#include "tui.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>
#include <variant>

using namespace std;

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

static int run_filetrace(int argc, char **argv)
{
    int err;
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
                std::string warn;
                refresh_ms = parse_refresh_interval_ms(optarg, MIN_REFRESH_MS, MAX_REFRESH_MS, &warn);
                if (!warn.empty()) {
                    std::cerr << warn << std::endl;
                }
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

    signal(SIGINT, filetrace_sig_handler);
    signal(SIGTERM, filetrace_sig_handler);
    if (!tui_mode) {
        struct sigaction sa{};
        sa.sa_handler = filetrace_sighup_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        if (sigaction(SIGHUP, &sa, nullptr) != 0) {
            std::cerr << "Warning: failed to install SIGHUP handler: "
                      << strerror(errno) << std::endl;
        }
    } else {
        signal(SIGHUP, filetrace_sig_handler);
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
    struct ScopedBpfSkel {
        struct filetrace_bpf *skel = nullptr;
        void reset() noexcept {
            if (skel) {
                filetrace_bpf__destroy(skel);
                skel = nullptr;
            }
        }
        ~ScopedBpfSkel() {
            reset();
        }
    } skel_guard;

    skel_guard.skel = filetrace_bpf__open();
    if (!skel_guard.skel)
    {
        std::cerr << "Failed to open eBPF skeleton!" << std::endl;
        std::cerr << "Error: " << strerror(errno) << std::endl;
        return errno;
    }
    struct filetrace_bpf *const skel = skel_guard.skel;
    skel->rodata->self_tgid = static_cast<__u32>(getpid());
    skel->rodata->self_mnt_ns_inum = static_cast<__u32>(mnt_ns_st.st_ino);
    skel->rodata->init_root_fd = static_cast<__u32>(root_fd_guard.fd);
    select_kernel_version_probes(skel);
    err = filetrace_bpf__load(skel);
    if (err)
    {
        std::cerr << "Failed to load eBPF skeleton: " << strerror(-err) << std::endl;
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
            return 1;
        }
        (void)fcntl(root_fd_guard.fd, F_GETFD);
        bpf_link__destroy(init_link);

        __u32 key = 0;
        struct root_cfg cfg = {};
        if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.root_cfg_map), &key, &cfg) != 0 ||
            !cfg.initialized) {
            std::cerr << "Failed to initialize tracer root baseline (fail closed)." << std::endl;
            return 1;
        }
    }

    struct ScopedPrefilterCollector {
        std::shared_ptr<PrefilterMetricsCollector> collector;
        void reset() noexcept {
            if (collector) {
                collector->detach();
                collector.reset();
            }
        }
        ~ScopedPrefilterCollector() {
            reset();
        }
    };

    std::unique_ptr<BpfPrefilterBackend> prefilter_backend;
    std::shared_ptr<KernelPrefilter> prefilter;
    ScopedPrefilterCollector prefilter_collector;
    std::unique_ptr<PostData> postdata;
    std::unique_ptr<TraceStats> tui_stats;
    EventConsumer consumer = static_cast<PostData *>(nullptr);
    if (tui_mode) {
        std::string parse_err;
        std::vector<std::string> paths = load_monitor_config_list(config_file, &parse_err);
        if (!parse_err.empty()) {
            std::cerr << "Failed to parse " << config_file << ": " << parse_err << std::endl;
        }
        if (paths.empty()) {
            std::cerr << "No config_list entries; nothing to monitor." << std::endl;
            return 1;
        }
        tui_stats = std::make_unique<TraceStats>(std::move(paths));
        consumer = tui_stats.get();
    } else {
        prefilter_backend = std::make_unique<BpfPrefilterBackend>(
            bpf_map__fd(skel->maps.pf_names),
            bpf_map__fd(skel->maps.pf_enabled_map));
        prefilter = std::make_shared<KernelPrefilter>(*prefilter_backend);
        prefilter_collector.collector = std::make_shared<PrefilterMetricsCollector>(
            bpf_map__fd(skel->maps.pf_stats), prefilter);
        postdata = std::make_unique<PostData>(bpf_map__fd(skel->maps.exec_map),
                                              config_file, verbose, file_path,
                                              prefilter.get(), prefilter_collector.collector,
                                              bpf_map__fd(skel->maps.exec_audit_map));
        consumer = postdata.get();
    }

    // Attach the eBPF programs to their hooks (init_sample_root is skipped)
    err = attach_bpf_programs(skel);
    if (err)
    {
        return err;
    }
    struct ScopedRingBuf {
        struct ring_buffer *rb = nullptr;
        void reset() noexcept {
            if (rb) {
                ring_buffer__free(rb);
                rb = nullptr;
            }
        }
        ~ScopedRingBuf() {
            reset();
        }
    } ringbuf_guard;

    ringbuf_guard.rb = ring_buffer__new(bpf_map__fd(skel->maps.events), filetrace_handle_event, &consumer, NULL);
    if (!ringbuf_guard.rb)
    {
        err = -errno;
        std::cerr << "Error: " << strerror(errno) << std::endl;
        return err;
    }

    std::cout << "eBPF program attached, press Ctrl+C to exit." << std::endl;

    if (tui_mode) {
        // Construct the UI and publish g_tui BEFORE starting the poller:
        // the poller reads g_tui on error, so it must observe a fully
        // constructed object (release store pairs with the acquire loads).
        TuiOptions topts;
        topts.refresh_ms = refresh_ms;
        TuiApp tui(*tui_stats, topts);

        struct ScopedTuiSession {
            std::thread poller;
            explicit ScopedTuiSession(TuiApp *app) {
                filetrace_set_active_tui(app);
            }
            ~ScopedTuiSession() {
                filetrace_set_active_tui(nullptr);
                filetrace_set_running(false);
                if (poller.joinable()) {
                    try {
                        poller.join();
                    } catch (...) {
                        filetrace_set_running(false);
                    }
                }
            }
        } tui_session(&tui);

        struct ring_buffer *rb = ringbuf_guard.rb;
        tui_session.poller = std::thread([rb]() {
            try {
                while (filetrace_is_running()) {
                    int rc = ring_buffer__poll(rb, 100);
                    if (rc < 0 && rc != -EINTR) {
                        std::cerr << "ring_buffer__poll error: " << strerror(-rc) << std::endl;
                        filetrace_set_running(false);
                        // stop the UI too: leaving it running would freeze on
                        // stale data until the user quits
                        TuiApp *active = filetrace_get_active_tui();
                        if (active) {
                            active->request_stop();
                        }
                    }
                }
            } catch (...) {
                filetrace_set_running(false);
                TuiApp *active = filetrace_get_active_tui();
                if (active) {
                    active->request_stop();
                }
            }
        });

        // a signal delivered during setup (before the UI existed) only set
        // running flag — never call run() in that case, or the UI would
        // block forever waiting for a stop that has already been consumed
        if (filetrace_is_running()) {
            tui.run();                // blocks until the user quits
        }
        err = 0;
    } else {
        // Poll the ring buffer for events
        while (filetrace_is_running())
        {
            filetrace_process_pending_reload(postdata.get());
            err = ring_buffer__poll(ringbuf_guard.rb, 100);
            if (err == -EINTR) {
                filetrace_process_pending_reload(postdata.get());
                continue;
            }
            if (err < 0) {
                std::cerr << "Error: " << strerror(errno) << "("<< errno <<")"<< std::endl;
                break;
            }
        }
        if (!filetrace_is_running()) {
            // graceful signal shutdown, not a polling failure
            err = 0;
        }
    }

    return err;
}

int main(int argc, char **argv)
{
    try {
        return run_filetrace(argc, argv);
    } catch (const std::exception &ex) {
        std::cerr << "Fatal error: " << ex.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "Fatal error: unknown exception" << std::endl;
        return 1;
    }
}
