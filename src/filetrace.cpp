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
#include <unistd.h>
#include <signal.h>
#include <sys/utsname.h>

#include "filetrace.skel.h"
#include "filetrace.h"
#include "post.hpp"
#include "stats.hpp"
#include "tui.hpp"

#include <atomic>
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
static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    //trace libbpf messages to stderr
    #ifdef GALA_DEBUG
    vfprintf(stderr, format, args);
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

enum class NotifyProbe {
    None,
    Fentry,
    KprobeV2,
    KprobeV1,
};

static NotifyProbe choose_notify_change_probe(int btf_param_count,
                                              bool kernel_at_least_6_6)
{
    if (btf_param_count == 3) {
        return NotifyProbe::KprobeV1;
    }
    if (btf_param_count == 4) {
        return kernel_at_least_6_6 ? NotifyProbe::Fentry : NotifyProbe::KprobeV2;
    }
    // Fail closed when notify_change() BTF is missing or has an unexpected
    // parameter count: guessing from uname risks reading wrong registers on
    // backported kernels and emitting corrupted audit events.
    return NotifyProbe::None;
}

static int query_notify_change_btf_params()
{
    struct btf *vmlinux_btf = btf__load_vmlinux_btf();
    if (libbpf_get_error(vmlinux_btf)) {
        return -1;
    }
    int param_count = -1;
    __s32 func_id = btf__find_by_name_kind(vmlinux_btf, "notify_change", BTF_KIND_FUNC);
    if (func_id > 0) {
        const struct btf_type *func_t = btf__type_by_id(vmlinux_btf, func_id);
        if (func_t && func_t->type > 0) {
            const struct btf_type *proto_t = btf__type_by_id(vmlinux_btf, func_t->type);
            if (proto_t && btf_is_func_proto(proto_t)) {
                param_count = static_cast<int>(btf_vlen(proto_t));
            }
        }
    }
    btf__free(vmlinux_btf);
    return param_count;
}

static void select_kernel_version_probes(struct filetrace_bpf *skel)
{
    bool use_fentry = running_kernel_at_least(6, 6);
    bpf_program__set_autoload(skel->progs.trace_copy_file_range, use_fentry);
    bpf_program__set_autoload(skel->progs.copy_file_range, !use_fentry);
    bpf_program__set_autoload(skel->progs.trace_write, use_fentry);
    bpf_program__set_autoload(skel->progs.write, !use_fentry);

    int btf_params = query_notify_change_btf_params();
    NotifyProbe notify_probe = choose_notify_change_probe(btf_params, use_fentry);
    if (notify_probe == NotifyProbe::None) {
        std::cerr << "Warning: unavailable or unsupported notify_change BTF parameter count ("
                  << btf_params << "), disabling truncate/chmod/chown probes."
                  << std::endl;
    }
    bpf_program__set_autoload(skel->progs.trace_notify_change,
                              notify_probe == NotifyProbe::Fentry);
    bpf_program__set_autoload(skel->progs.kprobe_notify_change_v2,
                              notify_probe == NotifyProbe::KprobeV2);
    bpf_program__set_autoload(skel->progs.kprobe_notify_change_v1,
                              notify_probe == NotifyProbe::KprobeV1);
}

static bool is_optional_notify_program(const struct filetrace_bpf *skel,
                                       const struct bpf_program *prog)
{
    return prog == skel->progs.trace_notify_change ||
           prog == skel->progs.kprobe_notify_change_v2 ||
           prog == skel->progs.kprobe_notify_change_v1;
}

// Attach loaded programs individually so an optional notify_change attach
// failure (e.g. CONFIG_KPROBES=n or restricted symbol) logs a warning without
// breaking core filetrace monitoring. Compatible with libbpf 0.8+.
static int attach_bpf_programs(struct filetrace_bpf *skel)
{
    const struct bpf_object_skeleton *s = skel->skeleton;
    for (int i = 0; i < s->prog_cnt; ++i) {
        struct bpf_program *prog = *s->progs[i].prog;
        if (!bpf_program__autoload(prog)) {
            continue;
        }
        struct bpf_link *link = bpf_program__attach(prog);
        long err = libbpf_get_error(link);
        if (!link || err != 0) {
            int err_no = err ? static_cast<int>(-err) : errno;
            if (is_optional_notify_program(skel, prog)) {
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
    if(data == nullptr || (postdata_i == nullptr && tui_stats == nullptr)) {
        std::cerr << "Received null data or PostData instance is null, skipping event." << std::endl;
        return -1;
    }
    if (data_sz < sizeof(struct event)) {
        std::cerr << "Received event with insufficient data size: [" << data_sz << "] skip." << std::endl;
        return -1;
    }
    struct event *e = (struct event *)data;

    if (tui_stats) {
        // TUI mode: aggregate into the stats layer. The rebuilt path is
        // mapped onto the most specific configured monitor path, so
        // overlapping configs (/etc and /etc/nginx) attribute the event to
        // the deepest match rather than to the first entry in config order.
        // Unmatched (or unrebuildable) paths count as dropped in on_event.
        tui_stats->on_event(*e, TraceStats::match_monitor_path(tui_stats->monitor_paths(),
                                                              TraceStats::event_path(*e)));
        return 0;
    }

    postdata_i->process_event(*e);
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

    // Open the skeleton first so the tracer's TGID can be written to rodata
    // before the BPF object is loaded and verified.
    skel = filetrace_bpf__open();
    if (!skel) 
    {
        std::cerr << "Failed to open eBPF skeleton!" << std::endl;
        std::cerr << "Error: " << strerror(errno) << std::endl;
        return errno;
    }
    skel->rodata->self_tgid = static_cast<__u32>(getpid());
    select_kernel_version_probes(skel);
    err = filetrace_bpf__load(skel);
    if (err)
    {
        std::cerr << "Failed to load eBPF skeleton: " << strerror(-err) << std::endl;
        filetrace_bpf__destroy(skel);
        return err;
    }
    //init PostData instance
    // Note on BPF-side configuration: the BPF program carries no
    // monitor-path config (its only rodata is self_tgid, written above
    // before load). Path filtering is entirely user-space: PostData's
    // handler for daemon mode, TraceStats via tui_stats for TUI mode.
    // TUI mode therefore needs no PostData-equivalent setup here.
    if (!tui_mode) {
        postdata_i = new PostData(skel, config_file, verbose, file_path);
        if (!postdata_i)
        {
            std::cerr << "Failed to create PostData instance!" << std::endl;
            filetrace_bpf__destroy(skel);
            return -ENOMEM;
        }
    }
    // Attach the eBPF programs to their hooks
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
