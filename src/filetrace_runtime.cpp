#include "filetrace_runtime.hpp"

#include <atomic>
#include <cstdio>
#include <iostream>
#include <sys/utsname.h>
#include <type_traits>
#include <unistd.h>

#include "event_path.hpp"
#include "filetrace.h"
#include "post.hpp"
#include "stats.hpp"
#include "tui.hpp"

namespace {

std::atomic<bool> g_running{true};
std::atomic<bool> g_reload_requested{false};
std::atomic<uint64_t> g_invalid_events{0};

} // namespace

bool running_kernel_at_least(int want_major, int want_minor)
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

PathAttrProbe choose_path_attr_probe(bool has_security_path_hooks,
                                     bool kernel_at_least_6_6)
{
    if (!has_security_path_hooks) {
        return PathAttrProbe::None;
    }
    return kernel_at_least_6_6 ? PathAttrProbe::Fentry : PathAttrProbe::Kprobe;
}

void filetrace_sig_handler(int sig)
{
    static const char msg[] = "Signal received: Exiting BPF program.\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    g_running.store(false, std::memory_order_release);
    tui_sig_handler(sig);
}

void filetrace_sighup_handler(int sig)
{
    (void)sig;
    g_reload_requested.store(true, std::memory_order_release);
}

bool filetrace_process_pending_reload(PostData *postdata)
{
    if (!g_reload_requested.exchange(false, std::memory_order_acq_rel)) {
        return false;
    }
    if (postdata != nullptr) {
        postdata->reload_config();
    }
    return true;
}

int filetrace_handle_event(void *ctx, void *data, size_t data_sz)
{
    if (ctx == nullptr) {
        std::cerr << "Event consumer context is null, stopping event handling." << std::endl;
        return -1;
    }
    auto *consumer = static_cast<EventConsumer *>(ctx);
    bool has_target = std::visit([](auto *ptr) { return ptr != nullptr; }, *consumer);
    if (!has_target) {
        std::cerr << "Event consumer target is null, stopping event handling." << std::endl;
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

    std::visit([&ev](auto *target) {
        using T = std::decay_t<decltype(target)>;
        if constexpr (std::is_same_v<T, TraceStats *>) {
            // TUI mode aggregates events under the most specific configured
            // monitor path so nested configs (/etc and /etc/nginx) attribute
            // to the deepest match rather than creating a device entry per file.
            // Events with an unrebuildable (empty) path are forwarded as empty
            // so TraceStats counts them as dropped; valid paths outside the
            // monitored set are ignored rather than counted as dropped.
            std::string primary_path = TraceStats::event_path(ev);
            std::string matched = TraceStats::match_monitor_path(target->monitor_paths(),
                                                                 primary_path);
            bool has_rebuilt_path = !primary_path.empty();
            if (matched.empty() &&
                (ev.flag == SYS_rename || ev.flag == SYS_renameat || ev.flag == SYS_renameat2)) {
                std::string old_path = event_old_path(&ev);
                if (!old_path.empty()) {
                    has_rebuilt_path = true;
                    matched = TraceStats::match_monitor_path(target->monitor_paths(), old_path);
                }
            }
            if (!matched.empty()) {
                target->on_event(ev, matched);
            } else if (!has_rebuilt_path) {
                target->on_event(ev, std::string());
            }
        } else {
            target->process_event(ev);
        }
    }, *consumer);
    return 0;
}

bool filetrace_is_running()
{
    return g_running.load(std::memory_order_acquire);
}

void filetrace_set_running(bool running)
{
    g_running.store(running, std::memory_order_release);
}

TuiApp *filetrace_get_active_tui()
{
    return tui_get_active_app();
}

void filetrace_set_active_tui(TuiApp *tui)
{
    tui_set_active_app(tui);
}

bool filetrace_is_reload_requested()
{
    return g_reload_requested.load(std::memory_order_acquire);
}

void filetrace_set_reload_requested(bool requested)
{
    g_reload_requested.store(requested, std::memory_order_release);
}

uint64_t filetrace_invalid_event_count()
{
    return g_invalid_events.load(std::memory_order_relaxed);
}
