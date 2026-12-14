// filetrace-tui: standalone terminal UI entry point.
//
// This stage wires the TUI to a TraceStats instance fed by a demo
// generator so the rendering can be exercised without loading eBPF.
// The later stage replaces the demo feed with the real ring-buffer
// events inside the main filetrace binary (-t).

#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <thread>
#include <nlohmann/json.hpp>

#include "cli_config.hpp"
#include "stats.hpp"
#include "tui.hpp"
#include "tui_runtime.hpp"

static std::vector<std::string> load_config_list(const std::string &path)
{
    std::string err;
    std::vector<std::string> paths = load_monitor_config_list(path, &err);
    if (!err.empty()) {
        std::cerr << "Warning: failed to parse config: " << err << std::endl;
    }
    return paths;
}

int main(int argc, char **argv)
{
    std::string config_file = "/etc/gala-filetrace/gala-filetrace.json";
    int refresh_ms = 1000;
    bool demo = false;
    int opt;
    while ((opt = getopt(argc, argv, "c:r:d")) != -1) {
        switch (opt) {
            case 'c': config_file = optarg; break;
            case 'r': {
                std::string warn;
                refresh_ms = parse_refresh_interval_ms(optarg, MIN_REFRESH_MS, MAX_REFRESH_MS, &warn);
                if (!warn.empty()) {
                    std::cerr << warn << std::endl;
                }
                break;
            }
            case 'd': demo = true; break;
            default:
                std::cerr << "Usage: " << argv[0]
                          << " [-c config] [-r refresh_ms] [-d demo]" << std::endl;
                return 1;
        }
    }
    // below 100ms the /proc sampling cost dominates; above 60s the
    // usleep(refresh_ms * 1000) usec argument becomes needlessly large
    // and the UI would look frozen — clamp both ends
    if (refresh_ms < 100) {
        refresh_ms = 100;
    }
    if (refresh_ms > 60000) {
        refresh_ms = 60000;
    }

    // This standalone binary has no live event source (the real ring-buffer
    // feed lives in the main filetrace binary via -t); without the demo
    // generator the UI would render forever with no data at all.
    if (!demo) {
        std::cerr << "filetrace-tui has no live event source." << std::endl
                  << "Use -d for the demo feed, or run 'filetrace -t' for live tracing."
                  << std::endl;
        return 1;
    }

    auto paths = load_config_list(config_file);
    if (paths.empty()) {
        std::cerr << "No config_list entries in " << config_file
                  << "; nothing to monitor." << std::endl;
        return 1;
    }

    TraceStats stats(paths);
    if (stats.ignored_monitor_paths() > 0) {
        // the aggregate sizes its device table by MAX_DEVICE_ENTRIES, so a
        // config larger than that cannot be represented -- say so instead
        // of silently showing a truncated device list
        std::cerr << "Warning: config lists more than " << MAX_DEVICE_ENTRIES
                  << " distinct paths; " << stats.ignored_monitor_paths()
                  << " entries are ignored" << std::endl;
    }
    TuiOptions opts;
    opts.refresh_ms = refresh_ms;
    TuiApp tui(stats, opts);
    // publish before registering the handlers: a signal may arrive the
    // instant the handler is installed (release store pairs with the
    // acquire load in the handler)
    tui_set_active_app(&tui);
    signal(SIGINT, tui_sig_handler);
    signal(SIGTERM, tui_sig_handler);

    std::atomic<bool> running{true};
    std::thread feeder;
    // Safe to share TraceStats across threads: on_event() and snapshot()
    // serialize on TraceStats' internal mutex, so the demo feeder writing
    // here and the UI thread taking snapshots cannot race.
    if (demo) {
        feeder = std::thread(tui_demo_feed, std::ref(stats), paths, std::ref(running));
    }

    tui.run();
    running = false;
    if (feeder.joinable()) {
        feeder.join();
    }
    // Undo the handler and the published pointer BEFORE the locals unwind:
    // TuiApp is destroyed before TraceStats, so a SIGTERM/SIGINT delivered
    // between run() returning and process exit would otherwise call
    // request_stop() on an already-destructed object (UAF). Restoring
    // SIG_DFL also gives systemd/operator a second stop signal the usual
    // "force-kill on repeat signal" semantics.
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    tui_set_active_app(nullptr);
    return 0;
}
