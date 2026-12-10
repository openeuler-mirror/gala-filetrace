// Unit tests for src/filetrace.cpp: handle_event() (both PostData and TUI
// stats modes), running_kernel_at_least(), and sig_handler().
//
// filetrace.cpp is compiled directly into the test binary (its main() is
// renamed via #define) so the static helpers and globals can be exercised
// without loading any eBPF program.
//
// This file is #included from test_postdata.cpp (it defines no main() of its
// own); its tests run via run_filetrace_*_tests().

#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/utsname.h>

#include "stats.hpp"
#define private public
#include "tui.hpp"
#undef private

#define main filetrace_main
#include "../src/filetrace.cpp"
#undef main

static struct event make_event(unsigned int pid, const char *cmd, const char *filename,
                               const char *dir1, int flag, unsigned int uid, unsigned int gid,
                               const char *dir2 = nullptr)
{
    struct event e;
    memset(&e, 0, sizeof(e));
    e.pid = pid;
    e.ppid = 1;
    strncpy(e.cmd, cmd, sizeof(e.cmd) - 1);
    std::string full;
    if (filename && filename[0] == '/') {
        full = filename;
    } else {
        const char *parts[] = {dir2, dir1, filename};
        for (const char *part : parts) {
            if (!part || part[0] == '\0' || (part[0] == '/' && part[1] == '\0')) {
                continue;
            }
            if (!full.empty()) {
                full.push_back('/');
            }
            full += part;
        }
        if (!full.empty() && full.front() != '/') {
            full.insert(full.begin(), '/');
        }
    }
    if (!full.empty()) {
        event_set_raw_path(&e, false, full, EVENT_PATH_OK);
    }
    e.flag = flag;
    e.uid = uid;
    e.gid = gid;
    e.i_ino = 100;
    return e;
}

static const DeviceStat *find_device(const StatsSnapshot &snap, const std::string &path)
{
    for (const auto &d : snap.devices) {
        if (d.path == path) {
            return &d;
        }
    }
    return nullptr;
}

static const ProcStat *find_proc(const StatsSnapshot &snap, unsigned int pid)
{
    for (const auto &p : snap.procs) {
        if (p.pid == pid) {
            return &p;
        }
    }
    return nullptr;
}

struct FiletraceTempDir {
    std::string path;
    FiletraceTempDir() {
        char tmpl[] = "/tmp/gala_test_filetrace_XXXXXX";
        char *dir = mkdtemp(tmpl);
        assert(dir != nullptr);
        path = dir;
    }
    ~FiletraceTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

static int run_filetrace_handle_event_tests()
{
    std::cout << "Running filetrace handle_event unit tests..." << std::endl;

    FiletraceTempDir tmp_dir;
    Logger::init(tmp_dir.path + "/filetrace.log", "info", 0);

    PostData post;
    // Single owner: PostData deletes exporter_ptr in its destructor, matching
    // the real exporter_start() path (no second unique_ptr owner).
    post.exporter_ptr = new PrometheusExporter("127.0.0.1:0", 30);
    post.cache_data = true;
    post.max_event_queue_size = 100;
    post.verbose = false;
    post.conf_list = {"/etc/hosts"};
    post.skip_processes = {};

    struct event e = make_event(100, "bash", "hosts", "etc", SYS_write, 0, 0);

    PostData *saved = postdata_i;
    postdata_i = nullptr;
    assert(handle_event(nullptr, &e, sizeof(struct event)) == -1);
    assert(handle_event(nullptr, nullptr, sizeof(struct event)) == -1);

    // malformed or undersized records are skipped (return 0) so ring_buffer__poll
    // keeps running instead of terminating the tracer
    postdata_i = &post;
    uint64_t dropped_before = g_invalid_events.load(std::memory_order_relaxed);
    assert(handle_event(nullptr, nullptr, sizeof(struct event)) == 0);
    assert(handle_event(nullptr, &e, EVENT_HDR_SIZE - 1) == 0);
    assert(handle_event(nullptr, &e, EVENT_HDR_SIZE + e.payload_len - 1) == 0);
    {
        struct event bad_payload = e;
        bad_payload.payload_len = EVENT_MAX_PAYLOAD + 1;
        assert(handle_event(nullptr, &bad_payload, sizeof(struct event)) == 0);

        struct event bad_meta = e;
        bad_meta.path.offset = static_cast<unsigned short>(bad_meta.payload_len);
        bad_meta.path.len = 1;
        assert(handle_event(nullptr, &bad_meta, sizeof(struct event)) == 0);

        struct event bad_base = e;
        bad_base.path.base_len = static_cast<unsigned short>(bad_base.path.len + 1);
        assert(handle_event(nullptr, &bad_base, sizeof(struct event)) == 0);
    }
    assert(g_invalid_events.load(std::memory_order_relaxed) == dropped_before + 6);
    assert(post.get_events_from_queue(10).size() == 0);

    // variable-length record matching exact EVENT_HDR_SIZE + payload_len is accepted
    post.verbose = true;
    assert(handle_event(nullptr, &e, EVENT_HDR_SIZE + e.payload_len) == 0);
    {
        auto arr = post.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 0);
    }

    // verbose + invalid: dropped by validation, so nothing is printed, sent
    // or cached (process_event() validates before dispatching any effect)
    struct event bad = make_event(200, "bash", "shadow", "etc", SYS_write, 0, 0);
    assert(handle_event(nullptr, &bad, sizeof(struct event)) == 0);
    {
        auto arr = post.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 0);
    }

    // non-verbose valid: full path send + cache_event
    post.verbose = false;
    assert(handle_event(nullptr, &e, sizeof(struct event)) == 0);
    {
        auto arr = post.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 1);
        assert(arr[0]["pid"] == 100);
    }

    // non-verbose valid SYS_renameat2: matched through the rebuilt (absolute)
    // destination path and cached
    struct event ren = make_event(300, "mv", "/etc/hosts", nullptr, SYS_renameat2, 0, 0);
    assert(handle_event(nullptr, &ren, EVENT_HDR_SIZE + ren.payload_len) == 0);
    {
        auto arr = post.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 1);
        assert(arr[0]["pid"] == 300);
        assert(arr[0]["file"] == "/etc/hosts");
        assert(arr[0]["filename"] == "/etc/hosts");
        assert(arr[0]["dir1"] == "");
    }

    // non-verbose valid SYS_truncate, SYS_chmod (on dotfile), SYS_chown
    post.conf_list = {"/etc/hosts", "/etc/.env"};
    struct event trunc_ev = make_event(301, "truncate", "hosts", "etc", SYS_truncate, 0, 0);
    struct event chmod_ev = make_event(302, "chmod", ".env", "etc", SYS_chmod, 0, 0);
    struct event chown_ev = make_event(303, "chown", "hosts", "etc", SYS_chown, 0, 0);
    assert(handle_event(nullptr, &trunc_ev, sizeof(struct event)) == 0);
    assert(handle_event(nullptr, &chmod_ev, sizeof(struct event)) == 0);
    assert(handle_event(nullptr, &chown_ev, sizeof(struct event)) == 0);
    {
        auto arr = post.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 3);
        assert(arr[0]["pid"] == 301 && arr[0]["syscall"] == "sys_enter_truncate");
        assert(arr[1]["pid"] == 302 && arr[1]["syscall"] == "sys_enter_chmod" && arr[1]["filename"] == ".env");
        assert(arr[2]["pid"] == 303 && arr[2]["syscall"] == "sys_enter_chown");
    }

    postdata_i = saved;
    std::cout << "All filetrace handle_event unit tests passed." << std::endl;
    return 0;
}

static int run_filetrace_tui_stats_tests()
{
    std::cout << "Running filetrace handle_event TUI stats unit tests..." << std::endl;

    PostData *saved_post = postdata_i;
    TraceStats *saved_stats = tui_stats;
    postdata_i = nullptr;

    // Configure "/etc" before "/etc/nginx" to verify nested events attribute
    // to the deepest matching path rather than the first entry in config order.
    TraceStats stats({"/etc", "/etc/nginx", "/var/log/app.log"});
    tui_stats = &stats;

    struct event e_hosts = make_event(401, "vim", "hosts", "etc", SYS_write, 0, 0);

    assert(handle_event(nullptr, nullptr, sizeof(struct event)) == 0);
    assert(handle_event(nullptr, &e_hosts, EVENT_HDR_SIZE - 1) == 0);
    assert(handle_event(nullptr, &e_hosts, EVENT_HDR_SIZE + e_hosts.payload_len - 1) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 0);
        assert(snap.dropped_events == 0);
    }

    // Event under /etc attributes to /etc
    assert(handle_event(nullptr, &e_hosts, sizeof(struct event)) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 1);
        assert(snap.dropped_events == 0);
        const DeviceStat *etc_dev = find_device(snap, "/etc");
        const DeviceStat *nginx_dev = find_device(snap, "/etc/nginx");
        assert(etc_dev != nullptr && etc_dev->ops == 1 && etc_dev->writes == 1);
        assert(nginx_dev != nullptr && nginx_dev->ops == 0);
        const ProcStat *proc = find_proc(snap, 401);
        assert(proc != nullptr && proc->ops == 1);
        assert(proc->per_file && proc->per_file->at("/etc") == 1);
    }

    // Event under /etc/nginx attributes to deepest match /etc/nginx, not /etc
    struct event e_nginx = make_event(402, "nginx", "nginx.conf", "nginx", SYS_write, 0, 0, "etc");
    assert(handle_event(nullptr, &e_nginx, sizeof(struct event)) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 2);
        assert(snap.dropped_events == 0);
        const DeviceStat *etc_dev = find_device(snap, "/etc");
        const DeviceStat *nginx_dev = find_device(snap, "/etc/nginx");
        assert(etc_dev != nullptr && etc_dev->ops == 1);
        assert(nginx_dev != nullptr && nginx_dev->ops == 1 && nginx_dev->writes == 1);
        const ProcStat *proc = find_proc(snap, 402);
        assert(proc != nullptr && proc->ops == 1);
        assert(proc->per_file && proc->per_file->at("/etc/nginx") == 1);
        assert(proc->per_file->count("/etc") == 0);
    }

    // Rename with absolute destination bypasses source dir1 and attributes to /etc/nginx
    struct event e_ren = make_event(403, "mv", "/etc/nginx/site.conf", "tmp", SYS_renameat2, 0, 0);
    assert(handle_event(nullptr, &e_ren, sizeof(struct event)) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 3);
        assert(snap.dropped_events == 0);
        const DeviceStat *nginx_dev = find_device(snap, "/etc/nginx");
        assert(nginx_dev != nullptr && nginx_dev->ops == 2 && nginx_dev->renames == 1);
    }

    // Single-component path "/app.log" must NOT misattribute to /var/log/app.log
    // (basename fallback removed to prevent truncated/root-level false positives)
    struct event e_base = make_event(404, "logger", "/app.log", nullptr, SYS_write, 0, 0);
    assert(handle_event(nullptr, &e_base, EVENT_HDR_SIZE + e_base.payload_len) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 3);
        assert(snap.dropped_events == 1);
        const DeviceStat *app_dev = find_device(snap, "/var/log/app.log");
        assert(app_dev != nullptr && app_dev->ops == 0);
    }

    // Unmatched paths (unrelated path and component-boundary prefix trap) count as dropped
    struct event e_unmatched1 = make_event(405, "cat", "other", "tmp", SYS_NR_MAX, 0, 0);
    struct event e_unmatched2 = make_event(406, "cat", "hosts", "etcetera", SYS_NR_MAX, 0, 0);
    assert(handle_event(nullptr, &e_unmatched1, EVENT_HDR_SIZE + e_unmatched1.payload_len) == 0);
    assert(handle_event(nullptr, &e_unmatched2, EVENT_HDR_SIZE + e_unmatched2.payload_len) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 3);
        assert(snap.dropped_events == 3);
        assert(find_device(snap, "/tmp/other") == nullptr);
        assert(find_device(snap, "/etcetera/hosts") == nullptr);
        assert(find_proc(snap, 405) == nullptr);
        assert(find_proc(snap, 406) == nullptr);
    }

    // Unrebuildable (empty path) event also counts as dropped
    struct event e_empty = make_event(407, "cat", "", nullptr, SYS_write, 0, 0);
    assert(handle_event(nullptr, &e_empty, EVENT_HDR_SIZE + e_empty.payload_len) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 3);
        assert(snap.dropped_events == 4);
    }

    // SYS_truncate -> writes, SYS_chmod & SYS_chown -> others in TUI mode
    struct event e_trunc = make_event(408, "truncate", "hosts", "etc", SYS_truncate, 0, 0);
    struct event e_chmod = make_event(409, "chmod", "nginx.conf", "nginx", SYS_chmod, 0, 0, "etc");
    struct event e_chown = make_event(410, "chown", "nginx.conf", "nginx", SYS_chown, 0, 0, "etc");
    assert(handle_event(nullptr, &e_trunc, EVENT_HDR_SIZE + e_trunc.payload_len) == 0);
    assert(handle_event(nullptr, &e_chmod, EVENT_HDR_SIZE + e_chmod.payload_len) == 0);
    assert(handle_event(nullptr, &e_chown, EVENT_HDR_SIZE + e_chown.payload_len) == 0);
    {
        StatsSnapshot snap = stats.snapshot();
        assert(snap.total_events == 6);
        assert(snap.dropped_events == 4);
        const DeviceStat *etc_dev = find_device(snap, "/etc");
        const DeviceStat *nginx_dev = find_device(snap, "/etc/nginx");
        assert(etc_dev != nullptr && etc_dev->ops == 2 && etc_dev->writes == 2);
        assert(nginx_dev != nullptr && nginx_dev->ops == 4 && nginx_dev->others == 2);
    }

    postdata_i = saved_post;
    tui_stats = saved_stats;
    std::cout << "All filetrace handle_event TUI stats unit tests passed." << std::endl;
    return 0;
}

static int run_filetrace_kernel_version_tests()
{
    std::cout << "Running filetrace running_kernel_at_least unit tests..." << std::endl;

    struct utsname info;
    assert(uname(&info) == 0);
    int cur_major = 0;
    int cur_minor = 0;
    assert(std::sscanf(info.release, "%d.%d", &cur_major, &cur_minor) == 2);

    // Exact running version matches
    assert(running_kernel_at_least(cur_major, cur_minor) == true);

    // Same major, lower minor matches
    if (cur_minor > 0) {
        assert(running_kernel_at_least(cur_major, cur_minor - 1) == true);
    }
    assert(running_kernel_at_least(cur_major, -1) == true);

    // Lower major matches regardless of wanted minor
    assert(running_kernel_at_least(cur_major - 1, cur_minor + 99) == true);
    assert(running_kernel_at_least(0, 0) == true);

    // Higher minor on same major or higher major does not match
    assert(running_kernel_at_least(cur_major, cur_minor + 1) == false);
    assert(running_kernel_at_least(cur_major + 1, 0) == false);

    // Matches the (6, 6) fentry cutoff used by select_kernel_version_probes()
    bool expected_6_6 = (cur_major > 6) || (cur_major == 6 && cur_minor >= 6);
    assert(running_kernel_at_least(6, 6) == expected_6_6);

    std::cout << "All filetrace running_kernel_at_least unit tests passed." << std::endl;
    return 0;
}

static int run_filetrace_notify_probe_tests()
{
    std::cout << "Running filetrace choose_path_attr_probe unit tests..." << std::endl;

    assert(choose_path_attr_probe(true, true) == PathAttrProbe::Fentry);
    assert(choose_path_attr_probe(true, false) == PathAttrProbe::Kprobe);
    assert(choose_path_attr_probe(false, true) == PathAttrProbe::None);
    assert(choose_path_attr_probe(false, false) == PathAttrProbe::None);

    std::cout << "All filetrace choose_path_attr_probe unit tests passed." << std::endl;
    return 0;
}

static int run_filetrace_sig_handler_tests()
{
    std::cout << "Running filetrace sig_handler unit tests..." << std::endl;

    bool saved_running = tui_running.load();
    TuiApp *saved_tui = g_tui.load(std::memory_order_acquire);

    // When g_tui is null, sig_handler sets tui_running = false without crashing
    tui_running.store(true);
    g_tui.store(nullptr, std::memory_order_release);
    sig_handler(SIGINT);
    assert(tui_running.load() == false);
    assert(g_tui.load(std::memory_order_acquire) == nullptr);

    // When g_tui is published, sig_handler also calls g_tui->request_stop()
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp tui(stats, opts);
    assert(tui.running_.load() == true);

    tui_running.store(true);
    g_tui.store(&tui, std::memory_order_release);
    sig_handler(SIGTERM);
    assert(tui_running.load() == false);
    assert(tui.running_.load() == false);

    g_tui.store(saved_tui, std::memory_order_release);
    tui_running.store(saved_running);
    std::cout << "All filetrace sig_handler unit tests passed." << std::endl;
    return 0;
}

static int run_filetrace_sighup_reload_tests()
{
    std::cout << "Running filetrace SIGHUP hot-reload unit tests..." << std::endl;

    bool saved_running = tui_running.load();
    bool saved_reload = g_reload_requested.load(std::memory_order_acquire);
    PostData *saved_post = postdata_i;
    Logger::Level saved_level = Logger::get_level();

    const std::string cfg_path = "/tmp/gala_test_filetrace_sighup_" + std::to_string(getpid()) + ".json";
    auto write_cfg = [&](const std::string &content) {
        std::ofstream ofs(cfg_path, std::ios::trunc);
        assert(ofs.good());
        ofs << content;
    };

    write_cfg(R"({
        "config_list": ["/etc/hosts"],
        "skip_processes_list": ["bash"],
        "log_level": "info",
        "host_id": "h1",
        "domain_name": "d1",
        "ragdoll_api": "http://127.0.0.1:8080/api"
    })");

    PostData post;
    post.config_json = cfg_path;
    assert(post.load_config(cfg_path) == 0);
    Logger::set_level("info");

    // sighup_handler sets g_reload_requested without stopping tui_running
    tui_running.store(true);
    g_reload_requested.store(false, std::memory_order_release);
    sighup_handler(SIGHUP);
    assert(tui_running.load() == true);
    assert(g_reload_requested.load(std::memory_order_acquire) == true);

    // process_pending_reload consumes flag and reloads config once
    write_cfg(R"({
        "config_list": ["/etc/passwd"],
        "skip_processes_list": ["systemd"],
        "log_level": "debug",
        "host_id": "h1",
        "domain_name": "d1",
        "ragdoll_api": "http://127.0.0.1:8080/api"
    })");

    postdata_i = &post;
    assert(process_pending_reload() == true);
    assert(g_reload_requested.load(std::memory_order_acquire) == false);
    assert(post.conf_list == std::vector<std::string>{"/etc/passwd"});
    assert(post.skip_processes == std::vector<std::string>{"systemd"});
    assert(post.log_level == "debug");
    assert(Logger::get_level() == Logger::DEBUG);

    // Without a new signal, a second call returns false and does not reload again
    write_cfg(R"({
        "config_list": ["/etc/group"],
        "skip_processes_list": [],
        "log_level": "error",
        "host_id": "h1",
        "domain_name": "d1",
        "ragdoll_api": "http://127.0.0.1:8080/api"
    })");
    assert(process_pending_reload() == false);
    assert(post.conf_list == std::vector<std::string>{"/etc/passwd"});
    assert(Logger::get_level() == Logger::DEBUG);

    // Null postdata_i still consumes the flag safely
    postdata_i = nullptr;
    sighup_handler(SIGHUP);
    assert(process_pending_reload() == true);
    assert(g_reload_requested.load(std::memory_order_acquire) == false);

    unlink(cfg_path.c_str());
    postdata_i = saved_post;
    g_reload_requested.store(saved_reload, std::memory_order_release);
    tui_running.store(saved_running);
    const char *level_name = (saved_level == Logger::DEBUG) ? "debug" :
                             (saved_level == Logger::WARN)  ? "warn" :
                             (saved_level == Logger::ERROR) ? "error" : "info";
    Logger::set_level(level_name);

    std::cout << "All filetrace SIGHUP hot-reload unit tests passed." << std::endl;
    return 0;
}
