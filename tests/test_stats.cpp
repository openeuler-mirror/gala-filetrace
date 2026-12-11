#undef NDEBUG  // keep every assert active even if built with -DNDEBUG
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>

#include "stats.hpp"
#include "event_path.hpp"

static struct event make_event(unsigned int pid, const char *cmd,
                               const char *path, int flag)
{
    struct event e;
    memset(&e, 0, sizeof(e));
    e.pid = pid;
    e.ppid = 1;
    e.uid = 1000;
    snprintf(e.cmd, sizeof(e.cmd), "%s", cmd);
    if (path && path[0] != '\0') {
        event_set_raw_path(&e, false, path, EVENT_PATH_OK);
    }
    e.flag = flag;
    return e;
}

static void append_rev_comp(char *buf, unsigned int &pos, const char *comp)
{
    unsigned char len = static_cast<unsigned char>(strlen(comp));
    buf[pos++] = static_cast<char>(len);
    memcpy(buf + pos, comp, len);
    pos += len;
}

static void test_event_path_rebuild()
{
    struct event e;
    memset(&e, 0, sizeof(e));
    e.flag = SYS_write;
    unsigned int pos = 0;
    append_rev_comp(e.payload, pos, "hosts");
    append_rev_comp(e.payload, pos, "etc");
    e.payload_len = pos;
    e.path.offset = 0;
    e.path.len = static_cast<unsigned short>(pos);
    e.path.flags = EVENT_PATH_F_REV_COMPS;
    e.path.status = EVENT_PATH_OK;

    std::string path = TraceStats::event_path(e);
    assert(path == "/etc/hosts");
    std::cout << "test_event_path_rebuild passed" << std::endl;
}

static void test_event_path_absolute_filename()
{
    struct event e = make_event(1, "test", "/tmp/newname", SYS_rename);
    assert(TraceStats::event_path(e) == "/tmp/newname");
    std::cout << "test_event_path_absolute_filename passed" << std::endl;
}

static void test_event_path_root()
{
    // Unset status returns "" so on_event() counts it as dropped
    struct event e = make_event(1, "test", "", SYS_write);
    assert(TraceStats::event_path(e) == "");

    // Explicit non-OK statuses (TRUNCATED, ERROR, OUT_OF_ROOT) also return ""
    struct event trunc_ev = make_event(1, "test", "/etc/hosts", SYS_write);
    trunc_ev.path.status = EVENT_PATH_TRUNCATED;
    assert(TraceStats::event_path(trunc_ev) == "");
    trunc_ev.path.status = EVENT_PATH_ERROR;
    assert(TraceStats::event_path(trunc_ev) == "");
    trunc_ev.path.status = EVENT_PATH_OUT_OF_ROOT;
    assert(TraceStats::event_path(trunc_ev) == "");
    std::cout << "test_event_path_root passed" << std::endl;
}

static void test_event_path_empty_and_relative()
{
    struct event empty_ev = make_event(1, "test", "", SYS_write);
    assert(TraceStats::event_path(empty_ev) == "");

    // BASE_REL: reverse base dir ("etc") + relative raw ("hosts") -> "/etc/hosts"
    struct event rel_ev;
    memset(&rel_ev, 0, sizeof(rel_ev));
    rel_ev.flag = SYS_unlinkat;
    unsigned int pos = 0;
    append_rev_comp(rel_ev.payload, pos, "etc");
    unsigned short base_len = static_cast<unsigned short>(pos);
    const char *rel = "hosts";
    memcpy(rel_ev.payload + pos, rel, strlen(rel));
    pos += static_cast<unsigned int>(strlen(rel));
    rel_ev.payload_len = pos;
    rel_ev.path.offset = 0;
    rel_ev.path.base_len = base_len;
    rel_ev.path.len = static_cast<unsigned short>(pos);
    rel_ev.path.flags = EVENT_PATH_F_BASE_REL;
    rel_ev.path.status = EVENT_PATH_OK;
    assert(TraceStats::event_path(rel_ev) == "/etc/hosts");

    // BASE_REL with root base (base_len == 0) + "hosts" -> "/hosts"
    struct event root_rel;
    memset(&root_rel, 0, sizeof(root_rel));
    memcpy(root_rel.payload, rel, strlen(rel));
    root_rel.payload_len = static_cast<unsigned int>(strlen(rel));
    root_rel.path.offset = 0;
    root_rel.path.base_len = 0;
    root_rel.path.len = static_cast<unsigned short>(strlen(rel));
    root_rel.path.flags = EVENT_PATH_F_BASE_REL;
    root_rel.path.status = EVENT_PATH_OK;
    assert(TraceStats::event_path(root_rel) == "/hosts");
    std::cout << "test_event_path_empty_and_relative passed" << std::endl;
}

static void test_aggregation()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");
    stats.on_event(e, "/etc/hosts");

    struct event e2 = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e2, "/etc/hosts");

    struct event e3 = make_event(200, "vim", "hosts", SYS_unlinkat);
    stats.on_event(e3, "/etc/hosts");

    // empty path means unmatched/unmonitored, counts as dropped
    stats.on_event(e3, "");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.total_events == 4);
    assert(snap.dropped_events == 1);

    assert(snap.procs.size() == 2);
    // procs keyed by pid, order is ascending pid in the map
    assert(snap.procs[0].pid == 100);
    assert(snap.procs[0].ops == 3);
    assert(snap.procs[0].cmd == "bash");
    assert(snap.procs[0].per_file->at("/etc/hosts") == 3);
    assert(snap.procs[1].pid == 200);
    assert(snap.procs[1].ops == 1);

    assert(snap.devices.size() == 1);
    assert(snap.devices[0].path == "/etc/hosts");
    assert(snap.devices[0].ops == 4);
    assert(snap.devices[0].writes == 3);
    assert(snap.devices[0].unlinks == 1);
    assert(snap.devices[0].renames == 0);
    std::cout << "test_aggregation passed" << std::endl;
}

static void test_trailing_slash_normalized()
{
    TraceStats stats({"/etc/hosts/"});
    assert(stats.monitor_paths()[0] == "/etc/hosts");

    struct event e = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");
    stats.on_event(e, "/etc/hosts/");
    stats.on_event(e, "/etc/hosts///");
    stats.on_event(e, "/var/log/test/");
    stats.on_event(e, "/var/log/test");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() == 2);
    assert(snap.devices[0].path == "/etc/hosts");
    assert(snap.devices[0].ops == 3);
    assert(snap.devices[1].path == "/var/log/test");
    assert(snap.devices[1].ops == 2);
    assert(snap.procs.size() == 1);
    assert(snap.procs[0].per_file->at("/etc/hosts") == 3);
    assert(snap.procs[0].per_file->at("/var/log/test") == 2);
    std::cout << "test_trailing_slash_normalized passed" << std::endl;
}

static void test_duplicate_monitor_paths_dedup()
{
    TraceStats stats({"/etc/hosts", "/etc/hosts/", "/etc/hosts"});
    assert(stats.monitor_paths().size() == 1);
    assert(stats.monitor_paths()[0] == "/etc/hosts");
    assert(stats.ignored_monitor_paths() == 0);

    StatsSnapshot initial = stats.snapshot();
    assert(initial.devices.size() == 1);
    assert(initial.devices[0].path == "/etc/hosts");

    struct event e = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts/");
    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].ops == 1);
    std::cout << "test_duplicate_monitor_paths_dedup passed" << std::endl;
}

static void test_root_monitor_path()
{
    TraceStats stats({"/", "///"});
    assert(stats.monitor_paths().size() == 1);
    assert(stats.monitor_paths()[0] == "/");
    assert(stats.ignored_monitor_paths() == 0);

    struct event e = make_event(100, "bash", "", SYS_write);
    stats.on_event(e, "/");
    stats.on_event(e, "///");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.total_events == 2);
    assert(snap.dropped_events == 0);
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].path == "/");
    assert(snap.devices[0].ops == 2);
    assert(snap.procs.size() == 1);
    assert(snap.procs[0].per_file->size() == 1);
    assert(snap.procs[0].per_file->at("/") == 2);
    std::cout << "test_root_monitor_path passed" << std::endl;
}

static void test_copy_file_range_is_write()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "cp", "hosts", SYS_copy_file_range);
    stats.on_event(e, "/etc/hosts");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].writes == 1);
    assert(snap.devices[0].others == 0);
    std::cout << "test_copy_file_range_is_write passed" << std::endl;
}

static void test_truncate_chmod_chown_classification()
{
    TraceStats stats({"/etc/hosts", "/etc/.env"});

    struct event e_trunc = make_event(101, "truncate", "/etc/hosts", SYS_truncate);
    assert(TraceStats::event_path(e_trunc) == "/etc/hosts");
    stats.on_event(e_trunc, "/etc/hosts");

    struct event e_chmod = make_event(102, "chmod", "/etc/.env", SYS_chmod);
    assert(TraceStats::event_path(e_chmod) == "/etc/.env");
    stats.on_event(e_chmod, "/etc/hosts");

    struct event e_chown = make_event(103, "chown", "/etc/hosts", SYS_chown);
    stats.on_event(e_chown, "/etc/hosts");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.total_events == 3);
    assert(snap.dropped_events == 0);
    const DeviceStat *hosts = nullptr;
    for (const auto &d : snap.devices) {
        if (d.path == "/etc/hosts") {
            hosts = &d;
            break;
        }
    }
    assert(hosts != nullptr);
    assert(hosts->ops == 3);
    assert(hosts->writes == 1);
    assert(hosts->unlinks == 0);
    assert(hosts->renames == 0);
    assert(hosts->others == 2);
    std::cout << "test_truncate_chmod_chown_classification passed" << std::endl;
}

static void test_classification()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "mv", "hosts", SYS_rename);
    stats.on_event(e, "/etc/hosts");
    struct event e2 = make_event(100, "mv", "hosts", SYS_renameat);
    stats.on_event(e2, "/etc/hosts");
    struct event e3 = make_event(100, "mv", "hosts", SYS_renameat2);
    stats.on_event(e3, "/etc/hosts");
    struct event e4 = make_event(100, "sh", "hosts", SYS_NR_MAX);
    stats.on_event(e4, "/etc/hosts");
    struct event e5 = make_event(100, "sh", "hosts", SYS_NR_MAX);
    stats.on_event(e5, "/etc/hosts");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].renames == 3);
    assert(snap.devices[0].others == 2);
    std::cout << "test_classification passed" << std::endl;
}

static void test_cmd_full_16_bytes_no_nul()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "", "hosts", SYS_write);
    static_assert(sizeof(e.cmd) == 16, "unexpected e.cmd size");
    const char cmd1[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                           '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    memcpy(e.cmd, cmd1, sizeof(e.cmd));
    stats.on_event(e, "/etc/hosts");
    stats.on_event(e, "/etc/hosts");

    StatsSnapshot snap1 = stats.snapshot();
    assert(snap1.procs.size() == 1);
    assert(snap1.procs[0].cmd.size() == 16);
    assert(snap1.procs[0].cmd == "0123456789abcdef");

    const char cmd2[16] = {'f', 'e', 'd', 'c', 'b', 'a', '9', '8',
                           '7', '6', '5', '4', '3', '2', '1', '0'};
    memcpy(e.cmd, cmd2, sizeof(e.cmd));
    stats.on_event(e, "/etc/hosts");

    StatsSnapshot snap2 = stats.snapshot();
    assert(snap2.procs[0].cmd.size() == 16);
    assert(snap2.procs[0].cmd == "fedcba9876543210");
    assert(snap2.procs[0].ops == 3);
    std::cout << "test_cmd_full_16_bytes_no_nul passed" << std::endl;
}

static void test_last_active_ms()
{
    TraceStats stats({"/etc/hosts"});
    StatsSnapshot initial = stats.snapshot();
    assert(initial.devices.size() == 1);
    assert(initial.devices[0].last_active_ms == 0);

    struct event e = make_event(100, "bash", "hosts", SYS_write);
    uint64_t before = TraceStats::now_ms();
    assert(before > 0);
    stats.on_event(e, "/etc/hosts");
    uint64_t after = TraceStats::now_ms();
    assert(after >= before);

    StatsSnapshot snap1 = stats.snapshot();
    assert(snap1.procs[0].last_active_ms >= before);
    assert(snap1.procs[0].last_active_ms <= after);
    assert(snap1.devices[0].last_active_ms == snap1.procs[0].last_active_ms);

    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    stats.on_event(e, "/etc/hosts");
    uint64_t after2 = TraceStats::now_ms();

    StatsSnapshot snap2 = stats.snapshot();
    assert(snap2.procs[0].last_active_ms > snap1.procs[0].last_active_ms);
    assert(snap2.procs[0].last_active_ms <= after2);
    assert(snap2.devices[0].last_active_ms == snap2.procs[0].last_active_ms);
    std::cout << "test_last_active_ms passed" << std::endl;
}

static void test_cmd_refresh_on_exec()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");
    stats.on_event(e, "/etc/hosts");

    // same pid re-executes into a new name; snapshot must not go stale
    struct event e2 = make_event(100, "python", "hosts", SYS_write);
    stats.on_event(e2, "/etc/hosts");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.procs.size() == 1);
    // display shows the latest name; counters stay accumulated (cmd is a
    // thread comm, the key is tgid — no process identity to reset on)
    assert(snap.procs[0].cmd == "python");
    assert(snap.procs[0].ops == 3);
    assert(snap.procs[0].per_file->at("/etc/hosts") == 3);
    std::cout << "test_cmd_refresh_on_exec passed" << std::endl;
}

static void test_per_file_capped()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(100, "walk", "hosts", SYS_write);
    // monitored path gets a single hit; without the protection veto the
    // flood below (all count 1) would trim it away first
    stats.on_event(e, "/etc/hosts");
    for (int i = 0; i < 1100; i++) {
        stats.on_event(e, "/wander/path" + std::to_string(i));
    }

    StatsSnapshot snap = stats.snapshot();
    assert(snap.procs.size() == 1);
    assert(snap.procs[0].per_file->size() <= MAX_PER_FILE_ENTRIES);
    // the configured monitor path must survive the trim with its count
    assert(snap.procs[0].per_file->count("/etc/hosts") == 1);
    assert(snap.procs[0].per_file->at("/etc/hosts") == 1);
    std::cout << "test_per_file_capped passed" << std::endl;
}

static void test_per_file_cap_with_protected_entries()
{
    // one process touching nothing but configured paths: the veto rejects
    // every entry, so only the fallback trim can enforce the cap
    std::vector<std::string> paths;
    for (size_t i = 0; i < MAX_PER_FILE_ENTRIES + 64; i++) {
        paths.push_back("/mon/" + std::to_string(i));
    }
    TraceStats stats(paths);

    struct event e = make_event(7, "walker", "hosts", SYS_write);
    for (const auto &p : paths) {
        stats.on_event(e, p);
    }

    StatsSnapshot snap = stats.snapshot();
    assert(snap.procs.size() == 1);
    assert(snap.procs[0].per_file->size() <= MAX_PER_FILE_ENTRIES);
    std::cout << "test_per_file_cap_with_protected_entries passed" << std::endl;
}

static void test_per_file_budget_with_protected_entries()
{
    // same fan-out as test_per_file_global_budget, but every path is a
    // configured one. The veto can never satisfy the budget here, so the
    // last-resort sweep has to drop protected entries -- otherwise the
    // budget would stay unreachable and every event would redo the pass.
    std::vector<std::string> paths;
    for (int i = 0; i < 200; i++) {
        paths.push_back("/mon/path/" + std::to_string(i));
    }
    TraceStats stats(paths);

    for (unsigned int pid = 1; pid <= 200; pid++) {
        struct event ev = make_event(pid, "walker", "hosts", SYS_write);
        for (const auto &p : paths) {
            stats.on_event(ev, p);
        }
    }

    StatsSnapshot snap = stats.snapshot();
    size_t total = 0;
    for (const auto &p : snap.procs) {
        assert(p.per_file->size() <= MAX_PER_FILE_ENTRIES);
        total += p.per_file->size();
    }
    assert(total <= MAX_TOTAL_PER_FILE_ENTRIES);
    std::cout << "test_per_file_budget_with_protected_entries passed ("
              << total << " entries)" << std::endl;
}

static void test_event_path_multi_dir()
{
    struct event e;
    memset(&e, 0, sizeof(e));
    e.flag = SYS_write;
    unsigned int pos = 0;
    append_rev_comp(e.payload, pos, "file.txt");
    append_rev_comp(e.payload, pos, "dir1");
    append_rev_comp(e.payload, pos, "dir2");
    append_rev_comp(e.payload, pos, "dir3");
    append_rev_comp(e.payload, pos, "dir4");
    e.payload_len = pos;
    e.path.offset = 0;
    e.path.len = static_cast<unsigned short>(pos);
    e.path.flags = EVENT_PATH_F_REV_COMPS;
    e.path.status = EVENT_PATH_OK;
    assert(TraceStats::event_path(e) == "/dir4/dir3/dir2/dir1/file.txt");
    std::cout << "test_event_path_multi_dir passed" << std::endl;
}

// The snapshot cache must be usable from the very first call: an empty
// snapshot before any event, then a snapshot that sees the first event,
// then a cache hit that reports the same view. This exercises the gen_ 0
// -> 1 transition against the "never published" cache sentinel.
static void test_cache_first_use()
{
    TraceStats stats({"/etc/hosts"});

    StatsSnapshot empty = stats.snapshot();
    // no event yet: only the seeded configured path, no process rows
    assert(empty.procs.empty());
    assert(empty.devices.size() == 1);
    assert(empty.devices[0].ops == 0);
    assert(empty.total_events == 0 && empty.dropped_events == 0);

    // the empty snapshot must not be served after a mutation
    struct event e = make_event(100, "bash", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");

    StatsSnapshot snap = stats.snapshot();
    assert(snap.total_events == 1);
    assert(snap.devices.size() == 1 && snap.devices[0].ops == 1);
    assert(snap.procs.size() == 1);

    // a second call hits the published generation and sees the same view
    StatsSnapshot again = stats.snapshot();
    assert(again.total_events == snap.total_events);
    assert(again.dropped_events == snap.dropped_events);
    assert(again.devices.size() == snap.devices.size());
    assert(again.procs.size() == snap.procs.size());
    std::cout << "test_cache_first_use passed" << std::endl;
}

static void test_empty_monitor_path_ignored()
{
    // an empty configured path is skipped, not normalized to "/"
    TraceStats stats({""});
    assert(stats.monitor_paths().empty());

    struct event e = make_event(1, "t", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");
    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].path == "/etc/hosts");
    std::cout << "test_empty_monitor_path_ignored passed" << std::endl;
}

static void test_table_eviction()
{
    TraceStats stats({"/etc/hosts"});

    struct event e = make_event(1, "init", "hosts", SYS_write);
    stats.on_event(e, "/etc/hosts");

    // flood with fresh pids/paths to overflow both tables; the pre-seeded
    // least recently active entries must be evicted, not the current one
    for (unsigned int pid = 2; pid < 10 + MAX_PROC_ENTRIES; pid++) {
        struct event e2 = make_event(pid, "p", "hosts", SYS_write);
        std::string path = "/path" + std::to_string(pid);
        stats.on_event(e2, path);
    }

    StatsSnapshot snap = stats.snapshot();
    assert(snap.procs.size() <= MAX_PROC_ENTRIES);
    assert(snap.devices.size() <= MAX_DEVICE_ENTRIES);

    // pid 1 was the oldest and must have been evicted
    for (const auto &p : snap.procs) {
        assert(p.pid != 1);
    }
    // the configured monitor path is protected from eviction
    bool found = false;
    for (const auto &d : snap.devices) {
        if (d.path == "/etc/hosts") {
            found = true;
        }
    }
    assert(found);
    std::cout << "test_table_eviction passed" << std::endl;
}

static void test_devices_cap_under_config_saturation()
{
    // the configured set alone saturates devices_: every entry is
    // veto-protected, so the veto-respecting sweep can free nothing and
    // eviction must degrade to plain LRU or the cap would be defeated
    std::vector<std::string> paths;
    paths.reserve(MAX_DEVICE_ENTRIES);
    for (size_t i = 0; i < MAX_DEVICE_ENTRIES; i++) {
        paths.push_back("/cfg" + std::to_string(i));
    }
    TraceStats stats(paths);
    assert(stats.snapshot().devices.size() == MAX_DEVICE_ENTRIES);

    // flood with fresh unconfigured paths; enough of them to run the
    // degradation sweep several times (it trims back to 7/8 of the cap,
    // so the table refills and saturates again every cap/8 insertions)
    for (unsigned int pid = 2; pid < 700; pid++) {
        struct event e = make_event(pid, "p", "hosts", SYS_write);
        stats.on_event(e, "/new" + std::to_string(pid));
        if (pid % 64 == 0) {
            // spot-check the cap mid-flood: it must never be exceeded
            assert(stats.snapshot().devices.size() <= MAX_DEVICE_ENTRIES);
        }
    }

    // a configured path touched again becomes recently active and must
    // survive further degradation sweeps
    struct event rewarm = make_event(100000, "w", "cfg0", SYS_write);
    stats.on_event(rewarm, "/cfg0");
    for (unsigned int pid = 200000; pid < 200000 + 300; pid++) {
        struct event e = make_event(pid, "p", "hosts", SYS_write);
        stats.on_event(e, "/new2" + std::to_string(pid));
    }

    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() <= MAX_DEVICE_ENTRIES);
    bool cfg0 = false;
    size_t unconfigured = 0;
    for (const auto &d : snap.devices) {
        if (d.path == "/cfg0") {
            cfg0 = true;
        }
        if (d.path.rfind("/cfg", 0) != 0) {
            unconfigured++;
        }
    }
    assert(cfg0);
    // the degradation must actually admit unconfigured entries, not just
    // silently drop every event on an unconfigured path
    assert(unconfigured > 0);
    std::cout << "test_devices_cap_under_config_saturation passed" << std::endl;
}

static void test_device_eviction_prefers_unconfigured_when_config_saturates()
{
    // Configured set saturates the device table exactly. Seeded configured
    // paths all carry last_seq == 0, so a veto-blind LRU sweep evicts them
    // before any newer unconfigured entry. Once at least one unconfigured
    // entry exists, it must be the preferred victim instead.
    std::vector<std::string> paths;
    paths.reserve(MAX_DEVICE_ENTRIES);
    for (size_t i = 0; i < MAX_DEVICE_ENTRIES; i++) {
        paths.push_back("/cfg" + std::to_string(i));
    }
    TraceStats stats(paths);
    assert(stats.snapshot().devices.size() == MAX_DEVICE_ENTRIES);

    // Feed many distinct unconfigured paths; each batch triggers an eviction.
    for (unsigned int pid = 2; pid < 2 + MAX_DEVICE_ENTRIES / 2; pid++) {
        struct event e = make_event(pid, "p", "hosts", SYS_write);
        stats.on_event(e, "/new" + std::to_string(pid));
    }

    StatsSnapshot snap = stats.snapshot();
    assert(snap.devices.size() <= MAX_DEVICE_ENTRIES);
    size_t configured = 0;
    for (const auto &d : snap.devices) {
        if (d.path.rfind("/cfg", 0) == 0) {
            configured++;
        }
    }
    // Only the very first sweep (when no unconfigured entry existed yet) may
    // evict configured paths. Later sweeps must prefer unconfigured entries,
    // so the vast majority of configured paths survive. The broken
    // size() > monitor_paths_.size() guard skipped that preference and let
    // plain LRU keep evicting cold configured paths.
    assert(configured > MAX_DEVICE_ENTRIES * 3 / 4);
    std::cout << "test_device_eviction_prefers_unconfigured_when_config_saturates passed"
              << std::endl;
}

static void test_concurrent_access()
{
    TraceStats stats({"/etc/hosts"});

    const int kThreads = 4;
    const int kEvents = 2000;

    std::atomic<bool> stop{false};
    std::thread reader([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            StatsSnapshot snap = stats.snapshot();
            uint64_t ops_sum = 0;
            for (const auto &p : snap.procs) {
                ops_sum += p.ops;
            }
            // snapshot internal consistency: per-process ops can never
            // exceed the total events counted so far
            assert(ops_sum <= snap.total_events);
            uint64_t dev_ops = 0;
            for (const auto &d : snap.devices) {
                dev_ops += d.ops;
            }
            assert(dev_ops <= snap.total_events);
        }
    });

    std::vector<std::thread> writers;
    for (int t = 0; t < kThreads; t++) {
        writers.emplace_back([&stats, t]() {
            unsigned int pid = 1000 + (unsigned int)t;
            for (int i = 0; i < kEvents; i++) {
                struct event e = make_event(pid, "worker", "hosts", SYS_write);
                stats.on_event(e, "/etc/hosts");
            }
        });
    }
    for (auto &th : writers) {
        th.join();
    }
    stop = true;
    reader.join();

    StatsSnapshot snap = stats.snapshot();
    assert(snap.total_events == (uint64_t)kThreads * kEvents);
    assert(snap.dropped_events == 0);
    assert(snap.procs.size() == (size_t)kThreads);
    assert(snap.devices.size() == 1);
    assert(snap.devices[0].ops == (uint64_t)kThreads * kEvents);
    std::cout << "test_concurrent_access passed" << std::endl;
}

static void test_per_file_global_budget()
{
    // the per-process cap alone allows MAX_PROC_ENTRIES x MAX_PER_FILE_
    // ENTRIES path strings, i.e. hundreds of MB; the global budget must
    // keep the total bounded no matter how far the workload fans out
    TraceStats stats({"/etc/hosts"});

    const unsigned int kProcs = 200;
    const int kPaths = 200; // > MAX_PER_FILE_ENTRIES, so each table caps out
    for (unsigned int pid = 1; pid <= kProcs; pid++) {
        struct event ev = make_event(pid, "walker", "hosts", SYS_write);
        for (int i = 0; i < kPaths; i++) {
            stats.on_event(ev, "/wander/" + std::to_string(pid) + "/" +
                                    std::to_string(i));
        }
    }

    StatsSnapshot snap = stats.snapshot();
    size_t total = 0;
    for (const auto &p : snap.procs) {
        assert(p.per_file->size() <= MAX_PER_FILE_ENTRIES);
        total += p.per_file->size();
    }
    assert(total <= MAX_TOTAL_PER_FILE_ENTRIES);
    std::cout << "test_per_file_global_budget passed (" << total
              << " entries)" << std::endl;
}

static void test_snapshot_copy_on_write()
{
    static_assert(
        std::is_same_v<decltype(ProcStat::per_file),
                       std::shared_ptr<const std::map<std::string, uint64_t>>>,
        "ProcStat::per_file must be a pointer to const map");

    TraceStats stats({"/etc/hosts"});
    struct event e = make_event(100, "bash", "hosts", SYS_write);

    stats.on_event(e, "/etc/hosts");
    StatsSnapshot snap1 = stats.snapshot();
    assert(snap1.procs[0].per_file->at("/etc/hosts") == 1);

    // no event in between: the published generation is reused as-is, the
    // per-file table is shared rather than re-copied, and the shared view
    // is literally the same object (no rebuild at all)
    auto shared1 = stats.snapshot_shared();
    auto shared2 = stats.snapshot_shared();
    assert(shared1 == shared2);
    StatsSnapshot snap1b = stats.snapshot();
    assert(snap1b.procs[0].per_file == snap1.procs[0].per_file);
    assert(snap1b.total_events == snap1.total_events);

    // a later event must not mutate a table that was already handed out:
    // the producer clones it on write and the old snapshot stays valid
    stats.on_event(e, "/etc/hosts");
    StatsSnapshot snap2 = stats.snapshot();
    assert(snap1.procs[0].per_file->at("/etc/hosts") == 1);
    assert(snap2.procs[0].per_file->at("/etc/hosts") == 2);
    assert(snap1.procs[0].per_file != snap2.procs[0].per_file);

    // dropped events also publish a generation, or the cached snapshot
    // would keep reporting a stale dropped counter
    stats.on_event(e, "");
    assert(stats.snapshot().dropped_events == 1);
    std::cout << "test_snapshot_copy_on_write passed" << std::endl;
}

static void test_per_file_budget_trim_copy_on_write()
{
    // Fill the global per-file budget exactly without triggering a trim:
    // kProcs * MAX_PER_FILE_ENTRIES == MAX_TOTAL_PER_FILE_ENTRIES.
    TraceStats stats({"/etc/hosts"});
    static_assert(MAX_TOTAL_PER_FILE_ENTRIES % MAX_PER_FILE_ENTRIES == 0,
                  "budget must be an exact multiple of per-process cap");
    const unsigned int kProcs = MAX_TOTAL_PER_FILE_ENTRIES / MAX_PER_FILE_ENTRIES;

    for (unsigned int pid = 1; pid <= kProcs; pid++) {
        struct event ev = make_event(pid, "walker", "hosts", SYS_write);
        for (size_t i = 0; i < MAX_PER_FILE_ENTRIES; i++) {
            std::string p = "/cow/" + std::to_string(pid) + "/" + std::to_string(i);
            stats.on_event(ev, p);
            // Make the first half hotter so trim_cold_files drops the colder half.
            if (i < MAX_PER_FILE_ENTRIES / 2) {
                stats.on_event(ev, p);
            }
        }
    }

    // Hold a published snapshot externally so every process's per_file table
    // has use_count() > 1 when enforce_per_file_budget() trims it.
    StatsSnapshot snap_before = stats.snapshot();
    assert(snap_before.procs.size() == kProcs);
    assert(snap_before.procs[0].pid == 1);
    assert(snap_before.procs[0].per_file->size() == MAX_PER_FILE_ENTRIES);
    assert(snap_before.procs.back().pid == kProcs);
    assert(snap_before.procs.back().per_file->size() == MAX_PER_FILE_ENTRIES);
    const std::map<std::string, uint64_t> expected_pid1 = *snap_before.procs[0].per_file;

    // One event from a new process pushes per_file_entries_ past
    // MAX_TOTAL_PER_FILE_ENTRIES, trimming the oldest processes (starting at
    // pid 1) via trim_table()'s COW clone branch.
    struct event trigger = make_event(kProcs + 1, "trigger", "hosts", SYS_write);
    stats.on_event(trigger, "/cow/trigger/0");

    // The held snapshot must stay completely intact (no in-place mutation).
    assert(snap_before.procs[0].per_file->size() == MAX_PER_FILE_ENTRIES);
    assert(*snap_before.procs[0].per_file == expected_pid1);

    // The new snapshot reflects the trimmed budget: pid 1 was cloned and
    // halved (keeping its hotter paths), while the newest untouched process
    // still shares its original table.
    StatsSnapshot snap_after = stats.snapshot();
    assert(snap_after.procs.size() == kProcs + 1);
    assert(snap_after.procs[0].pid == 1);
    assert(snap_after.procs[0].per_file != snap_before.procs[0].per_file);
    assert(snap_after.procs[0].per_file->size() == MAX_PER_FILE_ENTRIES / 2);
    for (size_t i = 0; i < MAX_PER_FILE_ENTRIES / 2; i++) {
        std::string hot = "/cow/1/" + std::to_string(i);
        assert(snap_after.procs[0].per_file->count(hot) == 1);
        assert(snap_after.procs[0].per_file->at(hot) == 2);
    }

    assert(snap_after.procs[kProcs - 1].pid == kProcs);
    assert(snap_after.procs[kProcs - 1].per_file == snap_before.procs[kProcs - 1].per_file);
    assert(snap_after.procs[kProcs - 1].per_file->size() == MAX_PER_FILE_ENTRIES);

    size_t total = 0;
    for (const auto &p : snap_after.procs) {
        total += p.per_file->size();
    }
    assert(total <= MAX_TOTAL_PER_FILE_ENTRIES);
    std::cout << "test_per_file_budget_trim_copy_on_write passed (" << total
              << " entries)" << std::endl;
}

static void test_config_saturation_reports_ignored()
{
    // The ctor caps its seeding at MAX_DEVICE_ENTRIES. Silently dropping the
    // rest would leave the TUI showing a device panel that is missing
    // entries with no hint why, so the dropped count is exposed and must be
    // exact: one path over the cap, one reported.
    std::vector<std::string> paths;
    paths.reserve(MAX_DEVICE_ENTRIES + 16);
    for (size_t i = 0; i < MAX_DEVICE_ENTRIES; i++) {
        paths.push_back("/fit" + std::to_string(i));
    }
    TraceStats fit(paths);
    assert(fit.ignored_monitor_paths() == 0);
    assert(fit.monitor_paths().size() == MAX_DEVICE_ENTRIES);
    assert(fit.snapshot().devices.size() == MAX_DEVICE_ENTRIES);

    const size_t extra = 16;
    for (size_t i = 0; i < extra; i++) {
        paths.push_back("/over" + std::to_string(i));
    }
    TraceStats over(paths);
    // exactly the surplus is reported, not the whole trailing run
    assert(over.ignored_monitor_paths() == extra);
    // ... and the seeding itself stays at the cap
    assert(over.snapshot().devices.size() == MAX_DEVICE_ENTRIES);
    // the full configured set is still retained for matching and the
    // eviction veto; only the devices_ seeding is truncated
    assert(over.monitor_paths().size() == MAX_DEVICE_ENTRIES + extra);

    // a dropped path is still attributable: an event on it lands under its
    // own key instead of being lost
    struct event e = make_event(4242, "p", "over0", SYS_write);
    over.on_event(e, "/over0");
    StatsSnapshot snap = over.snapshot();
    bool seen = false;
    for (const auto &d : snap.devices) {
        if (d.path == "/over0" && d.ops == 1) {
            seen = true;
        }
    }
    assert(seen);
    std::cout << "test_config_saturation_reports_ignored passed" << std::endl;
}

static void test_match_monitor_path_overlap()
{
    const std::vector<std::string> shallow_first = {"/etc", "/etc/nginx", "/var/log"};
    assert(TraceStats::match_monitor_path(shallow_first, "/etc/nginx/nginx.conf") == "/etc/nginx");
    assert(TraceStats::match_monitor_path(shallow_first, "/etc/nginx") == "/etc/nginx");
    assert(TraceStats::match_monitor_path(shallow_first, "/etc/hosts") == "/etc");
    assert(TraceStats::match_monitor_path(shallow_first, "/var/log/syslog") == "/var/log");

    // config order must not matter
    const std::vector<std::string> deep_first = {"/etc/nginx", "/etc"};
    assert(TraceStats::match_monitor_path(deep_first, "/etc/nginx/nginx.conf") == "/etc/nginx");
    assert(TraceStats::match_monitor_path(deep_first, "/etc/passwd") == "/etc");

    // deeper nesting still wins
    const std::vector<std::string> nested = {"/etc/nginx", "/etc/nginx/conf.d"};
    assert(TraceStats::match_monitor_path(nested, "/etc/nginx/conf.d/site.conf") == "/etc/nginx/conf.d");

    // matches sit on a component boundary: /etc must not swallow /etcetera
    assert(TraceStats::match_monitor_path({"/etc"}, "/etcetera/hosts") == "");
    assert(TraceStats::match_monitor_path({"/etc"}, "/etc") == "/etc");
    std::cout << "test_match_monitor_path_overlap passed" << std::endl;
}

static void test_match_monitor_path_catch_all()
{
    // "/" is the catch-all: it only wins when nothing more specific matches
    const std::vector<std::string> paths = {"/", "/var/log"};
    assert(TraceStats::match_monitor_path(paths, "/var/log/syslog") == "/var/log");
    assert(TraceStats::match_monitor_path(paths, "/tmp/x") == "/");

    // without a catch-all an unmonitored path is attributed to nothing
    assert(TraceStats::match_monitor_path({"/var/log"}, "/tmp/x") == "");
    assert(TraceStats::match_monitor_path({}, "/tmp/x") == "");
    assert(TraceStats::match_monitor_path(paths, "") == "");

    // Without basename fallback, a root-level "/log" matches "/" catch-all
    // rather than misattributing to "/var/log".
    assert(TraceStats::match_monitor_path(paths, "/log") == "/");
    const std::vector<std::string> ambiguous = {"/", "/var/log", "/srv/log"};
    assert(TraceStats::match_monitor_path(ambiguous, "/log") == "/");
    assert(TraceStats::match_monitor_path({"/"}, "/log") == "/");
    std::cout << "test_match_monitor_path_catch_all passed" << std::endl;
}

static void test_match_monitor_path_basename()
{
    // Basename fallback is intentionally disabled: "/nginx.conf" and "/hosts"
    // must never misattribute to "/etc/nginx/nginx.conf" or "/etc/hosts".
    assert(TraceStats::match_monitor_path({"/etc/nginx/nginx.conf"}, "/nginx.conf") == "");
    assert(TraceStats::match_monitor_path({"/etc/a/x.conf", "/srv/b/x.conf"}, "/x.conf") == "");
    assert(TraceStats::match_monitor_path({"/a/b/hosts"}, "/b/hosts") == "");
    assert(TraceStats::match_monitor_path({"/etc/myhosts"}, "/hosts") == "");
    assert(TraceStats::match_monitor_path({"/etc/myhosts", "/etc/hosts"}, "/hosts") == "");
    assert(TraceStats::match_monitor_path({"/etc/hosts"}, "/") == "");
    assert(TraceStats::match_monitor_path({""}, "/etc/hosts") == "");
    assert(TraceStats::match_monitor_path({""}, "/hosts") == "");
    assert(TraceStats::match_monitor_path({"", "/etc/hosts", ""}, "/etc/hosts") ==
           "/etc/hosts");
    assert(TraceStats::match_monitor_path({"", "/etc/hosts", ""}, "/hosts") == "");
    std::cout << "test_match_monitor_path_basename passed" << std::endl;
}

static void test_double_slash_normalized()
{
    TraceStats stats({"/etc//nginx/", "/etc"});
    assert(stats.monitor_paths().size() == 2);
    assert(TraceStats::match_monitor_path(stats.monitor_paths(), "/etc/nginx/site.conf") ==
           "/etc/nginx");
    assert(TraceStats::match_monitor_path(stats.monitor_paths(), "/etc//nginx//site.conf") ==
           "/etc/nginx");

    struct event e = make_event(101, "nginx", "site.conf", SYS_write);
    stats.on_event(e, "/etc//nginx/");
    StatsSnapshot snap = stats.snapshot();
    bool found = false;
    for (const auto &d : snap.devices) {
        if (d.path == "/etc/nginx" && d.ops == 1) {
            found = true;
        }
    }
    assert(found);
    std::cout << "test_double_slash_normalized passed" << std::endl;
}

int main()
{
    test_event_path_rebuild();
    test_event_path_absolute_filename();
    test_event_path_root();
    test_event_path_empty_and_relative();
    test_event_path_multi_dir();
    test_aggregation();
    test_trailing_slash_normalized();
    test_duplicate_monitor_paths_dedup();
    test_root_monitor_path();
    test_copy_file_range_is_write();
    test_truncate_chmod_chown_classification();
    test_classification();
    test_cmd_full_16_bytes_no_nul();
    test_last_active_ms();
    test_match_monitor_path_overlap();
    test_match_monitor_path_catch_all();
    test_match_monitor_path_basename();
    test_double_slash_normalized();
    test_empty_monitor_path_ignored();
    test_cache_first_use();
    test_cmd_refresh_on_exec();
    test_per_file_capped();
    test_per_file_cap_with_protected_entries();
    test_per_file_global_budget();
    test_per_file_budget_with_protected_entries();
    test_snapshot_copy_on_write();
    test_per_file_budget_trim_copy_on_write();
    test_table_eviction();
    test_devices_cap_under_config_saturation();
    test_device_eviction_prefers_unconfigured_when_config_saturates();
    test_config_saturation_reports_ignored();
    test_concurrent_access();
    std::cout << "All TraceStats tests passed" << std::endl;
    return 0;
}
