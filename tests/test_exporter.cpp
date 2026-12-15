// Keep every assert() active even when the project is built with -DNDEBUG;
// otherwise these regression tests would pass while checking nothing.
#undef NDEBUG
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <cstring>
#include <ctime>
#include <sys/socket.h>
#include <thread>
#include <chrono>
#include <unistd.h>
#include <vector>
#include <httplib.h>
#include "exporter.hpp"
#include "bpf_prefilter_backend.hpp"
#include "event_path.hpp"

// Helper: build an event with the given fields
static struct event make_event(unsigned int pid, unsigned int ppid,
                               const char* cmd, const char* filename,
                               const char* dir1, const char* dir2,
                               const char* dir3, const char* dir4,
                               int flag, unsigned int uid, unsigned int gid,
                               unsigned long ino)
{
    struct event e;
    memset(&e, 0, sizeof(e));
    e.pid = pid;
    e.ppid = ppid;
    strncpy(e.cmd, cmd, sizeof(e.cmd) - 1);
    std::string full;
    if (filename && filename[0] == '/') {
        full = filename;
    } else {
        const char *parts[] = {dir4, dir3, dir2, dir1, filename};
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
    e.i_ino = ino;
    return e;
}

// ---- Test: constructor with valid address ----
static void test_constructor_valid()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    assert(exp.registry != nullptr);
    std::cout << "  PASS: constructor with valid address" << std::endl;
}

// ---- Test: constructor with empty address throws ----
static void test_constructor_empty_address()
{
    bool threw = false;
    try {
        PrometheusExporter exp("", 30);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw);
    std::cout << "  PASS: constructor with empty address throws" << std::endl;
}

// ---- Test: add_counter and inc_counter ----
static void test_add_counter_and_inc()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    auto& c = exp.add_counter("test_counter", "A test counter", {{"env", "test"}});

    exp.inc_counter(c, 1.0);
    exp.inc_counter(c, 2.5);
    assert(c.Value() == 3.5);

    exp.inc_counter(c);  // default v=1.0
    assert(c.Value() == 4.5);

    std::cout << "  PASS: add_counter and inc_counter" << std::endl;
}

// ---- Test: add_gauge ----
static void test_add_gauge()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    auto& g = exp.add_gauge("test_gauge", "A test gauge", {{"host", "node1"}});

    g.Set(42.0);
    assert(g.Value() == 42.0);

    g.Set(0.0);
    assert(g.Value() == 0.0);

    std::cout << "  PASS: add_gauge" << std::endl;
}

// ---- Test: add_histogram ----
static void test_add_histogram()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    prometheus::Histogram::BucketBoundaries buckets = {1, 5, 10, 50, 100};
    auto& h = exp.add_histogram("test_histogram", "A test histogram", buckets, {{"svc", "filetrace"}});

    h.Observe(3.0);
    h.Observe(7.0);
    h.Observe(99.0);

    // The installed prometheus-cpp exposes no direct sum()/sample_count()
    // accessors, so verify the observed values through Collect().
    auto cm = h.Collect();
    assert(cm.histogram.sample_count == 3);
    assert(cm.histogram.sample_sum == 109.0);

    std::cout << "  PASS: add_histogram" << std::endl;
}

// ---- Test: get_full_path with all dirs ----
static void test_get_full_path_all_dirs()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(1, 0, "cmd", "file.txt", "dir1", "dir2", "dir3", "dir4",
                                SYS_write, 0, 0, 100);
    std::string path = exp.get_full_path(&e);
    assert(path == "/dir4/dir3/dir2/dir1/file.txt");

    std::cout << "  PASS: get_full_path with all dirs" << std::endl;
}

static size_t info_metric_count(PrometheusExporter& exp)
{
    size_t count = 0;
    for (const auto& family : exp.registry->Collect()) {
        if (family.name == "filetrace_info_record") {
            count += family.metric.size();
        }
    }
    return count;
}

static const prometheus::ClientMetric& find_info_metric_by_pid(
    const std::vector<prometheus::MetricFamily>& families,
    unsigned int pid)
{
    const std::string pid_str = std::to_string(pid);
    for (const auto& family : families) {
        if (family.name != "filetrace_info_record") {
            continue;
        }
        assert(family.type == prometheus::MetricType::Gauge);
        for (const auto& metric : family.metric) {
            for (const auto& label : metric.label) {
                if (label.name == "pid" && label.value == pid_str) {
                    return metric;
                }
            }
        }
    }
    assert(false && "Expected filetrace_info_record metric for pid not found");
    std::abort();
}

static std::string get_label_value(const prometheus::ClientMetric& metric,
                                   const std::string& name)
{
    for (const auto& label : metric.label) {
        if (label.name == name) {
            return label.value;
        }
    }
    assert(false && "Expected label not found on metric");
    return "";
}

static void assert_info_metric_labels(PrometheusExporter& exp,
                                      const struct event& e,
                                      const std::string& expected_file,
                                      const std::string& expected_operation)
{
    const auto families = exp.registry->Collect();
    const auto& metric = find_info_metric_by_pid(families, e.pid);

    assert(metric.gauge.value == static_cast<double>(e.pid));
    assert(get_label_value(metric, "file") == expected_file);
    assert(get_label_value(metric, "operation") == expected_operation);
    assert(get_label_value(metric, "pid") == std::to_string(e.pid));
    assert(get_label_value(metric, "ppid") == std::to_string(e.ppid));
    assert(get_label_value(metric, "uid") == std::to_string(e.uid));
    assert(get_label_value(metric, "gid") == std::to_string(e.gid));
    assert(get_label_value(metric, "inode") == std::to_string(e.i_ino));
    assert(get_label_value(metric, "cmd") == std::string(e.cmd));
    // "ts" is deliberately not a label (it would make every event a new
    // Prometheus series); the timestamp is the value of the separate
    // filetrace_info_last_access_seconds gauge instead.
    for (const auto& label : metric.label) {
        assert(label.name != "ts");
    }
}

// Whether any filetrace_info_record series carries the given stable "file" label.
static bool info_has_file(PrometheusExporter& exp, const std::string& file)
{
    for (const auto& family : exp.registry->Collect()) {
        if (family.name != "filetrace_info_record") {
            continue;
        }
        for (const auto& metric : family.metric) {
            for (const auto& label : metric.label) {
                if (label.name == "file" && label.value == file) {
                    return true;
                }
            }
        }
    }
    return false;
}

// Value of the last-access gauge for the series whose "file" label matches.
static bool last_access_value_for_file(PrometheusExporter& exp,
                                       const std::string& file, double& out)
{
    for (const auto& family : exp.registry->Collect()) {
        if (family.name != "filetrace_info_last_access_seconds") {
            continue;
        }
        for (const auto& metric : family.metric) {
            bool matches = false;
            for (const auto& label : metric.label) {
                if (label.name == "file" && label.value == file) {
                    matches = true;
                }
            }
            if (matches) {
                out = metric.gauge.value;
                return true;
            }
        }
    }
    return false;
}

// Expiration must remove the series from the Registry, including after the
// same PID returns with a new timestamp label.
static void test_expired_gauge_removed()
{
    PrometheusExporter exp("127.0.0.1:0", 0);
    auto e = make_event(123, 1, "cmd", "file.txt", nullptr, nullptr,
                        nullptr, nullptr, SYS_rename, 0, 0, 100);
    for (int cycle = 0; cycle < 2; ++cycle) {
        exp.set_metrics(e);
        assert(info_metric_count(exp) == 1);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (info_metric_count(exp) != 0 && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        assert(info_metric_count(exp) == 0);
    }
    std::cout << "  PASS: expired gauge removed from Registry across repeated cycles" << std::endl;
}

// ---- Test: get_full_path with partial dirs ----
static void test_get_full_path_partial_dirs()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(1, 0, "cmd", "test.conf", "etc", "", "", "",
                                SYS_write, 0, 0, 200);
    std::string path = exp.get_full_path(&e);
    assert(path == "/etc/test.conf");

    std::cout << "  PASS: get_full_path with partial dirs" << std::endl;
}

// ---- Test: get_full_path with empty dirs ----
static void test_get_full_path_no_dirs()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(1, 0, "cmd", "root.txt", "", "", "", "",
                                SYS_write, 0, 0, 300);
    std::string path = exp.get_full_path(&e);
    assert(path == "/root.txt");

    std::cout << "  PASS: get_full_path with no dirs" << std::endl;
}

// ---- Test: get_full_path with slash-only dir ----
static void test_get_full_path_slash_dir()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(1, 0, "cmd", "file", "/", "", "", "",
                                SYS_write, 0, 0, 400);
    std::string path = exp.get_full_path(&e);
    assert(path == "/file");

    std::cout << "  PASS: get_full_path with slash-only dir" << std::endl;
}

// ---- Test: set_metrics for SYS_write event ----
static void test_set_metrics_write()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(100, 1, "bash", "output.log", "var", "log", "", "",
                                SYS_write, 1000, 2000, 5000);
    exp.set_metrics(e);
    assert(info_metric_count(exp) == 1);
    assert_info_metric_labels(exp, e, "/log/var/output.log", "sys_enter_write");

    // Calling set_metrics again for the same PID reuses the cached gauge.
    exp.set_metrics(e);
    assert(info_metric_count(exp) == 1);
    assert_info_metric_labels(exp, e, "/log/var/output.log", "sys_enter_write");

    std::cout << "  PASS: set_metrics for SYS_write event" << std::endl;
}

// ---- Test: set_metrics for SYS_unlinkat event ----
static void test_set_metrics_unlinkat()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(150, 10, "rm", "stale.tmp", "tmp", "app", "var", "",
                                SYS_unlinkat, 1001, 2001, 5500);
    exp.set_metrics(e);
    assert(info_metric_count(exp) == 1);
    assert_info_metric_labels(exp, e, "/var/app/tmp/stale.tmp", "sys_enter_unlinkat");

    struct event e_all = make_event(151, 11, "unlink", "lock", "run", "svc", "opt", "mnt",
                                    SYS_unlinkat, 1002, 2002, 5501);
    exp.set_metrics(e_all);
    assert(info_metric_count(exp) == 2);
    assert_info_metric_labels(exp, e_all, "/mnt/opt/svc/run/lock", "sys_enter_unlinkat");

    std::cout << "  PASS: set_metrics for SYS_unlinkat event" << std::endl;
}

// ---- Test: set_metrics for SYS_copy_file_range event ----
static void test_set_metrics_copy_file_range()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(160, 12, "cp", "dest.bin", "dst", "data", "mnt", "",
                                SYS_copy_file_range, 1003, 2003, 5600);
    exp.set_metrics(e);
    assert(info_metric_count(exp) == 1);
    assert_info_metric_labels(exp, e, "/mnt/data/dst/dest.bin", "sys_enter_copy_file_range");

    std::cout << "  PASS: set_metrics for SYS_copy_file_range event" << std::endl;
}

// ---- Test: cache timeout thread starts and stops cleanly ----
static void test_cache_timeout_thread()
{
    PrometheusExporter exp("127.0.0.1:0", 1);
    // Give the thread a moment to start
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    assert(exp.cache_timeout_thread_.joinable());
    exp.stop_cache_timeout_thread();
    assert(!exp.cache_timeout_thread_.joinable());

    std::cout << "  PASS: cache timeout thread starts and stops" << std::endl;
}

// ---- Test: destructor stops thread without crash ----
static void test_destructor_stops_thread()
{
    {
        PrometheusExporter exp("127.0.0.1:0", 2);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        // destructor will be called here
    }
    std::cout << "  PASS: destructor stops thread without crash" << std::endl;
}

// ---- Test: set_metrics increments file_access_counter when configured ----
static void test_set_metrics_file_access_counter()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    auto& c = exp.add_counter("file_access_total", "File access events", {});
    exp.file_access_counter = &c;

    struct event e = make_event(300, 1, "bash", "access.log", "var", "log", "", "",
                                SYS_write, 0, 0, 7000);
    exp.set_metrics(e);
    assert(c.Value() == 1.0);

    exp.set_metrics(e);
    assert(c.Value() == 2.0);

    std::cout << "  PASS: set_metrics increments file_access_counter" << std::endl;
}

// ---- Test: set_metrics for rename events (SYS_rename, SYS_renameat, SYS_renameat2) ----
static void test_set_metrics_rename()
{
    // The caller resolves the reported side (same path as the JSON "file"
    // field) and passes it in: the metric must use it, not the destination.
    PrometheusExporter exp("127.0.0.1:0", 30);
    const struct {
        int flag;
        const char* op;
    } rename_cases[] = {
        {SYS_rename, "sys_enter_rename"},
        {SYS_renameat, "sys_enter_renameat"},
        {SYS_renameat2, "sys_enter_renameat2"},
    };
    for (size_t i = 0; i < sizeof(rename_cases) / sizeof(rename_cases[0]); ++i) {
        // Use distinct PIDs so each path case registers its own cached gauge.
        unsigned int pid = 400 + 2 * static_cast<unsigned int>(i);
        struct event e = make_event(pid, 1, "mv", "/tmp/hosts.bak", "dir_a", "dir_b", "", "",
                                    rename_cases[i].flag, 1010 + static_cast<unsigned int>(i),
                                    2010 + static_cast<unsigned int>(i), 8000 + 2 * i);
        exp.set_metrics(e, "/etc/hosts");
        assert_info_metric_labels(exp, e, "/etc/hosts", rename_cases[i].op);

        // Without an explicit path the historical destination fallback remains.
        struct event f = make_event(pid + 1, 1, "mv", "/tmp/hosts.bak", nullptr, nullptr,
                                    nullptr, nullptr, rename_cases[i].flag, e.uid, e.gid,
                                    8001 + 2 * i);
        exp.set_metrics(f);
        assert_info_metric_labels(exp, f, "/tmp/hosts.bak", rename_cases[i].op);
    }
    assert(info_metric_count(exp) == 6);
    std::cout << "  PASS: set_metrics for SYS_rename* events" << std::endl;
}

// ---- Test: distinct label sets get distinct stable series (no stale labels) ----
// The cache is keyed by the full, ts-free label tuple. Repeated events for the
// SAME identity reuse one series; a DIFFERENT identity (e.g. the same PID
// touching another file) gets its own series with its own stable labels. No
// series is ever Remove+Add recycled, so one event can never rewrite another
// event's labels, and cardinality stays bounded by live identities.
static void test_set_metrics_distinct_labels_get_distinct_series()
{
    PrometheusExporter exp("127.0.0.1:0", 30);

    struct event first = make_event(500, 1, "bash", "first.txt", "etc", nullptr,
                                    nullptr, nullptr, SYS_write, 0, 0, 9000);
    exp.set_metrics(first);
    assert(info_metric_count(exp) == 1);
    assert_info_metric_labels(exp, first, "/etc/first.txt", "sys_enter_write");

    // Same identity: reuse the existing series (no new registration).
    exp.set_metrics(first);
    assert(info_metric_count(exp) == 1);
    assert(exp.gauge_series_add_count == 1);

    // Same PID, different file: a genuinely different identity. Both series
    // must coexist with their own correct "file" label -- the old bug was a
    // single PID-keyed series whose label silently described the wrong file.
    struct event second = make_event(500, 1, "bash", "second.txt", "etc", nullptr,
                                     nullptr, nullptr, SYS_write, 0, 0, 9001);
    exp.set_metrics(second);
    assert(info_metric_count(exp) == 2);
    assert(exp.gauge_series_add_count == 2);
    assert(info_has_file(exp, "/etc/first.txt"));
    assert(info_has_file(exp, "/etc/second.txt"));

    std::cout << "  PASS: distinct labels get distinct stable series" << std::endl;
}

// ---- Test: repeated identical events never churn the family ----
// set_metrics() is a per-syscall hot path. With the full label tuple as the
// cache key, a hit always means identical labels, so the path is a plain Set()
// and the series is never removed/re-added. gauge_series_add_count makes that
// observable: if the hot path regressed to re-registration, it would grow.
static void test_set_metrics_identical_events_no_churn()
{
    PrometheusExporter exp("127.0.0.1:0", 30);

    struct event a = make_event(600, 1, "bash", "same.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9100);
    exp.set_metrics(a);
    assert(exp.gauge_series_add_count == 1);
    for (int i = 0; i < 5; ++i) {
        exp.set_metrics(a);  // identical labels -> O(1) Set() fast path
    }
    assert(exp.gauge_series_add_count == 1);  // no re-registration churn
    assert(exp.last_access_series_add_count == 1);
    assert(info_metric_count(exp) == 1);
    assert(info_has_file(exp, "/etc/same.txt"));

    // A different identity adds exactly one series to each family, and never
    // re-registers the existing one.
    struct event b = make_event(600, 1, "bash", "next.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9101);
    exp.set_metrics(b);
    assert(exp.gauge_series_add_count == 2);
    assert(exp.last_access_series_add_count == 2);
    assert(info_metric_count(exp) == 2);

    std::cout << "  PASS: identical events do not churn the gauge family" << std::endl;
}

// ---- Test: last-access time is a metric value, never a high-cardinality label ----
// "When" must stay observable after removing the ts label, but as the VALUE of
// a separate gauge under the same stable labels -- not as a per-event label.
static void test_last_access_time_is_a_value_not_a_label()
{
    std::atomic<std::time_t> fake_now{1700000000};
    PrometheusExporter exp("127.0.0.1:0", 30, [&]() { return fake_now.load(); });
    struct event e = make_event(800, 1, "bash", "access.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9200);
    const double before = static_cast<double>(fake_now.load());
    exp.set_metrics(e);
    const double after = static_cast<double>(fake_now.load());

    // No high-cardinality ts label anywhere in the registry.
    for (const auto& family : exp.registry->Collect()) {
        for (const auto& metric : family.metric) {
            for (const auto& label : metric.label) {
                assert(label.name != "ts");
            }
        }
    }

    // The last-access gauge exists under the stable labels and its value is a
    // sane unix timestamp.
    double access_time = 0.0;
    int found = last_access_value_for_file(exp, "/etc/access.txt", access_time);
    assert(found == 1);
    assert(access_time >= before && access_time <= after);

    // A repeated event must UPDATE the value while keeping the identity: sleep
    // past a second boundary, re-emit, and read the value back. This catches
    // the stale-timestamp variant where a cache hit skips Set(now).
    const double first_value = access_time;
    assert(exp.last_access_series_add_count == 1);
    fake_now.fetch_add(2);
    exp.set_metrics(e);
    double updated_value = 0.0;
    found = last_access_value_for_file(exp, "/etc/access.txt", updated_value);
    assert(found == 1);
    assert(updated_value > first_value);
    assert(exp.last_access_series_add_count == 1);  // value changed, identity did not
    assert(info_metric_count(exp) == 1);

    std::cout << "  PASS: last-access time is a value (refreshed), not a ts label" << std::endl;
}

// When one PID produces several identities, a timeout must remove ALL of their
// series from both families, not just the first. Otherwise old identities leak
// and /metrics grows monotonically on a long-running process.
static void test_expired_removes_all_series_for_one_pid()
{
    PrometheusExporter exp("127.0.0.1:0", 0);
    struct event a = make_event(900, 1, "bash", "a.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9300);
    struct event b = make_event(900, 1, "bash", "b.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9301);
    exp.set_metrics(a);
    exp.set_metrics(b);
    assert(info_metric_count(exp) == 2);
    assert(exp.gauge_series_add_count == 2);
    assert(exp.last_access_series_add_count == 2);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (info_metric_count(exp) != 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    // Both info series AND both last-access series must be gone from the registry.
    assert(info_metric_count(exp) == 0);
    size_t last_access_count = 0;
    for (const auto& family : exp.registry->Collect()) {
        if (family.name == "filetrace_info_last_access_seconds") {
            last_access_count += family.metric.size();
        }
    }
    assert(last_access_count == 0);
    assert(exp.gauge_cache_size_for_test() == 0);

    std::cout << "  PASS: timeout removes all series for one PID" << std::endl;
}

// A hard cap on live identities keeps Prometheus cardinality bounded even when
// many distinct tuples arrive within one timeout window. The oldest identity
// is evicted first; repeated events on a live identity never trigger eviction.
static bool info_has_pid(PrometheusExporter& exp, unsigned int pid)
{
    const std::string pid_str = std::to_string(pid);
    for (const auto& family : exp.registry->Collect()) {
        if (family.name != "filetrace_info_record") {
            continue;
        }
        for (const auto& metric : family.metric) {
            for (const auto& label : metric.label) {
                if (label.name == "pid" && label.value == pid_str) {
                    return true;
                }
            }
        }
    }
    return false;
}

static void test_capacity_cap_evicts_oldest()
{
    std::atomic<std::time_t> fake_now{1700000020};
    PrometheusExporter exp("127.0.0.1:0", 3600, [&]() { return fake_now.load(); });
    exp.max_series = 3;
    const std::time_t timestamps[3] = {1700000020, 1700000010, 1700000030};
    for (int i = 0; i < 3; ++i) {
        fake_now.store(timestamps[i]);
        struct event e = make_event(1000 + i, 1, "bash", "f.txt", "var", "tmp",
                                    nullptr, nullptr, SYS_write, 0, 0, 9400 + i);
        exp.set_metrics(e);
    }
    assert(info_metric_count(exp) == 3);
    assert(exp.evicted_series_count == 0);

    // A 4th distinct identity evicts exactly the oldest (PID 1001, middle in key order).
    fake_now.store(1700000040);
    struct event d = make_event(2000, 1, "bash", "f.txt", "var", "tmp",
                                nullptr, nullptr, SYS_write, 0, 0, 9500);
    exp.set_metrics(d);
    assert(info_metric_count(exp) == 3);
    assert(exp.evicted_series_count == 1);
    assert(!info_has_pid(exp, 1001));
    assert(info_has_pid(exp, 1000));
    assert(info_has_pid(exp, 1002));
    assert(info_has_pid(exp, 2000));

    std::cout << "  PASS: capacity cap evicts oldest identity" << std::endl;
}

// Setting max_series = 0 disables the capacity cap so distinct identities
// accumulate without eviction.
static void test_capacity_cap_disabled_when_zero()
{
    PrometheusExporter exp("127.0.0.1:0", 3600);
    exp.max_series = 0;

    constexpr int kCount = 6;
    for (int i = 0; i < kCount; ++i) {
        std::string fname = "f" + std::to_string(i) + ".txt";
        struct event e = make_event(2100 + i, 1, "bash", fname.c_str(), "tmp", "var",
                                    nullptr, nullptr, SYS_write, 0, 0, 9600 + i);
        exp.set_metrics(e);
    }

    assert(info_metric_count(exp) == kCount);
    assert(exp.gauge_cache_size_for_test() == kCount);
    assert(exp.gauge_series_add_count == kCount);
    assert(exp.last_access_series_add_count == kCount);
    assert(exp.evicted_series_count == 0);
    assert(info_has_file(exp, "/var/tmp/f0.txt"));
    assert(info_has_file(exp, "/var/tmp/f5.txt"));

    std::cout << "  PASS: max_series == 0 disables capacity cap" << std::endl;
}

// When reported_file is empty and e.flag is not one of the known path-rebuilt
// syscalls, set_metrics() falls into the else branch (using raw e.filename
// instead of get_full_path()) and safely maps out-of-range flags to "unknown".
static void test_set_metrics_unknown_flag_else_branch()
{
    PrometheusExporter exp("127.0.0.1:0", 30);

    struct event e_max = make_event(2200, 1, "tool", "raw_name.txt", "dir1", "dir2",
                                    nullptr, nullptr, SYS_NR_MAX, 1000, 2000, 9700);
    exp.set_metrics(e_max);
    assert_info_metric_labels(exp, e_max, "/dir2/dir1/raw_name.txt", "unknown");

    struct event e_neg = make_event(2201, 1, "tool", "neg_flag.txt", "etc", nullptr,
                                    nullptr, nullptr, -1, 1001, 2001, 9701);
    exp.set_metrics(e_neg);
    assert_info_metric_labels(exp, e_neg, "/etc/neg_flag.txt", "unknown");

    // Explicit reported_file still overrides even for an unknown flag.
    struct event e_override = make_event(2202, 1, "tool", "ignored.txt", "etc", nullptr,
                                         nullptr, nullptr, SYS_NR_MAX, 1002, 2002, 9702);
    exp.set_metrics(e_override, "/custom/override.txt");
    assert_info_metric_labels(exp, e_override, "/custom/override.txt", "unknown");

    assert(info_metric_count(exp) == 3);

    std::cout << "  PASS: set_metrics else branch uses raw filename and unknown op" << std::endl;
}

// A wall-clock "ts" label makes every event a new Prometheus series, so the
// exported info gauge must never carry one. This guards the P1 cardinality fix.
static void test_info_gauge_has_no_ts_label()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    struct event e = make_event(700, 1, "bash", "file.txt", "etc", nullptr,
                                nullptr, nullptr, SYS_write, 0, 0, 9200);
    exp.set_metrics(e);
    // Assert a series was actually inspected, so this test cannot vacuously
    // pass when the family is missing or the label set is empty.
    size_t series_checked = 0;
    for (const auto& family : exp.registry->Collect()) {
        if (family.name != "filetrace_info_record") {
            continue;
        }
        for (const auto& metric : family.metric) {
            ++series_checked;
            for (const auto& label : metric.label) {
                assert(label.name != "ts");
            }
        }
    }
    assert(series_checked == 1);

    std::cout << "  PASS: info gauge has no ts label" << std::endl;
}

// ---- Test: set_metrics for SYS_truncate, SYS_chmod, SYS_chown events ----
static void test_set_metrics_truncate_chmod_chown()
{
    PrometheusExporter exp("127.0.0.1:0", 30);
    const struct {
        int flag;
        const char* op;
        const char* filename;
        const char* dir1;
        const char* expected_path;
    } cases[] = {
        {SYS_truncate, "sys_enter_truncate", "hosts", "etc", "/etc/hosts"},
        {SYS_chmod,    "sys_enter_chmod",    ".env",  "etc", "/etc/.env"},
        {SYS_chown,    "sys_enter_chown",    ".ssh",  "root", "/root/.ssh"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        unsigned int pid = 2300 + 2 * static_cast<unsigned int>(i);
        struct event e = make_event(pid, 1, "tool", cases[i].filename, cases[i].dir1,
                                    nullptr, nullptr, nullptr, cases[i].flag,
                                    1000 + static_cast<unsigned int>(i), 2000, 9800 + 2 * i);
        exp.set_metrics(e);
        assert_info_metric_labels(exp, e, cases[i].expected_path, cases[i].op);

        struct event e_override = make_event(pid + 1, 1, "tool", cases[i].filename, cases[i].dir1,
                                             nullptr, nullptr, nullptr, cases[i].flag,
                                             e.uid, e.gid, 9801 + 2 * i);
        exp.set_metrics(e_override, "/override/target");
        assert_info_metric_labels(exp, e_override, "/override/target", cases[i].op);
    }
    assert(info_metric_count(exp) == 6);
    std::cout << "  PASS: set_metrics for SYS_truncate/SYS_chmod/SYS_chown events" << std::endl;
}

// ---- Test: register_collectable with custom prometheus::Collectable ----
static int allocate_free_port()
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) == 0);
    int port = ntohs(addr.sin_port);
    close(fd);
    assert(port > 0);
    return port;
}

static std::unique_ptr<PrometheusExporter> make_exporter_on_free_port(int &port_out,
                                                                      int cache_timeout_seconds = 30)
{
    constexpr int kMaxAttempts = 5;
    std::string last_error;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        const int port = allocate_free_port();
        try {
            auto exp = std::make_unique<PrometheusExporter>(
                "127.0.0.1:" + std::to_string(port), cache_timeout_seconds);
            port_out = port;
            return exp;
        } catch (const std::exception &ex) {
            last_error = ex.what();
        }
    }
    std::cerr << "Failed to bind PrometheusExporter after " << kMaxAttempts
              << " attempts: " << last_error << std::endl;
    assert(false && "PrometheusExporter failed to bind a free port");
    return nullptr;
}

static std::string wait_until_metrics_ready(int port, const std::string &expected_substr = "")
{
    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(1, 0);
    cli.set_read_timeout(1, 0);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    int last_status = -1;
    std::string last_body;
    while (std::chrono::steady_clock::now() < deadline) {
        auto res = cli.Get("/metrics");
        if (res) {
            last_status = res->status;
            last_body = res->body;
            if (res->status == 200 &&
                (expected_substr.empty() || res->body.find(expected_substr) != std::string::npos)) {
                return res->body;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    std::cerr << "Timed out waiting for /metrics on 127.0.0.1:" << port
              << " (last_status=" << last_status
              << ", expected_substr=\"" << expected_substr << "\")" << std::endl;
    assert(false && "PrometheusExporter /metrics endpoint not ready before deadline");
    return last_body;
}

static void test_register_collectable()
{
    struct DummyCollectable : public prometheus::Collectable {
        std::vector<prometheus::MetricFamily> Collect() const override
        {
            prometheus::MetricFamily fam;
            fam.name = "filetrace_test_custom_gauge";
            fam.help = "Dummy gauge from custom Collectable";
            fam.type = prometheus::MetricType::Gauge;
            prometheus::ClientMetric m;
            m.gauge.value = 42.0;
            fam.metric.push_back(std::move(m));
            return {fam};
        }
    };

    int port = 0;
    auto exp = make_exporter_on_free_port(port, 30);
    auto collector = std::make_shared<DummyCollectable>();
    exp->register_collectable(collector);

    {
        const std::string body = wait_until_metrics_ready(port, "filetrace_test_custom_gauge 42");
        assert(body.find("filetrace_test_custom_gauge 42") != std::string::npos);
    }

    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(3, 0);
    cli.set_read_timeout(3, 0);

    collector.reset();

    {
        auto res = cli.Get("/metrics");
        assert(res && res->status == 200);
        assert(res->body.find("filetrace_test_custom_gauge") == std::string::npos);
    }

    std::weak_ptr<prometheus::Collectable> expired;
    {
        auto temp = std::make_shared<DummyCollectable>();
        expired = temp;
    }
    assert(expired.expired());
    exp->register_collectable(expired);

    {
        auto res = cli.Get("/metrics");
        assert(res && res->status == 200);
        assert(res->body.find("filetrace_test_custom_gauge") == std::string::npos);
    }

    std::cout << "  PASS: register_collectable with custom Collectable" << std::endl;
}

static void test_unregister_collectable()
{
    struct DummyCollectable : public prometheus::Collectable {
        std::vector<prometheus::MetricFamily> Collect() const override
        {
            prometheus::MetricFamily fam;
            fam.name = "filetrace_test_unregister_gauge";
            fam.help = "Gauge for unregister_collectable test";
            fam.type = prometheus::MetricType::Gauge;
            prometheus::ClientMetric m;
            m.gauge.value = 7.0;
            fam.metric.push_back(std::move(m));
            return {fam};
        }
    };

    int port = 0;
    auto exp = make_exporter_on_free_port(port, 30);
    auto collector = std::make_shared<DummyCollectable>();
    exp->register_collectable(collector);

    {
        const std::string body = wait_until_metrics_ready(port, "filetrace_test_unregister_gauge 7");
        assert(body.find("filetrace_test_unregister_gauge 7") != std::string::npos);
    }

    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(3, 0);
    cli.set_read_timeout(3, 0);

    exp->unregister_collectable(collector);
    {
        auto res = cli.Get("/metrics");
        assert(res && res->status == 200);
        assert(res->body.find("filetrace_test_unregister_gauge") == std::string::npos);
    }

    std::cout << "  PASS: unregister_collectable stops serving live collectable" << std::endl;
}

static void test_prefilter_collector_detach_and_concurrent_teardown()
{
    struct FakeBackend : public PrefilterBackend {
        int insert(const pf_name_key &) override { return 0; }
        int erase(const pf_name_key &) override { return 0; }
        int set_enabled(bool) override { return 0; }
    };

    // 1. Direct detach: even if an in-flight caller retains a shared_ptr after
    // KernelPrefilter is destroyed, Collect() returns empty without UAF.
    {
        FakeBackend backend;
        auto prefilter = std::make_shared<KernelPrefilter>(backend);
        const auto prep = prefilter->prepare_update({"/etc/hosts"}, true);
        assert(prep);
        prefilter->commit_cleanup(prep);

        auto collector = std::make_shared<PrefilterMetricsCollector>(-1, prefilter);
        std::shared_ptr<prometheus::Collectable> inflight = collector;

        auto before = inflight->Collect();
        assert(before.size() == 9);

        collector->detach();
        collector->detach(); // idempotent
        collector.reset();
        prefilter.reset();

        auto after = inflight->Collect();
        assert(after.empty());
    }

    {
        FakeBackend backend;
        auto prefilter = std::make_shared<KernelPrefilter>(backend);
        const auto prep = prefilter->prepare_update({"/etc/hosts"}, true);
        assert(prep);
        prefilter->commit_cleanup(prep);

        auto collector = std::make_shared<PrefilterMetricsCollector>(-1, prefilter);
        assert(collector->Collect().size() == 9);

        prefilter.reset();
        assert(collector->Collect().empty());
    }

    {
        FakeBackend backend;
        auto prefilter = std::make_shared<KernelPrefilter>(backend);
        const auto prep = prefilter->prepare_update({"/etc/passwd", "/etc/hosts"}, true);
        assert(prep);
        prefilter->commit_cleanup(prep);

        auto collector = std::make_shared<PrefilterMetricsCollector>(-1, prefilter);
        int port = 0;
        auto exp = make_exporter_on_free_port(port, 30);
        exp->register_collectable(collector);
        wait_until_metrics_ready(port, "filetrace_prefilter_enabled");

        std::atomic<bool> stop_scraping{false};
        std::atomic<int> ok_scrapes{0};
        std::thread scraper([&]() {
            httplib::Client cli("127.0.0.1", port);
            cli.set_connection_timeout(1, 0);
            cli.set_read_timeout(1, 0);
            while (!stop_scraping.load(std::memory_order_relaxed)) {
                auto res = cli.Get("/metrics");
                if (res && res->status == 200 &&
                    res->body.find("filetrace_prefilter_enabled") != std::string::npos) {
                    ok_scrapes.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (ok_scrapes.load(std::memory_order_relaxed) < 5 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        assert(ok_scrapes.load(std::memory_order_relaxed) >= 5);

        // Mirror production teardown order while scraper is actively hitting /metrics.
        exp->unregister_collectable(collector);
        exp.reset();
        collector->detach();
        collector.reset();
        prefilter.reset();

        stop_scraping.store(true, std::memory_order_relaxed);
        scraper.join();
    }

    std::cout << "  PASS: PrefilterMetricsCollector detach and concurrent teardown" << std::endl;
}

int main()
{
    std::cout << "Running PrometheusExporter unit tests..." << std::endl;

    test_constructor_valid();
    test_constructor_empty_address();
    test_add_counter_and_inc();
    test_add_gauge();
    test_add_histogram();
    test_get_full_path_all_dirs();
    test_expired_gauge_removed();
    test_get_full_path_partial_dirs();
    test_get_full_path_no_dirs();
    test_get_full_path_slash_dir();
    test_set_metrics_write();
    test_set_metrics_unlinkat();
    test_set_metrics_copy_file_range();
    test_set_metrics_rename();
    test_cache_timeout_thread();
    test_destructor_stops_thread();
    test_set_metrics_file_access_counter();
    test_set_metrics_distinct_labels_get_distinct_series();
    test_set_metrics_identical_events_no_churn();
    test_last_access_time_is_a_value_not_a_label();
    test_expired_removes_all_series_for_one_pid();
    test_capacity_cap_evicts_oldest();
    test_capacity_cap_disabled_when_zero();
    test_set_metrics_unknown_flag_else_branch();
    test_info_gauge_has_no_ts_label();
    test_set_metrics_truncate_chmod_chown();
    test_register_collectable();
    test_unregister_collectable();
    test_prefilter_collector_detach_and_concurrent_teardown();

    std::cout << "All PrometheusExporter unit tests passed." << std::endl;
    return 0;
}
