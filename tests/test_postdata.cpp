// Keep every assert() active even when the project is built with -DNDEBUG;
// otherwise these tests would pass while checking nothing.
#undef NDEBUG
#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <netinet/in.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <nlohmann/json.hpp>
#include "post.hpp"
#include "event_path.hpp"
#include "filetrace.h"
#include "logger.hpp"

// The filetrace.cpp unit tests (handle_event(), running_kernel_at_least(),
// sig_handler()) live in test_filetrace.cpp. That file is included here (it
// defines no main() of its own) so they run inside this binary without any
// Makefile changes.
#include "test_filetrace.cpp"

using json = nlohmann::json;

static const std::string &postdata_tmp_root()
{
    struct TempRoot {
        std::string dir;
        TempRoot() {
            char tmpl[] = "/tmp/gala_test_postdata_XXXXXX";
            char *p = mkdtemp(tmpl);
            assert(p != nullptr);
            dir = p;
        }
        ~TempRoot() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    };
    static TempRoot root;
    return root.dir;
}

static std::string postdata_tmp_path(const std::string &rel)
{
    return postdata_tmp_root() + "/" + rel;
}

int main()
{
    PostData p; // use test constructor

    // is_valid_ip
    {
        // Valid IPv4 addresses and octet bounds
        assert(p.is_valid_ip("127.0.0.1") == true);
        assert(p.is_valid_ip("0.0.0.0") == true);
        assert(p.is_valid_ip("255.255.255.255") == true);
        assert(p.is_valid_ip("192.168.1.10") == true);

        // Octet value > 255 in any position
        assert(p.is_valid_ip("256.0.0.1") == false);
        assert(p.is_valid_ip("1.256.0.1") == false);
        assert(p.is_valid_ip("1.2.256.1") == false);
        assert(p.is_valid_ip("1.2.3.256") == false);
        assert(p.is_valid_ip("999.999.999.999") == false);

        // Non-IPv4 formats: empty, non-numeric, hostname, IPv6
        assert(p.is_valid_ip("") == false);
        assert(p.is_valid_ip("abc") == false);
        assert(p.is_valid_ip("localhost") == false);
        assert(p.is_valid_ip("::1") == false);
        assert(p.is_valid_ip("2001:db8::1") == false);

        // Wrong number of octets
        assert(p.is_valid_ip("1") == false);
        assert(p.is_valid_ip("1.2") == false);
        assert(p.is_valid_ip("1.2.3") == false);
        assert(p.is_valid_ip("1.2.3.4.5") == false);

        // Malformed separators, digit count, signs, whitespace, or port suffix
        assert(p.is_valid_ip(".1.2.3") == false);
        assert(p.is_valid_ip("1.2.3.") == false);
        assert(p.is_valid_ip("1..2.3") == false);
        assert(p.is_valid_ip("1.2.3..4") == false);
        assert(p.is_valid_ip("1234.1.1.1") == false);
        assert(p.is_valid_ip("-1.0.0.1") == false);
        assert(p.is_valid_ip("1.2.3.-4") == false);
        assert(p.is_valid_ip("1.2.3.4a") == false);
        assert(p.is_valid_ip(" 1.2.3.4") == false);
        assert(p.is_valid_ip("1.2.3.4 ") == false);
        assert(p.is_valid_ip("127.0.0.1:8080") == false);
    }

    // is_valid_filename
    assert(p.is_valid_filename("") == false);
    assert(p.is_valid_filename(".hidden") == false);
    assert(p.is_valid_filename("file.txt") == true);

    // match_process_name
    {
        p.skip_processes = {"bash", "verylongprocessname12345"};
        assert(p.match_process_name(p.skip_processes, "/usr/bin/bash") == true);
        assert(p.match_process_name(p.skip_processes, "bash") == true);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/other") == false);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/ba") == false);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/bash2") == false);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/") == false);

        // Empty skip list or empty cmd must never match
        assert(p.match_process_name({}, "/usr/bin/bash") == false);
        assert(p.match_process_name(p.skip_processes, "") == false);
        assert(p.match_process_name({}, "") == false);

        // Names longer than 15 chars (kernel TASK_COMM_LEN - 1) compare by
        // their 15-char prefix ("verylongprocess")
        assert(p.match_process_name(p.skip_processes, "/usr/bin/verylongprocessname12345") == true);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/verylongprocess_different_suffix") == true);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/verylongprocess") == true);
        assert(p.match_process_name(p.skip_processes, "verylongprocess") == true);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/verylongproces") == false);
        assert(p.match_process_name(p.skip_processes, "/usr/bin/verylongprocesX12345") == false);

        // Boundary at 15 chars: both <= 15 requires exact match; cmd > 15
        // triggers 15-char prefix comparison against a 15-char skip entry
        std::vector<std::string> boundary_skip = {"exactly15chars1", "bash"};
        assert(p.match_process_name(boundary_skip, "/opt/bin/exactly15chars1") == true);
        assert(p.match_process_name(boundary_skip, "/opt/bin/exactly15chars2") == false);
        assert(p.match_process_name(boundary_skip, "/opt/bin/exactly15chars1_extra") == true);
        assert(p.match_process_name(boundary_skip, "/opt/bin/bash_with_long_suffix") == false);
    }

    // split_stat_line
    std::string stat_line = "123 (bash) 456 789 0 0";
    auto fields = p.split_stat_line(stat_line);
    assert(fields.size() >= 3);
    assert(fields[0] == "123");
    assert(fields[1].find("(bash)") != std::string::npos);

    // A malformed or empty stat line (the process can exit between open and
    // read) must yield an empty result, not throw out of the caller.
    assert(p.split_stat_line("").empty());
    assert(p.split_stat_line("no parens here").empty());
    assert(p.split_stat_line("123 (bash S 1").empty());
    assert(p.split_stat_line("123 bash) S 1").empty());

    // Reversed parentheses: ')' precedes '(' -> must yield empty result.
    assert(p.split_stat_line(")(").empty());
    assert(p.split_stat_line("123 )( S 1").empty());
    assert(p.split_stat_line("123 )bash( S 1").empty());

    // Missing space separator before "(comm)" or no spaces at all -> empty.
    assert(p.split_stat_line("123(bash) S 1").empty());
    assert(p.split_stat_line("(bash) S 1").empty());
    assert(p.split_stat_line("123(bash)").empty());
    assert(p.split_stat_line("(bash)").empty());

    // comm containing spaces and nested/multiple parentheses must stay intact
    // as fields[1], with trailing fields split cleanly after the last ')'.
    {
        auto nested = p.split_stat_line("123 (a (b) c) S 1");
        assert(nested.size() == 4);
        assert(nested[0] == "123");
        assert(nested[1] == "(a (b) c)");
        assert(nested[2] == "S");
        assert(nested[3] == "1");

        auto spaced = p.split_stat_line("456 (my worker) R 1 456");
        assert(spaced.size() == 5);
        assert(spaced[0] == "456");
        assert(spaced[1] == "(my worker)");
        assert(spaced[2] == "R");
        assert(spaced[3] == "1");
        assert(spaced[4] == "456");

        auto multi_parens = p.split_stat_line("789 (kworker (0:1) (events)) I 2");
        assert(multi_parens.size() == 4);
        assert(multi_parens[0] == "789");
        assert(multi_parens[1] == "(kworker (0:1) (events))");
        assert(multi_parens[2] == "I");
        assert(multi_parens[3] == "2");

        auto no_tail = p.split_stat_line("100 (a (b) c)");
        assert(no_tail.size() == 2);
        assert(no_tail[0] == "100");
        assert(no_tail[1] == "(a (b) c)");
    }

    // get_dir_level
    assert(p.get_dir_level("/a/b/c") == 3);
    assert(p.get_dir_level("/") == 0);
    assert(p.get_dir_level("relative/path") == -1);

    // get_full_path
    struct event e;
    memset(&e, 0, sizeof(e));
    event_set_raw_path(&e, false, "/a/b/c/file");
    std::string full = p.get_full_path(&e);
    assert(full == "/a/b/c/file");

    // compare_config_file (verbose monitor path check)
    p.verbose = true;
    p.monitor_file_path = "/tmp/monitor.conf";
    assert(p.compare_config_file(std::vector<std::string>{}, "/tmp/monitor.conf") == true);

    // An empty path must never match, even in verbose mode without a -f
    // target: "" == monitor_file_path must not make it look monitored.
    p.monitor_file_path.clear();
    assert(p.compare_config_file(std::vector<std::string>{"/etc/hosts"}, "") == false);
    p.monitor_file_path = "/tmp/monitor.conf";

    // add_ptrace
    json j;
    j["ptrace"] = json::array();
    p.add_ptrace(j, "cmdline", 42);
    assert(j["ptrace"].is_array());
    assert(j["ptrace"][0]["cmd"] == "cmdline");
    assert(j["ptrace"][0]["pid"] == 42);

    // get_events_from_queue
    {
        json ev = json::object();
        ev["pid"] = 1;
        std::lock_guard<std::mutex> lk(p.event_queue_mutex);
        p.event_queue.push(ev);
    }
    auto arr = p.get_events_from_queue(1);
    assert(arr.is_array());
    assert(arr.size() == 1);

    // is_valid_event for SYS_write
    p.conf_list.clear();
    p.conf_list.push_back("/a/b/c/file");
    p.skip_processes.clear();
    e.pid = 100;
    e.flag = SYS_write;
    // reuse filename and dirs from above
    assert(p.is_valid_event(e) == true);

    // copy_file_range events carry the full decoded path
    struct event cfr{};
    cfr.pid = 100;
    cfr.flag = SYS_copy_file_range;
    event_set_raw_path(&cfr, false, "/etc/hosts");

    p.conf_list = {"/etc/hosts"};
    assert(p.is_valid_event(cfr) == true);

    // non-OK path statuses must never match
    cfr.path.status = EVENT_PATH_TRUNCATED;
    assert(p.is_valid_event(cfr) == false);
    cfr.path.status = EVENT_PATH_OUT_OF_ROOT;
    assert(p.is_valid_event(cfr) == false);
    cfr.path.status = EVENT_PATH_ERROR;
    assert(p.is_valid_event(cfr) == false);
    cfr.path.status = EVENT_PATH_OK;

    // a copy destination outside the monitored list must still be rejected
    struct event cfr_other{};
    cfr_other.pid = 100;
    cfr_other.flag = SYS_copy_file_range;
    event_set_raw_path(&cfr_other, false, "/etc/shadow");
    assert(p.is_valid_event(cfr_other) == false);

    // unlinkat is matched against the rebuilt path as well
    struct event unl{};
    unl.pid = 100;
    unl.flag = SYS_unlinkat;
    event_set_raw_path(&unl, false, "/etc/hosts");
    assert(p.is_valid_event(unl) == true);
    json unl_reported = json::parse(p.convert_to_string(unl));
    assert(unl_reported["file"].get<std::string>() == "/etc/hosts");

    // the reported path must be the string that was matched
    json reported = json::parse(p.convert_to_string(cfr));
    assert(reported["file"].get<std::string>() == "/etc/hosts");

    // SYS_unlinkat and SYS_write (and SYS_copy_file_range) must filter out
    // empty filenames and dotfiles (e.g. ".hidden") via is_valid_filename()
    // even if the rebuilt full path would otherwise match conf_list.
    {
        PostData pf;
        pf.conf_list = {"/etc", "/etc/.hidden", "/etc/hosts"};
        pf.skip_processes.clear();

        int syscalls[] = {SYS_unlinkat, SYS_write, SYS_copy_file_range};
        for (int sc : syscalls) {
            struct event ev{};
            ev.pid = 100;
            ev.flag = sc;
            strncpy(ev.cmd, "sh", sizeof(ev.cmd) - 1);

            // Empty/unset path -> filtered out
            assert(pf.is_valid_event(ev) == false);

            // Dotfile -> filtered out
            memset(&ev, 0, sizeof(ev));
            ev.pid = 100;
            ev.flag = sc;
            strncpy(ev.cmd, "sh", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/.hidden");
            assert(pf.is_valid_event(ev) == false);

            // Normal monitored filename -> accepted
            memset(&ev, 0, sizeof(ev));
            ev.pid = 100;
            ev.flag = sc;
            strncpy(ev.cmd, "sh", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/hosts");
            assert(pf.is_valid_event(ev) == true);
        }
        std::cout << "  PASS: is_valid_event filters empty and dotfile names for SYS_unlinkat/SYS_write" << std::endl;
    }

    // SYS_truncate, SYS_chmod, SYS_chown: allow explicitly monitored dotfiles
    // and dotdirs while still rejecting empty leaf names, unmonitored paths,
    // pid == 0, and skipped processes.
    {
        PostData attr_pd;
        attr_pd.conf_list = {"/etc", "/etc/hosts", "/etc/nginx", "/etc/.env", "/root/.ssh"};
        attr_pd.skip_processes = {"skipme"};
        attr_pd.cache_data = true;
        attr_pd.max_event_queue_size = 16;

        const struct {
            int flag;
            const char *syscall;
        } cases[] = {
            {SYS_truncate, "sys_enter_truncate"},
            {SYS_chmod, "sys_enter_chmod"},
            {SYS_chown, "sys_enter_chown"},
        };

        auto make_attr = [](int flag, const std::string &path, unsigned int pid = 200, const char *cmd = "chmod") {
            struct event ev{};
            ev.pid = pid;
            ev.ppid = 1;
            ev.flag = flag;
            strncpy(ev.cmd, cmd, sizeof(ev.cmd) - 1);
            if (!path.empty()) {
                event_set_raw_path(&ev, false, path);
            }
            return ev;
        };

        for (const auto &c : cases) {
            // Normal monitored file
            struct event ev = make_attr(c.flag, "/etc/hosts");
            assert(attr_pd.is_valid_event(ev) == true);
            assert(attr_pd.get_reported_path(&ev) == "/etc/hosts");

            // Monitored directory
            ev = make_attr(c.flag, "/etc/nginx");
            assert(attr_pd.is_valid_event(ev) == true);
            assert(attr_pd.get_reported_path(&ev) == "/etc/nginx");

            // Explicitly monitored dotfile
            ev = make_attr(c.flag, "/etc/.env");
            assert(attr_pd.is_valid_event(ev) == true);
            assert(attr_pd.get_reported_path(&ev) == "/etc/.env");
            json parsed = json::parse(attr_pd.convert_to_string(ev));
            assert(parsed["flag"].get<int>() == c.flag);
            assert(parsed["syscall"].get<std::string>() == c.syscall);
            assert(parsed["file"].get<std::string>() == "/etc/.env");

            // cache_event stores flag, syscall, file, and filename
            attr_pd.cache_event(&ev);
            auto cached = attr_pd.get_events_from_queue(10);
            assert(cached.size() == 1);
            assert(cached[0]["flag"].get<int>() == c.flag);
            assert(cached[0]["syscall"].get<std::string>() == c.syscall);
            assert(cached[0]["file"].get<std::string>() == "/etc/.env");
            assert(cached[0]["filename"].get<std::string>() == ".env");
            assert(cached[0]["dir1"].get<std::string>() == "etc");
            assert(cached[0]["dir2"].get<std::string>().empty());
            assert(cached[0]["dir3"].get<std::string>().empty());
            assert(cached[0]["dir4"].get<std::string>().empty());

            // Explicitly monitored dotdir
            ev = make_attr(c.flag, "/root/.ssh");
            assert(attr_pd.is_valid_event(ev) == true);
            assert(attr_pd.get_reported_path(&ev) == "/root/.ssh");

            // Unmonitored dotfile and unmonitored regular file -> rejected
            ev = make_attr(c.flag, "/etc/.unmonitored");
            assert(attr_pd.is_valid_event(ev) == false);
            ev = make_attr(c.flag, "/etc/shadow");
            assert(attr_pd.is_valid_event(ev) == false);

            // Empty/unset path -> rejected
            ev = make_attr(c.flag, "");
            assert(attr_pd.is_valid_event(ev) == false);

            // pid == 0 and skipped process -> rejected
            ev = make_attr(c.flag, "/etc/hosts", 0, "chmod");
            assert(attr_pd.is_valid_event(ev) == false);
            ev = make_attr(c.flag, "/etc/hosts", 200, "skipme");
            assert(attr_pd.is_valid_event(ev) == false);
        }
        std::cout << "  PASS: SYS_truncate/SYS_chmod/SYS_chown validation, serialization, and caching" << std::endl;
    }

    // =========================================================================
    // SYS_rename, SYS_renameat, SYS_renameat2 tests:
    // 1. is_valid_event matches EITHER side of the rename through
    //    get_full_path(&e) / get_old_full_path(&e), so moving a monitored file
    //    away and renaming onto a monitored path are both reported.
    // 2. Legal monitored path matching (source or destination), including
    //    relative pathnames rebuilt from the dir/odir chains.
    // 3. Illegal event filtering:
    //    - both sides unmonitored -> rejected
    //    - invalid filename (empty or starting with '.') rejected
    //    - invalid pid (0) rejected
    //    - process in skip_processes rejected
    // 4. convert_to_string reporting: "file" is the monitored side (the
    //    destination when it is monitored, otherwise the source), "old_file" is
    //    always the source, "flag" matches the syscall flag and "syscall"
    //    matches nr_map.
    // =========================================================================
    {
        const int rename_flags[] = {SYS_rename, SYS_renameat, SYS_renameat2};
        p.conf_list = {"/etc/hosts", "/data/app.conf"};
        p.skip_processes.clear();

        auto make_ren = [](int rf, const std::string &newp, const std::string &oldp) {
            struct event r{};
            r.pid = 100;
            r.uid = 0;
            r.gid = 0;
            r.i_ino = 1001;
            r.flag = rf;
            strncpy(r.cmd, "mv", sizeof(r.cmd) - 1);
            if (!newp.empty()) {
                event_set_raw_path(&r, false, newp);
            }
            if (!oldp.empty()) {
                event_set_raw_path(&r, true, oldp);
            }
            return r;
        };

        for (int rf : rename_flags) {
            struct event ren = make_ren(rf, "/etc/hosts", "/tmp/hosts.tmp");

            // 1. Legal monitored destination
            assert(p.is_valid_event(ren) == true);

            // Another legal path in conf_list
            ren = make_ren(rf, "/data/app.conf", "/tmp/hosts.tmp");
            assert(p.is_valid_event(ren) == true);

            // 2. Legal monitored source: moving a monitored file away
            ren = make_ren(rf, "/tmp/hosts.bak", "/etc/hosts");
            assert(p.is_valid_event(ren) == true);

            // Illegal filtering: neither side is monitored
            ren = make_ren(rf, "/tmp/hosts.bak", "/tmp/hosts.tmp");
            assert(p.is_valid_event(ren) == false);

            // Illegal filtering: empty / non-matching dot paths
            ren = make_ren(rf, "", "/tmp/hosts.tmp");
            assert(p.is_valid_event(ren) == false);
            ren = make_ren(rf, ".hosts", "/tmp/hosts.tmp");
            assert(p.is_valid_event(ren) == false);
            ren = make_ren(rf, "./etc/hosts", "/tmp/hosts.tmp");
            assert(p.is_valid_event(ren) == false);

            // Illegal filtering: invalid PID
            ren = make_ren(rf, "/etc/hosts", "/tmp/hosts.tmp");
            ren.pid = 0;
            assert(p.is_valid_event(ren) == false);
            ren.pid = 100;

            // Illegal filtering: process in skip_processes
            p.skip_processes = {"mv"};
            assert(p.is_valid_event(ren) == false);
            p.skip_processes.clear();
            assert(p.is_valid_event(ren) == true);

            // 3. Reporting JSON fields correctness via convert_to_string
            json ren_json = json::parse(p.convert_to_string(ren));
            assert(ren_json["file"].get<std::string>() == "/etc/hosts");
            assert(ren_json["old_file"].get<std::string>() == "/tmp/hosts.tmp");
            assert(ren_json["flag"].get<int>() == rf);
            assert(ren_json["syscall"].get<std::string>() == nr_map[rf]);
            assert(ren_json["cmd"].get<std::string>() == "mv");
            assert(ren_json["pid"].get<int>() == 100);
            assert(ren_json["inode"].get<unsigned long>() == 1001);

            // Moving a monitored file away: the monitored source becomes
            // "file" and "old_file" carries the same path.
            struct event mv_away_ev = make_ren(rf, "/tmp/hosts.bak", "/etc/hosts");
            json mv_away = json::parse(p.convert_to_string(mv_away_ev));
            assert(mv_away["file"].get<std::string>() == "/etc/hosts");
            assert(mv_away["old_file"].get<std::string>() == "/etc/hosts");

            // Contrast with SYS_write: write has no source side
            struct event wr{};
            wr.pid = 100;
            wr.flag = SYS_write;
            strncpy(wr.cmd, "mv", sizeof(wr.cmd) - 1);
            event_set_raw_path(&wr, false, "/etc/hosts");
            json wr_json = json::parse(p.convert_to_string(wr));
            assert(wr_json["file"].get<std::string>() == "/etc/hosts");
            assert(wr_json.find("old_file") == wr_json.end());
        }

        // "mv /etc/hosts ." targets the current directory: the dotfile/
        // directory destination must not hide the monitored source.
        struct event mv_dot = make_ren(SYS_renameat2, ".", "/etc/hosts");
        assert(p.is_valid_event(mv_dot) == true);
        json mv_dot_json = json::parse(p.convert_to_string(mv_dot));
        assert(mv_dot_json["file"].get<std::string>() == "/etc/hosts");
        assert(mv_dot_json["old_file"].get<std::string>() == "/etc/hosts");
    }

    // get_old_full_path decodes old_path
    {
        PostData pc;
        struct event rn{};
        event_set_raw_path(&rn, true, "/a/b/c/oldfile");
        assert(pc.get_old_full_path(&rn) == "/a/b/c/oldfile");
    }

    // A rename whose source is monitored must be reported even though the
    // destination is not ("mv /etc/hosts /tmp/x").
    {
        PostData pc;
        pc.conf_list = {"/etc/hosts"};

        struct event mvaway{};
        mvaway.pid = 100;
        mvaway.flag = SYS_renameat2;
        event_set_raw_path(&mvaway, false, "/tmp/x");
        event_set_raw_path(&mvaway, true, "/etc/hosts");
        assert(pc.is_valid_event(mvaway) == true);

        json reported = json::parse(pc.convert_to_string(mvaway));
        assert(reported["file"].get<std::string>() == "/etc/hosts");
        assert(reported["old_file"].get<std::string>() == "/etc/hosts");
    }

    // A rename onto a monitored path must be reported, with the source kept
    // under old_file ("mv /tmp/y /etc/hosts").
    {
        PostData pc;
        pc.conf_list = {"/etc/hosts"};

        struct event mvonto{};
        mvonto.pid = 100;
        mvonto.flag = SYS_renameat2;
        event_set_raw_path(&mvonto, false, "/etc/hosts");
        event_set_raw_path(&mvonto, true, "/tmp/y");
        assert(pc.is_valid_event(mvonto) == true);

        json reported = json::parse(pc.convert_to_string(mvonto));
        assert(reported["file"].get<std::string>() == "/etc/hosts");
        assert(reported["old_file"].get<std::string>() == "/tmp/y");
    }

    // A rename outside the monitored set is still rejected.
    {
        PostData pc;
        pc.conf_list = {"/etc/hosts"};

        struct event mvnone{};
        mvnone.pid = 100;
        mvnone.flag = SYS_renameat2;
        event_set_raw_path(&mvnone, false, "/tmp/b");
        event_set_raw_path(&mvnone, true, "/tmp/y");
        assert(pc.is_valid_event(mvnone) == false);
    }

    // Rejected events must not write a log entry: the logger's write is also
    // observed by the BPF program and would otherwise feed events back into
    // this path indefinitely.
    {
        const std::string log_path = postdata_tmp_path("gala_test_filtered_event.log");
        unlink(log_path.c_str());
        Logger::init(log_path, "info", 0);

        struct event rejected_event{};
        assert(p.process_event(rejected_event) == 0);

        std::ifstream log(log_path, std::ios::binary | std::ios::ate);
        assert(log.is_open());
        assert(log.tellg() == 0);
        unlink(log_path.c_str());
    }

    // Rejected events must never reach any output or evict an accepted event,
    // including in verbose mode. A null exporter also catches accidental sends.
    {
        PostData dispatch;
        dispatch.cache_data = true;
        dispatch.max_event_queue_size = 1;
        dispatch.conf_list = {"/etc/hosts"};
        struct event accepted{};
        accepted.pid = 1;
        accepted.flag = SYS_write;
        strncpy(accepted.cmd, "writer", sizeof(accepted.cmd) - 1);
        event_set_raw_path(&accepted, false, "/etc/hosts");

        json sentinel = {{"filename", "hosts"}};
        for (bool verbose : {false, true}) {
            dispatch.verbose = verbose;
            dispatch.event_queue.push(sentinel);
            std::ostringstream rejected_output;
            auto *original = std::cout.rdbuf(rejected_output.rdbuf());

            struct event unrelated{};
            unrelated.pid = 1;
            unrelated.flag = SYS_write;
            strncpy(unrelated.cmd, "writer", sizeof(unrelated.cmd) - 1);
            event_set_raw_path(&unrelated, false, "/etc/shadow");
            assert(dispatch.process_event(unrelated) == 0);

            // SYS_rename* targeting an unmonitored path must also be rejected
            for (int rf : {SYS_rename, SYS_renameat, SYS_renameat2}) {
                struct event ren_unrelated{};
                ren_unrelated.pid = 1;
                ren_unrelated.flag = rf;
                strncpy(ren_unrelated.cmd, "renamer", sizeof(ren_unrelated.cmd) - 1);
                event_set_raw_path(&ren_unrelated, false, "/etc/shadow");
                assert(dispatch.process_event(ren_unrelated) == 0);
            }

            dispatch.skip_processes = {"writer"};
            assert(dispatch.process_event(accepted) == 0);
            dispatch.skip_processes.clear();

            struct event unsupported = accepted;
            unsupported.flag = SYS_NR_MAX;
            assert(dispatch.process_event(unsupported) == 0);

            struct event invalid{};
            assert(dispatch.process_event(invalid) == 0);
            std::cout.rdbuf(original);
            assert(rejected_output.str().empty());
            assert(dispatch.get_events_from_queue(10) == json::array({sentinel}));
        }

        // Verbose mode prints accepted events without publishing or caching.
        std::ostringstream printed;
        auto *original = std::cout.rdbuf(printed.rdbuf());
        assert(dispatch.process_event(accepted) == 0);
        std::cout.rdbuf(original);
        assert(printed.str().find("File: /etc/hosts") != std::string::npos);
        assert(dispatch.get_events_from_queue(10).empty());

        // Normal mode still caches accepted events when publishing is disabled,
        // and must stay silent on stdout: only verbose (-f) prints details.
        dispatch.verbose = false;
        dispatch.exporter_ptr = new PrometheusExporter("127.0.0.1:0", 30);
        std::ostringstream daemon_output;
        original = std::cout.rdbuf(daemon_output.rdbuf());
        assert(dispatch.process_event(accepted) == 0);
        std::cout.rdbuf(original);
        assert(daemon_output.str().empty());
        auto cached = dispatch.get_events_from_queue(10);
        assert(cached.size() == 1);
        assert(cached[0]["file"] == "/etc/hosts");
        assert(cached[0]["filename"] == "hosts");
        assert(cached[0]["dir1"] == "etc");
        assert(cached[0]["dir2"] == "");
        assert(cached[0]["dir3"] == "");
        assert(cached[0]["dir4"] == "");

        // Normal mode also caches accepted SYS_rename* events with legacy
        // filename/oldfilename semantics preserved for absolute paths.
        for (int rf : {SYS_rename, SYS_renameat, SYS_renameat2}) {
            struct event ren_accepted{};
            ren_accepted.pid = 2;
            ren_accepted.flag = rf;
            strncpy(ren_accepted.cmd, "renamer", sizeof(ren_accepted.cmd) - 1);
            event_set_raw_path(&ren_accepted, false, "/etc/hosts");
            event_set_raw_path(&ren_accepted, true, "/tmp/hosts.tmp");
            assert(dispatch.process_event(ren_accepted) == 0);
            auto cached_ren = dispatch.get_events_from_queue(10);
            assert(cached_ren.size() == 1);
            assert(cached_ren[0]["file"] == "/etc/hosts");
            assert(cached_ren[0]["old_file"] == "/tmp/hosts.tmp");
            assert(cached_ren[0]["filename"] == "/etc/hosts");
            assert(cached_ren[0]["oldfilename"] == "/tmp/hosts.tmp");
            assert(cached_ren[0]["dir1"] == "");
            assert(cached_ren[0]["dir2"] == "");
            assert(cached_ren[0]["dir3"] == "");
            assert(cached_ren[0]["dir4"] == "");
            assert(cached_ren[0]["pid"] == 2);
        }

        dispatch.cache_data = false;
        assert(dispatch.process_event(accepted) == 0);
        assert(dispatch.get_events_from_queue(10).empty());
    }

    // update_config must persist the whole config object, not the request body
    {
        PostData p2;
        const std::string cfg_path = postdata_tmp_path("gala_test_update_config.json");
        {
            std::ofstream out(cfg_path);
            out << "{\n"
                << "  \"host_id\": \"1\",\n"
                << "  \"domain_name\": \"zone1\",\n"
                << "  \"ragdoll_api\": \"http://localhost:8080/conftrace/data\",\n"
                << "  \"config_list\": [\"/etc/hosts\"]\n"
                << "}\n";
        }
        p2.config_json = cfg_path;
        {
            std::ifstream in(cfg_path);
            in >> p2.config_json_obj;
        }
        p2.conf_list = {"/etc/hosts"};

        // add: unrelated keys must survive the write-back
        json req;
        req["conf"] = "/etc/profile";
        req["action"] = "add";
        assert(p2.update_config(req) == 0);

        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved.value("host_id", std::string()) == "1");
            assert(saved.value("domain_name", std::string()) == "zone1");
            assert(saved.value("ragdoll_api", std::string()) ==
                   "http://localhost:8080/conftrace/data");
            assert(saved["config_list"].size() == 2);
            assert(saved["config_list"][1] == "/etc/profile");
        }
        // in-memory state must stay in sync with the file
        assert(p2.conf_list.size() == 2);
        assert(p2.config_json_obj["config_list"].size() == 2);

        // remove: must also preserve unrelated keys
        json req2;
        req2["conf"] = "/etc/profile";
        req2["action"] = "remove";
        assert(p2.update_config(req2) == 0);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
            assert(saved["config_list"][0] == "/etc/hosts");
            assert(saved.value("host_id", std::string()) == "1");
        }

        // unknown action must be rejected without touching the file
        json req3;
        req3["conf"] = "/etc/fstab";
        req3["action"] = "frobnicate";
        assert(p2.update_config(req3) == -1);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
        }

        // missing 'conf' key must be rejected without touching the file
        json req4;
        req4["action"] = "add";
        assert(p2.update_config(req4) == -1);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
            assert(saved.value("host_id", std::string()) == "1");
        }

        // Invalid monitor paths must be rejected without touching the file:
        // empty, relative, and deeper than max_dir_level can never be matched.
        json bad_empty;
        bad_empty["conf"] = "";
        bad_empty["action"] = "add";
        assert(p2.update_config(bad_empty) == -1);
        json bad_relative;
        bad_relative["conf"] = "etc/profile";
        bad_relative["action"] = "add";
        assert(p2.update_config(bad_relative) == -1);
        json bad_deep;
        bad_deep["conf"] = "/a/b/c/d/e/f";
        bad_deep["action"] = "add";
        assert(p2.update_config(bad_deep) == -1);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
            assert(saved["config_list"][0] == "/etc/hosts");
        }

        // Adding a path already configured is a no-op, not a duplicate.
        json dup;
        dup["conf"] = "/etc/hosts";
        dup["action"] = "add";
        assert(p2.update_config(dup) == 0);
        assert(p2.conf_list.size() == 1);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
        }

        // A duplicate add must STILL persist the whole object: if a previous
        // add updated memory but its write-back failed, a retry must repair the
        // stale on-disk file rather than silently returning success.
        {
            std::ofstream out(cfg_path, std::ios::trunc);
            out << "{\"host_id\":\"1\",\"config_list\":[]}";
        }
        json dup_retry;
        dup_retry["conf"] = "/etc/hosts";
        dup_retry["action"] = "add";
        assert(p2.update_config(dup_retry) == 0);
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 1);
            assert(saved["config_list"][0] == "/etc/hosts");
            assert(saved.value("host_id", std::string()) == "1");
        }

        // A trailing slash is normalized before store: "/etc/hosts/" is the
        // same entry as "/etc/hosts" and never becomes an unmatchable path.
        json trail;
        trail["conf"] = "/etc/profile/";
        trail["action"] = "add";
        assert(p2.update_config(trail) == 0);
        assert(std::find(p2.conf_list.begin(), p2.conf_list.end(), "/etc/profile") !=
               p2.conf_list.end());
        assert(std::find(p2.conf_list.begin(), p2.conf_list.end(), "/etc/profile/") ==
               p2.conf_list.end());
        {
            std::ifstream in(cfg_path);
            json saved;
            in >> saved;
            assert(saved["config_list"].size() == 2);
        }
        json trail_dup;
        trail_dup["conf"] = "/etc/profile";
        trail_dup["action"] = "add";
        assert(p2.update_config(trail_dup) == 0);
        assert(p2.conf_list.size() == 2);  // normalized duplicate is a no-op

        // The HTTP request contract uses conf/action. It must not try to read a
        // non-existent "key", and client-side JSON errors must return 400.
        httplib::Response response;
        p2.handle_update_config_request(
            R"({"conf":"/etc/bashrc","action":"add"})", response);
        assert(response.status == 200);
        assert(p2.conf_list.back() == "/etc/bashrc");

        response = httplib::Response();
        p2.handle_update_config_request("not-json", response);
        assert(response.status == 400);

        response = httplib::Response();
        p2.handle_update_config_request(
            R"({"conf":42,"action":"add"})", response);
        assert(response.status == 400);

        response = httplib::Response();
        p2.handle_update_config_request(
            R"({"conf":"/etc/profile"})", response);
        assert(response.status == 400);

        // An invalid monitor path is a client error (400), not a server failure.
        response = httplib::Response();
        p2.handle_update_config_request(
            R"({"conf":"relative/path","action":"add"})", response);
        assert(response.status == 400);
        response = httplib::Response();
        p2.handle_update_config_request(
            R"({"conf":"/a/b/c/d/e/f","action":"add"})", response);
        assert(response.status == 400);

        unlink(cfg_path.c_str());
    }

    // update_config: temporary file open failures (missing/unwritable/invalid parent,
    // or directory at .tmp path) must return -1 (and HTTP 500 via the request handler).
    {
        const std::string pid_suffix = std::to_string(getpid());

        // Subcase A: target directory does not exist (ENOENT)
        {
            const std::string missing_dir = "/tmp/gala_test_update_cfg_missing_" + pid_suffix;
            const std::string missing_cfg = missing_dir + "/config.json";
            const std::string missing_tmp = missing_cfg + ".tmp";
            unlink(missing_tmp.c_str());
            unlink(missing_cfg.c_str());
            rmdir(missing_dir.c_str());

            struct stat st{};
            assert(stat(missing_dir.c_str(), &st) != 0);

            PostData p_missing;
            p_missing.config_json = missing_cfg;
            p_missing.config_json_obj = {
                {"host_id", "1"},
                {"config_list", json::array({"/etc/hosts"})}
            };
            p_missing.conf_list = {"/etc/hosts"};

            json req_add;
            req_add["conf"] = "/etc/profile";
            req_add["action"] = "add";
            assert(p_missing.update_config(req_add) == -1);

            json req_remove;
            req_remove["conf"] = "/etc/hosts";
            req_remove["action"] = "remove";
            assert(p_missing.update_config(req_remove) == -1);

            assert(stat(missing_tmp.c_str(), &st) != 0);
            assert(stat(missing_cfg.c_str(), &st) != 0);

            httplib::Response resp;
            p_missing.handle_update_config_request(
                R"({"conf":"/etc/bashrc","action":"add"})", resp);
            assert(resp.status == 500);
        }

        // Subcase B: target directory is read-only / unwritable (EACCES)
        {
            const std::string ro_dir = "/tmp/gala_test_update_cfg_ro_" + pid_suffix;
            const std::string ro_cfg = ro_dir + "/config.json";
            const std::string ro_tmp = ro_cfg + ".tmp";
            chmod(ro_dir.c_str(), 0755);
            unlink(ro_tmp.c_str());
            unlink(ro_cfg.c_str());
            rmdir(ro_dir.c_str());

            assert(mkdir(ro_dir.c_str(), 0755) == 0);
            {
                std::ofstream out(ro_cfg);
                out << R"({"host_id":"1","config_list":["/etc/hosts"]})" << "\n";
                assert(out.good());
            }
            assert(chmod(ro_dir.c_str(), 0555) == 0);

            PostData p_ro;
            p_ro.config_json = ro_cfg;
            p_ro.config_json_obj = {
                {"host_id", "1"},
                {"config_list", json::array({"/etc/hosts"})}
            };
            p_ro.conf_list = {"/etc/hosts"};

            json req_add;
            req_add["conf"] = "/etc/profile";
            req_add["action"] = "add";

            if (geteuid() != 0) {
                assert(p_ro.update_config(req_add) == -1);
                httplib::Response resp;
                p_ro.handle_update_config_request(
                    R"({"conf":"/etc/bashrc","action":"add"})", resp);
                assert(resp.status == 500);
            } else {
                // Root bypasses DAC mode bits via CAP_DAC_OVERRIDE, so drop
                // privileges in a child process to exercise EACCES on 0555 dir.
                constexpr int kExitDropPrivFailed = 2;
                constexpr int kExitStillRoot = 3;
                constexpr int kExitUpdateConfigFailed = 4;
                constexpr int kExitHttpStatusFailed = 5;

                std::cout.flush();
                std::cerr.flush();
                pid_t child = fork();
                assert(child >= 0);
                if (child == 0) {
                    struct passwd *pw = getpwnam("nobody");
                    uid_t target_uid = pw ? pw->pw_uid : static_cast<uid_t>(65534);
                    gid_t target_gid = pw ? pw->pw_gid : static_cast<gid_t>(65534);
                    if (setgid(target_gid) != 0 || setuid(target_uid) != 0) {
                        _exit(kExitDropPrivFailed);
                    }
                    if (geteuid() == 0) {
                        _exit(kExitStillRoot);
                    }
                    if (p_ro.update_config(req_add) != -1) {
                        _exit(kExitUpdateConfigFailed);
                    }
                    httplib::Response resp;
                    p_ro.handle_update_config_request(
                        R"({"conf":"/etc/bashrc","action":"add"})", resp);
                    if (resp.status != 500) {
                        _exit(kExitHttpStatusFailed);
                    }
                    _exit(0);
                }
                int status = 0;
                assert(waitpid(child, &status, 0) == child);
                if (!WIFEXITED(status)) {
                    if (WIFSIGNALED(status)) {
                        std::cerr << "FAIL: read-only dir child terminated by signal "
                                  << WTERMSIG(status) << std::endl;
                    } else {
                        std::cerr << "FAIL: read-only dir child did not exit normally (status="
                                  << status << ")" << std::endl;
                    }
                    assert(WIFEXITED(status));
                }
                const int exit_code = WEXITSTATUS(status);
                if (exit_code == kExitDropPrivFailed || exit_code == kExitStillRoot) {
                    std::cout << "  SKIP: update_config read-only dir check "
                              << "(cannot drop root privileges in this environment, child exit code="
                              << exit_code << ")" << std::endl;
                } else if (exit_code != 0) {
                    const char *reason =
                        (exit_code == kExitUpdateConfigFailed)
                            ? "update_config() did not return -1"
                        : (exit_code == kExitHttpStatusFailed)
                            ? "handle_update_config_request() did not return HTTP 500"
                            : "unexpected child exit code";
                    std::cerr << "FAIL: read-only dir child failed: " << reason
                              << " (child exit code=" << exit_code << ")" << std::endl;
                    assert(exit_code == 0);
                }
            }

            struct stat st{};
            assert(stat(ro_tmp.c_str(), &st) != 0);
            {
                std::ifstream in(ro_cfg);
                json saved;
                in >> saved;
                assert(saved.value("host_id", std::string()) == "1");
                assert(saved["config_list"].size() == 1);
                assert(saved["config_list"][0] == "/etc/hosts");
            }

            assert(chmod(ro_dir.c_str(), 0755) == 0);
            unlink(ro_tmp.c_str());
            unlink(ro_cfg.c_str());
            rmdir(ro_dir.c_str());
        }

        // Subcase C: parent is a regular file (ENOTDIR) and .tmp path is a directory (EISDIR)
        {
            const std::string parent_file = "/tmp/gala_test_update_cfg_notdir_" + pid_suffix;
            unlink(parent_file.c_str());
            {
                std::ofstream out(parent_file);
                out << "not a directory\n";
                assert(out.good());
            }

            PostData p_notdir;
            p_notdir.config_json = parent_file + "/config.json";
            p_notdir.config_json_obj = {
                {"host_id", "1"},
                {"config_list", json::array({"/etc/hosts"})}
            };
            p_notdir.conf_list = {"/etc/hosts"};

            json req_add;
            req_add["conf"] = "/etc/profile";
            req_add["action"] = "add";
            assert(p_notdir.update_config(req_add) == -1);
            unlink(parent_file.c_str());

            const std::string base_dir = "/tmp/gala_test_update_cfg_tmpdir_" + pid_suffix;
            const std::string cfg_file = base_dir + "/config.json";
            const std::string tmp_dir = cfg_file + ".tmp";
            rmdir(tmp_dir.c_str());
            unlink(cfg_file.c_str());
            rmdir(base_dir.c_str());

            assert(mkdir(base_dir.c_str(), 0755) == 0);
            {
                std::ofstream out(cfg_file);
                out << R"({"host_id":"1","config_list":["/etc/hosts"]})" << "\n";
                assert(out.good());
            }
            assert(mkdir(tmp_dir.c_str(), 0755) == 0);

            PostData p_tmpdir;
            p_tmpdir.config_json = cfg_file;
            p_tmpdir.config_json_obj = {
                {"host_id", "1"},
                {"config_list", json::array({"/etc/hosts"})}
            };
            p_tmpdir.conf_list = {"/etc/hosts"};
            assert(p_tmpdir.update_config(req_add) == -1);

            {
                std::ifstream in(cfg_file);
                json saved;
                in >> saved;
                assert(saved.value("host_id", std::string()) == "1");
                assert(saved["config_list"].size() == 1);
                assert(saved["config_list"][0] == "/etc/hosts");
            }

            rmdir(tmp_dir.c_str());
            unlink(cfg_file.c_str());
            rmdir(base_dir.c_str());
        }

        std::cout << "  PASS: update_config temp file open failure paths" << std::endl;
    }

    // load_config: full validation matrix
    {
        Logger::init(postdata_tmp_path("gala_test_loadcfg.log"), "info", 0);

        const std::string good_cfg = postdata_tmp_path("gala_test_loadcfg_good.json");
        const std::string good_log = postdata_tmp_path("gala_test_loadcfg.out.log");
        {
            std::ofstream out(good_cfg);
            out << "{\n"
                << "  \"host_id\": \"h1\",\n"
                << "  \"domain_name\": \"d1\",\n"
                << "  \"ragdoll_api\": \"http://127.0.0.1:1/api\",\n"
                << "  \"config_list\": [\"/etc/hosts\"],\n"
                << "  \"skip_processes_list\": [\"bash\"],\n"
                << "  \"log_level\": \"debug\",\n"
                << "  \"log_file\": \"" << good_log << "\",\n"
                << "  \"server\": \"127.0.0.1\"\n"
                << "}";
        }
        PostData pc;
        assert(pc.load_config(good_cfg) == 0);
        assert(pc.host_id == "h1");
        assert(pc.domain_name == "d1");
        assert(pc.ragdoll_api == "http://127.0.0.1:1/api");
        assert(pc.conf_list.size() == 1);
        assert(pc.conf_list[0] == "/etc/hosts");
        assert(pc.skip_processes.size() == 1);
        assert(pc.skip_processes[0] == "bash");
        assert(pc.server == "127.0.0.1");
        assert(pc.port == 8080);
        assert(pc.max_dir_level == 4);
        assert(pc.log_level == "debug");

        // A config file that already contains a trailing-slash entry must be
        // normalized on load, otherwise the runtime remove API (which normalizes
        // its request) can never match it: remove would report success while the
        // entry stays in memory and on disk. Normalizing on load also keeps
        // duplicate detection consistent between "/etc/hosts" and "/etc/hosts/".
        const std::string slash_cfg = postdata_tmp_path("gala_test_loadcfg_slash.json");
        {
            std::ofstream out(slash_cfg);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u",)"
                   R"("config_list":["/etc/hosts/"],"skip_processes_list":[],)"
                   R"("server":"127.0.0.1"})";
        }
        PostData pc_slash;
        assert(pc_slash.load_config(slash_cfg) == 0);
        assert(pc_slash.conf_list.size() == 1);
        assert(pc_slash.conf_list[0] == "/etc/hosts");

        PostData pc2;
        assert(pc2.load_config(postdata_tmp_path("gala_test_loadcfg_missing.json")) == -1);

        const std::string bad_json = postdata_tmp_path("gala_test_loadcfg_badjson.json");
        {
            std::ofstream out(bad_json);
            out << "not a json";
        }
        PostData pc3;
        assert(pc3.load_config(bad_json) == -1);

        const std::string empty_list = postdata_tmp_path("gala_test_loadcfg_emptylist.json");
        {
            std::ofstream out(empty_list);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u","config_list":[]})";
        }
        PostData pc4;
        assert(pc4.load_config(empty_list) == -1);

        const std::string rel_path = postdata_tmp_path("gala_test_loadcfg_relpath.json");
        {
            std::ofstream out(rel_path);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u","config_list":["etc/hosts"],"skip_processes_list":[]})";
        }
        PostData pc5;
        assert(pc5.load_config(rel_path) == -1);

        const std::string deep_path = postdata_tmp_path("gala_test_loadcfg_deeppath.json");
        {
            std::ofstream out(deep_path);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u","config_list":["/a/b/c/d/e/file"],"skip_processes_list":[]})";
        }
        PostData pc6;
        assert(pc6.load_config(deep_path) == -1);

        const std::string empty_host = postdata_tmp_path("gala_test_loadcfg_emptyhost.json");
        {
            std::ofstream out(empty_host);
            out << R"({"host_id":"","domain_name":"d","ragdoll_api":"u","config_list":["/etc/hosts"],"skip_processes_list":[]})";
        }
        PostData pc7;
        assert(pc7.load_config(empty_host) == -1);

        const std::string bad_server = postdata_tmp_path("gala_test_loadcfg_badserver.json");
        {
            std::ofstream out(bad_server);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u","config_list":["/etc/hosts"],"skip_processes_list":[],"server":"300.1.1.1"})";
        }
        PostData pc8;
        assert(pc8.load_config(bad_server) == -1);

        const std::string no_api = postdata_tmp_path("gala_test_loadcfg_noapi.json");
        {
            std::ofstream out(no_api);
            out << R"({"host_id":"h","domain_name":"d","config_list":["/etc/hosts"],"skip_processes_list":[]})";
        }
        PostData pc9;
        assert(pc9.load_config(no_api) == -1);

        // A port outside the TCP range cannot be bound; load_config must
        // reject it rather than accept a config whose API never comes up.
        const std::string bad_port_high = postdata_tmp_path("gala_test_loadcfg_porthigh.json");
        {
            std::ofstream out(bad_port_high);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u",)"
                   R"("config_list":["/etc/hosts"],"skip_processes_list":[],"port":70000})";
        }
        PostData pcp1;
        assert(pcp1.load_config(bad_port_high) == -1);

        const std::string bad_port_zero = postdata_tmp_path("gala_test_loadcfg_portzero.json");
        {
            std::ofstream out(bad_port_zero);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u",)"
                   R"("config_list":["/etc/hosts"],"skip_processes_list":[],"port":0})";
        }
        PostData pcp2;
        assert(pcp2.load_config(bad_port_zero) == -1);

        // A negative log_size wrapped to a huge size_t and silently disabled
        // log rotation, allowing unbounded disk usage. Reject it; 0 still
        // means "rotation disabled" and must remain accepted.
        const std::string bad_log_size = postdata_tmp_path("gala_test_loadcfg_logsize.json");
        {
            std::ofstream out(bad_log_size);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u",)"
                   R"("config_list":["/etc/hosts"],"skip_processes_list":[],"log_size":-1})";
        }
        PostData pcp3;
        assert(pcp3.load_config(bad_log_size) == -1);

        const std::string zero_log_size = postdata_tmp_path("gala_test_loadcfg_logsize0.json");
        {
            std::ofstream out(zero_log_size);
            out << R"({"host_id":"h","domain_name":"d","ragdoll_api":"u",)"
                   R"("config_list":["/etc/hosts"],"skip_processes_list":[],"log_size":0})";
        }
        PostData pcp4;
        assert(pcp4.load_config(zero_log_size) == 0);

        unlink(bad_log_size.c_str());
        unlink(zero_log_size.c_str());
        unlink(good_cfg.c_str());
        unlink(bad_json.c_str());
        unlink(empty_list.c_str());
        unlink(rel_path.c_str());
        unlink(deep_path.c_str());
        unlink(empty_host.c_str());
        unlink(bad_server.c_str());
        unlink(no_api.c_str());
        unlink(bad_port_high.c_str());
        unlink(bad_port_zero.c_str());
    }

    // Parameterized constructor exception paths (src/post.cpp):
    // 1. configFile is empty -> throws std::runtime_error("Configuration file path is empty!")
    // 2. configFile does not exist -> throws std::runtime_error("Configuration file does not exist or is not accessible: ...")
    // 3. load_config fails (malformed JSON or invalid config fields) -> throws std::runtime_error("Configuration load failed")
    // 4. skel == nullptr -> throws std::runtime_error("eBPF skeleton is null!")
    // 5. skel->maps.exec_map yields invalid fd (< 0) -> throws std::runtime_error("Failed to get exec_map fd!")
    {
        // 1. Empty configFile
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(nullptr, "");
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "Configuration file path is empty!");
        }

        // 2. Non-existent configFile
        const std::string missing_cfg = postdata_tmp_path("gala_test_ctor_missing.json");
        unlink(missing_cfg.c_str());
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(nullptr, missing_cfg);
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg.find("Configuration file does not exist or is not accessible:") != std::string::npos);
        }

        // 3a. load_config failure due to malformed JSON
        const std::string bad_json_cfg = postdata_tmp_path("gala_test_ctor_badjson.json");
        {
            std::ofstream out(bad_json_cfg);
            out << "not a valid json {";
        }
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(nullptr, bad_json_cfg);
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "Configuration load failed");
        }

        // 3b. load_config failure due to invalid config content (empty config_list)
        const std::string invalid_cfg = postdata_tmp_path("gala_test_ctor_invalidcfg.json");
        {
            std::ofstream out(invalid_cfg);
            out << R"({"host_id":"h1","domain_name":"d1","ragdoll_api":"http://127.0.0.1:1/api","config_list":[]})";
        }
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(nullptr, invalid_cfg);
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "Configuration load failed");
        }

        // 4. Valid configFile but skel == nullptr
        const std::string valid_cfg = postdata_tmp_path("gala_test_ctor_valid.json");
        const std::string ctor_log = postdata_tmp_path("gala_test_ctor.log");
        unlink(ctor_log.c_str());
        {
            std::ofstream out(valid_cfg);
            out << "{\n"
                << "  \"host_id\": \"h1\",\n"
                << "  \"domain_name\": \"d1\",\n"
                << "  \"ragdoll_api\": \"http://127.0.0.1:1/api\",\n"
                << "  \"config_list\": [\"/etc/hosts\"],\n"
                << "  \"skip_processes_list\": [\"bash\"],\n"
                << "  \"log_level\": \"info\",\n"
                << "  \"log_file\": \"" << ctor_log << "\",\n"
                << "  \"server\": \"127.0.0.1\"\n"
                << "}";
        }
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(nullptr, valid_cfg, true, "/etc/hosts");
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "eBPF skeleton is null!");
        }

        // 5. Non-null skel with null exec_map (bpf_map__fd returns -EINVAL < 0)
        {
            struct filetrace_bpf dummy_skel{};
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(&dummy_skel, valid_cfg);
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "Failed to get exec_map fd!");
        }

        unlink(bad_json_cfg.c_str());
        unlink(invalid_cfg.c_str());
        unlink(valid_cfg.c_str());
        unlink(ctor_log.c_str());
        std::cout << "  PASS: PostData parameterized constructor exception paths" << std::endl;
    }

    // cache_event: disabled, and FIFO eviction beyond max_event_queue_size
    {
        PostData pc;
        struct event ce;
        memset(&ce, 0, sizeof(ce));
        ce.ppid = 0;
        ce.flag = SYS_write;
        strncpy(ce.cmd, "bash", sizeof(ce.cmd) - 1);
        event_set_raw_path(&ce, false, "/f");

        // cache_data disabled: nothing is cached
        pc.cache_data = false;
        ce.pid = 1;
        pc.cache_event(&ce);
        assert(pc.get_events_from_queue(10).size() == 0);

        // enabled: oldest event evicted once the queue exceeds max size
        pc.cache_data = true;
        pc.max_event_queue_size = 2;
        for (unsigned int i = 2; i <= 4; ++i) {
            ce.pid = i;
            pc.cache_event(&ce);
        }
        auto arr = pc.get_events_from_queue(10);
        assert(arr.is_array());
        assert(arr.size() == 2);
        assert(arr[0]["pid"] == 3);
        assert(arr[1]["pid"] == 4);

        // Deep VFS path populates file with full path and dir1..dir4 with the
        // 4 nearest parent directories; relative syscall events behave likewise.
        PostData pcompat;
        pcompat.cache_data = true;
        pcompat.max_event_queue_size = 8;

        struct event deep_ev{};
        deep_ev.pid = 11;
        deep_ev.flag = SYS_write;
        strncpy(deep_ev.cmd, "vim", sizeof(deep_ev.cmd) - 1);
        event_set_raw_path(&deep_ev, false, "/a/b/c/d/e/file.txt");
        pcompat.cache_event(&deep_ev);

        struct event rel_ren{};
        rel_ren.pid = 12;
        rel_ren.flag = SYS_renameat;
        strncpy(rel_ren.cmd, "mv", sizeof(rel_ren.cmd) - 1);
        const char base_comp[] = "\x03" "etc";
        const char rel_name[] = "hosts";
        memcpy(rel_ren.payload, base_comp, 4);
        memcpy(rel_ren.payload + 4, rel_name, 5);
        rel_ren.path.offset = 0;
        rel_ren.path.base_len = 4;
        rel_ren.path.len = 9;
        rel_ren.path.flags = EVENT_PATH_F_BASE_REL;
        rel_ren.path.status = EVENT_PATH_OK;
        rel_ren.payload_len = 9;
        pcompat.cache_event(&rel_ren);

        auto compat_arr = pcompat.get_events_from_queue(10);
        assert(compat_arr.size() == 2);
        assert(compat_arr[0]["file"] == "/a/b/c/d/e/file.txt");
        assert(compat_arr[0]["filename"] == "file.txt");
        assert(compat_arr[0]["dir1"] == "e");
        assert(compat_arr[0]["dir2"] == "d");
        assert(compat_arr[0]["dir3"] == "c");
        assert(compat_arr[0]["dir4"] == "b");
        assert(compat_arr[1]["file"] == "/etc/hosts");
        assert(compat_arr[1]["filename"] == "hosts");
        assert(compat_arr[1]["dir1"] == "etc");
        assert(compat_arr[1]["dir2"] == "");
        assert(compat_arr[1]["dir3"] == "");
        assert(compat_arr[1]["dir4"] == "");

        // Kernel-derived names with invalid UTF-8 used to make the cached
        // queue impossible to serialize, breaking /monitor_file_status.
        PostData ps;
        struct event ue;
        memset(&ue, 0, sizeof(ue));
        ue.pid = 9;
        ue.flag = SYS_write;
        strncpy(ue.cmd, "bad\xFF" "cmd", sizeof(ue.cmd) - 1);
        event_set_raw_path(&ue, false, "/di\xFFr/file\xFF.txt");
        ps.cache_data = true;
        ps.max_event_queue_size = 4;
        ps.cache_event(&ue);
        bool dumped = false;
        std::string payload;
        try {
            payload = ps.get_events_from_queue(10).dump();
            dumped = true;
        } catch (const std::exception &) {
        }
        assert(dumped);
        assert(payload.find("\xEF\xBF\xBD") != std::string::npos);
    }

    // WriteCallback appends curl payload to the caller's buffer
    {
        std::string buf;
        const char payload[] = "hello";
        assert(PostData::WriteCallback(const_cast<char *>(payload), 1, 5, &buf) == 5);
        assert(buf == "hello");
    }

    // get_username_by_uid / get_groupname_by_gid
    {
        PostData pc;
        unsigned int uid = static_cast<unsigned int>(getuid());
        assert(!pc.get_username_by_uid(uid).empty());
        unsigned int uid_missing = 54321;
        if (getpwuid(uid_missing) == nullptr) {
            assert(pc.get_username_by_uid(uid_missing) == "54321");
        }
        unsigned int gid = static_cast<unsigned int>(getgid());
        assert(!pc.get_groupname_by_gid(gid).empty());
        unsigned int gid_missing = 54321;
        if (getgrgid(gid_missing) == nullptr) {
            assert(pc.get_groupname_by_gid(gid_missing) == "54321");
        }
    }

    // get_procinfo_by_pid_from_system: own process and invalid pids
    {
        PostData pc;
        struct pinfo_t pi;
        memset(&pi, 0, sizeof(pi));
        unsigned int my_pid = static_cast<unsigned int>(getpid());
        assert(pc.get_procinfo_by_pid_from_system(&pi, my_pid) == 0);
        assert(pi.pid == static_cast<unsigned int>(getppid()));
        assert(strlen(pi.comm) > 0);
        // The generation carried by a real event must map to /proc starttime.
        // /proc reports starttime in USER_HZ ticks while an event carries
        // nanoseconds, so convert ticks -> ns here (the implementation does the
        // inverse). Use quotient/remainder form to avoid overflow on long
        // uptimes and round the sub-second remainder up so that nsec_to_ticks()
        // maps the value back to self_ticks even when hz does not divide 1e9.
        long hz = sysconf(_SC_CLK_TCK);
        if (hz <= 0) {
            std::cerr << "sysconf(_SC_CLK_TCK) failed" << std::endl;
            return 1;
        }
        std::ifstream self_stat("/proc/self/stat");
        std::string self_line;
        if (!std::getline(self_stat, self_line)) {
            std::cerr << "failed to read /proc/self/stat" << std::endl;
            return 1;
        }
        auto self_fields = pc.split_stat_line(self_line);
        if (self_fields.size() <= 21) {
            std::cerr << "unexpected /proc/self/stat layout" << std::endl;
            return 1;
        }
        unsigned long long self_ticks = std::stoull(self_fields[21]);
        const unsigned long long hz_ull = static_cast<unsigned long long>(hz);
        unsigned long long self_start_ns =
            (self_ticks / hz_ull) * 1000000000ULL +
            ((self_ticks % hz_ull) * 1000000000ULL + hz_ull - 1) / hz_ull;
        assert(pc.get_procinfo_by_pid_from_system(&pi, my_pid, self_start_ns) == 0);

        // A different start_time means the PID was recycled: /proc must not
        // be trusted for the event's generation.
        assert(pc.get_procinfo_by_pid_from_system(&pi, my_pid, ~0ULL) == -1);

        unsigned int zero_pid = 0;
        assert(pc.get_procinfo_by_pid_from_system(&pi, zero_pid) == -1);
        unsigned int huge_pid = PID_MAX_LIMIT + 1;
        assert(pc.get_procinfo_by_pid_from_system(&pi, huge_pid) == -1);

        // /proc/<pid>/stat wraps comm in parentheses. The stored command must
        // be the bare name, matching what exec_map entries carry, otherwise
        // the same process renders differently depending on the lookup path.
        assert(pi.comm[0] != '(');
        std::ifstream stat_file("/proc/" + std::to_string(my_pid) + "/stat");
        std::string stat_line_now;
        std::string bare_comm;
        if (std::getline(stat_file, stat_line_now)) {
            auto now_fields = pc.split_stat_line(stat_line_now);
            if (now_fields.size() > 1 && now_fields[1].size() >= 2) {
                bare_comm = now_fields[1].substr(1, now_fields[1].size() - 2);
            }
        }
        assert(!bare_comm.empty());
        assert(std::string(pi.comm) == bare_comm);
    }

    // generate_proc_trace: invalid pid yields no entries, own pid walks up the chain
    {
        PostData pc;

        json j1;
        unsigned int bad_pid = 1;
        pc.generate_proc_trace(bad_pid, j1);
        assert(!j1.contains("ptrace") || j1["ptrace"].empty());

        json j2;
        unsigned int my_pid = static_cast<unsigned int>(getpid());
        pc.generate_proc_trace(my_pid, j2);
        assert(j2.contains("ptrace"));
        assert(j2["ptrace"].size() >= 1);
        assert(j2["ptrace"][0]["pid"] == static_cast<int>(my_pid));

        // A stale generation must yield no trace entries at all.
        json j3;
        unsigned int same_pid = static_cast<unsigned int>(getpid());
        pc.generate_proc_trace(same_pid, j3, ~0ULL);
        assert(!j3.contains("ptrace") || j3["ptrace"].empty());
    }

    // sanitize_utf8 comprehensive unit tests
    {
        const std::string REPL = "\xEF\xBF\xBD"; // U+FFFD Unicode replacement character

        // 1. Empty string
        assert(PostData::sanitize_utf8("") == "");

        // 2. Pure ASCII strings
        assert(PostData::sanitize_utf8("hello world") == "hello world");
        assert(PostData::sanitize_utf8("/proc/12345/cmdline: python3 test.py --arg=val") ==
               "/proc/12345/cmdline: python3 test.py --arg=val");
        assert(PostData::sanitize_utf8("line1\nline2\tline3\r\n") == "line1\nline2\tline3\r\n");
        // ASCII boundary values (\x00 to \x7F)
        std::string ascii_boundary;
        ascii_boundary.push_back('\x00');
        ascii_boundary.push_back('\x01');
        ascii_boundary.push_back('\x20');
        ascii_boundary.push_back('\x7E');
        ascii_boundary.push_back('\x7F');
        assert(PostData::sanitize_utf8(ascii_boundary) == ascii_boundary);

        // 3. Valid multi-byte UTF-8 sequences (2, 3, and 4 bytes)
        // 2-byte UTF-8: Latin characters, Greek alphabet, etc.
        assert(PostData::sanitize_utf8("Café") == "Café");
        assert(PostData::sanitize_utf8("αβγδ") == "αβγδ");
        assert(PostData::sanitize_utf8("\xC2\x80\xDF\xBF") == "\xC2\x80\xDF\xBF");

        // 3-byte UTF-8: Chinese characters (汉字), Japanese, symbols
        assert(PostData::sanitize_utf8("中文字符测试") == "中文字符测试");
        assert(PostData::sanitize_utf8("こんにちは") == "こんにちは");
        assert(PostData::sanitize_utf8("★☆♠♣") == "★☆♠♣");
        assert(PostData::sanitize_utf8("\xE0\xA0\x80\xEF\xBF\xBF") == "\xE0\xA0\x80\xEF\xBF\xBF");

        // 4-byte UTF-8: Emoji and supplementary plane characters
        assert(PostData::sanitize_utf8("😀🚀🎉💡") == "😀🚀🎉💡");
        assert(PostData::sanitize_utf8("Hello 🌍! Status: ✔️") == "Hello 🌍! Status: ✔️");

        // 4. Invalid leading bytes
        // Single 0xFF
        assert(PostData::sanitize_utf8("\xFF") == REPL);
        // Single 0xFE
        assert(PostData::sanitize_utf8("\xFE") == REPL);
        // Disallowed prefix 0xF8..0xFD
        assert(PostData::sanitize_utf8("\xF8") == REPL);
        assert(PostData::sanitize_utf8("\xFC") == REPL);
        // 0xF5..0xF7 are 4-byte leads beyond the Unicode range (max is 0xF4).
        // A well-formed F5 sequence must be rejected, not passed through:
        // nlohmann::json::dump() rejects such bytes and would abort the daemon.
        assert(PostData::sanitize_utf8("\xF5\x80\x80\x80") == REPL + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF6\x8F\xBF\xBF") == REPL + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF7\xBF\xBF\xBF") == REPL + REPL + REPL + REPL);
        // Overlong 2-byte forms (0xC0/0xC1) encode ASCII and are invalid.
        assert(PostData::sanitize_utf8("\xC0\x80") == REPL + REPL);
        assert(PostData::sanitize_utf8("\xC1\xBF") == REPL + REPL);
        // Overlong 3/4-byte forms: E0 80..9F and F0 80..8F.
        assert(PostData::sanitize_utf8("\xE0\x80\x80") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xE0\x9F\xBF") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF0\x80\x80\x80") == REPL + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF0\x8F\xBF\xBF") == REPL + REPL + REPL + REPL);
        // UTF-16 surrogates U+D800..U+DFFF (ED A0..BF) are not scalar values.
        assert(PostData::sanitize_utf8("\xED\xA0\x80") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xED\xBF\xBF") == REPL + REPL + REPL);
        // Code points above U+10FFFF (F4 90..BF) are outside Unicode.
        assert(PostData::sanitize_utf8("\xF4\x90\x80\x80") == REPL + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF4\xBF\xBF\xBF") == REPL + REPL + REPL + REPL);
        // Boundary values that ARE valid must survive unchanged.
        assert(PostData::sanitize_utf8("\xC2\x80") == "\xC2\x80");
        assert(PostData::sanitize_utf8("\xE0\xA0\x80") == "\xE0\xA0\x80");
        assert(PostData::sanitize_utf8("\xED\x9F\xBF") == "\xED\x9F\xBF");
        assert(PostData::sanitize_utf8("\xF0\x90\x80\x80") == "\xF0\x90\x80\x80");
        assert(PostData::sanitize_utf8("\xF4\x8F\xBF\xBF") == "\xF4\x8F\xBF\xBF");
        // Lone continuation bytes (0x80..0xBF)
        assert(PostData::sanitize_utf8("\x80") == REPL);
        assert(PostData::sanitize_utf8("\xBF") == REPL);
        assert(PostData::sanitize_utf8("\x9A") == REPL);
        // Invalid leading byte embedded in ASCII
        assert(PostData::sanitize_utf8("abc\xFF" "def") == "abc" + REPL + "def");
        assert(PostData::sanitize_utf8("stat:\xFE" "cmd") == "stat:" + REPL + "cmd");

        // 5. Truncated incomplete sequences
        // 2-byte sequence truncated (only leading byte 0xC2..0xDF at end of string)
        assert(PostData::sanitize_utf8("\xC3") == REPL);
        assert(PostData::sanitize_utf8("cmd_\xC3") == "cmd_" + REPL);
        // 2-byte sequence followed by non-continuation ASCII
        assert(PostData::sanitize_utf8("\xC3" "a") == REPL + "a");

        // 3-byte sequence truncated:
        // Leading byte only at end of string
        assert(PostData::sanitize_utf8("\xE4") == REPL);
        assert(PostData::sanitize_utf8("prefix_\xE4") == "prefix_" + REPL);
        assert(PostData::sanitize_utf8("\xE4" "a") == REPL + "a");
        // 3-byte sequence with only 2 bytes at end of string (missing 3rd byte)
        // E.g., '中' is \xE4\xB8\xAD, truncated to \xE4\xB8
        assert(PostData::sanitize_utf8("\xE4\xB8") == REPL + REPL);
        assert(PostData::sanitize_utf8("cmd_\xE4\xB8") == "cmd_" + REPL + REPL);
        assert(PostData::sanitize_utf8("\xE4\xB8" "x") == REPL + REPL + "x");
        // 3-byte sequence followed by invalid byte
        assert(PostData::sanitize_utf8("\xE4\xB8\xFF") == REPL + REPL + REPL);

        // 4-byte sequence truncated (e.g. emoji truncated at 1, 2, or 3 bytes):
        // E.g., 😀 is \xF0\x9F\x98\x80
        assert(PostData::sanitize_utf8("\xF0") == REPL);
        assert(PostData::sanitize_utf8("\xF0\x9F") == REPL + REPL);
        assert(PostData::sanitize_utf8("\xF0\x9F\x98") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("emoji_\xF0\x9F\x98") == "emoji_" + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xF0\x9F\x98" "Z") == REPL + REPL + REPL + "Z");

        // 6. Consecutive invalid bytes replaced with \xEF\xBF\xBD
        assert(PostData::sanitize_utf8("\xFF\xFF") == REPL + REPL);
        assert(PostData::sanitize_utf8("\xFF\xFF\xFF") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\x80\x81\x82") == REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("\xFF\xFE\x80\xBF") == REPL + REPL + REPL + REPL);
        assert(PostData::sanitize_utf8("start\xFF\xFF" "middle\x80\x81" "end") ==
               "start" + REPL + REPL + "middle" + REPL + REPL + "end");

        // 7. Simulated /proc/<pid>/stat and cmdline reading scenarios
        // Scenario A: cmdline with null-separated arguments, truncated UTF-8, and invalid bytes
        std::string mock_cmdline;
        mock_cmdline.append("python3\0", 8);
        mock_cmdline.append("/opt/app/运行.py\0", strlen("/opt/app/运行.py") + 1);
        mock_cmdline.append("--data=\xFF\xFE\0", 10);
        mock_cmdline.append("arg2", 4);

        std::string expected_cmdline;
        expected_cmdline.append("python3\0", 8);
        expected_cmdline.append("/opt/app/运行.py\0", strlen("/opt/app/运行.py") + 1);
        expected_cmdline.append("--data=");
        expected_cmdline.append(REPL);
        expected_cmdline.append(REPL);
        expected_cmdline.append("\0arg2", 5);

        assert(PostData::sanitize_utf8(mock_cmdline) == expected_cmdline);

        // Scenario B: buffer truncation on reading /proc/<pid>/cmdline or path
        // Buffer cut off in the middle of a 3-byte Chinese character (e.g. "服务\xE6\x9C")
        std::string truncated_cmd = "/usr/bin/服务\xE6\x9C";
        assert(PostData::sanitize_utf8(truncated_cmd) == "/usr/bin/服务" + REPL + REPL);

        // Scenario C: /proc/<pid>/stat line with corrupted process comm name
        std::string stat_line = "1234 (proc_\xFF\xFE_test) S 1 1234 0 0";
        assert(PostData::sanitize_utf8(stat_line) == "1234 (proc_" + REPL + REPL + "_test) S 1 1234 0 0");

        std::cout << "  PASS: sanitize_utf8 comprehensive tests" << std::endl;
    }

    // sanitize must also be applied at the JSON serialization boundary: kernel
    // strings (filename / cmd) can carry invalid UTF-8 that would make
    // json::dump() throw type_error.316 and abort the daemon via the callback.
    {
        struct event bad;
        memset(&bad, 0, sizeof(bad));
        bad.flag = SYS_NR_MAX;          // else-branch: file = e.filename
        bad.pid = 424242;               // no real proc trace / no ptrace reads
        bad.uid = bad.gid = 0;
        // Invalid sequences in a filename and in the command (task->comm).
        event_set_raw_path(&bad, false, "bad_\xF5\x80\x80\x80\xFF.txt");
        strncpy(bad.cmd, "proc_\xED\xA0\x80", sizeof(bad.cmd) - 1);
        bad.cmd[sizeof(bad.cmd) - 1] = '\0';

        const std::string replacement = "\xEF\xBF\xBD";  // U+FFFD
        bool threw = false;
        std::string serialized;
        try {
            serialized = p.convert_to_string(bad);
        } catch (...) {
            threw = true;
        }
        assert(!threw);
        assert(!serialized.empty());
        // The document must be valid JSON and contain no raw invalid bytes.
        json doc = json::parse(serialized);
        assert(doc["file"].get<std::string>().find(replacement) != std::string::npos);
        assert(doc["cmd"].get<std::string>().find(replacement) != std::string::npos);
        std::cout << "  PASS: convert_to_string sanitizes kernel strings" << std::endl;
    }

    // exporter_start: throws when exporter_address is empty; initializes
    // exporter_ptr and file_access_counter when given a valid address
    {
        // Empty exporter_address must throw std::runtime_error and leave exporter_ptr null
        {
            PostData pe_empty;
            pe_empty.cache_timeout_seconds = 30;
            pe_empty.exporter_address.clear();

            bool threw = false;
            try {
                pe_empty.exporter_start();
            } catch (const std::runtime_error &ex) {
                threw = true;
                assert(std::string(ex.what()) == "Exporter address is empty!");
            }
            assert(threw);
            assert(pe_empty.exporter_ptr == nullptr);
        }

        // Valid exporter_address initializes exporter_ptr, registry, and file_access_counter
        {
            PostData pe_ok;
            pe_ok.exporter_address = "127.0.0.1:0";
            pe_ok.cache_timeout_seconds = 30;
            assert(pe_ok.exporter_start() == true);
            assert(pe_ok.exporter_ptr != nullptr);
            assert(pe_ok.exporter_ptr->registry != nullptr);
            assert(pe_ok.exporter_ptr->cache_timeout_seconds == 30);
            assert(pe_ok.exporter_ptr->file_access_counter != nullptr);
            assert(pe_ok.exporter_ptr->file_access_counter->Value() == 0.0);

            bool found_counter_family = false;
            for (const auto &family : pe_ok.exporter_ptr->registry->Collect()) {
                if (family.name == "file_access_total") {
                    found_counter_family = true;
                    assert(family.help == "File access events");
                    assert(family.metric.size() == 1);
                    assert(family.metric[0].counter.value == 0.0);
                }
            }
            assert(found_counter_family);

            // Verify file_access_counter is wired up and incremented by process_event()
            pe_ok.conf_list = {"/etc/hosts"};
            struct event ev{};
            ev.pid = 101;
            ev.flag = SYS_write;
            strncpy(ev.cmd, "writer", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/hosts");
            assert(pe_ok.process_event(ev) == 0);
            assert(pe_ok.exporter_ptr->file_access_counter->Value() == 1.0);
        }

        std::cout << "  PASS: exporter_start unit tests" << std::endl;
    }

    // start_http_server: GET/POST /filetrace, GET /monitor_file_status
    // (empty 204, populated 200, valid/invalid/out-of-range count fallback),
    // and route omission when cache_data == false.
    {
        auto allocate_free_port = []() -> int {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            assert(fd >= 0);
            int opt = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            assert(bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
            socklen_t len = sizeof(addr);
            assert(getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0);
            int port = ntohs(addr.sin_port);
            close(fd);
            assert(port > 0);
            return port;
        };

        auto wait_for_server = [](PostData &pd) -> bool {
            for (int i = 0; i < 600; ++i) {
                if (pd.is_http_server_running()) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            return false;
        };

        auto clear_events = [](PostData &pd) {
            std::lock_guard<std::mutex> lk(pd.event_queue_mutex);
            while (!pd.event_queue.empty()) {
                pd.event_queue.pop();
            }
        };

        auto push_dummy_events = [](PostData &pd, int n, int start_id) {
            std::lock_guard<std::mutex> lk(pd.event_queue_mutex);
            for (int i = 0; i < n; ++i) {
                pd.event_queue.push(json{{"id", start_id + i}, {"file", "/etc/hosts"}});
            }
        };

        // Case 1: cache_data == true exposes /filetrace and /monitor_file_status
        {
            const std::string cfg_path =
                "/tmp/gala_test_http_server_" + std::to_string(getpid()) + ".json";
            {
                std::ofstream out(cfg_path, std::ios::trunc);
                assert(out.is_open());
                out << R"({"config_list":["/etc/hosts"]})" << "\n";
            }

            PostData srv;
            srv.config_json = cfg_path;
            srv.config_json_obj = {{"config_list", json::array({"/etc/hosts"})}};
            srv.conf_list = {"/etc/hosts"};
            srv.server = "127.0.0.1";
            srv.port = allocate_free_port();
            srv.cache_data = true;
            srv.max_event_queue_size = 15;
            srv.max_dir_level = 4;

            std::thread srv_thread(&PostData::start_http_server, &srv);
            assert(wait_for_server(srv));

            httplib::Client cli("127.0.0.1", srv.port);
            cli.set_connection_timeout(3, 0);
            cli.set_read_timeout(3, 0);

            // GET /filetrace returns initial conf_list
            {
                auto res = cli.Get("/filetrace");
                assert(res && res->status == 200);
                json body = json::parse(res->body);
                assert(body["status"] == "ok");
                assert(body["conf_list"] == json::array({"/etc/hosts"}));
            }

            // POST /filetrace adds and removes config, and rejects invalid requests
            {
                auto add_res = cli.Post(
                    "/filetrace",
                    R"({"conf":"/var/log/app.conf","action":"add"})",
                    "application/json");
                assert(add_res && add_res->status == 200);

                auto get_after_add = cli.Get("/filetrace");
                assert(get_after_add && get_after_add->status == 200);
                json body = json::parse(get_after_add->body);
                assert(body["conf_list"] == json::array({"/etc/hosts", "/var/log/app.conf"}));

                // Verify persistence to config_json
                std::ifstream persisted(cfg_path);
                assert(persisted.is_open());
                json disk_cfg = json::parse(persisted);
                assert(disk_cfg["config_list"] == json::array({"/etc/hosts", "/var/log/app.conf"}));

                auto rm_res = cli.Post(
                    "/filetrace",
                    R"({"conf":"/var/log/app.conf","action":"remove"})",
                    "application/json");
                assert(rm_res && rm_res->status == 200);

                auto get_after_rm = cli.Get("/filetrace");
                assert(get_after_rm && get_after_rm->status == 200);
                assert(json::parse(get_after_rm->body)["conf_list"] == json::array({"/etc/hosts"}));

                auto bad_res = cli.Post("/filetrace", "not-json", "application/json");
                assert(bad_res && bad_res->status == 400);
            }

            // GET /monitor_file_status on empty queue returns 204
            {
                auto res = cli.Get("/monitor_file_status");
                assert(res && res->status == 204);
            }

            // GET /monitor_file_status default count (omitted and empty) -> 10
            {
                push_dummy_events(srv, 12, 0);
                auto res = cli.Get("/monitor_file_status");
                assert(res && res->status == 200);
                json body = json::parse(res->body);
                assert(body["status"] == "ok");
                assert(body["count"] == 10);
                assert(body["events"].size() == 10);
                assert(body["events"][0]["id"] == 0);
                assert(body["events"][9]["id"] == 9);

                auto res_empty_param = cli.Get("/monitor_file_status?count=");
                assert(res_empty_param && res_empty_param->status == 200);
                json body2 = json::parse(res_empty_param->body);
                assert(body2["status"] == "ok");
                assert(body2["count"] == 2);
                assert(body2["events"].size() == 2);
                assert(body2["events"][0]["id"] == 10);
                assert(body2["events"][1]["id"] == 11);

                auto res_now_empty = cli.Get("/monitor_file_status");
                assert(res_now_empty && res_now_empty->status == 204);
            }

            // GET /monitor_file_status valid count (normal and == max_event_queue_size)
            {
                push_dummy_events(srv, 15, 100);
                auto res = cli.Get("/monitor_file_status?count=3");
                assert(res && res->status == 200);
                json body = json::parse(res->body);
                assert(body["status"] == "ok");
                assert(body["count"] == 3);
                assert(body["events"].size() == 3);
                assert(body["events"][0]["id"] == 100);
                assert(body["events"][2]["id"] == 102);

                clear_events(srv);
                push_dummy_events(srv, 15, 200);
                auto res_max = cli.Get("/monitor_file_status?count=15");
                assert(res_max && res_max->status == 200);
                json body_max = json::parse(res_max->body);
                assert(body_max["status"] == "ok");
                assert(body_max["count"] == 15);
                assert(body_max["events"].size() == 15);
                assert(body_max["events"][0]["id"] == 200);
                assert(body_max["events"][14]["id"] == 214);
            }

            // GET /monitor_file_status non-numeric / overflow count falls back to 10
            {
                clear_events(srv);
                push_dummy_events(srv, 12, 300);
                auto res_alpha = cli.Get("/monitor_file_status?count=abc");
                assert(res_alpha && res_alpha->status == 200);
                json body_alpha = json::parse(res_alpha->body);
                assert(body_alpha["count"] == 10);
                assert(body_alpha["events"].size() == 10);
                assert(body_alpha["events"][0]["id"] == 300);

                clear_events(srv);
                push_dummy_events(srv, 12, 400);
                auto res_overflow = cli.Get("/monitor_file_status?count=99999999999999999999");
                assert(res_overflow && res_overflow->status == 200);
                json body_overflow = json::parse(res_overflow->body);
                assert(body_overflow["count"] == 10);
                assert(body_overflow["events"].size() == 10);
                assert(body_overflow["events"][0]["id"] == 400);
            }

            // GET /monitor_file_status out-of-bounds count (<= 0 or > max_event_queue_size) falls back to 10
            {
                clear_events(srv);
                push_dummy_events(srv, 12, 500);
                auto res_zero = cli.Get("/monitor_file_status?count=0");
                assert(res_zero && res_zero->status == 200);
                assert(json::parse(res_zero->body)["count"] == 10);

                clear_events(srv);
                push_dummy_events(srv, 12, 600);
                auto res_neg = cli.Get("/monitor_file_status?count=-5");
                assert(res_neg && res_neg->status == 200);
                assert(json::parse(res_neg->body)["count"] == 10);

                clear_events(srv);
                push_dummy_events(srv, 12, 700);
                auto res_over = cli.Get("/monitor_file_status?count=16");
                assert(res_over && res_over->status == 200);
                assert(json::parse(res_over->body)["count"] == 10);
            }

            srv.stop_http_server();
            srv_thread.join();
            assert(!srv.is_http_server_running());
            unlink(cfg_path.c_str());
        }

        // Case 2: cache_data == false does not expose /monitor_file_status
        {
            PostData srv_nocache;
            srv_nocache.conf_list = {"/etc/passwd"};
            srv_nocache.server = "127.0.0.1";
            srv_nocache.port = allocate_free_port();
            srv_nocache.cache_data = false;
            srv_nocache.max_event_queue_size = 15;
            push_dummy_events(srv_nocache, 2, 900);

            std::thread srv_thread(&PostData::start_http_server, &srv_nocache);
            assert(wait_for_server(srv_nocache));

            httplib::Client cli("127.0.0.1", srv_nocache.port);
            cli.set_connection_timeout(3, 0);
            cli.set_read_timeout(3, 0);

            auto res_cfg = cli.Get("/filetrace");
            assert(res_cfg && res_cfg->status == 200);
            assert(json::parse(res_cfg->body)["conf_list"] == json::array({"/etc/passwd"}));

            auto res_status = cli.Get("/monitor_file_status");
            assert(res_status && res_status->status == 404);

            srv_nocache.stop_http_server();
            srv_thread.join();
            assert(!srv_nocache.is_http_server_running());
        }

        // Case 3: stop_http_server() is idempotent across repeated and concurrent
        // calls before and after the server thread exits.
        {
            PostData srv_idem;
            srv_idem.server = "127.0.0.1";
            srv_idem.port = allocate_free_port();

            std::thread srv_thread(&PostData::start_http_server, &srv_idem);
            assert(wait_for_server(srv_idem));

            std::thread stopper1(&PostData::stop_http_server, &srv_idem);
            std::thread stopper2(&PostData::stop_http_server, &srv_idem);
            srv_idem.stop_http_server();
            stopper1.join();
            stopper2.join();
            srv_thread.join();
            srv_idem.stop_http_server();
            assert(!srv_idem.is_http_server_running());
        }

        // Case 4: stopping immediately after spawning the server thread (across
        // varying startup delays) must neither abort nor hang.
        {
            const int delays_us[] = {0, 0, 50, 200, 500, 1000, 2000, 5000};
            for (int delay_us : delays_us) {
                PostData srv_fast;
                srv_fast.server = "127.0.0.1";
                srv_fast.port = allocate_free_port();

                std::thread srv_thread(&PostData::start_http_server, &srv_fast);
                if (delay_us > 0) {
                    std::this_thread::sleep_for(std::chrono::microseconds(delay_us));
                }
                srv_fast.stop_http_server();
                srv_fast.stop_http_server();
                srv_thread.join();
                assert(!srv_fast.is_http_server_running());
            }
        }

        // Case 5: stop requested before start_http_server() returns immediately.
        {
            PostData srv_prestop;
            srv_prestop.server = "127.0.0.1";
            srv_prestop.port = allocate_free_port();
            srv_prestop.stop_http_server();
            srv_prestop.start_http_server();
            assert(!srv_prestop.is_http_server_running());
        }

        std::cout << "  PASS: start_http_server unit tests" << std::endl;
    }

    // PostData::reload_config unit tests
    {
        const std::string cfg_path = "/tmp/gala_test_reload_cfg_" + std::to_string(getpid()) + ".json";
        const std::string log_path = "/tmp/gala_test_reload_log_" + std::to_string(getpid()) + ".log";
        unlink(cfg_path.c_str());
        unlink(log_path.c_str());

        auto write_text = [](const std::string &path, const std::string &content) {
            std::ofstream ofs(path, std::ios::trunc);
            assert(ofs.good());
            ofs << content;
            ofs.close();
            assert(ofs.good());
        };
        auto read_text = [](const std::string &path) {
            std::ifstream ifs(path);
            return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        };

        json base_cfg = {
            {"config_list", {"/etc/hosts"}},
            {"skip_processes_list", {"bash"}},
            {"log_level", "info"},
            {"log_file", log_path},
            {"log_size", 0},
            {"max_dir_level", 4},
            {"host_id", "host-1"},
            {"domain_name", "domain-1"},
            {"cluster_id", "cluster-1"},
            {"ragdoll_api", "http://127.0.0.1:18080/api"},
            {"server", "127.0.0.1"},
            {"port", 18081},
            {"exporter_address", "127.0.0.1:18082"}
        };
        write_text(cfg_path, base_cfg.dump(4));

        PostData r;
        r.config_json = cfg_path;
        assert(r.load_config(cfg_path) == 0);
        Logger::init(log_path, r.log_level, 0);
        assert(Logger::get_level() == Logger::INFO);

        // Happy path: trailing slash normalization, deduplication preserving order,
        // updated skip_processes_list, log_level, and immediate is_valid_event effect
        {
            json updated = base_cfg;
            updated["config_list"] = {"/etc/hosts/", "/var/log/app.conf", "/etc/hosts", "/var/log/app.conf//"};
            updated["skip_processes_list"] = {"systemd", "cron"};
            updated["log_level"] = "DEBUG";
            write_text(cfg_path, updated.dump(4));

            assert(r.reload_config() == 0);
            assert(r.conf_list == (std::vector<std::string>{"/etc/hosts", "/var/log/app.conf"}));
            assert(r.skip_processes == (std::vector<std::string>{"systemd", "cron"}));
            assert(r.log_level == "DEBUG");
            assert(Logger::get_level() == Logger::DEBUG);
            assert(r.config_json_obj["config_list"] == json::array({"/etc/hosts", "/var/log/app.conf"}));

            struct event ev{};
            ev.pid = 123;
            ev.flag = SYS_write;
            strncpy(ev.cmd, "vim", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/var/log/app.conf");
            assert(r.is_valid_event(ev) == true);

            strncpy(ev.cmd, "systemd", sizeof(ev.cmd) - 1);
            assert(r.is_valid_event(ev) == false);

            // Empty skip_processes_list is valid and stops skipping previous processes;
            // omitting log_level falls back to the load_config() default "info".
            updated["skip_processes_list"] = json::array();
            updated.erase("log_level");
            write_text(cfg_path, updated.dump(4));
            assert(r.reload_config() == 0);
            assert(r.skip_processes.empty());
            assert(r.log_level == "info");
            assert(Logger::get_level() == Logger::INFO);
            assert(r.is_valid_event(ev) == true);
        }

        // Atomic rollback on every invalid reload case: each invalid config also alters
        // otherwise-valid fields so partial mutation would be caught.
        {
            const auto snap_conf = r.conf_list;
            const auto snap_skip = r.skip_processes;
            const auto snap_level_str = r.log_level;
            const auto snap_level_enum = Logger::get_level();
            const auto snap_json = r.config_json_obj;

            auto assert_unchanged = [&]() {
                assert(r.conf_list == snap_conf);
                assert(r.skip_processes == snap_skip);
                assert(r.log_level == snap_level_str);
                assert(Logger::get_level() == snap_level_enum);
                assert(r.config_json_obj == snap_json);
            };

            // Missing file & empty path
            assert(r.reload_config(postdata_tmp_path("gala_nonexistent_reload_cfg.json")) == -1);
            assert_unchanged();
            assert(r.reload_config("") == -1);
            assert_unchanged();

            // Malformed JSON and non-object root
            write_text(cfg_path, "{broken json");
            assert(r.reload_config() == -1);
            assert_unchanged();

            write_text(cfg_path, "[]");
            assert(r.reload_config() == -1);
            assert_unchanged();

            // Helper starting from a valid mutated config (different log_level & skip_processes)
            auto mutated_base = [&]() {
                json j = base_cfg;
                j["config_list"] = {"/etc/passwd"};
                j["skip_processes_list"] = {"rsyslogd"};
                j["log_level"] = "error";
                return j;
            };

            // config_list validation failures
            {
                json j = mutated_base();
                j.erase("config_list");
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["config_list"] = "/etc/hosts";
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["config_list"] = {"/etc/hosts", 42};
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["config_list"] = json::array();
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["config_list"] = {"relative/path"};
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["config_list"] = {"/a/b/c/d/e"}; // depth 5 > max_dir_level 4
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }

            // skip_processes_list validation failures
            {
                json j = mutated_base();
                j.erase("skip_processes_list");
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["skip_processes_list"] = "bash";
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["skip_processes_list"] = {"bash", 99};
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }

            // log_level validation failures (present with wrong type or invalid value)
            {
                json j = mutated_base();
                j["log_level"] = nullptr;
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["log_level"] = 1;
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
            {
                json j = mutated_base();
                j["log_level"] = "verbose";
                write_text(cfg_path, j.dump(4));
                assert(r.reload_config() == -1);
                assert_unchanged();
            }
        }

        // Non-reloadable field changes log WARN, keep live startup fields unchanged,
        // and preserve disk edits in config_json_obj across subsequent update_config().
        {
            unlink(log_path.c_str());
            Logger::init(log_path, "info", 0);

            json modified = base_cfg;
            modified["config_list"] = {"/etc/hosts"};
            modified["skip_processes_list"] = {"sshd"};
            modified["log_level"] = "warn";
            modified["port"] = 19999;
            modified["exporter_address"] = "127.0.0.1:19998";
            modified["extra_key"] = "added";
            modified.erase("cluster_id");
            write_text(cfg_path, modified.dump(4));

            assert(r.reload_config() == 0);
            assert(Logger::get_level() == Logger::WARN);
            assert(r.port == 18081);
            assert(r.exporter_address == "127.0.0.1:18082");
            assert(r.config_json_obj["port"] == 19999);
            assert(r.config_json_obj["exporter_address"] == "127.0.0.1:19998");
            assert(r.config_json_obj["extra_key"] == "added");
            assert(!r.config_json_obj.contains("cluster_id"));

            const std::string log_content = read_text(log_path);
            assert(log_content.find("[WARN]") != std::string::npos);
            assert(log_content.find("port") != std::string::npos);
            assert(log_content.find("exporter_address") != std::string::npos);
            assert(log_content.find("extra_key") != std::string::npos);
            assert(log_content.find("cluster_id") != std::string::npos);

            assert(r.update_config(json{{"conf", "/etc/passwd"}, {"action", "add"}}) == 0);
            json persisted = json::parse(read_text(cfg_path));
            assert(persisted["port"] == 19999);
            assert(persisted["exporter_address"] == "127.0.0.1:19998");
            assert(persisted["extra_key"] == "added");
            assert(!persisted.contains("cluster_id"));
            assert(persisted["config_list"] == json::array({"/etc/hosts", "/etc/passwd"}));
        }

        unlink(cfg_path.c_str());
        unlink(log_path.c_str());
        std::cout << "  PASS: PostData::reload_config unit tests" << std::endl;
    }

    // filetrace.cpp tests (see test_filetrace.cpp)
    run_filetrace_handle_event_tests();
    run_filetrace_tui_stats_tests();
    run_filetrace_kernel_version_tests();
    run_filetrace_notify_probe_tests();
    run_filetrace_sig_handler_tests();
    run_filetrace_sighup_reload_tests();

    std::cout << "All PostData and filetrace unit tests passed." << std::endl;
    return 0;
}
