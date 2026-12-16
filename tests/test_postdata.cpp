// Keep every assert() active even when the project is built with -DNDEBUG;
// otherwise these tests would pass while checking nothing.
#undef NDEBUG
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <grp.h>
#include <mutex>
#include <netinet/in.h>
#include <pwd.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include "exporter.hpp"
#include "post.hpp"
#include "prefilter.hpp"
#include "event_path.hpp"
#include "filetrace.h"
#include "logger.hpp"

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

    // get_events_from_queue via public cache_event() contract
    {
        struct event ev{};
        ev.pid = 1;
        ev.flag = SYS_write;
        strncpy(ev.cmd, "writer", sizeof(ev.cmd) - 1);
        event_set_raw_path(&ev, false, "/etc/hosts");
        p.cache_data = true;
        p.cache_event(&ev);
        p.cache_data = false;
    }
    auto arr = p.get_events_from_queue(1);
    assert(arr.is_array());
    assert(arr.size() == 1);
    assert(arr[0]["pid"] == 1);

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

        // Double-slash and trailing-slash RAW event paths must match normalized
        // config entries while preserving the original event path in output,
        // and trailing-slash dotfiles must still be rejected.
        {
            struct event dbl{};
            dbl.pid = 42;
            dbl.flag = SYS_unlinkat;
            strncpy(dbl.cmd, "rm", sizeof(dbl.cmd) - 1);
            event_set_raw_path(&dbl, false, "/etc//hosts");
            assert(dispatch.is_valid_event(dbl) == true);
            json parsed = json::parse(dispatch.convert_to_string(dbl));
            assert(parsed["file"] == "/etc//hosts");

            struct event trail_dir{};
            trail_dir.pid = 43;
            trail_dir.flag = SYS_unlinkat;
            strncpy(trail_dir.cmd, "rmdir", sizeof(trail_dir.cmd) - 1);
            event_set_raw_path(&trail_dir, false, "/etc/hosts//");
            assert(dispatch.is_valid_event(trail_dir) == true);
            json parsed_trail = json::parse(dispatch.convert_to_string(trail_dir));
            assert(parsed_trail["file"] == "/etc/hosts//");

            struct event trail_dot{};
            trail_dot.pid = 44;
            trail_dot.flag = SYS_unlinkat;
            strncpy(trail_dot.cmd, "rmdir", sizeof(trail_dot.cmd) - 1);
            event_set_raw_path(&trail_dot, false, "/etc/.hidden//");
            assert(dispatch.is_valid_event(trail_dot) == false);
        }

        struct event sentinel_ev{};
        sentinel_ev.pid = 9999;
        sentinel_ev.flag = SYS_write;
        strncpy(sentinel_ev.cmd, "sentinel", sizeof(sentinel_ev.cmd) - 1);
        event_set_raw_path(&sentinel_ev, false, "/etc/hosts");
        for (bool verbose : {false, true}) {
            dispatch.verbose = verbose;
            dispatch.cache_event(&sentinel_ev);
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
            auto queued = dispatch.get_events_from_queue(10);
            assert(queued.size() == 1);
            assert(queued[0]["pid"] == 9999);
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

        // Removing the last monitored path must be rejected (400) without
        // mutating memory or disk, matching startup/SIGHUP non-empty rules.
        {
            PostData p_last;
            const std::string last_cfg = postdata_tmp_path("gala_test_last_remove.json");
            {
                std::ofstream out(last_cfg);
                out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"config_list":["/etc/hosts"]})" << "\n";
            }
            p_last.config_json = last_cfg;
            assert(p_last.load_config(last_cfg) == 0);
            httplib::Response r_last;
            p_last.handle_update_config_request(
                R"({"conf":"/etc/hosts","action":"remove"})", r_last);
            assert(r_last.status == 400);
            assert(p_last.conf_list == std::vector<std::string>({"/etc/hosts"}));
            {
                std::ifstream in(last_cfg);
                json saved;
                in >> saved;
                assert(saved["config_list"] == json::array({"/etc/hosts"}));
            }
            // Double-slash path at max_dir_level boundary normalizes before check.
            p_last.max_dir_level = 2;
            httplib::Response r_slash;
            p_last.handle_update_config_request(
                R"({"conf":"/etc//profile/","action":"add"})", r_slash);
            assert(r_slash.status == 200);
            assert(p_last.conf_list == std::vector<std::string>({"/etc/hosts", "/etc/profile"}));

            // File permissions (e.g. 0600) must be preserved across write-back
            // even under umask 0022.
            {
                mode_t old_umask = umask(0022);
                assert(chmod(last_cfg.c_str(), 0600) == 0);
                httplib::Response r_perm;
                p_last.handle_update_config_request(
                    R"({"conf":"/etc/hosts","action":"add"})", r_perm);
                umask(old_umask);
                assert(r_perm.status == 200);
                struct stat st_perm{};
                assert(stat(last_cfg.c_str(), &st_perm) == 0);
                assert((st_perm.st_mode & 0777) == 0600);
            }

            // SIGHUP lowering max_dir_level on disk: update_config must not
            // persist a path deeper than the on-disk limit that would break restart.
            {
                const std::string lvl_cfg = postdata_tmp_path("gala_test_sighup_lvl.json");
                {
                    std::ofstream out(lvl_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"max_dir_level":4,"config_list":["/etc/hosts"]})" << "\n";
                }
                PostData p_lvl;
                p_lvl.config_json = lvl_cfg;
                assert(p_lvl.load_config(lvl_cfg) == 0);
                {
                    std::ofstream out(lvl_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"max_dir_level":2,"config_list":["/etc/hosts"]})" << "\n";
                }
                assert(p_lvl.reload_config() == 0);
                httplib::Response r_deep;
                p_lvl.handle_update_config_request(
                    R"({"conf":"/a/b/c","action":"add"})", r_deep);
                assert(r_deep.status == 400);
                assert(p_lvl.conf_list == std::vector<std::string>({"/etc/hosts"}));
                PostData p_restart;
                assert(p_restart.load_config(lvl_cfg) == 0);
                unlink(lvl_cfg.c_str());
            }

            // Pre-existing deep paths after SIGHUP lowers max_dir_level must not
            // block adding valid shallow paths or removing excess deep paths one by one.
            {
                const std::string clean_cfg = postdata_tmp_path("gala_test_sighup_cleanup.json");
                {
                    std::ofstream out(clean_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"max_dir_level":4,"config_list":["/etc/hosts","/a/b/c","/x/y/z"]})" << "\n";
                }
                PostData p_clean;
                p_clean.config_json = clean_cfg;
                assert(p_clean.load_config(clean_cfg) == 0);
                {
                    std::ofstream out(clean_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"max_dir_level":2,"config_list":["/etc/hosts","/a/b/c","/x/y/z"]})" << "\n";
                }
                assert(p_clean.reload_config() == 0);

                httplib::Response r_reject_deep;
                p_clean.handle_update_config_request(
                    R"({"conf":"/p/q/r","action":"add"})", r_reject_deep);
                assert(r_reject_deep.status == 400);

                httplib::Response r_add_shallow;
                p_clean.handle_update_config_request(
                    R"({"conf":"/etc/passwd","action":"add"})", r_add_shallow);
                assert(r_add_shallow.status == 200);

                httplib::Response r_rm1;
                p_clean.handle_update_config_request(
                    R"({"conf":"/a/b/c","action":"remove"})", r_rm1);
                assert(r_rm1.status == 200);

                httplib::Response r_rm2;
                p_clean.handle_update_config_request(
                    R"({"conf":"/x/y/z","action":"remove"})", r_rm2);
                assert(r_rm2.status == 200);

                PostData p_restart;
                assert(p_restart.load_config(clean_cfg) == 0);
                unlink(clean_cfg.c_str());
            }

            // SIGHUP removing max_dir_level on disk falls back to default 4 on restart,
            // so adding a depth-5 path must be rejected even when runtime max_dir_level is 6.
            {
                const std::string omit_cfg = postdata_tmp_path("gala_test_sighup_omit_lvl.json");
                {
                    std::ofstream out(omit_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"max_dir_level":6,"config_list":["/etc/hosts"]})" << "\n";
                }
                PostData p_omit;
                p_omit.config_json = omit_cfg;
                assert(p_omit.load_config(omit_cfg) == 0);
                {
                    std::ofstream out(omit_cfg, std::ios::trunc);
                    out << R"({"host_id":"1","domain_name":"zone1","ragdoll_api":"http://127.0.0.1:8080/api","skip_processes_list":[],"config_list":["/etc/hosts"]})" << "\n";
                }
                assert(p_omit.reload_config() == 0);
                httplib::Response r_omit_deep;
                p_omit.handle_update_config_request(
                    R"({"conf":"/a/b/c/d/e","action":"add"})", r_omit_deep);
                assert(r_omit_deep.status == 400);
                assert(p_omit.conf_list == std::vector<std::string>({"/etc/hosts"}));
                PostData p_restart;
                assert(p_restart.load_config(omit_cfg) == 0);
                unlink(omit_cfg.c_str());
            }

            // Concurrent rename processing while config toggles target path:
            // metrics and JSON serialization must stay race-free and never
            // report an unmonitored source path for a rename that matched target.
            const std::string ren_log = postdata_tmp_path("gala_test_rename_race.log");
            unlink(ren_log.c_str());
            Logger::init(ren_log, "debug", 0);
            p_last.exporter_address = "127.0.0.1:0";
            p_last.cache_timeout_seconds = 30;
            assert(p_last.exporter_start() == true);
            p_last.publish = false;
            p_last.cache_data = false;
            std::atomic<bool> stop_toggle{false};
            std::thread toggler([&]() {
                for (int i = 0; i < 40 && !stop_toggle.load(); ++i) {
                    p_last.update_config(json{{"conf", "/etc/profile"}, {"action", "remove"}});
                    p_last.update_config(json{{"conf", "/etc/profile"}, {"action", "add"}});
                }
            });
            struct event ren_ev{};
            ren_ev.pid = 77;
            ren_ev.flag = SYS_renameat2;
            strncpy(ren_ev.cmd, "mv", sizeof(ren_ev.cmd) - 1);
            event_set_raw_path(&ren_ev, true, "/tmp/unmonitored_src");
            event_set_raw_path(&ren_ev, false, "/etc/profile");
            for (int i = 0; i < 120; ++i) {
                assert(p_last.process_event(ren_ev) == 0);
            }
            stop_toggle.store(true);
            toggler.join();
            // Ensure at least one accepted rename is observed deterministically.
            assert(p_last.update_config(json{{"conf", "/etc/profile"}, {"action", "add"}}) == 0);
            assert(p_last.process_event(ren_ev) == 0);
            assert(p_last.exporter_ptr->file_access_counter->Value() >= 1.0);

            bool saw_info_profile = false;
            bool saw_last_access_profile = false;
            for (const auto &family : p_last.exporter_ptr->registry->Collect()) {
                for (const auto &metric : family.metric) {
                    for (const auto &lbl : metric.label) {
                        if (lbl.name == "file") {
                            assert(lbl.value != "/tmp/unmonitored_src");
                            if (lbl.value == "/etc/profile") {
                                if (family.name == "filetrace_info_record") {
                                    saw_info_profile = true;
                                } else if (family.name == "filetrace_info_last_access_seconds") {
                                    saw_last_access_profile = true;
                                }
                            }
                        }
                    }
                }
            }
            assert(saw_info_profile);
            assert(saw_last_access_profile);

            // Verify every logged JSON payload reported "/etc/profile", never unmonitored_src.
            {
                std::ifstream in(ren_log);
                std::string line;
                size_t json_count = 0;
                const std::string marker = "Data: ";
                while (std::getline(in, line)) {
                    auto pos = line.find(marker);
                    if (pos == std::string::npos) {
                        continue;
                    }
                    json payload = json::parse(line.substr(pos + marker.size()));
                    assert(payload["file"] == "/etc/profile");
                    assert(payload["old_file"] == "/tmp/unmonitored_src");
                    ++json_count;
                }
                assert(json_count >= 1);
            }
            unlink(ren_log.c_str());
            unlink(last_cfg.c_str());
        }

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
            // Failed persistence must leave in-memory config untouched.
            assert(p_missing.conf_list == std::vector<std::string>({"/etc/hosts"}));

            json req_remove;
            req_remove["conf"] = "/etc/hosts";
            req_remove["action"] = "remove";
            assert(p_missing.update_config(req_remove) == -1);
            assert(p_missing.conf_list == std::vector<std::string>({"/etc/hosts"}));

            assert(stat(missing_tmp.c_str(), &st) != 0);
            assert(stat(missing_cfg.c_str(), &st) != 0);

            httplib::Response resp;
            p_missing.handle_update_config_request(
                R"({"conf":"/etc/bashrc","action":"add"})", resp);
            assert(resp.status == 500);
            assert(p_missing.conf_list == std::vector<std::string>({"/etc/hosts"}));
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
            const std::string cfg_dir = base_dir + "/config.json";
            rmdir(cfg_dir.c_str());
            rmdir(base_dir.c_str());

            assert(mkdir(base_dir.c_str(), 0755) == 0);
            assert(mkdir(cfg_dir.c_str(), 0755) == 0);

            // Target path is a directory: rename() fails with EISDIR and cleans
            // up the temporary file created by mkstemp().
            PostData p_tmpdir;
            p_tmpdir.config_json = cfg_dir;
            p_tmpdir.config_json_obj = {
                {"host_id", "1"},
                {"config_list", json::array({"/etc/hosts"})}
            };
            p_tmpdir.conf_list = {"/etc/hosts"};
            assert(p_tmpdir.update_config(req_add) == -1);
            assert(p_tmpdir.conf_list == std::vector<std::string>({"/etc/hosts"}));
            for (const auto &entry : std::filesystem::directory_iterator(base_dir)) {
                assert(entry.path().filename() == "config.json");
            }

            rmdir(cfg_dir.c_str());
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
                PostData bad_ctor(-1, "");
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
                PostData bad_ctor(-1, missing_cfg);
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
                PostData bad_ctor(-1, bad_json_cfg);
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
                PostData bad_ctor(-1, invalid_cfg);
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
                PostData bad_ctor(-1, valid_cfg, true, "/etc/hosts");
            } catch (const std::runtime_error &ex) {
                threw = true;
                err_msg = ex.what();
            }
            assert(threw);
            assert(err_msg == "Failed to get exec_map fd!");
        }

        // 5. Negative exec_map_fd fails with the same guard
        {
            bool threw = false;
            std::string err_msg;
            try {
                PostData bad_ctor(-2, valid_cfg);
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
        assert(pi.ppid == static_cast<unsigned int>(getppid()));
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
            while (!pd.get_events_from_queue(100).empty()) {
            }
        };

        auto push_dummy_events = [](PostData &pd, int n, int start_id) {
            for (int i = 0; i < n; ++i) {
                struct event ev{};
                ev.pid = static_cast<unsigned int>(start_id + i);
                ev.flag = SYS_write;
                strncpy(ev.cmd, "dummy", sizeof(ev.cmd) - 1);
                event_set_raw_path(&ev, false, "/etc/hosts");
                pd.cache_event(&ev);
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
                assert(body["events"][0]["pid"] == 0);
                assert(body["events"][9]["pid"] == 9);

                auto res_empty_param = cli.Get("/monitor_file_status?count=");
                assert(res_empty_param && res_empty_param->status == 200);
                json body2 = json::parse(res_empty_param->body);
                assert(body2["status"] == "ok");
                assert(body2["count"] == 2);
                assert(body2["events"].size() == 2);
                assert(body2["events"][0]["pid"] == 10);
                assert(body2["events"][1]["pid"] == 11);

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
                assert(body["events"][0]["pid"] == 100);
                assert(body["events"][2]["pid"] == 102);

                clear_events(srv);
                push_dummy_events(srv, 15, 200);
                auto res_max = cli.Get("/monitor_file_status?count=15");
                assert(res_max && res_max->status == 200);
                json body_max = json::parse(res_max->body);
                assert(body_max["status"] == "ok");
                assert(body_max["count"] == 15);
                assert(body_max["events"].size() == 15);
                assert(body_max["events"][0]["pid"] == 200);
                assert(body_max["events"][14]["pid"] == 214);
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
                assert(body_alpha["events"][0]["pid"] == 300);

                clear_events(srv);
                push_dummy_events(srv, 12, 400);
                auto res_overflow = cli.Get("/monitor_file_status?count=99999999999999999999");
                assert(res_overflow && res_overflow->status == 200);
                json body_overflow = json::parse(res_overflow->body);
                assert(body_overflow["count"] == 10);
                assert(body_overflow["events"].size() == 10);
                assert(body_overflow["events"][0]["pid"] == 400);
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
        // varying startup delays) must neither abort, hang, nor leak the bound
        // listening socket fd.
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

                // Verify the listening socket was closed (no leaked fd holding
                // the port open): a fresh bind without SO_REUSEADDR must succeed.
                int probe_fd = socket(AF_INET, SOCK_STREAM, 0);
                assert(probe_fd >= 0);
                struct sockaddr_in probe_addr{};
                probe_addr.sin_family = AF_INET;
                probe_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                probe_addr.sin_port = htons(static_cast<uint16_t>(srv_fast.port));
                int bind_rc = bind(probe_fd,
                                   reinterpret_cast<struct sockaddr *>(&probe_addr),
                                   sizeof(probe_addr));
                close(probe_fd);
                assert(bind_rc == 0);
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

        // Case 6: duplicate start_http_server() while already running returns
        // immediately without clobbering the active server pointer or state.
        {
            PostData srv_dup;
            srv_dup.conf_list = {"/etc/hosts"};
            srv_dup.server = "127.0.0.1";
            srv_dup.port = allocate_free_port();

            std::thread srv_thread(&PostData::start_http_server, &srv_dup);
            assert(wait_for_server(srv_dup));

            // Second start must be a no-op and leave the running server intact.
            srv_dup.start_http_server();
            assert(srv_dup.is_http_server_running());

            httplib::Client cli("127.0.0.1", srv_dup.port);
            cli.set_connection_timeout(3, 0);
            cli.set_read_timeout(3, 0);
            auto res = cli.Get("/filetrace");
            assert(res && res->status == 200);

            srv_dup.stop_http_server();
            srv_thread.join();
            assert(!srv_dup.is_http_server_running());
        }

        // Case 7: a failed bind_to_port() returns to Idle so the same PostData
        // instance can retry starting once the port becomes free.
        {
            int blocker_fd = socket(AF_INET, SOCK_STREAM, 0);
            assert(blocker_fd >= 0);
            struct sockaddr_in blocker_addr{};
            blocker_addr.sin_family = AF_INET;
            blocker_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            blocker_addr.sin_port = 0;
            assert(bind(blocker_fd,
                        reinterpret_cast<struct sockaddr *>(&blocker_addr),
                        sizeof(blocker_addr)) == 0);
            assert(listen(blocker_fd, 1) == 0);
            socklen_t len = sizeof(blocker_addr);
            assert(getsockname(blocker_fd,
                               reinterpret_cast<struct sockaddr *>(&blocker_addr),
                               &len) == 0);
            int busy_port = ntohs(blocker_addr.sin_port);
            assert(busy_port > 0);

            PostData srv_retry;
            srv_retry.conf_list = {"/etc/hosts"};
            srv_retry.server = "127.0.0.1";
            srv_retry.port = busy_port;

            // First start fails to bind and returns synchronously.
            srv_retry.start_http_server();
            assert(!srv_retry.is_http_server_running());

            // Release the port and retry on the same instance.
            close(blocker_fd);
            std::thread srv_thread(&PostData::start_http_server, &srv_retry);
            assert(wait_for_server(srv_retry));

            httplib::Client cli("127.0.0.1", srv_retry.port);
            cli.set_connection_timeout(3, 0);
            cli.set_read_timeout(3, 0);
            auto res = cli.Get("/filetrace");
            assert(res && res->status == 200);

            srv_retry.stop_http_server();
            srv_thread.join();
            assert(!srv_retry.is_http_server_running());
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

    // PostData + KernelPrefilter integration unit tests
    {
        struct TestPrefilterBackend : public PrefilterBackend {
            enum class OpKind { Insert, Erase, SetEnabled };
            struct Op {
                OpKind kind;
                std::string name;
                bool enabled_val = false;
            };

            mutable std::mutex mu;
            std::set<pf_name_key, PrefilterKeyLess> entries;
            bool enabled = false;
            std::vector<Op> ops;
            int fail_insert_remaining = 0;
            int fail_disable_remaining = 0;

            int insert(const pf_name_key &k) override
            {
                std::lock_guard<std::mutex> lk(mu);
                if (fail_insert_remaining > 0) {
                    --fail_insert_remaining;
                    ops.push_back({OpKind::Insert,
                                   std::string(k.name, strnlen(k.name, PF_NAME_LEN)),
                                   false});
                    return -1;
                }
                entries.insert(k);
                ops.push_back({OpKind::Insert,
                               std::string(k.name, strnlen(k.name, PF_NAME_LEN)),
                               false});
                return 0;
            }

            int erase(const pf_name_key &k) override
            {
                std::lock_guard<std::mutex> lk(mu);
                entries.erase(k);
                ops.push_back({OpKind::Erase,
                               std::string(k.name, strnlen(k.name, PF_NAME_LEN)),
                               false});
                return 0;
            }

            int set_enabled(bool on) override
            {
                std::lock_guard<std::mutex> lk(mu);
                if (!on && fail_disable_remaining > 0) {
                    --fail_disable_remaining;
                    ops.push_back({OpKind::SetEnabled, "", on});
                    return -1;
                }
                enabled = on;
                ops.push_back({OpKind::SetEnabled, "", on});
                return 0;
            }

            bool is_enabled() const
            {
                std::lock_guard<std::mutex> lk(mu);
                return enabled;
            }

            bool contains_path(const std::string &path) const
            {
                pf_name_key k;
                assert(make_prefilter_key(path, k));
                std::lock_guard<std::mutex> lk(mu);
                return entries.find(k) != entries.end();
            }

            std::set<pf_name_key, PrefilterKeyLess> snapshot_entries() const
            {
                std::lock_guard<std::mutex> lk(mu);
                return entries;
            }

            std::vector<Op> take_ops()
            {
                std::lock_guard<std::mutex> lk(mu);
                std::vector<Op> out;
                out.swap(ops);
                return out;
            }
        };

        const std::string cfg_path = postdata_tmp_path("gala_test_prefilter_cfg.json");
        const std::string log_path = postdata_tmp_path("gala_test_prefilter_log.log");
        unlink(cfg_path.c_str());
        unlink(log_path.c_str());
        Logger::init(log_path, "info", 0);

        auto write_text = [](const std::string &path, const std::string &content) {
            std::ofstream ofs(path, std::ios::trunc);
            assert(ofs.good());
            ofs << content;
            ofs.close();
            assert(ofs.good());
        };

        json base_cfg = {
            {"config_list", {"/etc/hosts"}},
            {"skip_processes_list", {"bash"}},
            {"log_level", "info"},
            {"log_file", log_path},
            {"log_size", 0},
            {"max_dir_level", 4},
            {"host_id", "host-pf"},
            {"domain_name", "domain-pf"},
            {"cluster_id", "cluster-pf"},
            {"ragdoll_api", "http://127.0.0.1:18080/api"},
            {"server", "127.0.0.1"},
            {"port", 18085},
            {"exporter_address", "127.0.0.1:18086"}
        };

        // 1. load_config validation for kernel_prefilter
        {
            write_text(cfg_path, base_cfg.dump(4));
            PostData pd_default;
            assert(pd_default.load_config(cfg_path) == 0);
            assert(pd_default.kernel_prefilter == false);

            json cfg_true = base_cfg;
            cfg_true["kernel_prefilter"] = true;
            write_text(cfg_path, cfg_true.dump(4));
            PostData pd_true;
            assert(pd_true.load_config(cfg_path) == 0);
            assert(pd_true.kernel_prefilter == true);

            const json invalid_values[] = {json("true"), json(1), json(nullptr)};
            for (const auto &bad_val : invalid_values) {
                json cfg_bad = base_cfg;
                cfg_bad["kernel_prefilter"] = bad_val;
                write_text(cfg_path, cfg_bad.dump(4));
                PostData pd_bad;
                assert(pd_bad.load_config(cfg_path) == -1);
            }
        }

        // 2. reload_config with kernel_prefilter + KernelPrefilter attached +
        //    two-phase publish ordering + rollback on non-boolean kernel_prefilter
        {
            write_text(cfg_path, base_cfg.dump(4));
            PostData pd;
            pd.config_json = cfg_path;
            assert(pd.load_config(cfg_path) == 0);
            assert(pd.kernel_prefilter == false);

            TestPrefilterBackend backend;
            KernelPrefilter pf(backend);
            pd.set_prefilter(&pf);
            assert(pf.enabled() == false);

            // Toggle false -> true
            json cfg_on = base_cfg;
            cfg_on["kernel_prefilter"] = true;
            write_text(cfg_path, cfg_on.dump(4));
            assert(pd.reload_config() == 0);
            assert(pd.kernel_prefilter == true);
            assert(pf.enabled() == true);
            assert(backend.is_enabled() == true);
            assert(backend.contains_path("/etc/hosts") == true);
            assert(pf.key_count() == 1);

            const auto enable_ops = backend.take_ops();
            size_t insert_hosts_idx = enable_ops.size();
            size_t set_on_idx = enable_ops.size();
            for (size_t i = 0; i < enable_ops.size(); ++i) {
                if (enable_ops[i].kind == TestPrefilterBackend::OpKind::Insert &&
                    enable_ops[i].name == "hosts") {
                    insert_hosts_idx = i;
                }
                if (enable_ops[i].kind == TestPrefilterBackend::OpKind::SetEnabled &&
                    enable_ops[i].enabled_val) {
                    set_on_idx = i;
                }
            }
            assert(insert_hosts_idx < enable_ops.size());
            assert(set_on_idx < enable_ops.size());
            assert(insert_hosts_idx < set_on_idx);

            // Active-to-active update: new key inserted before old key erased
            json cfg_swap = cfg_on;
            cfg_swap["config_list"] = {"/etc/passwd"};
            write_text(cfg_path, cfg_swap.dump(4));
            assert(pd.reload_config() == 0);
            assert(pd.kernel_prefilter == true);
            assert(pf.enabled() == true);
            assert(backend.is_enabled() == true);
            assert(backend.contains_path("/etc/passwd") == true);
            assert(backend.contains_path("/etc/hosts") == false);
            assert(pf.key_count() == 1);

            const auto swap_ops = backend.take_ops();
            size_t insert_passwd_idx = swap_ops.size();
            size_t erase_hosts_idx = swap_ops.size();
            for (size_t i = 0; i < swap_ops.size(); ++i) {
                if (swap_ops[i].kind == TestPrefilterBackend::OpKind::Insert &&
                    swap_ops[i].name == "passwd") {
                    insert_passwd_idx = i;
                }
                if (swap_ops[i].kind == TestPrefilterBackend::OpKind::Erase &&
                    swap_ops[i].name == "hosts") {
                    erase_hosts_idx = i;
                }
                if (swap_ops[i].kind == TestPrefilterBackend::OpKind::SetEnabled) {
                    assert(swap_ops[i].enabled_val == true);
                }
            }
            assert(insert_passwd_idx < swap_ops.size());
            assert(erase_hosts_idx < swap_ops.size());
            assert(insert_passwd_idx < erase_hosts_idx);

            // Non-boolean kernel_prefilter in reload file is rejected atomically
            const json invalid_values[] = {json("true"), json(1), json(nullptr)};
            for (const auto &bad_val : invalid_values) {
                json cfg_bad = cfg_swap;
                cfg_bad["config_list"] = {"/etc/shadow"};
                cfg_bad["kernel_prefilter"] = bad_val;
                write_text(cfg_path, cfg_bad.dump(4));
                assert(pd.reload_config() == -1);
                assert(pd.kernel_prefilter == true);
                assert(pd.conf_list == (std::vector<std::string>{"/etc/passwd"}));
                assert(pf.enabled() == true);
                assert(backend.is_enabled() == true);
                assert(backend.contains_path("/etc/passwd") == true);
                assert(backend.contains_path("/etc/shadow") == false);
            }

            // Toggle true -> false: disables prefilter without erasing existing keys
            json cfg_off = cfg_swap;
            cfg_off["kernel_prefilter"] = false;
            write_text(cfg_path, cfg_off.dump(4));
            assert(pd.reload_config() == 0);
            assert(pd.kernel_prefilter == false);
            assert(pf.enabled() == false);
            assert(backend.is_enabled() == false);
            assert(backend.contains_path("/etc/passwd") == true);
            assert(pf.key_count() == 1);
        }

        // 3. -f (verbose = true, monitor_file_path) union with conf_list
        {
            json cfg_on = base_cfg;
            cfg_on["kernel_prefilter"] = true;
            write_text(cfg_path, cfg_on.dump(4));

            PostData pd;
            pd.config_json = cfg_path;
            pd.verbose = true;
            pd.monitor_file_path = "/var/log/custom.conf";
            assert(pd.load_config(cfg_path) == 0);

            TestPrefilterBackend backend;
            KernelPrefilter pf(backend);
            pd.set_prefilter(&pf);

            assert(pd.reload_config() == 0);
            assert(pf.enabled() == true);
            assert(backend.contains_path("/etc/hosts") == true);
            assert(backend.contains_path("/var/log/custom.conf") == true);
            assert(pf.key_count() == 2);

            assert(pd.update_config(json{{"conf", "/etc/passwd"}, {"action", "add"}}) == 0);
            assert(backend.contains_path("/etc/hosts") == true);
            assert(backend.contains_path("/etc/passwd") == true);
            assert(backend.contains_path("/var/log/custom.conf") == true);
            assert(pf.key_count() == 3);

            assert(pd.update_config(json{{"conf", "/etc/hosts"}, {"action", "remove"}}) == 0);
            assert(backend.contains_path("/etc/hosts") == false);
            assert(backend.contains_path("/etc/passwd") == true);
            assert(backend.contains_path("/var/log/custom.conf") == true);
            assert(pf.key_count() == 2);

            json cfg_reload = cfg_on;
            cfg_reload["config_list"] = {"/etc/group"};
            write_text(cfg_path, cfg_reload.dump(4));
            assert(pd.reload_config() == 0);
            assert(backend.contains_path("/etc/group") == true);
            assert(backend.contains_path("/etc/passwd") == false);
            assert(backend.contains_path("/var/log/custom.conf") == true);
            assert(pf.key_count() == 2);
        }

        // 4. Barrier-synchronized update_config + reload_config + prefilter readers
        {
            json cfg_on = base_cfg;
            cfg_on["kernel_prefilter"] = true;
            cfg_on["config_list"] = {"/etc/hosts"};
            write_text(cfg_path, cfg_on.dump(4));

            PostData pd;
            pd.config_json = cfg_path;
            assert(pd.load_config(cfg_path) == 0);

            TestPrefilterBackend backend;
            KernelPrefilter pf(backend);
            pd.set_prefilter(&pf);
            assert(pd.reload_config() == 0);

            std::mutex start_mu;
            std::condition_variable start_cv;
            int ready_count = 0;
            bool go = false;
            auto wait_start = [&]() {
                std::unique_lock<std::mutex> lk(start_mu);
                ++ready_count;
                if (ready_count == 3) {
                    go = true;
                    start_cv.notify_all();
                } else {
                    start_cv.wait(lk, [&]() { return go; });
                }
            };

            std::atomic<bool> writers_done{false};
            std::atomic<int> reader_iters{0};

            std::thread t_update([&]() {
                wait_start();
                for (int i = 0; i < 20; ++i) {
                    assert(pd.update_config(json{{"conf", "/etc/dyn_a.conf"}, {"action", "add"}}) == 0);
                    assert(pd.update_config(json{{"conf", "/etc/dyn_b.conf"}, {"action", "add"}}) == 0);
                    assert(pd.update_config(json{{"conf", "/etc/dyn_a.conf"}, {"action", "remove"}}) == 0);
                    assert(pd.update_config(json{{"conf", "/etc/dyn_b.conf"}, {"action", "remove"}}) == 0);
                }
            });

            std::thread t_reload([&]() {
                wait_start();
                for (int i = 0; i < 20; ++i) {
                    assert(pd.reload_config() == 0);
                }
            });

            std::thread t_reader([&]() {
                wait_start();
                do {
                    assert(pf.enabled() == true);
                    assert(pf.key_count() >= 1);
                    assert(pf.sync_error_count() == 0);
                    reader_iters.fetch_add(1, std::memory_order_relaxed);
                } while (!writers_done.load(std::memory_order_acquire));
            });

            t_update.join();
            t_reload.join();
            writers_done.store(true, std::memory_order_release);
            t_reader.join();

            assert(reader_iters.load(std::memory_order_relaxed) >= 1);
            assert(pd.kernel_prefilter == true);
            assert(pf.enabled() == true);
            assert(pf.sync_error_count() == 0);
            assert(backend.is_enabled() == true);

            std::set<pf_name_key, PrefilterKeyLess> expected_keys;
            for (const auto &path : pd.conf_list) {
                pf_name_key k;
                assert(make_prefilter_key(path, k));
                expected_keys.insert(k);
            }
            const auto installed = backend.snapshot_entries();
            assert(installed.size() == expected_keys.size());
            assert(std::equal(installed.begin(), installed.end(), expected_keys.begin(),
                              [](const pf_name_key &a, const pf_name_key &b) {
                                  return std::memcmp(a.name, b.name, PF_NAME_LEN) == 0;
                              }));
            assert(pf.key_count() == expected_keys.size());
        }

        // 5. Reject publishing config when insert + fallback disable both fail
        {
            json cfg_on = base_cfg;
            cfg_on["kernel_prefilter"] = true;
            cfg_on["config_list"] = {"/etc/hosts"};
            write_text(cfg_path, cfg_on.dump(4));

            PostData pd;
            pd.config_json = cfg_path;
            assert(pd.load_config(cfg_path) == 0);

            TestPrefilterBackend backend;
            KernelPrefilter pf(backend);
            pd.set_prefilter(&pf);
            assert(pd.reload_config() == 0);
            assert(pf.state() == PrefilterState::Active);
            assert(backend.is_enabled() == true);

            // 5a. reload_config: insert fails AND disable fails -> reject publish
            json cfg_next = cfg_on;
            cfg_next["config_list"] = {"/etc/hosts", "/etc/passwd"};
            write_text(cfg_path, cfg_next.dump(4));
            backend.fail_insert_remaining = 1;
            backend.fail_disable_remaining = 1;
            assert(pd.reload_config() == -1);
            assert(pf.state() == PrefilterState::Faulted);
            assert(backend.is_enabled() == true);
            assert(pd.conf_list == (std::vector<std::string>{"/etc/hosts"}));
            assert(backend.contains_path("/etc/hosts") == true);
            assert(backend.contains_path("/etc/passwd") == false);

            // 5b. update_config: insert fails AND disable fails -> reject before disk write
            write_text(cfg_path, cfg_on.dump(4));
            backend.fail_insert_remaining = 1;
            backend.fail_disable_remaining = 2;  // covers both Faulted retry and fallback disable
            assert(pd.update_config(json{{"conf", "/etc/shadow"}, {"action", "add"}}) == -1);
            assert(pf.state() == PrefilterState::Faulted);
            assert(backend.is_enabled() == true);
            assert(pd.conf_list == (std::vector<std::string>{"/etc/hosts"}));
            {
                std::ifstream ifs(cfg_path);
                json on_disk;
                ifs >> on_disk;
                assert(on_disk["config_list"].get<std::vector<std::string>>() ==
                       (std::vector<std::string>{"/etc/hosts"}));
            }

            // 5c. reload_config with want_enabled=false while disable fails -> reject publish
            json cfg_off_expand = cfg_on;
            cfg_off_expand["kernel_prefilter"] = false;
            cfg_off_expand["config_list"] = {"/etc/hosts", "/etc/group"};
            write_text(cfg_path, cfg_off_expand.dump(4));
            backend.fail_disable_remaining = 1;
            assert(pd.reload_config() == -1);
            assert(pf.state() == PrefilterState::Faulted);
            assert(backend.is_enabled() == true);
            assert(pd.kernel_prefilter == true);
            assert(pd.conf_list == (std::vector<std::string>{"/etc/hosts"}));

            // 5d. reload_config: insert fails BUT fallback disable succeeds -> safe degraded publish
            write_text(cfg_path, cfg_next.dump(4));
            backend.fail_insert_remaining = 1;
            assert(pd.reload_config() == 0);
            assert(pf.state() == PrefilterState::Faulted);
            assert(backend.is_enabled() == false);
            assert(pd.conf_list == (std::vector<std::string>{"/etc/hosts", "/etc/passwd"}));

            // 5e. startup constructor: prepare_update fails (insert + disable both fail) -> throws
            {
                TestPrefilterBackend ctor_backend;
                KernelPrefilter ctor_pf(ctor_backend);
                const auto prep = ctor_pf.prepare_update({"/etc/hosts"}, true);
                assert(prep);
                ctor_pf.commit_cleanup(prep);
                assert(ctor_pf.state() == PrefilterState::Active);

                write_text(cfg_path, cfg_next.dump(4));
                ctor_backend.fail_insert_remaining = 1;
                ctor_backend.fail_disable_remaining = 1;

                bool threw = false;
                try {
                    PostData ctor_pd(0, cfg_path, false, "", &ctor_pf, nullptr);
                    (void)ctor_pd;
                } catch (const std::runtime_error &e) {
                    threw = std::string(e.what()).find("Kernel prefilter failed") != std::string::npos;
                }
                assert(threw);
                assert(ctor_pf.state() == PrefilterState::Faulted);
                assert(ctor_backend.is_enabled() == true);
            }

            // 5f. startup constructor: want_enabled=false while disable fails -> throws
            {
                TestPrefilterBackend ctor_backend;
                KernelPrefilter ctor_pf(ctor_backend);
                const auto prep = ctor_pf.prepare_update({"/etc/hosts"}, true);
                assert(prep);
                ctor_pf.commit_cleanup(prep);
                assert(ctor_pf.state() == PrefilterState::Active);

                write_text(cfg_path, cfg_off_expand.dump(4));
                ctor_backend.fail_disable_remaining = 1;

                bool threw = false;
                try {
                    PostData ctor_pd(0, cfg_path, false, "", &ctor_pf, nullptr);
                    (void)ctor_pd;
                } catch (const std::runtime_error &e) {
                    threw = std::string(e.what()).find("Kernel prefilter failed") != std::string::npos;
                }
                assert(threw);
                assert(ctor_pf.state() == PrefilterState::Faulted);
                assert(ctor_backend.is_enabled() == true);
            }
        }

        unlink(cfg_path.c_str());
        unlink(log_path.c_str());
        std::cout << "  PASS: PostData + KernelPrefilter integration unit tests" << std::endl;
    }

    // =========================================================================
    // Audit context helpers and enrichment (loginuid, loginuser, sessionid,
    // tty, exe, cmdline)
    // =========================================================================
    {
        // normalize_tty_name
        assert(PostData::normalize_tty_name("pts0", 32) == "pts/0");
        assert(PostData::normalize_tty_name("pts123", 32) == "pts/123");
        assert(PostData::normalize_tty_name("pts/12", 32) == "pts/12");
        assert(PostData::normalize_tty_name("tty1", 32) == "tty1");
        assert(PostData::normalize_tty_name("ttyS0", 32) == "ttyS0");
        assert(PostData::normalize_tty_name("", 32).empty());
        assert(PostData::normalize_tty_name(nullptr, 32).empty());
        assert(PostData::normalize_tty_name("pts0", 0).empty());
        assert(PostData::normalize_tty_name("ptsfoo", 32) == "ptsfoo");
        assert(PostData::normalize_tty_name("pts", 32) == "pts");
        {
            const char raw_no_nul[4] = {'p', 't', 's', '7'};
            assert(PostData::normalize_tty_name(raw_no_nul, sizeof(raw_no_nul)) == "pts/7");
        }

        // format_cmdline_bytes
        {
            const char cmd1[] = "vim\0/etc/hosts\0";
            assert(PostData::format_cmdline_bytes(cmd1, sizeof(cmd1) - 1) == "vim /etc/hosts");

            const char cmd2[] = "\0\0echo\0\0hello\0world\0\0";
            assert(PostData::format_cmdline_bytes(cmd2, sizeof(cmd2) - 1) == "echo hello world");

            const char cmd_nuls[] = "\0\0\0";
            assert(PostData::format_cmdline_bytes(cmd_nuls, sizeof(cmd_nuls) - 1).empty());
            assert(PostData::format_cmdline_bytes(nullptr, 10).empty());
            assert(PostData::format_cmdline_bytes("abc", 0).empty());

            const char cmd_bad_utf8[] = {'c', 'a', 't', '\0', static_cast<char>(0xFF), 'x'};
            assert(PostData::format_cmdline_bytes(cmd_bad_utf8, sizeof(cmd_bad_utf8)) ==
                   "cat \xEF\xBF\xBDx");
        }

        // decode_exec_audit_exe
        {
            struct exec_audit_t au{};
            // Reverse components for "/usr/bin/bash": [4]bash [3]bin [3]usr
            const char rev[] = "\x04" "bash" "\x03" "bin" "\x03" "usr";
            const size_t rev_len = sizeof(rev) - 1;
            std::memcpy(au.exe, rev, rev_len);
            au.exe_len = static_cast<unsigned short>(rev_len);
            au.exe_status = EVENT_PATH_OK;
            assert(PostData::decode_exec_audit_exe(au) == "/usr/bin/bash");

            // Non-OK statuses must yield empty string
            au.exe_status = EVENT_PATH_UNSET;
            assert(PostData::decode_exec_audit_exe(au).empty());
            au.exe_status = EVENT_PATH_TRUNCATED;
            assert(PostData::decode_exec_audit_exe(au).empty());

            // Out-of-bounds exe_len must yield empty string
            au.exe_status = EVENT_PATH_OK;
            au.exe_len = EVENT_PATH_CAP + 1;
            assert(PostData::decode_exec_audit_exe(au).empty());

            // Malformed reverse component length must yield empty string
            au.exe_len = 2;
            au.exe[0] = 10;
            au.exe[1] = 'a';
            assert(PostData::decode_exec_audit_exe(au).empty());
        }

        // merge_truncated_cmdline (H2 argv overwrite protection + M2 truncation propagation)
        {
            const std::string bpf_raw("python3\0-c\0print(", 17);
            const std::string proc_longer("python3\0-c\0print('hello')\0", 26);

            // Prefix matches and proc is longer -> adopt proc, clear truncated
            std::string out_cmd = PostData::format_cmdline_bytes(bpf_raw.data(), bpf_raw.size());
            bool out_trunc = true;
            PostData::merge_truncated_cmdline(bpf_raw, proc_longer, false, out_cmd, out_trunc);
            assert(out_cmd == "python3 -c print('hello')");
            assert(out_trunc == false);

            // Prefix matches and proc itself was truncated -> adopt proc, keep truncated true
            out_cmd = PostData::format_cmdline_bytes(bpf_raw.data(), bpf_raw.size());
            out_trunc = true;
            PostData::merge_truncated_cmdline(bpf_raw, proc_longer, true, out_cmd, out_trunc);
            assert(out_cmd == "python3 -c print('hello')");
            assert(out_trunc == true);

            // Prefix mismatch (process overwrote argv in memory) -> keep BPF snapshot & truncated=true
            const std::string proc_spoofed("CHANGED\0--fake-arg-longer-than-bpf-snapshot\0", 44);
            out_cmd = PostData::format_cmdline_bytes(bpf_raw.data(), bpf_raw.size());
            out_trunc = true;
            PostData::merge_truncated_cmdline(bpf_raw, proc_spoofed, false, out_cmd, out_trunc);
            assert(out_cmd == "python3 -c print(");
            assert(out_trunc == true);

            // Empty or shorter proc read -> keep BPF snapshot & truncated=true
            out_cmd = PostData::format_cmdline_bytes(bpf_raw.data(), bpf_raw.size());
            out_trunc = true;
            PostData::merge_truncated_cmdline(bpf_raw, "", false, out_cmd, out_trunc);
            assert(out_cmd == "python3 -c print(");
            assert(out_trunc == true);

            // No BPF snapshot -> adopt proc and propagate proc_truncated
            out_cmd.clear();
            out_trunc = false;
            PostData::merge_truncated_cmdline("", proc_longer, true, out_cmd, out_trunc);
            assert(out_cmd == "python3 -c print('hello')");
            assert(out_trunc == true);
        }

        // convert_to_string & cache_event with AUDIT_UID_UNSET / AUDIT_SID_UNSET
        {
            PostData ap;
            ap.cache_data = true;
            ap.conf_list = {"/etc/hosts"};

            struct event ev{};
            ev.pid = 0; // avoid /proc lookup
            ev.ppid = 1;
            ev.uid = 1000;
            ev.gid = 1000;
            ev.loginuid = AUDIT_UID_UNSET;
            ev.sessionid = AUDIT_SID_UNSET;
            ev.flag = SYS_write;
            strncpy(ev.cmd, "daemon", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/hosts");

            json j = json::parse(ap.convert_to_string(ev));
            assert(j["loginuid"].get<long long>() == -1);
            assert(j["loginuser"].get<std::string>().empty());
            assert(j["sessionid"].get<long long>() == -1);
            assert(j["tty"].get<std::string>().empty());
            assert(j["exe"].get<std::string>().empty());
            assert(j["cmdline"].get<std::string>().empty());
            assert(j["cmdline_truncated"].get<bool>() == false);

            ap.cache_event(&ev);
            auto cached = ap.get_events_from_queue(10);
            assert(cached.size() == 1);
            assert(cached[0]["uid"].get<unsigned int>() == 1000);
            assert(cached[0]["gid"].get<unsigned int>() == 1000);
            assert(cached[0]["loginuid"].get<long long>() == -1);
            assert(cached[0]["loginuser"].get<std::string>().empty());
            assert(cached[0]["sessionid"].get<long long>() == -1);
            assert(cached[0]["tty"].get<std::string>().empty());
            assert(cached[0]["exe"].get<std::string>().empty());
            assert(cached[0]["cmdline"].get<std::string>().empty());
            assert(cached[0]["cmdline_truncated"].get<bool>() == false);
        }

        // H3 expose_cmdline_in_http & M2 cmdline_truncated in cache_event
        {
            PostData hp;
            hp.cache_data = true;
            hp.conf_list = {"/etc/hosts"};
            assert(hp.expose_cmdline_in_http == false);

            struct event ev{};
            ev.pid = 0;
            ev.ppid = 1;
            ev.flag = SYS_write;
            strncpy(ev.cmd, "curl", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/hosts");

            AuditContext secret_ctx;
            secret_ctx.loginuid = 1000;
            secret_ctx.loginuser = "alice";
            secret_ctx.sessionid = 7;
            secret_ctx.tty = "pts/1";
            secret_ctx.exe = "/usr/bin/curl";
            secret_ctx.cmdline = "curl -H Authorization:secret https://example.com";
            secret_ctx.cmdline_truncated = true;

            // Default expose_cmdline_in_http == false: cache_event hides cmdline
            hp.cache_event(&ev, &secret_ctx);
            auto hidden = hp.get_events_from_queue(10);
            assert(hidden.size() == 1);
            assert(hidden[0]["exe"].get<std::string>() == "/usr/bin/curl");
            assert(hidden[0]["cmdline"].get<std::string>().empty());
            assert(hidden[0]["cmdline_truncated"].get<bool>() == false);

            // Opt-in expose_cmdline_in_http == true: cache_event exposes cmdline & truncated flag
            hp.expose_cmdline_in_http = true;
            hp.cache_event(&ev, &secret_ctx);
            auto exposed = hp.get_events_from_queue(10);
            assert(exposed.size() == 1);
            assert(exposed[0]["exe"].get<std::string>() == "/usr/bin/curl");
            assert(exposed[0]["cmdline"].get<std::string>() == secret_ctx.cmdline);
            assert(exposed[0]["cmdline_truncated"].get<bool>() == true);

            // Config load & reload for expose_cmdline_in_http
            const std::string exp_cfg = postdata_tmp_path("gala_test_expose_cmdline.json");
            json cfg = {
                {"config_list", {"/etc/hosts"}},
                {"skip_processes_list", json::array()},
                {"host_id", "h1"},
                {"domain_name", "d1"},
                {"ragdoll_api", "http://127.0.0.1:8080/api"},
                {"expose_cmdline_in_http", true}
            };
            {
                std::ofstream ofs(exp_cfg);
                ofs << cfg.dump(2);
            }
            PostData cfg_pd;
            assert(cfg_pd.load_config(exp_cfg) == 0);
            assert(cfg_pd.expose_cmdline_in_http == true);

            // Reload toggling to false
            cfg["expose_cmdline_in_http"] = false;
            {
                std::ofstream ofs(exp_cfg);
                ofs << cfg.dump(2);
            }
            assert(cfg_pd.reload_config(exp_cfg) == 0);
            assert(cfg_pd.expose_cmdline_in_http == false);

            // Non-boolean value rejected on reload and load
            cfg["expose_cmdline_in_http"] = "yes";
            {
                std::ofstream ofs(exp_cfg);
                ofs << cfg.dump(2);
            }
            assert(cfg_pd.reload_config(exp_cfg) == -1);
            assert(cfg_pd.load_config(exp_cfg) == -1);
            unlink(exp_cfg.c_str());
        }

        // convert_to_string & cache_event with valid loginuid/sessionid/tty
        // and /proc/<self> fallback (both matching and mismatched start_time)
        {
            PostData ap;
            ap.cache_data = true;
            ap.conf_list = {"/etc/hosts"};

            unsigned int self_uid = static_cast<unsigned int>(getuid());
            std::string expected_loginuser = ap.get_username_by_uid(self_uid);

            // Read our own /proc/self/stat starttime so we can test generation
            // validation on Linux (on macOS /proc does not exist, so skip only
            // the /proc-dependent assertions when /proc/self/stat is absent).
            unsigned long long self_start_ns = 0;
            bool has_proc_self = false;
            {
                std::ifstream st("/proc/self/stat");
                std::string line;
                if (st.is_open() && std::getline(st, line)) {
                    auto f = ap.split_stat_line(line);
                    if (f.size() > 21) {
                        unsigned long long ticks = std::stoull(f[21]);
                        long hz_val = sysconf(_SC_CLK_TCK);
                        unsigned long long hz = hz_val > 0 ? static_cast<unsigned long long>(hz_val) : 100ULL;
                        self_start_ns = (ticks / hz) * 1000000000ULL +
                                        (ticks % hz) * 1000000000ULL / hz;
                        has_proc_self = true;
                    }
                }
            }

            struct event ev{};
            ev.pid = static_cast<unsigned int>(getpid());
            ev.ppid = static_cast<unsigned int>(getppid());
            ev.start_time = self_start_ns;
            ev.uid = 0;
            ev.gid = 0;
            ev.loginuid = self_uid;
            ev.sessionid = 42;
            strncpy(ev.tty, "pts0", sizeof(ev.tty) - 1);
            ev.flag = SYS_write;
            strncpy(ev.cmd, "test_postdata", sizeof(ev.cmd) - 1);
            event_set_raw_path(&ev, false, "/etc/hosts");

            json j = json::parse(ap.convert_to_string(ev));
            assert(j["loginuid"].get<long long>() == static_cast<long long>(self_uid));
            assert(j["loginuser"].get<std::string>() == expected_loginuser);
            assert(j["sessionid"].get<long long>() == 42);
            assert(j["tty"].get<std::string>() == "pts/0");
            if (has_proc_self) {
                assert(!j["exe"].get<std::string>().empty());
                assert(!j["cmdline"].get<std::string>().empty());
            }

            ap.cache_event(&ev);
            auto cached = ap.get_events_from_queue(10);
            assert(cached.size() == 1);
            assert(cached[0]["uid"].get<unsigned int>() == 0);
            assert(cached[0]["gid"].get<unsigned int>() == 0);
            assert(cached[0]["loginuid"].get<long long>() == static_cast<long long>(self_uid));
            assert(cached[0]["loginuser"].get<std::string>() == expected_loginuser);
            assert(cached[0]["sessionid"].get<long long>() == 42);
            assert(cached[0]["tty"].get<std::string>() == "pts/0");
            if (has_proc_self) {
                assert(cached[0]["exe"].get<std::string>() == j["exe"].get<std::string>());
                // Default expose_cmdline_in_http is false
                assert(cached[0]["cmdline"].get<std::string>().empty());
                assert(cached[0]["cmdline_truncated"].get<bool>() == false);
            }

            ap.expose_cmdline_in_http = true;
            ap.cache_event(&ev);
            auto cached_exposed = ap.get_events_from_queue(10);
            assert(cached_exposed.size() == 1);
            if (has_proc_self) {
                assert(cached_exposed[0]["exe"].get<std::string>() == j["exe"].get<std::string>());
                assert(cached_exposed[0]["cmdline"].get<std::string>() == j["cmdline"].get<std::string>());
            }

            // Mismatched start_time must reject /proc/<self> fallback so a
            // recycled PID cannot inherit another process's exe/cmdline.
            if (has_proc_self) {
                struct event stale = ev;
                stale.start_time = self_start_ns + 10000000000ULL;
                AuditContext stale_ctx = ap.resolve_audit_context(stale);
                assert(stale_ctx.exe.empty());
                assert(stale_ctx.cmdline.empty());
                assert(stale_ctx.loginuid == static_cast<long long>(self_uid));
                assert(stale_ctx.sessionid == 42);
                assert(stale_ctx.tty == "pts/0");
            }
        }

        std::cout << "  PASS: Audit context helpers and enrichment unit tests" << std::endl;
    }

    std::cout << "All PostData unit tests passed." << std::endl;
    return 0;
}
