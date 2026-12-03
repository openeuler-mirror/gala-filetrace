// ******************************************************************************
// Copyright (c) Huawei Technologies Co., Ltd. 2021-2023. All rights reserved.
// licensed under the Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//     http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
// PURPOSE.
// See the Mulan PSL v2 for more details.
// ******************************************************************************/
// Unit tests for the TuiApp logic that is independent of ncurses rendering:
// the constructor's interval clamp, the sampling tick, cursor/selection
// bookkeeping, sorting and the /proc usage reader. Private members are
// opened up at include time (access specifiers do not change the layout
// here: all data members live in one contiguous private block) so the
// helpers can be driven directly; tui.o itself is compiled unmodified.

#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <thread>
#include <unistd.h>

#define private public
#include "tui.hpp"
#undef private

static const double TEST_TOTAL_MEM_KB = 1024.0 * 1024.0;  // 1 GiB

static void test_constructor_should_clamp_refresh_ms()
{
    TraceStats stats({"/etc/hosts"});

    TuiOptions low;
    low.refresh_ms = MIN_REFRESH_MS - 1;
    TuiApp low_app(stats, low);
    assert(low_app.refresh_ms() == MIN_REFRESH_MS);

    TuiOptions high;
    high.refresh_ms = MAX_REFRESH_MS + 1;
    TuiApp high_app(stats, high);
    assert(high_app.refresh_ms() == MAX_REFRESH_MS);

    TuiOptions ok;
    ok.refresh_ms = 1500;
    TuiApp ok_app(stats, ok);
    assert(ok_app.refresh_ms() == 1500);
    std::cout << "test_constructor_should_clamp_refresh_ms passed" << std::endl;
}

static void test_request_stop_should_clear_running()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    assert(app.running_.load());
    app.request_stop();
    assert(!app.running_.load());
    std::cout << "test_request_stop_should_clear_running passed" << std::endl;
}

static void test_sample_once_should_populate_rows_and_usage()
{
    unsigned int self_pid = getpid();
    TraceStats stats({"/etc/hosts"});

    event ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = self_pid;
    ev.ppid = 1;
    ev.uid = 0;
    snprintf(ev.cmd, sizeof(ev.cmd), "test_tui");
    strncpy(ev.filename, "/etc/hosts", sizeof(ev.filename) - 1);
    ev.flag = SYS_write;
    stats.on_event(ev, "/etc/hosts");

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    assert(app.proc_rows_.size() == 1);
    assert(app.proc_rows_[0].pid == self_pid);
    assert(app.usage_.find(self_pid) != app.usage_.end());

    ProcUsage u = app.usage_of(self_pid);
    assert(std::isfinite(u.cpu) && u.cpu >= 0.0);
    assert(std::isfinite(u.mem) && u.mem >= 0.0 && u.mem <= 100.0);
    std::cout << "test_sample_once_should_populate_rows_and_usage passed" << std::endl;
}

static void test_handle_mouse_blank_row_should_clear_selection()
{
    TraceStats stats({"/etc/hosts"});
    struct {
        unsigned int pid;
        uint64_t ops;
    } procs[] = {{100, 1}};
    for (const auto &p : procs) {
        event ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = p.pid;
        ev.flag = SYS_write;
        strncpy(ev.filename, "hosts", sizeof(ev.filename) - 1);
        strncpy(ev.dir1, "etc", sizeof(ev.dir1) - 1);
        for (uint64_t i = 0; i < p.ops; i++) {
            stats.on_event(ev, "/etc/hosts");
        }
    }

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Make an active selection first (as if the one row had been clicked).
    app.selection_active_ = true;
    app.selected_pid_ = 100;
    app.proc_cursor_ = 0;
    app.proc_top_ = 2;
    app.proc_height_ = 12;  // room for 11 rows, but only 1 process exists

    // Click a blank row inside the panel: row index 3 maps to a nonexistent
    // process, so the selection must be cleared.
    MouseEvent click;
    click.x = 0;
    click.y = app.proc_top_ + 1 + 3;
    app.handle_mouse(click);

    assert(!app.selection_active_);
    assert(app.selected_pid_ == 0);
    std::cout << "test_handle_mouse_blank_row_should_clear_selection passed" << std::endl;
}

static void test_sample_once_should_clamp_device_scroll()
{
    // A single configured path: the device panel has one row. Simulate a
    // scroll offset left over from a previously larger table/window.
    TraceStats stats({"/dev0"});
    event ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = 12345;
    ev.flag = SYS_write;
    strncpy(ev.filename, "f", sizeof(ev.filename) - 1);
    stats.on_event(ev, "/dev0");

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.dev_height_ = 12;               // tall panel, few device rows
    app.device_scroll_ = 50;            // stale offset past the end
    app.sample_once();

    int visible = app.dev_height_ - 2 - 1;  // DEV_HEADER=2
    int max_scroll = (int)app.snap_.devices.size() - visible;
    if (max_scroll < 0) {
        max_scroll = 0;
    }
    assert(app.device_scroll_ <= max_scroll);
    assert(app.device_scroll_ >= 0);
    std::cout << "test_sample_once_should_clamp_device_scroll passed" << std::endl;
}

static void test_usage_of_should_not_insert_missing_pid()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    ProcUsage u = app.usage_of(424242);
    assert(u.cpu == 0.0 && u.mem == 0.0);
    assert(app.usage_.find(424242) == app.usage_.end());
    std::cout << "test_usage_of_should_not_insert_missing_pid passed" << std::endl;
}

static TraceStats *make_stats_with_procs()
{
    // fresh heap instance so each test owns its event history
    static TraceStats *stats = nullptr;
    delete stats;
    stats = new TraceStats({"/etc/hosts"});
    struct {
        unsigned int pid;
        uint64_t ops;
    } procs[] = {
        {100, 1},
        {200, 3},
        {300, 2},
    };
    for (const auto &p : procs) {
        event ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = p.pid;
        ev.ppid = 1;
        ev.uid = 0;
        snprintf(ev.cmd, sizeof(ev.cmd), "proc%u", p.pid);
        strncpy(ev.filename, "/etc/hosts", sizeof(ev.filename) - 1);
        ev.flag = SYS_write;
        for (uint64_t i = 0; i < p.ops; i++) {
            stats->on_event(ev, "/etc/hosts");
        }
    }
    return stats;
}

static void test_sample_once_should_sort_rows_by_ops_desc()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);

    app.sample_once();

    assert(app.proc_rows_.size() == 3);
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[1].pid == 300);
    assert(app.proc_rows_[2].pid == 100);
    std::cout << "test_sample_once_should_sort_rows_by_ops_desc passed" << std::endl;
}

static void test_move_proc_cursor_should_track_row_pid_and_clamp()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // rows are ordered 200, 300, 100 by ops desc
    app.move_proc_cursor(1);
    assert(app.proc_cursor_ == 1);
    assert(app.selection_active_);
    assert(app.selected_pid_ == app.proc_rows_[1].pid);

    app.move_proc_cursor(100);
    assert(app.proc_cursor_ == 2);
    assert(app.selected_pid_ == app.proc_rows_[2].pid);

    app.move_proc_cursor(-100);
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == app.proc_rows_[0].pid);

    // moving on an empty table must not enable the selection
    TuiApp empty_app(stats, opts);
    empty_app.sample_once();
    empty_app.proc_rows_.clear();
    empty_app.move_proc_cursor(1);
    assert(!empty_app.selection_active_);
    assert(empty_app.proc_cursor_ == 0);
    std::cout << "test_move_proc_cursor_should_track_row_pid_and_clamp passed" << std::endl;
}

static void test_sample_once_should_relocate_selection_after_resort()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // select the top row (pid 200), then make pid 100 the heaviest one
    app.move_proc_cursor(0);
    assert(app.selected_pid_ == 200);

    event ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = 100;
    ev.ppid = 1;
    ev.uid = 0;
    snprintf(ev.cmd, sizeof(ev.cmd), "proc%u", 100u);
    strncpy(ev.filename, "/etc/hosts", sizeof(ev.filename) - 1);
    ev.flag = SYS_write;
    for (int i = 0; i < 10; i++) {
        stats.on_event(ev, "/etc/hosts");
    }

    app.sample_once();
    assert(app.selection_active_);
    assert(app.selected_pid_ == 200);
    assert(app.proc_rows_[app.proc_cursor_].pid == 200);
    std::cout << "test_sample_once_should_relocate_selection_after_resort passed" << std::endl;
}

static void test_set_sort_column_and_reverse_should_reorder_rows()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    app.set_sort_column(SortColumn::Pid);
    assert(app.sort_col_ == SortColumn::Pid);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 300);

    app.reverse_sort();
    assert(!app.sort_desc_);
    assert(app.proc_rows_[0].pid == 100);

    // clicking the active column again flips the direction
    app.set_sort_column(SortColumn::Pid);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 300);
    std::cout << "test_set_sort_column_and_reverse_should_reorder_rows passed" << std::endl;
}

static void test_cycle_sort_should_walk_columns()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);

    assert(app.sort_col_ == SortColumn::Ops);
    app.cycle_sort();
    assert(app.sort_col_ == SortColumn::Mem);
    app.cycle_sort();
    assert(app.sort_col_ == SortColumn::Cpu);
    app.cycle_sort();
    assert(app.sort_col_ == SortColumn::Ops);
    assert(app.sort_desc_);
    std::cout << "test_cycle_sort_should_walk_columns passed" << std::endl;
}

static void test_read_proc_usage_should_sample_self()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    unsigned long long last_utime = 0, last_stime = 0;
    ProcUsage out;
    bool got = app.read_proc_usage(getpid(), TEST_TOTAL_MEM_KB,
                                   &last_utime, &last_stime, 100.0, false, &out);
    assert(got);
    assert(out.cpu == 0.0);  // no previous sample: %CPU is not computed yet
    assert(out.mem >= 0.0 && out.mem <= 100.0);

    unsigned long long prev_utime = last_utime, prev_stime = last_stime;
    got = app.read_proc_usage(getpid(), TEST_TOTAL_MEM_KB,
                              &last_utime, &last_stime, 100.0, true, &out);
    assert(got);
    assert(std::isfinite(out.cpu) && out.cpu >= 0.0);
    assert(last_utime >= prev_utime && last_stime >= prev_stime);
    std::cout << "test_read_proc_usage_should_sample_self passed" << std::endl;
}

static void test_read_proc_usage_should_fail_for_missing_pid()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    unsigned long long last_utime = 0, last_stime = 0;
    ProcUsage out;
    bool got = app.read_proc_usage(999999, TEST_TOTAL_MEM_KB,
                                   &last_utime, &last_stime, 100.0, false, &out);
    assert(!got);
    std::cout << "test_read_proc_usage_should_fail_for_missing_pid passed" << std::endl;
}

static void burn_cpu_until_tick_advances(TuiApp &app, unsigned int pid,
                                         unsigned long long start_ticks)
{
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    volatile unsigned long long sink = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        for (int i = 0; i < 100000; i++) {
            sink += (unsigned long long)(i * 3 + 1);
        }
        unsigned long long utime = 0, stime = 0;
        ProcUsage probe;
        if (app.read_proc_usage(pid, TEST_TOTAL_MEM_KB,
                                &utime, &stime, 100.0, false, &probe) &&
            utime + stime > start_ticks) {
            break;
        }
    }
    (void)sink;
}

static void test_read_proc_usage_should_compute_cpu_delta_and_clamp_bounds()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    opts.refresh_ms = 1000;
    TuiApp app(stats, opts);
    unsigned int self_pid = getpid();

    unsigned long long utime = 0, stime = 0;
    ProcUsage out;
    bool got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                                   &utime, &stime, 100.0, false, &out);
    assert(got);
    assert(out.cpu == 0.0);

    // Ensure at least one jiffy has accumulated so a controlled baseline
    // strictly below the current ticks yields a deterministic positive delta.
    if (utime + stime == 0) {
        burn_cpu_until_tick_advances(app, self_pid, 0);
        got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                                  &utime, &stime, 100.0, false, &out);
        assert(got);
    }
    assert(utime + stime > 0);

    unsigned long long prev_utime = utime > 0 ? utime - 1 : 0;
    unsigned long long prev_stime = utime > 0 ? stime : (stime > 0 ? stime - 1 : 0);
    unsigned long long cur_utime = prev_utime;
    unsigned long long cur_stime = prev_stime;
    got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                              &cur_utime, &cur_stime, 100.0, true, &out);
    assert(got);
    unsigned long long dt = (cur_utime - prev_utime) + (cur_stime - prev_stime);
    assert(dt >= 1);
    double expected_cpu = 100.0 * (double)dt / 100.0 *
                          (1000.0 / (double)app.refresh_ms());
    if (expected_cpu > 999.0) {
        expected_cpu = 999.0;
    }
    assert(std::fabs(out.cpu - expected_cpu) < 1e-6);
    assert(out.cpu > 0.0);

    // PID reuse / backwards ticks must clamp to 0 instead of underflowing.
    unsigned long long future_utime = cur_utime + 10000;
    unsigned long long future_stime = cur_stime + 10000;
    got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                              &future_utime, &future_stime, 100.0, true, &out);
    assert(got);
    assert(out.cpu == 0.0);
    assert(future_utime < cur_utime + 10000);

    // Extremely small hz pushes the computed rate past the 999% ceiling.
    unsigned long long zero_utime = 0, zero_stime = 0;
    got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                              &zero_utime, &zero_stime, 0.0001, true, &out);
    assert(got);
    assert(out.cpu == 999.0);

    // Failed reads must leave the caller's previous counters untouched.
    unsigned long long saved_utime = 123, saved_stime = 456;
    got = app.read_proc_usage(999999, TEST_TOTAL_MEM_KB,
                              &saved_utime, &saved_stime, 100.0, true, &out);
    assert(!got);
    assert(saved_utime == 123 && saved_stime == 456);
    std::cout << "test_read_proc_usage_should_compute_cpu_delta_and_clamp_bounds passed" << std::endl;
}

static void test_sample_proc_usage_should_compute_cpu_delta_on_consecutive_samples()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    opts.refresh_ms = 1000;
    TuiApp app(stats, opts);
    unsigned int self_pid = getpid();

    // Flush sample_proc_usage()'s static cur map so the next call has no
    // prev entry for self_pid regardless of earlier tests.
    app.proc_rows_.clear();
    app.sample_proc_usage();

    ProcStat self_row;
    self_row.pid = self_pid;
    app.proc_rows_ = {self_row};

    // First sample: no prev baseline yet, so %CPU must be 0.
    app.sample_proc_usage();
    assert(app.usage_.count(self_pid) == 1);
    assert(app.usage_[self_pid].cpu == 0.0);
    assert(app.usage_[self_pid].mem >= 0.0 && app.usage_[self_pid].mem <= 100.0);

    unsigned long long base_utime = 0, base_stime = 0;
    ProcUsage probe;
    bool got = app.read_proc_usage(self_pid, TEST_TOTAL_MEM_KB,
                                   &base_utime, &base_stime, 100.0, false, &probe);
    assert(got);
    burn_cpu_until_tick_advances(app, self_pid, base_utime + base_stime);

    // Second consecutive sample: hits prev and computes positive %CPU delta.
    app.sample_proc_usage();
    assert(app.usage_.count(self_pid) == 1);
    ProcUsage second = app.usage_of(self_pid);
    assert(std::isfinite(second.cpu) && second.cpu > 0.0 && second.cpu <= 999.0);
    assert(std::isfinite(second.mem) && second.mem >= 0.0 && second.mem <= 100.0);
    std::cout << "test_sample_proc_usage_should_compute_cpu_delta_on_consecutive_samples passed" << std::endl;
}

static void test_sample_proc_usage_should_prune_exited_pids()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);
    unsigned int self_pid = getpid();
    const unsigned int ghost_pid = 0x70000001u;
    const unsigned int gone_pid = 0x70000002u;

    ProcStat self_row;
    self_row.pid = self_pid;
    ProcStat ghost_row;
    ghost_row.pid = ghost_pid;

    app.usage_[ghost_pid] = {12.5, 1.5};
    app.usage_[gone_pid] = {5.0, 0.5};
    app.proc_rows_ = {self_row, ghost_row};

    // gone_pid is no longer in proc_rows_ and must be erased; ghost_pid is
    // still in proc_rows_ so its cached entry survives a failed /proc read.
    app.sample_proc_usage();
    assert(app.usage_.count(self_pid) == 1);
    assert(app.usage_.count(ghost_pid) == 1);
    assert(app.usage_.count(gone_pid) == 0);

    // Once ghost_pid leaves proc_rows_, its usage_ entry must be pruned.
    app.proc_rows_ = {self_row};
    app.sample_proc_usage();
    assert(app.usage_.count(self_pid) == 1);
    assert(app.usage_.count(ghost_pid) == 0);

    // An empty proc_rows_ table clears usage_ completely.
    app.proc_rows_.clear();
    app.sample_proc_usage();
    assert(app.usage_.empty());
    std::cout << "test_sample_proc_usage_should_prune_exited_pids passed" << std::endl;
}

static void test_sample_proc_usage_should_evict_when_exceeding_capacity()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    // Use synthetic PIDs well above Linux PID_MAX_LIMIT so they never collide
    // with live processes; keeping them in proc_rows_ ensures the exited-PID
    // pass retains all of them and exercises the MAX_USAGE_ENTRIES cap trim.
    const unsigned int base_pid = 0x70000000u;
    const size_t extra = 5;
    const size_t total = MAX_USAGE_ENTRIES + extra;

    app.proc_rows_.reserve(total);
    for (size_t i = 0; i < total; i++) {
        unsigned int pid = base_pid + (unsigned int)i;
        ProcStat row;
        row.pid = pid;
        app.proc_rows_.push_back(row);
        app.usage_[pid] = {1.0, 1.0};
    }
    assert(app.usage_.size() == total);

    app.sample_proc_usage();

    assert(app.usage_.size() == MAX_USAGE_ENTRIES);
    for (size_t i = 0; i < extra; i++) {
        assert(app.usage_.find(base_pid + (unsigned int)i) == app.usage_.end());
    }
    for (size_t i = extra; i < total; i++) {
        assert(app.usage_.find(base_pid + (unsigned int)i) != app.usage_.end());
    }

    // Leave sample_proc_usage()'s static cur/prev maps empty after the cap test.
    app.proc_rows_.clear();
    app.sample_proc_usage();
    app.sample_proc_usage();
    std::cout << "test_sample_proc_usage_should_evict_when_exceeding_capacity passed" << std::endl;
}

static void test_clamp_cursors_should_bound_cursor_and_scroll()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    app.proc_cursor_ = 100;
    app.clamp_cursors();
    assert(app.proc_cursor_ == (int)app.proc_rows_.size() - 1);

    app.proc_cursor_ = -5;
    app.clamp_cursors();
    assert(app.proc_cursor_ == 0);
    std::cout << "test_clamp_cursors_should_bound_cursor_and_scroll passed" << std::endl;
}

int main()
{
    test_constructor_should_clamp_refresh_ms();
    test_request_stop_should_clear_running();
    test_sample_once_should_populate_rows_and_usage();
    test_handle_mouse_blank_row_should_clear_selection();
    test_sample_once_should_clamp_device_scroll();
    test_usage_of_should_not_insert_missing_pid();
    test_sample_once_should_sort_rows_by_ops_desc();
    test_move_proc_cursor_should_track_row_pid_and_clamp();
    test_sample_once_should_relocate_selection_after_resort();
    test_set_sort_column_and_reverse_should_reorder_rows();
    test_cycle_sort_should_walk_columns();
    test_read_proc_usage_should_sample_self();
    test_read_proc_usage_should_fail_for_missing_pid();
    test_read_proc_usage_should_compute_cpu_delta_and_clamp_bounds();
    test_sample_proc_usage_should_compute_cpu_delta_on_consecutive_samples();
    test_sample_proc_usage_should_prune_exited_pids();
    test_sample_proc_usage_should_evict_when_exceeding_capacity();
    test_clamp_cursors_should_bound_cursor_and_scroll();
    std::cout << "All TuiApp unit tests passed" << std::endl;
    return 0;
}
