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
#include "event_path.hpp"
#include <unistd.h>

#define private public
#include "tui.hpp"
#undef private

#define NCURSES_NOMACROS
#include <ncurses.h>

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
    event_set_raw_path(&ev, false, "/etc/hosts");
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
        event_set_raw_path(&ev, false, "/etc/hosts");
        for (uint64_t i = 0; i < p.ops; i++) {
            stats.on_event(ev, "/etc/hosts");
        }
    }

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Make an active selection first (as if the one row had been clicked).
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

    assert(!app.selected_pid_.has_value());
    std::cout << "test_handle_mouse_blank_row_should_clear_selection passed" << std::endl;
}

static void setup_proc_panel_layout(TuiApp &app, int proc_top, int proc_height)
{
    // Matches kColumns in src/tui.cpp: PID(8), PPID(8), USER(10),
    // %CPU(7), %MEM(7), OPS(8), COMMAND(remaining).
    static const int kWidths[] = {8, 8, 10, 7, 7, 8, 32};
    app.proc_top_ = proc_top;
    app.proc_header_y_ = proc_top;
    app.proc_height_ = proc_height;
    int x = 0;
    for (int i = 0; i < 7; i++) {
        app.col_x_[i] = x;
        app.col_w_[i] = kWidths[i];
        x += kWidths[i];
    }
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
    event_set_raw_path(&ev, false, "/dev0");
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
        event_set_raw_path(&ev, false, "/etc/hosts");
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
    assert(!empty_app.selected_pid_.has_value());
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
    event_set_raw_path(&ev, false, "/etc/hosts");
    ev.flag = SYS_write;
    for (int i = 0; i < 10; i++) {
        stats.on_event(ev, "/etc/hosts");
    }

    app.sample_once();
    assert(app.selected_pid_.has_value());
    assert(*app.selected_pid_ == 200);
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

static ProcStat make_proc_row(unsigned int pid, const char *cmd, uint64_t ops)
{
    ProcStat row;
    row.pid = pid;
    row.cmd = cmd;
    row.ops = ops;
    return row;
}

static void test_sort_rows_should_order_by_cmd()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    app.proc_rows_ = {
        make_proc_row(200, "mid", 1),
        make_proc_row(300, "alpha", 1),
        make_proc_row(100, "zsh", 1),
    };

    app.sort_col_ = SortColumn::Cmd;
    app.sort_desc_ = true;
    app.sort_rows();
    assert(app.proc_rows_[0].cmd == "zsh");
    assert(app.proc_rows_[1].cmd == "mid");
    assert(app.proc_rows_[2].cmd == "alpha");

    app.sort_desc_ = false;
    app.sort_rows();
    assert(app.proc_rows_[0].cmd == "alpha");
    assert(app.proc_rows_[1].cmd == "mid");
    assert(app.proc_rows_[2].cmd == "zsh");
    std::cout << "test_sort_rows_should_order_by_cmd passed" << std::endl;
}

static void test_sort_rows_should_order_by_mem_and_tiebreak_by_pid()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    app.proc_rows_ = {
        make_proc_row(300, "c", 1),
        make_proc_row(100, "a", 1),
        make_proc_row(400, "d", 1),
        make_proc_row(200, "b", 1),
    };
    app.usage_[300] = {0.0, 5.0};
    app.usage_[100] = {0.0, 5.0};
    app.usage_[400] = {0.0, 12.5};
    // pid 200 intentionally omitted from usage_ -> usage_of() returns mem 0.0

    app.sort_col_ = SortColumn::Mem;
    app.sort_desc_ = true;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 400);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 300);
    assert(app.proc_rows_[3].pid == 200);

    app.sort_desc_ = false;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 300);
    assert(app.proc_rows_[3].pid == 400);
    std::cout << "test_sort_rows_should_order_by_mem_and_tiebreak_by_pid passed" << std::endl;
}

static void test_sort_rows_should_order_by_cpu_and_tiebreak_by_pid()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    app.proc_rows_ = {
        make_proc_row(300, "c", 1),
        make_proc_row(100, "a", 1),
        make_proc_row(200, "b", 1),
        make_proc_row(400, "d", 1),
    };
    app.usage_[300] = {25.0, 0.0};
    app.usage_[100] = {25.0, 0.0};
    app.usage_[200] = {80.5, 0.0};
    app.usage_[400] = {1.25, 0.0};

    app.sort_col_ = SortColumn::Cpu;
    app.sort_desc_ = true;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 300);
    assert(app.proc_rows_[3].pid == 400);

    app.sort_desc_ = false;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 400);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 300);
    assert(app.proc_rows_[3].pid == 200);
    std::cout << "test_sort_rows_should_order_by_cpu_and_tiebreak_by_pid passed" << std::endl;
}

static void test_sort_rows_should_tiebreak_equal_ops_by_pid()
{
    TraceStats stats({"/etc/hosts"});
    TuiOptions opts;
    TuiApp app(stats, opts);

    app.proc_rows_ = {
        make_proc_row(300, "c", 5),
        make_proc_row(100, "a", 5),
        make_proc_row(400, "d", 10),
        make_proc_row(200, "b", 5),
    };

    app.sort_col_ = SortColumn::Ops;
    app.sort_desc_ = true;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 400);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 200);
    assert(app.proc_rows_[3].pid == 300);

    app.sort_desc_ = false;
    app.sort_rows();
    assert(app.proc_rows_[0].pid == 100);
    assert(app.proc_rows_[1].pid == 200);
    assert(app.proc_rows_[2].pid == 300);
    assert(app.proc_rows_[3].pid == 400);
    std::cout << "test_sort_rows_should_tiebreak_equal_ops_by_pid passed" << std::endl;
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

static TraceStats *make_stats_with_many_procs_and_devices(int num_procs, int num_devices)
{
    static TraceStats *stats = nullptr;
    delete stats;
    std::vector<std::string> paths;
    for (int i = 0; i < num_devices; i++) {
        paths.push_back("/dev/file" + std::to_string(i));
    }
    stats = new TraceStats(paths);
    for (int i = 0; i < num_procs; i++) {
        event ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = 1000 + (unsigned int)i;
        ev.ppid = 1;
        ev.uid = 0;
        snprintf(ev.cmd, sizeof(ev.cmd), "proc_%d", i);
        const std::string &path = paths[i % num_devices];
        event_set_raw_path(&ev, false, path);
        ev.flag = SYS_write;
        for (int op = 0; op < i + 1; op++) {
            stats->on_event(ev, path);
        }
    }
    return stats;
}

static void test_handle_key_quit_and_escape()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;

    // 'q' quits from Main
    {
        TuiApp app(stats, opts);
        app.sample_once();
        assert(app.running_.load());
        app.handle_key('q');
        assert(!app.running_.load());
    }

    // 'Q' quits from Main
    {
        TuiApp app(stats, opts);
        app.sample_once();
        app.handle_key('Q');
        assert(!app.running_.load());
    }

    // Esc clears active selection first, then quits on the next press
    {
        TuiApp app(stats, opts);
        app.sample_once();
        app.selected_pid_ = app.proc_rows_[0].pid;

        app.handle_key(27);
        assert(app.running_.load());
        assert(!app.selected_pid_.has_value());

        app.handle_key(27);
        assert(!app.running_.load());
    }

    // Unhandled key in Main is a no-op
    {
        TuiApp app(stats, opts);
        app.sample_once();
        app.handle_key('x');
        assert(app.running_.load());
        assert(std::holds_alternative<MainPage>(app.page_));
        assert(app.focus_ == Focus::Procs);
        assert(app.sort_col_ == SortColumn::Ops);
        assert(app.sort_desc_);
    }

    std::cout << "test_handle_key_quit_and_escape passed" << std::endl;
}

static void test_handle_key_help_page_and_interception()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // 'h' opens Help page
    app.handle_key('h');
    assert(std::holds_alternative<HelpPage>(app.page_));

    // Other keys are intercepted while on Help page
    int ignored_keys[] = {'Q', '\t', 'j', 'k', KEY_DOWN, KEY_UP, 's', 'S', '/', '\n', KEY_LEFT};
    for (int key : ignored_keys) {
        app.handle_key(key);
        assert(std::holds_alternative<HelpPage>(app.page_));
        assert(app.running_.load());
        assert(app.focus_ == Focus::Procs);
        assert(app.sort_col_ == SortColumn::Ops);
        assert(app.sort_desc_);
        assert(app.proc_cursor_ == 0);
        assert(app.h_scroll_ == 0);
    }

    // Close initial Help page first, then verify 'h', '?', Esc, and 'q'
    // each return to Main without quitting
    app.handle_key('h');
    assert(std::holds_alternative<MainPage>(app.page_));
    assert(app.running_.load());

    int close_keys[] = {'h', '?', 27, 'q'};
    for (int i = 0; i < 4; i++) {
        app.handle_key(i % 2 == 0 ? 'h' : '?');
        assert(std::holds_alternative<HelpPage>(app.page_));
        app.handle_key(close_keys[i]);
        assert(std::holds_alternative<MainPage>(app.page_));
        assert(app.running_.load());
    }

    std::cout << "test_handle_key_help_page_and_interception passed" << std::endl;
}

static void test_handle_key_tab_switches_focus()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    assert(app.focus_ == Focus::Procs);
    app.handle_key('\t');
    assert(app.focus_ == Focus::Devices);
    app.handle_key('\t');
    assert(app.focus_ == Focus::Procs);
    std::cout << "test_handle_key_tab_switches_focus passed" << std::endl;
}

static void test_handle_key_proc_navigation_and_paging()
{
    TraceStats &stats = *make_stats_with_many_procs_and_devices(10, 2);
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.proc_height_ = 4;  // 3 visible rows (1 line for column header)
    app.sample_once();
    assert(app.proc_rows_.size() == 10);

    // Down / j move cursor down and anchor selection to row pid
    app.handle_key(KEY_DOWN);
    assert(app.proc_cursor_ == 1);
    assert(app.selected_pid_ == app.proc_rows_[1].pid);

    app.handle_key('j');
    assert(app.proc_cursor_ == 2);
    assert(app.selected_pid_ == app.proc_rows_[2].pid);

    // Up / k move cursor up
    app.handle_key(KEY_UP);
    assert(app.proc_cursor_ == 1);
    assert(app.selected_pid_ == app.proc_rows_[1].pid);

    app.handle_key('k');
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == app.proc_rows_[0].pid);

    // PageDown / PageUp step by (proc_height_ - 1) = 3
    app.handle_key(KEY_NPAGE);
    assert(app.proc_cursor_ == 3);
    assert(app.selected_pid_ == app.proc_rows_[3].pid);

    app.handle_key(KEY_PPAGE);
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == app.proc_rows_[0].pid);

    // End / Home jump to last and first rows and sync selected_pid_
    app.handle_key(KEY_END);
    assert(app.proc_cursor_ == 9);
    assert(app.selected_pid_ == app.proc_rows_[9].pid);

    app.handle_key(KEY_HOME);
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == app.proc_rows_[0].pid);

    // Home / End on empty process list must be safe no-ops
    TuiApp empty_app(stats, opts);
    empty_app.proc_rows_.clear();
    empty_app.handle_key(KEY_HOME);
    assert(!empty_app.selected_pid_.has_value());
    assert(empty_app.proc_cursor_ == 0);
    empty_app.handle_key(KEY_END);
    assert(!empty_app.selected_pid_.has_value());
    assert(empty_app.proc_cursor_ == 0);

    std::cout << "test_handle_key_proc_navigation_and_paging passed" << std::endl;
}

static void test_handle_key_device_navigation_and_paging()
{
    TraceStats &stats = *make_stats_with_many_procs_and_devices(8, 8);
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.dev_height_ = 6;  // DEV_HEADER=2, separator=1 -> 3 visible rows, max_scroll=5
    app.sample_once();
    assert(app.snap_.devices.size() == 8);

    app.handle_key('\t');
    assert(app.focus_ == Focus::Devices);

    // Down / j scroll device list without moving proc cursor or activating selection
    app.handle_key(KEY_DOWN);
    assert(app.device_scroll_ == 1);
    assert(app.proc_cursor_ == 0);
    assert(!app.selected_pid_.has_value());

    app.handle_key('j');
    assert(app.device_scroll_ == 2);

    // Up / k scroll back up
    app.handle_key(KEY_UP);
    assert(app.device_scroll_ == 1);
    app.handle_key('k');
    assert(app.device_scroll_ == 0);

    // PageDown / PageUp step by visible (3), clamped to [0, 5]
    app.handle_key(KEY_NPAGE);
    assert(app.device_scroll_ == 3);
    app.handle_key(KEY_NPAGE);
    assert(app.device_scroll_ == 5);
    app.handle_key(KEY_PPAGE);
    assert(app.device_scroll_ == 2);
    app.handle_key(KEY_PPAGE);
    assert(app.device_scroll_ == 0);

    // End / Home jump to max_scroll and 0
    app.handle_key(KEY_END);
    assert(app.device_scroll_ == 5);
    app.handle_key(KEY_HOME);
    assert(app.device_scroll_ == 0);

    // Non-positive visible height: scroll_list is a no-op and KEY_END clamps to 0
    app.dev_height_ = 2;  // visible = 2 - 2 - 1 = -1
    app.device_scroll_ = 3;
    app.handle_key(KEY_DOWN);
    assert(app.device_scroll_ == 3);
    app.handle_key(KEY_END);
    assert(app.device_scroll_ == 0);

    std::cout << "test_handle_key_device_navigation_and_paging passed" << std::endl;
}

static void test_handle_key_horizontal_scroll()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Procs focus: Left decrements by 8, Right increments by 8 and clamps at 0
    assert(app.h_scroll_ == 0);
    app.handle_key(KEY_LEFT);
    assert(app.h_scroll_ == -8);
    app.handle_key(KEY_LEFT);
    assert(app.h_scroll_ == -16);
    app.handle_key(KEY_RIGHT);
    assert(app.h_scroll_ == -8);
    app.handle_key(KEY_RIGHT);
    assert(app.h_scroll_ == 0);
    app.handle_key(KEY_RIGHT);
    assert(app.h_scroll_ == 0);

    // Left clamps at -(1 << 16)
    app.h_scroll_ = -(1 << 16) + 4;
    app.handle_key(KEY_LEFT);
    assert(app.h_scroll_ == -(1 << 16));

    // Devices focus ignores Left / Right
    app.h_scroll_ = -8;
    app.handle_key('\t');
    assert(app.focus_ == Focus::Devices);
    app.handle_key(KEY_LEFT);
    assert(app.h_scroll_ == -8);
    app.handle_key(KEY_RIGHT);
    assert(app.h_scroll_ == -8);

    std::cout << "test_handle_key_horizontal_scroll passed" << std::endl;
}

static void test_handle_key_sort_cycle_and_reverse()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Default: OPS descending (200:3, 300:2, 100:1)
    assert(app.sort_col_ == SortColumn::Ops);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 200);

    // '/' reverses sort direction to ascending (100:1, 300:2, 200:3)
    app.handle_key('/');
    assert(!app.sort_desc_);
    assert(app.proc_rows_[0].pid == 100);

    // 's' / 'S' cycle Ops -> Mem -> Cpu -> Ops and reset descending
    app.handle_key('s');
    assert(app.sort_col_ == SortColumn::Mem);
    assert(app.sort_desc_);

    app.handle_key('S');
    assert(app.sort_col_ == SortColumn::Cpu);
    assert(app.sort_desc_);

    app.handle_key('s');
    assert(app.sort_col_ == SortColumn::Ops);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 200);

    // Reverse back and forth
    app.handle_key('/');
    assert(!app.sort_desc_);
    app.handle_key('/');
    assert(app.sort_desc_);

    std::cout << "test_handle_key_sort_cycle_and_reverse passed" << std::endl;
}

static void test_handle_key_detail_page_and_interception()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Enter does not open Detail when Devices panel is focused
    app.handle_key('\t');
    assert(app.focus_ == Focus::Devices);
    app.handle_key('\n');
    assert(std::holds_alternative<MainPage>(app.page_));
    app.handle_key('\t');
    assert(app.focus_ == Focus::Procs);

    // Move to second row (pid 300) and open Detail with '\n'
    app.handle_key('j');
    unsigned int target_pid = app.proc_rows_[1].pid;
    app.handle_key('\n');
    assert(std::holds_alternative<DetailPage>(app.page_));
    assert(std::get<DetailPage>(app.page_).pid == target_pid);

    // Other keys are intercepted while on Detail page
    int ignored_keys[] = {'q', 'Q', 'h', '?', '\t', 'j', 'k', 's', 'S', '/', KEY_LEFT};
    for (int key : ignored_keys) {
        app.handle_key(key);
        assert(std::holds_alternative<DetailPage>(app.page_));
        assert(app.running_.load());
        assert(app.focus_ == Focus::Procs);
        assert(app.sort_col_ == SortColumn::Ops);
        assert(app.sort_desc_);
        assert(app.proc_cursor_ == 1);
    }

    // Esc, '\n', '\r', and KEY_ENTER each close Detail back to Main
    app.handle_key(27);
    assert(std::holds_alternative<MainPage>(app.page_));
    assert(app.running_.load());

    app.handle_key('\r');
    assert(std::holds_alternative<DetailPage>(app.page_));
    app.handle_key('\n');
    assert(std::holds_alternative<MainPage>(app.page_));

    app.handle_key(KEY_ENTER);
    assert(std::holds_alternative<DetailPage>(app.page_));
    app.handle_key('\r');
    assert(std::holds_alternative<MainPage>(app.page_));

    app.handle_key('\n');
    assert(std::holds_alternative<DetailPage>(app.page_));
    app.handle_key(KEY_ENTER);
    assert(std::holds_alternative<MainPage>(app.page_));

    // Enter on empty process list does not open Detail
    TuiApp empty_app(stats, opts);
    empty_app.proc_rows_.clear();
    empty_app.handle_key('\n');
    assert(std::holds_alternative<MainPage>(empty_app.page_));

    std::cout << "test_handle_key_detail_page_and_interception passed" << std::endl;
}

static void test_handle_mouse_header_click_should_switch_and_flip_sort()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();
    setup_proc_panel_layout(app, 6, 10);

    // Distinct usage values so each column produces a unique row order:
    // OPS:  200(3) > 300(2) > 100(1)
    // %MEM: 100(30) > 300(20) > 200(10)
    // %CPU: 300(50) > 100(25) > 200(5)
    app.usage_[100] = {25.0, 30.0};
    app.usage_[200] = {5.0, 10.0};
    app.usage_[300] = {50.0, 20.0};

    // Keep an active selection to verify header clicks do not clear it.
    app.selected_pid_ = 200;

    // Clicking active OPS header flips direction to ascending and relocates
    // proc_cursor_ to the selected pid so Enter immediately opens pid 200.
    MouseEvent click;
    click.y = app.proc_header_y_;
    click.x = app.col_x_[5];  // OPS
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Ops);
    assert(!app.sort_desc_);
    assert(app.proc_rows_[0].pid == 100);
    assert(app.proc_rows_[2].pid == 200);
    assert(app.selected_pid_ == 200);
    assert(app.proc_cursor_ == 2);
    app.handle_key('\n');
    assert(std::holds_alternative<DetailPage>(app.page_));
    assert(std::get<DetailPage>(app.page_).pid == 200);
    app.handle_key(27);
    assert(std::holds_alternative<MainPage>(app.page_));

    // Clicking %MEM header switches to Mem descending; right-edge x also hits.
    click.x = app.col_x_[4] + app.col_w_[4] - 1;  // %MEM
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Mem);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 100);
    assert(app.proc_rows_[1].pid == 300);
    assert(app.proc_rows_[2].pid == 200);

    // Clicking %MEM again flips to ascending.
    click.x = app.col_x_[4];
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Mem);
    assert(!app.sort_desc_);
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[2].pid == 100);

    // Clicking %CPU header switches to Cpu descending.
    click.x = app.col_x_[3] + 2;  // %CPU
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Cpu);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 300);
    assert(app.proc_rows_[1].pid == 100);
    assert(app.proc_rows_[2].pid == 200);

    // Clicking %CPU again flips to ascending.
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Cpu);
    assert(!app.sort_desc_);
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[2].pid == 300);

    // Clicking OPS header switches back to Ops descending.
    click.x = app.col_x_[5] + 1;  // OPS
    app.handle_mouse(click);
    assert(app.sort_col_ == SortColumn::Ops);
    assert(app.sort_desc_);
    assert(app.proc_rows_[0].pid == 200);
    assert(app.proc_rows_[2].pid == 100);

    // Non-sortable headers (PID, PPID, USER, COMMAND) and out-of-range x
    // must leave sort state and selection unchanged.
    const int ignored_xs[] = {
        app.col_x_[0],      // PID
        app.col_x_[1],      // PPID
        app.col_x_[2],      // USER
        app.col_x_[6],      // COMMAND
        -1,
        app.col_x_[6] + app.col_w_[6] + 10,
    };
    for (int x : ignored_xs) {
        click.x = x;
        app.handle_mouse(click);
        assert(app.sort_col_ == SortColumn::Ops);
        assert(app.sort_desc_);
        assert(app.selected_pid_ == 200);
    }
    std::cout << "test_handle_mouse_header_click_should_switch_and_flip_sort passed" << std::endl;
}

static void test_handle_mouse_row_click_should_select_process()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();
    setup_proc_panel_layout(app, 6, 8);

    // Rows are ordered 200, 300, 100 by OPS desc.
    MouseEvent click;
    click.x = 5;
    click.y = app.proc_top_ + 1 + 0;
    app.handle_mouse(click);
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == 200);

    click.y = app.proc_top_ + 1 + 2;
    app.handle_mouse(click);
    assert(app.proc_cursor_ == 2);
    assert(app.selected_pid_ == 100);

    // Clicking with a non-zero scroll offset maps to proc_scroll_ + row.
    app.proc_height_ = 3;  // 2 visible rows
    app.proc_scroll_ = 1;
    click.y = app.proc_top_ + 1 + 0;
    app.handle_mouse(click);
    assert(app.proc_cursor_ == 1);
    assert(app.selected_pid_ == 300);

    click.y = app.proc_top_ + 1 + 1;
    app.handle_mouse(click);
    assert(app.proc_cursor_ == 2);
    assert(app.selected_pid_ == 100);
    std::cout << "test_handle_mouse_row_click_should_select_process passed" << std::endl;
}

static void test_handle_mouse_outside_table_should_clear_selection()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();
    setup_proc_panel_layout(app, 6, 5);  // header at y=6, 4 data rows y=7..10

    // Click below the process panel (separator/footer) clears selection.
    app.selected_pid_ = 200;
    MouseEvent click;
    click.x = 2;
    click.y = app.proc_top_ + app.proc_height_;  // row == proc_height_ - 1
    app.handle_mouse(click);
    assert(!app.selected_pid_.has_value());

    // Click above the process header (e.g. device panel) clears selection.
    app.selected_pid_ = 300;
    click.y = app.proc_top_ - 1;
    app.handle_mouse(click);
    assert(!app.selected_pid_.has_value());
    std::cout << "test_handle_mouse_outside_table_should_clear_selection passed" << std::endl;
}

static void test_handle_mouse_non_main_page_should_ignore_clicks()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();
    setup_proc_panel_layout(app, 6, 8);

    app.selected_pid_ = 200;
    app.proc_cursor_ = 0;

    const PageState pages[] = {HelpPage{}, DetailPage{200}};
    for (const PageState &p : pages) {
        app.page_ = p;
        // Header click (%MEM)
        app.handle_mouse(MouseEvent{0, app.col_x_[4], app.proc_header_y_, 0, 0});
        // Row click (row 2)
        app.handle_mouse(MouseEvent{0, 5, app.proc_top_ + 1 + 2, 0, 0});
        // Blank area click
        app.handle_mouse(MouseEvent{0, 5, app.proc_top_ + app.proc_height_ + 2, 0, 0});

        assert(app.sort_col_ == SortColumn::Ops);
        assert(app.sort_desc_);
        assert(app.selected_pid_ == 200);
        assert(app.proc_cursor_ == 0);
    }
    std::cout << "test_handle_mouse_non_main_page_should_ignore_clicks passed" << std::endl;
}

static void test_move_cursor_should_dispatch_by_focus()
{
    TraceStats stats({"/dev0", "/dev1", "/dev2", "/dev3", "/dev4"});
    for (unsigned int pid : {100u, 200u, 300u}) {
        event ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = pid;
        ev.flag = SYS_write;
        event_set_raw_path(&ev, false, "/dev0");
        stats.on_event(ev, "/dev0");
    }

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.dev_height_ = 5;  // visible = 5 - DEV_HEADER(2) - 1 = 2, max_scroll = 3
    app.sample_once();

    // Procs focus: moves process cursor and leaves device_scroll_ untouched.
    app.focus_ = Focus::Procs;
    app.move_cursor(1);
    assert(app.proc_cursor_ == 1);
    assert(app.selected_pid_ == app.proc_rows_[1].pid);
    assert(app.device_scroll_ == 0);

    app.move_cursor(-1);
    assert(app.proc_cursor_ == 0);
    assert(app.selected_pid_ == app.proc_rows_[0].pid);
    assert(app.device_scroll_ == 0);

    // Devices focus: scrolls device list and leaves process selection untouched.
    app.focus_ = Focus::Devices;
    app.selected_pid_.reset();
    app.move_cursor(1);
    assert(app.device_scroll_ == 1);
    assert(app.proc_cursor_ == 0);
    assert(!app.selected_pid_.has_value());

    app.move_cursor(-10);
    assert(app.device_scroll_ == 0);
    assert(app.proc_cursor_ == 0);
    assert(!app.selected_pid_.has_value());
    std::cout << "test_move_cursor_should_dispatch_by_focus passed" << std::endl;
}

static void test_scroll_list_should_clamp_bounds_and_guard_empty()
{
    TraceStats stats({"/dev0", "/dev1", "/dev2", "/dev3", "/dev4"});
    for (unsigned int pid : {100u, 200u, 300u}) {
        event ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = pid;
        ev.flag = SYS_write;
        event_set_raw_path(&ev, false, "/dev0");
        stats.on_event(ev, "/dev0");
    }

    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Devices focus: visible <= 0 must be a no-op.
    app.focus_ = Focus::Devices;
    app.dev_height_ = 3;  // visible = 3 - 2 - 1 = 0
    app.device_scroll_ = 1;
    app.scroll_list(2);
    assert(app.device_scroll_ == 1);
    app.dev_height_ = 0;  // visible = -3
    app.scroll_list(-1);
    assert(app.device_scroll_ == 1);

    // Devices focus: normal scroll and upper/lower bound clamp.
    app.dev_height_ = 5;  // visible = 2, 5 devices => max_scroll = 3
    app.device_scroll_ = 0;
    app.scroll_list(2);
    assert(app.device_scroll_ == 2);
    app.scroll_list(100);
    assert(app.device_scroll_ == 3);
    app.scroll_list(-2);
    assert(app.device_scroll_ == 1);
    app.scroll_list(-100);
    assert(app.device_scroll_ == 0);

    // Devices focus: fewer rows than visible height clamps to 0.
    app.dev_height_ = 10;  // visible = 7 > 5
    app.scroll_list(3);
    assert(app.device_scroll_ == 0);

    // Devices focus: empty device list clamps to 0.
    app.snap_.devices.clear();
    app.dev_height_ = 5;
    app.scroll_list(5);
    assert(app.device_scroll_ == 0);
    app.scroll_list(-5);
    assert(app.device_scroll_ == 0);

    // Procs focus: delegates to move_proc_cursor with clamp and empty guard.
    app.focus_ = Focus::Procs;
    app.scroll_list(2);
    assert(app.proc_cursor_ == 2);
    assert(app.selected_pid_ == app.proc_rows_[2].pid);

    app.scroll_list(50);
    assert(app.proc_cursor_ == 2);
    app.scroll_list(-50);
    assert(app.proc_cursor_ == 0);

    app.proc_rows_.clear();
    app.selected_pid_.reset();
    app.scroll_list(1);
    assert(!app.selected_pid_.has_value());
    assert(app.proc_cursor_ == 0);
    std::cout << "test_scroll_list_should_clamp_bounds_and_guard_empty passed" << std::endl;
}

static void test_open_detail_should_guard_focus_empty_and_bounds()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    // Non-Procs focus: must not open detail page.
    app.focus_ = Focus::Devices;
    app.open_detail();
    assert(std::holds_alternative<MainPage>(app.page_));

    // Cursor out of bounds: must not open detail page.
    app.focus_ = Focus::Procs;
    app.proc_cursor_ = (int)app.proc_rows_.size();
    app.open_detail();
    assert(std::holds_alternative<MainPage>(app.page_));

    // Valid Procs selection: opens detail page for cursor's pid.
    app.proc_cursor_ = 1;
    app.open_detail();
    assert(std::holds_alternative<DetailPage>(app.page_));
    assert(std::get<DetailPage>(app.page_).pid == app.proc_rows_[1].pid);

    // Empty process list: must not open detail page.
    app.page_ = MainPage{};
    app.proc_cursor_ = 0;
    app.proc_rows_.clear();
    app.open_detail();
    assert(std::holds_alternative<MainPage>(app.page_));
    std::cout << "test_open_detail_should_guard_focus_empty_and_bounds passed" << std::endl;
}

static void test_escape_should_navigate_back_clear_selection_or_quit()
{
    TraceStats &stats = *make_stats_with_procs();
    TuiOptions opts;
    TuiApp app(stats, opts);
    app.sample_once();

    app.selected_pid_ = 200;

    // Help -> Main without clearing selection or quitting.
    app.page_ = HelpPage{};
    app.escape();
    assert(std::holds_alternative<MainPage>(app.page_));
    assert(app.running_.load());
    assert(app.selected_pid_ == 200);

    // Detail -> Main without clearing selection or quitting.
    app.page_ = DetailPage{200};
    app.escape();
    assert(std::holds_alternative<MainPage>(app.page_));
    assert(app.running_.load());
    assert(app.selected_pid_ == 200);

    // Main with active selection -> clears selection, keeps running.
    app.escape();
    assert(std::holds_alternative<MainPage>(app.page_));
    assert(!app.selected_pid_.has_value());
    assert(app.running_.load());

    // Main without selection -> quits.
    app.escape();
    assert(!app.running_.load());
    std::cout << "test_escape_should_navigate_back_clear_selection_or_quit passed" << std::endl;
}

static void test_sample_proc_usage_instances_do_not_share_state()
{
    TraceStats stats({"/etc/hosts"});
    event ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = static_cast<unsigned int>(getpid());
    ev.flag = SYS_write;
    event_set_raw_path(&ev, false, "/etc/hosts");
    stats.on_event(ev, "/etc/hosts");

    TuiOptions opts;
    TuiApp app1(stats, opts);
    app1.sample_once();
    assert(!app1.cur_usage_samples_.empty());

    // A fresh TuiApp instance must start with empty sample maps rather than
    // inheriting app1's previous/current CPU sample cache.
    TuiApp app2(stats, opts);
    assert(app2.prev_usage_samples_.empty());
    assert(app2.cur_usage_samples_.empty());
    app2.sample_once();
    assert(app2.prev_usage_samples_.empty());
    assert(app2.cur_usage_samples_.count(ev.pid) == 1);
    std::cout << "test_sample_proc_usage_instances_do_not_share_state passed" << std::endl;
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
    test_sort_rows_should_order_by_cmd();
    test_sort_rows_should_order_by_mem_and_tiebreak_by_pid();
    test_sort_rows_should_order_by_cpu_and_tiebreak_by_pid();
    test_sort_rows_should_tiebreak_equal_ops_by_pid();
    test_cycle_sort_should_walk_columns();
    test_read_proc_usage_should_sample_self();
    test_read_proc_usage_should_fail_for_missing_pid();
    test_read_proc_usage_should_compute_cpu_delta_and_clamp_bounds();
    test_sample_proc_usage_should_compute_cpu_delta_on_consecutive_samples();
    test_sample_proc_usage_should_prune_exited_pids();
    test_sample_proc_usage_should_evict_when_exceeding_capacity();
    test_clamp_cursors_should_bound_cursor_and_scroll();
    test_handle_key_quit_and_escape();
    test_handle_key_help_page_and_interception();
    test_handle_key_tab_switches_focus();
    test_handle_key_proc_navigation_and_paging();
    test_handle_key_device_navigation_and_paging();
    test_handle_key_horizontal_scroll();
    test_handle_key_sort_cycle_and_reverse();
    test_handle_key_detail_page_and_interception();
    test_handle_mouse_header_click_should_switch_and_flip_sort();
    test_handle_mouse_row_click_should_select_process();
    test_handle_mouse_outside_table_should_clear_selection();
    test_handle_mouse_non_main_page_should_ignore_clicks();
    test_move_cursor_should_dispatch_by_focus();
    test_scroll_list_should_clamp_bounds_and_guard_empty();
    test_open_detail_should_guard_focus_empty_and_bounds();
    test_escape_should_navigate_back_clear_selection_or_quit();
    test_sample_proc_usage_instances_do_not_share_state();
    std::cout << "All TuiApp unit tests passed" << std::endl;
    return 0;
}
