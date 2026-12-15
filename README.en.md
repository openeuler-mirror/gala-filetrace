# gala-filetrace

English | [简体中文](./README.md)

`gala-filetrace` is an A-OPS component that monitors openEuler configuration files in real time with eBPF. It captures file modification events in kernel space and exports metrics to Prometheus, pushes events to `gala-ragdoll`, or displays live activity in a terminal UI.

`gala-filetrace` provides the following capabilities:

- Monitors file modification events at syscall or kernel function entry. Common commands such as `vim`, `vi`, `sed`, `echo`, `cp`, `mv`, and `rm` trigger `unlinkat`, `rename` (x86 only), `renameat`, `renameat2`, `write`, and `copy_file_range`. On Linux 6.6 and later, `filetrace` switches to `fentry/security_file_permission` and `fentry/vfs_copy_file_range`.
- Exposes Prometheus metrics at `/metrics`.
- Pushes change events asynchronously to `gala-ragdoll` through a bounded queue, and provides an HTTP API to update monitored paths and query cached events.
- Includes a `top`-style terminal UI (`filetrace -t`) and a standalone demo binary (`filetrace-tui -d`).

## Architecture overview

![gala-filetrace architecture diagram](img/architecture.svg)

The table below lists the core source files and their responsibilities:

| Module | File | Responsibility |
| :--- | :--- | :--- |
| eBPF program | `src/filetrace.bpf.c` | Attaches tracepoint and fentry hooks, records parent process metadata, and writes file events to the ring buffer |
| Main entry point | `src/filetrace.cpp` | Parses CLI flags, selects hooks for the running kernel version, polls the ring buffer, and dispatches events to daemon mode or TUI mode |
| Event processing and API | `src/post.cpp` | Loads configuration, filters events, reconstructs the process tree, pushes events asynchronously to `gala-ragdoll`, and serves the HTTP API |
| Metrics exporter | `src/exporter.cpp` | Exposes the Prometheus `/metrics` endpoint and maintains counters and expiring gauges |
| Logger | `src/logger.cpp` | Writes leveled logs and rotates log files by size |
| TUI statistics | `src/stats.cpp` | Aggregates operation counts by path and process, applies LRU eviction, and publishes snapshots |
| Terminal UI | `src/tui.cpp` | Renders the monitored files panel, process table, help view, and detail view with `ncurses` |
| Standalone TUI entry | `src/tui_main.cpp` | Runs `filetrace-tui` with synthetic demo events |

## Requirements and dependencies

The following openEuler releases and architectures are verified:

| OS release | Architecture | Status |
| :--- | :--- | :--- |
| openEuler 22.03 LTS SP3 | aarch64, x86_64 | Supported |
| openEuler 24.03 LTS SP1 | aarch64, x86_64 | Supported |
| openEuler 24.03 LTS SP4 | aarch64, x86_64 | Supported |
| openEuler 25.03 | aarch64, x86_64 | Supported |

### Repository packages

Install all repository dependencies with the `Makefile` target:

```bash
make deps
```

To install the packages manually, run:

```bash
yum install -y clang llvm bpftool libcurl-devel libbpf-devel cpp-httplib-devel zlib-devel nlohmann-json-devel ncurses-devel
```

> **Note:**
> - If `cpp-httplib` is older than `0.22.0`, replace `cpp-httplib-devel` with `cpp-httplib` when you install packages manually. `libbpf` must be version `0.8` or later.
> - Building requires a readable `/sys/kernel/btf/vmlinux` on the build host so `bpftool` can generate `vmlinux.h`. Install `cmake` and `rpm-build` if you compile `prometheus-cpp` or build RPM packages.

### Install `prometheus-cpp`

`prometheus-cpp` is not in the default repositories. Clone the repository and initialize its submodules first:

```bash
git clone https://atomgit.com/gh_mirrors/pr/prometheus-cpp.git
cd prometheus-cpp
git submodule init && git submodule update
```

Option 1. Build and install from source:

```bash
mkdir build && cd build
cmake .. -DBUILD_SHARED_LIBS=ON -DENABLE_PULL=ON -DENABLE_PUSH=OFF -DCMAKE_INSTALL_LIBDIR=lib64
make -j$(nproc) && sudo make install
```

> **Note:** These flags install headers to `/usr/local/include/` and shared libraries to `/usr/local/lib64/`. When `/usr/local/lib64` exists, the `Makefile` adds it to the linker search path and `rpath`, so you do not need to set `LD_LIBRARY_PATH`.

Option 2. Package and install as an RPM (run from the `prometheus-cpp` source root):

```bash
cmake -B _build -DCPACK_GENERATOR=RPM -DBUILD_SHARED_LIBS=ON
cmake --build _build --target package --parallel $(nproc)
rpm -ivh _build/prometheus-cpp-*.rpm
```

## Build and install

### Build and install from source

Run the commands below to install dependencies, build both binaries, and run unit tests:

```bash
# Install repository dependencies if needed
make deps

# Build filetrace and filetrace-tui
make

# Build in debug mode (enables GALA_DEBUG and bpf_printk output; clean first when switching flags)
# Read kernel debug output at runtime with: cat /sys/kernel/debug/tracing/trace_pipe
make clean && make DEBUG=1

# Run unit tests
make test
```

Install the binaries, default configuration file, and systemd service file:

```bash
# Install to system directories
make install

# Install to a custom staging root
make install DESTDIR=/your/install/path
```

### Build and install an RPM package

Build the RPM with `make rpm` or with `rpmbuild` directly:

```bash
# Option 1: Fetch the remote master.zip archive and run rpmbuild (packages the remote archive, not uncommitted local changes)
make rpm

# Option 2: Download the source archive and build manually
mkdir -p ~/rpmbuild/SOURCES
wget -O ~/rpmbuild/SOURCES/master.zip https://raw.atomgit.com/openeuler/gala-filetrace/archive/refs/heads/master.zip
rpmbuild -ba config/gala-filetrace.spec
```

After the build finishes, install or upgrade the generated package from `~/rpmbuild/RPMS/`:

```bash
# Fresh install
rpm -ivh ~/rpmbuild/RPMS/$(uname -m)/gala-filetrace-*.rpm

# Upgrade (reload systemd and restart the service so updated unit limits take effect)
rpm -Uvh ~/rpmbuild/RPMS/$(uname -m)/gala-filetrace-*.rpm
systemctl daemon-reload
systemctl restart gala-filetrace
```

## Usage

### Daemon mode

Run `filetrace` directly to load `/etc/gala-filetrace/gala-filetrace.json`, or pass `-c` to specify another file:

```bash
filetrace
filetrace -c /path/to/gala-filetrace.json
```

To manage `filetrace` with systemd, start the service:

```bash
systemctl start gala-filetrace
```

After editing the configuration file, reload it via `SIGHUP` without restarting the daemon:

```bash
# Reload through systemd
systemctl reload gala-filetrace

# Or send SIGHUP directly to the daemon process
kill -HUP <pid>
```

Hot reload behavior:

- Only `config_list`, `skip_processes_list`, `log_level`, and `kernel_prefilter` are reloaded at runtime.
- Validation is atomic (all-or-nothing). If the file is unreadable, malformed, or any reloadable field is invalid, `filetrace` logs an `ERROR` and keeps the previous configuration active.
- If startup-only fields (such as `port`, `log_file`, or `exporter_address`) also change on disk, `filetrace` logs a `WARN` noting that a restart is required and refreshes its in-memory config snapshot so subsequent HTTP API write-backs do not overwrite those edits.
- In terminal UI mode (`-t`), `SIGHUP` still terminates the process so it exits cleanly when the terminal closes.

### Single-file trace mode

Pass `-f` with an existing absolute path to match that file in addition to `config_list`. `filetrace` prints matched events to stdout and writes them to the log file. It skips Prometheus metric updates, event publishing, and memory caching. Startup still requires a complete configuration file and initializes the Prometheus exporter.

```bash
filetrace -f /etc/hosts
```

### Terminal UI mode

Add the paths you want to watch to `config_list`, then start the `top`-style interface with `-t`. The `-t` mode reads only `config_list`. It ignores `skip_processes_list` and `max_dir_level`, and matches events by longest directory prefix.

```bash
# Monitor paths listed in config_list
filetrace -t

# Specify a config file and refresh interval (-r accepts 100 to 60000 ms, default 1000 ms)
filetrace -t -c /path/to/gala-filetrace.json -r 500

# Run the standalone demo without loading eBPF (filetrace-tui requires -d and also accepts -c and -r)
filetrace-tui -d
```

The terminal interface has four sections:

- Top status bar. Shows the sample interval, total event count, process entry count in the stats table, monitored path count, and current time.
- Upper `Monitored Files` panel. Shows per-path operation counts (`OPS`, `WRITE`, `UNLINK`, `RENAME`, and `OTHER`).
- Lower process table. Shows `PID`, `PPID`, `USER` (numeric UID), `%CPU`, `%MEM`, `OPS`, and `COMMAND` (process `comm`).
- Bottom status bar. Shows the active focus panel, sort column and direction, and key hints.

The table below lists the supported keyboard and mouse controls:

| Input | Action |
| :--- | :--- |
| `h` or `?` | Toggle the help view while sampling continues |
| `q` or `Q` | Quit from the main view. Press `q` in the help view to return to the main view |
| `Tab` | Switch focus between the monitored files panel and the process table |
| `Up`, `Down`, `j`, or `k` | Move the selection when the process table has focus, or scroll when the files panel has focus |
| `PageUp`, `PageDown`, `Home`, or `End` | Page through or jump to the first or last row of the focused panel |
| `Left` or `Right` | Scroll horizontally to inspect longer process names when the process table has focus |
| Click `%MEM`, `%CPU`, or `OPS` header | Sort by that column in descending order. Click the active column again to toggle ascending or descending order |
| `s` or `S` | Cycle the sort column through `OPS`, `%MEM`, and `%CPU`, and reset to descending order |
| `/` | Reverse the current sort direction |
| Left-click a process row | Select that process. Click an empty area outside rows and headers to clear the selection |
| `Enter` | Open the detail view for the highlighted process (with per-path operation counts) when the process table has focus. Press `Enter` in the detail view to return |
| `Esc` | Return from the help or detail view. In the main view, clear the selection first, or quit if nothing is selected |

## Configuration reference

The default configuration file is `/etc/gala-filetrace/gala-filetrace.json`. Pass `-c` at startup to use a different file.

| Key | Type | Code default | Description |
| :--- | :--- | :--- | :--- |
| `host_id` | string | None (**Required**) | Host identifier. Startup fails if empty |
| `domain_name` | string | None (**Required**) | Host domain or data center. Startup fails if empty |
| `cluster_id` | string | `""` | Cluster identifier |
| `config_list` | array | None (**Required**) | Absolute paths of monitored configuration files. Cannot be empty. Supports `SIGHUP` hot reload |
| `skip_processes_list` | array | None (**Required**) | Process names to ignore. May be an empty array `[]`. Supports `SIGHUP` hot reload |
| `ragdoll_api` | string | None (**Required**) | Target URL for `gala-ragdoll`. Keep this key present even when `publish` is `false` |
| `publish` | bool | `false` | Enables asynchronous event publishing to `gala-ragdoll` and starts the built-in HTTP server |
| `kernel_prefilter` | bool | `false` | Enables kernel-side basename prefiltering in eBPF to drop non-matching events before ring buffer submission; active only in daemon exact-path mode (inactive in `-t` TUI directory-prefix mode). Supports `SIGHUP` hot reload |
| `exporter_address` | string | `0.0.0.0:8080` | Prometheus exporter listen address. The default config file sets `0.0.0.0:9090`. Avoid port conflicts with `server:port` when `publish` is `true` |
| `server` | string | `0.0.0.0` | HTTP API listen address. Must be a valid IPv4 address |
| `port` | int | `8080` | HTTP API listen port. Valid range is `1` to `65535` |
| `cache_data` | bool | `false` | Caches matched events in memory for `/monitor_file_status` |
| `cache_timeout_seconds` | int | `30` | Retention time in seconds for Prometheus gauge series. Non-positive values fall back to `30` |
| `max_event_queue_size` | int | `1000` | Maximum events kept in the in-memory query queue. Non-positive values fall back to `1000` |
| `max_publish_queue_size` | int | `10000` | Maximum events in the async publish queue. Values below `1` fall back to `10000`, values above `100000` are capped at `100000`, and the oldest event is dropped when full |
| `max_dir_level` | int | `4` | Maximum directory depth allowed in `config_list`. Non-positive values fall back to `4`. The eBPF probe captures at most 4 parent directories, 15 bytes per directory name, and 63 bytes per filename |
| `log_level` | string | `info` | Log level (`debug`, `info`, `warn`, or `error`). Unknown values fall back to `info` at startup. Supports `SIGHUP` hot reload (strictly validated on reload) |
| `log_file` | string | `/var/log/filetrace.log` | Log file path |
| `log_size` | int | `100` | Log rotation threshold in MB. Set `0` to disable rotation. Negative values fail startup |

### View Prometheus metrics

With the default configuration file, scrape `http://<IP>:9090/metrics` (or the address configured in `exporter_address`) to read these metrics:

- `file_access_total`: Counter for total matched file events.
- `filetrace_info_record`: Gauge created after the first matched event. Its value is `pid`, and it carries `operation`, `cmd`, `pid`, `ppid`, `uid`, `gid`, `inode`, and `file` labels.
- `filetrace_info_last_access_seconds`: Gauge that records the Unix timestamp of the latest access. It shares the same labels and the 4096-series cap with `filetrace_info_record`, and expired series are removed automatically.
- `filetrace_prefilter_enabled`: Gauge indicating whether kernel-side basename prefiltering is active (`1`) or inactive/faulted (`0`).
- `filetrace_prefilter_keys`: Gauge showing the number of basename keys currently installed in the kernel `pf_names` map.
- `filetrace_prefilter_sync_errors_total`: Counter for total kernel prefilter map or toggle synchronization errors.
- `filetrace_prefilter_lookup_total`: Counter for total kernel prefilter basename lookups.
- `filetrace_prefilter_hit_total`: Counter for total kernel prefilter basename hits.
- `filetrace_prefilter_drop_total`: Counter for total events dropped in kernel by the basename prefilter.
- `filetrace_prefilter_bypass_total`: Counter for total events that bypassed kernel prefiltering.
- `filetrace_ringbuf_output_total`: Counter for total BPF ring buffer output attempts (including failed attempts).
- `filetrace_ringbuf_output_failed_total`: Counter for total BPF ring buffer submission failures.

## HTTP API reference

The built-in HTTP server starts only when `publish` is `true` and listens on `server:port`. `POST /filetrace` and `GET /filetrace` are always registered. `GET /monitor_file_status` is registered only when `cache_data` is `true`.

> **Security note:** The built-in HTTP server has no authentication or TLS, and `server` defaults to `0.0.0.0`. When you enable `publish`, bind `server` to `127.0.0.1` or restrict access with firewall rules.

### Add or remove a monitored file

Send a JSON request to add or remove a path:

```http
POST /filetrace
Content-Type: application/json

{"conf": "/etc/hosts", "action": "add"}
```

- Set `action` to `add` or `remove`, and set `conf` to an absolute path within `max_dir_level`.
- The server writes successful updates back atomically to the active configuration file.
- Status codes: `200` (`Configuration updated successfully`) on success, `400` on invalid input or path, and `500` if persisting the file fails.

To list the currently monitored files, send:

```http
GET /filetrace
```

Example response:

```json
{
  "status": "ok",
  "conf_list": ["/etc/hosts"]
}
```

### Query cached events

Fetch and dequeue cached events from the in-memory queue:

```http
GET /monitor_file_status?count=10
```

- `count` specifies how many events to dequeue. If `count` is omitted, non-positive, or greater than `max_event_queue_size`, the server returns up to `10` events.
- The server returns `200` when events are available, and `204` when the queue is empty. Rely on the `204` status code rather than any response body.

Example response:

```json
{
  "status": "ok",
  "count": 1,
  "events": [
    {
      "pid": 1234,
      "ppid": 5678,
      "cmd": "vim",
      "flag": 5,
      "syscall": "sys_enter_write",
      "file": "/etc/hosts",
      "old_file": "",
      "filename": "hosts",
      "oldfilename": "",
      "dir1": "etc",
      "dir2": "",
      "dir3": "",
      "dir4": ""
    }
  ]
}
```

## Troubleshooting

### `RLIMIT_MEMLOCK` permission error when loading eBPF

```text
permission error while running as root; try raising 'ulimit -l'? current value: 64.0 KiB.
```

On kernels that account BPF memory against `RLIMIT_MEMLOCK`, loading the eBPF program requires a higher locked-memory limit. In `DEBUG=1` builds, `libbpf` prints the warning above to stderr.

- Start through systemd (recommended): `config/gala-filetrace.service` already sets `LimitMEMLOCK=infinity`. After you update the service file with `make install`, reload systemd and restart the service:

```bash
systemctl daemon-reload
systemctl restart gala-filetrace
```

- If you run `filetrace` directly from a shell, raise the limit in that shell first:

```bash
ulimit -l 819200
```
