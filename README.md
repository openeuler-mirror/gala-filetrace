# gala-filetrace

[English](./README.en.md) | 简体中文

`gala-filetrace` 是 A-OPS 的配置文件实时监控组件，基于 eBPF 在内核态捕获对指定配置文件的修改，并将事件导出到 Prometheus、推送至 `gala-ragdoll`，或在终端界面实时展示。

主要功能：

- 在系统调用或内核函数入口监控常见文件修改行为（如 `vim`/`vi`、`sed`、`echo`、`cp`、`mv`、`rm` 触发的 `unlinkat`、`rename`（仅 x86）、`renameat`/`renameat2`、`write`、`copy_file_range`；内核 6.6 及以上自动切换至 `fentry/security_file_permission` 与 `fentry/vfs_copy_file_range`）。
- 暴露 Prometheus 监控指标（`/metrics`）。
- 通过异步队列将变更事件推送到 `gala-ragdoll`，并提供 HTTP API 动态增删监控路径及查询缓存事件。
- 提供 `top` 风格的终端监控界面（`filetrace -t`）与独立演示工具（`filetrace-tui -d`）。

## 架构概览

![gala-filetrace 架构图](img/architecture.svg)

核心模块：

| 模块 | 文件 | 职责 |
| :--- | :--- | :--- |
| eBPF 程序 | `src/filetrace.bpf.c` | 挂载 tracepoint/fentry 钩子，记录父进程信息并向 ring buffer 写入文件事件 |
| 主程序 | `src/filetrace.cpp` | 解析参数，按当前内核版本选择钩子，轮询 ring buffer 并分发到守护进程或 TUI |
| 事件处理与 API | `src/post.cpp` | 加载配置、过滤事件、回溯进程树、异步推送 `gala-ragdoll` 并提供 HTTP API |
| 指标导出 | `src/exporter.cpp` | 暴露 Prometheus `/metrics` 端点，维护计数器与带超时淘汰的 Gauge |
| 日志 | `src/logger.cpp` | 分级日志输出与按大小轮转 |
| TUI 统计聚合 | `src/stats.cpp` | 按文件与进程聚合操作计数，按 LRU 淘汰并提供统计快照 |
| 终端界面 | `src/tui.cpp` | 基于 `ncurses` 绘制监控文件面板、进程表、帮助页与详情页 |
| 独立 TUI 入口 | `src/tui_main.cpp` | 独立演示程序 `filetrace-tui`，使用模拟事件驱动界面 |

## 环境与依赖

已验证的 openEuler 版本与架构：

| 系统版本 | 架构 | 状态 |
| :--- | :--- | :--- |
| openEuler 22.03 LTS SP3 | aarch64 / x86_64 | 支持 |
| openEuler 24.03 LTS SP1 | aarch64 / x86_64 | 支持 |
| openEuler 24.03 LTS SP4 | aarch64 / x86_64 | 支持 |
| openEuler 25.03 | aarch64 / x86_64 | 支持 |

### 系统仓库依赖

推荐直接通过 `Makefile` 安装全部仓库依赖：

```bash
make deps
```

如需手动安装，执行以下命令：

```bash
yum install -y clang llvm bpftool libcurl-devel libbpf-devel cpp-httplib-devel zlib-devel nlohmann-json-devel ncurses-devel
```

> **注意**：
> - `cpp-httplib` 版本低于 `0.22.0` 时，手动安装需将 `cpp-httplib-devel` 替换为 `cpp-httplib`；`libbpf` 版本需不低于 `0.8`。
> - 编译依赖宿主机可读的 `/sys/kernel/btf/vmlinux`（用于 `bpftool` 生成 `vmlinux.h`）。编译 `prometheus-cpp` 或构建 RPM 还需安装 `cmake` 和 `rpm-build`。

### 安装 `prometheus-cpp`

`prometheus-cpp` 未收录在默认仓库中，可先拉取源码及子模块，再选择源码安装或打成 RPM 安装。

```bash
git clone https://atomgit.com/gh_mirrors/pr/prometheus-cpp.git
cd prometheus-cpp
git submodule init && git submodule update
```

方式一：源码编译安装

```bash
mkdir build && cd build
cmake .. -DBUILD_SHARED_LIBS=ON -DENABLE_PULL=ON -DENABLE_PUSH=OFF -DCMAKE_INSTALL_LIBDIR=lib64
make -j$(nproc) && sudo make install
```

> **注意**：以上参数会将头文件安装到 `/usr/local/include/`、共享库安装到 `/usr/local/lib64/`。本仓库 `Makefile` 在检测到 `/usr/local/lib64` 时会自动附加链接路径与 `rpath`，无需额外设置 `LD_LIBRARY_PATH`。

方式二：打包为 RPM 后安装（在 `prometheus-cpp` 源码根目录执行）

```bash
cmake -B _build -DCPACK_GENERATOR=RPM -DBUILD_SHARED_LIBS=ON
cmake --build _build --target package --parallel $(nproc)
rpm -ivh _build/prometheus-cpp-*.rpm
```

## 编译与安装

### 源码编译与安装

```bash
# 安装仓库依赖（如尚未安装）
make deps

# 编译 filetrace 与 filetrace-tui
make

# 调试模式编译（开启 GALA_DEBUG，通过 bpf_printk 输出调试日志；切换选项前先 clean）
# 运行时可执行 cat /sys/kernel/debug/tracing/trace_pipe 查看
make clean && make DEBUG=1

# 运行单元测试
make test
```

安装二进制、默认配置文件及 systemd 服务文件：

```bash
# 默认安装到系统目录
make install

# 安装到指定前缀目录
make install DESTDIR=/your/install/path
```

### RPM 打包与安装

```bash
# 方式一：自动拉取远端 master.zip 并执行 rpmbuild（注意：打包的是远端归档而非本地未提交改动）
make rpm

# 方式二：手动准备源码包并构建
mkdir -p ~/rpmbuild/SOURCES
wget -O ~/rpmbuild/SOURCES/master.zip https://raw.atomgit.com/openeuler/gala-filetrace/archive/refs/heads/master.zip
rpmbuild -ba config/gala-filetrace.spec
```

构建完成后，从 `~/rpmbuild/RPMS/` 对应架构目录安装或升级生成的 RPM 包：

```bash
# 全新安装
rpm -ivh ~/rpmbuild/RPMS/$(uname -m)/gala-filetrace-*.rpm

# 覆盖升级（升级后建议重新加载并重启服务，使更新后的 systemd 限制立即生效）
rpm -Uvh ~/rpmbuild/RPMS/$(uname -m)/gala-filetrace-*.rpm
systemctl daemon-reload
systemctl restart gala-filetrace
```

## 运行方式

### 守护进程模式

直接运行（默认读取 `/etc/gala-filetrace/gala-filetrace.json`，可用 `-c` 指定其他路径）：

```bash
filetrace
filetrace -c /path/to/gala-filetrace.json
```

通过 systemd 启动服务：

```bash
systemctl start gala-filetrace
```

修改配置后，可通过 `SIGHUP` 热重载配置而无需重启进程：

```bash
# 通过 systemd 触发热重载
systemctl reload gala-filetrace

# 或直接向进程发送 SIGHUP
kill -HUP <pid>
```

热重载行为说明：

- 仅热更新 `config_list`、`skip_processes_list`、`log_level` 和 `kernel_prefilter`。
- 校验采用全有或全无策略，若配置文件无法读取、JSON 非法或任一热重载字段不合法，将记录 `ERROR` 并保留旧配置继续运行。
- 若同时修改了其他仅启动期生效的字段（如 `port`、`log_file`、`exporter_address` 等），会记录 `WARN` 提示重启生效，并在内存中保留最新配置以避免后续 HTTP 接口写回时覆盖磁盘修改。
- 终端监控模式（`-t`）下 `SIGHUP` 仍作为退出信号处理，确保终端断开时安全退出。

### 单文件跟踪模式

使用 `-f` 指定单个已存在的绝对路径，会在原 `config_list` 之外额外匹配该文件；命中后仅打印并记录日志，跳过指标更新、事件推送与内存缓存（启动时仍需完整配置文件并初始化 Exporter）：

```bash
filetrace -f /etc/hosts
```

### 终端监控模式

在配置文件的 `config_list` 中填写需要监控的路径后，以 `-t` 启动 `top` 风格界面（`-t` 仅读取 `config_list`，不应用 `skip_processes_list` 与 `max_dir_level`，支持按目录前缀最长匹配）：

```bash
# 实时监控 config_list 中的路径
filetrace -t

# 指定配置文件与刷新间隔（-r 范围为 100~60000 ms，默认 1000 ms）
filetrace -t -c /path/to/gala-filetrace.json -r 500

# 独立模拟演示（不加载 eBPF；filetrace-tui 必须带 -d 运行，同样支持 -c 和 -r）
filetrace-tui -d
```

界面由四部分组成：

- 顶部状态栏：显示采样间隔、事件总数、统计表中的进程条目数、监控路径数与当前时间。
- 上方 `Monitored Files` 面板：按监控路径统计操作次数（`OPS`/`WRITE`/`UNLINK`/`RENAME`/`OTHER`）。
- 下方进程表：显示 `PID`、`PPID`、`USER`（数字 UID）、`%CPU`、`%MEM`、`OPS` 与 `COMMAND`（进程名 `comm`）。
- 底部状态栏：显示当前焦点面板、排序列与方向、常用快捷键提示。

交互按键与鼠标操作：

| 操作 | 效果 |
| :--- | :--- |
| `h` / `?` | 打开或关闭帮助页（后台继续采样） |
| `q` / `Q` | 主界面退出；帮助页按 `q` 返回主界面 |
| `Tab` | 在监控文件面板与进程表之间切换焦点 |
| `↑` / `↓`、`j` / `k` | 进程焦点下移动选中行；文件焦点下滚动列表 |
| `PageUp` / `PageDown`、`Home` / `End` | 按当前焦点翻页或跳至首行/末行 |
| `←` / `→` | 进程焦点下横向滚动查看较长的进程名 |
| 点击 `%MEM` / `%CPU` / `OPS` 表头 | 切换排序列（默认降序），再次点击当前列切换升降序 |
| `s` / `S` | 按 `OPS` → `%MEM` → `%CPU` 循环切换排序列（重置为降序） |
| `/` | 反转当前排序方向 |
| 左键点击进程行 | 选中该进程；点击非进程行或表头外区域取消选中 |
| `Enter` | 进程面板聚焦时打开当前光标所在进程的详情页（展示按路径统计的操作次数）；在详情页中返回进程列表 |
| `Esc` | 帮助页/详情页返回主界面；主界面有选中行时先取消选中，无选中时退出 |

## 配置参考

默认配置文件位于 `/etc/gala-filetrace/gala-filetrace.json`，启动时可通过 `-c` 覆盖。

| 配置项 | 类型 | 代码默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `host_id` | string | 无（**必填**） | 主机标识，为空时启动失败 |
| `domain_name` | string | 无（**必填**） | 主机所在域或数据中心，为空时启动失败 |
| `cluster_id` | string | `""` | 集群 ID |
| `config_list` | array | 无（**必填**） | 监控的配置文件绝对路径列表，不能为空（支持 `SIGHUP` 热重载） |
| `skip_processes_list` | array | 无（**必填**） | 需要忽略的进程名列表，可为空数组 `[]`（支持 `SIGHUP` 热重载） |
| `ragdoll_api` | string | 无（**必填**） | `gala-ragdoll` 接收接口 URL；即使 `publish` 为 `false`，配置中也需保留该键 |
| `publish` | bool | `false` | 是否异步推送事件到 `gala-ragdoll`；为 `true` 时同时启动内置 HTTP Server |
| `kernel_prefilter` | bool | `false` | 是否启用 eBPF 内核态文件名（basename）预过滤，在写入 ring buffer 前丢弃无关文件事件；仅在守护进程精确路径匹配模式下生效，`-t` 终端目录前缀监控模式不启用（支持 `SIGHUP` 热重载） |
| `exporter_address` | string | `0.0.0.0:8080` | Prometheus Exporter 监听地址（仓库默认配置文件为 `0.0.0.0:9090`；`publish` 为 `true` 时需避免与 `server:port` 端口冲突） |
| `server` | string | `0.0.0.0` | HTTP API 监听地址，须为合法 IPv4 |
| `port` | int | `8080` | HTTP API 监听端口，有效范围 `1`–`65535` |
| `cache_data` | bool | `false` | 是否在内存队列缓存事件，供 `/monitor_file_status` 查询 |
| `cache_timeout_seconds` | int | `30` | Prometheus Gauge 指标序列保留时间（秒）；非正数回退为 `30` |
| `max_event_queue_size` | int | `1000` | 内存事件队列最大条数；非正数回退为 `1000` |
| `max_publish_queue_size` | int | `10000` | 异步推送队列最大条数（小于 `1` 回退为 `10000`，上限为 `100000`，队满时丢弃最旧事件） |
| `max_dir_level` | int | `4` | `config_list` 路径允许的最大目录层级；非正数回退为 `4`（内核侧最多采集 4 级父目录、每级目录名 15 字节、文件名 63 字节） |
| `log_level` | string | `info` | 日志级别，可选 `debug`、`info`、`warn`、`error`（启动时未知值回退为 `info`；支持 `SIGHUP` 热重载，重载时严格校验） |
| `log_file` | string | `/var/log/filetrace.log` | 日志文件路径 |
| `log_size` | int | `100` | 单个日志文件轮转阈值（MB）；`0` 表示禁用轮转，负数会导致启动失败 |

### 查看 Prometheus 指标

使用默认配置启动后，访问 `http://<IP>:9090/metrics`（端口以 `exporter_address` 为准）可拉取以下指标：

- `file_access_total`：监控文件命中事件总计数（Counter）。
- `filetrace_info_record`：首个命中事件后创建，按 `operation`、`cmd`、`pid`、`ppid`、`uid`、`gid`、`inode`、`file` 标签记录文件访问明细（Gauge，值为 `pid`）。
- `filetrace_info_last_access_seconds`：与 `filetrace_info_record` 共用标签与 4096 组序列上限（超时自动清理），记录最近一次访问的 Unix 时间戳（Gauge）。
- `filetrace_prefilter_enabled`：内核态预过滤当前是否生效（Gauge，`1` 表示生效，`0` 表示关闭或故障回退）。
- `filetrace_prefilter_keys`：当前已同步到内核态 `pf_names` Map 的 basename 键数量（Gauge）。
- `filetrace_prefilter_sync_errors_total`：用户态同步预过滤 Map 或开关时发生的错误总次数（Counter）。
- `filetrace_prefilter_lookup_total`：内核态预过滤查找总次数（Counter）。
- `filetrace_prefilter_hit_total`：内核态预过滤命中总次数（Counter）。
- `filetrace_prefilter_drop_total`：内核态预过滤丢弃的事件总次数（Counter）。
- `filetrace_prefilter_bypass_total`：绕过内核态预过滤直接放行的事件总次数（Counter）。
- `filetrace_ringbuf_output_total`：向 BPF ring buffer 尝试提交的总次数，包含失败次数（Counter）。
- `filetrace_ringbuf_output_failed_total`：BPF ring buffer 提交失败总次数（Counter）。

## HTTP API 参考

内置 HTTP Server 仅在 `publish` 为 `true` 时启动，监听 `server:port`。其中 `POST /filetrace` 与 `GET /filetrace` 始终可用；`GET /monitor_file_status` 仅在 `cache_data` 为 `true` 时注册。

> **安全提示**：内置 HTTP Server 无认证与 TLS，默认 `server` 为 `0.0.0.0`。开启 `publish: true` 时建议将 `server` 设为 `127.0.0.1`，或通过防火墙限制可访问来源。

### 添加或移除监控文件

```http
POST /filetrace
Content-Type: application/json

{"conf": "/etc/hosts", "action": "add"}
```

- `action` 取 `add` 或 `remove`，`conf` 为不超过 `max_dir_level` 的绝对路径。
- 更新后会原子写回当前配置文件。
- 状态码：成功返回 `200`（`Configuration updated successfully`）；参数或路径非法返回 `400`；写盘失败返回 `500`。

查询当前监控列表：

```http
GET /filetrace
```

响应示例：

```json
{
  "status": "ok",
  "conf_list": ["/etc/hosts"]
}
```

### 查询缓存事件

```http
GET /monitor_file_status?count=10
```

- `count` 指定出队条数；缺省、非正数或超过 `max_event_queue_size` 时默认取 `10`。
- 有事件返回 `200`；队列为空返回 `204`（无事件时以状态码 `204` 为准，勿依赖响应体）。

响应示例：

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

## 常见问题

### 加载 eBPF 时提示 `RLIMIT_MEMLOCK` 权限不足

```text
permission error while running as root; try raising 'ulimit -l'? current value: 64.0 KiB.
```

在基于 `RLIMIT_MEMLOCK` 计费的内核上，加载 eBPF 程序需要更高的锁定内存上限（开启 `DEBUG=1` 时可从 stderr 看到上述 `libbpf` 提示）。

- 通过 systemd 服务启动（推荐）：`config/gala-filetrace.service` 已配置 `LimitMEMLOCK=infinity`。通过 `make install` 更新服务文件后，执行以下命令生效：

```bash
systemctl daemon-reload
systemctl restart gala-filetrace
```

- 通过命令行直接运行 `filetrace` 时，先在当前 shell 提高限制：

```bash
ulimit -l 819200
```
