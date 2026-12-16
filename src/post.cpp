#include "post.hpp"
#include "event_path.hpp"
#include "exporter.hpp"
#include "logger.hpp"
#include "prefilter.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <pwd.h>
#include <regex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <utmp.h>
#include <utmpx.h>

#include <curl/curl.h>
#include <httplib.h>

extern "C" {
#include <bpf/bpf.h>
}

namespace {

unsigned long long user_hz_value()
{
    static const unsigned long long hz = []() {
        long v = sysconf(_SC_CLK_TCK);
        return v > 0 ? static_cast<unsigned long long>(v) : 100ULL;
    }();
    return hz;
}

// task->start_boottime is in nanoseconds; /proc/<pid>/stat reports starttime
// in USER_HZ clock ticks. Convert without overflowing on long uptimes.
unsigned long long nsec_to_ticks(unsigned long long ns)
{
    const unsigned long long hz = user_hz_value();
    return (ns / 1000000000ULL) * hz +
           (ns % 1000000000ULL) * hz / 1000000000ULL;
}

unsigned long long ticks_to_nsec(unsigned long long ticks)
{
    const unsigned long long hz = user_hz_value();
    return (ticks / hz) * 1000000000ULL +
           (ticks % hz) * 1000000000ULL / hz;
}

struct ReloadableConfig {
    std::vector<std::string> conf_list;
    std::vector<std::string> skip_processes;
    std::string log_level;
    Logger::Level parsed_level = Logger::INFO;
    bool kernel_prefilter = false;
    bool expose_cmdline_in_http = false;
};

bool is_reloadable_key(const std::string &key)
{
    return key == "config_list" || key == "skip_processes_list" ||
           key == "log_level" || key == "kernel_prefilter" ||
           key == "expose_cmdline_in_http";
}

std::string read_proc_stat_at(int dirfd)
{
    const int fd = openat(dirfd, "stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return std::string();
    }
    char buf[4096];
    size_t total = 0;
    while (total < sizeof(buf)) {
        const ssize_t n = read(fd, buf + total, sizeof(buf) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    close(fd);
    std::string line(buf, total);
    const size_t nl = line.find('\n');
    if (nl != std::string::npos) {
        line.resize(nl);
    }
    return line;
}

std::string read_proc_exe_at(int dirfd)
{
    char link_buf[4096];
    const ssize_t n = readlinkat(dirfd, "exe", link_buf, sizeof(link_buf) - 1);
    if (n <= 0) {
        return std::string();
    }
    return std::string(link_buf, static_cast<size_t>(n));
}

std::string read_proc_cmdline_raw_at(int dirfd, bool *truncated)
{
    if (truncated != nullptr) {
        *truncated = false;
    }
    const int fd = openat(dirfd, "cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return std::string();
    }
    constexpr size_t kMaxProcCmdline = 4096;
    std::string raw(kMaxProcCmdline + 1, '\0');
    size_t total = 0;
    while (total < kMaxProcCmdline + 1) {
        const ssize_t n = read(fd, &raw[total], kMaxProcCmdline + 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    close(fd);
    if (total > kMaxProcCmdline) {
        if (truncated != nullptr) {
            *truncated = true;
        }
        total = kMaxProcCmdline;
    }
    raw.resize(total);
    return raw;
}

} // namespace


// Replace invalid UTF-8 sequences with the Unicode replacement character (U+FFFD)
std::string PostData::sanitize_utf8(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    const unsigned char *data = reinterpret_cast<const unsigned char*>(s.data());
    size_t i = 0, n = s.size();
    while (i < n) {
        unsigned char c = data[i];
        if (c < 0x80) {
            out.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        // Derive the sequence length from the lead byte. This rejects the
        // reserved 5/6-byte leads (0xF8-0xFD), bare continuation bytes used
        // as leads (0x80-0xBF), and 0xFE/0xFF. 0xC0/0xC1 are excluded because
        // they can only start an overlong 2-byte encoding, and 0xF5-0xF7
        // because no Unicode scalar value needs four bytes beyond 0xF4.
        size_t len = 0;
        if (c >= 0xC2 && c <= 0xDF) {
            len = 2;
        } else if (c >= 0xE0 && c <= 0xEF) {
            len = 3;
        } else if (c >= 0xF0 && c <= 0xF4) {
            len = 4;
        }
        bool valid = len != 0 && i + len <= n;
        for (size_t k = 1; valid && k < len; ++k) {
            valid = (data[i + k] & 0xC0) == 0x80;
        }
        // Reject code points that are structurally well-formed but invalid
        // Unicode: overlong forms and UTF-16 surrogates. Without these
        // checks the result is still rejected by nlohmann::json::dump().
        if (valid && len == 3) {
            valid = !(c == 0xE0 && data[i + 1] < 0xA0) &&
                    !(c == 0xED && data[i + 1] >= 0xA0);
        } else if (valid && len == 4) {
            valid = !(c == 0xF0 && data[i + 1] < 0x90) &&
                    !(c == 0xF4 && data[i + 1] >= 0x90);
        }
        if (valid) {
            out.append(reinterpret_cast<const char*>(&data[i]), len);
            i += len;
        } else {
            // One invalid lead byte becomes one U+FFFD; any continuation
            // bytes after it are handled on the following iterations.
            out.append("\xEF\xBF\xBD");
            ++i;
        }
    }
    return out;
}

std::string PostData::normalize_tty_name(const char *raw, size_t max_len)
{
    if (raw == nullptr || max_len == 0) {
        return std::string();
    }
    const size_t len = strnlen(raw, max_len);
    if (len == 0) {
        return std::string();
    }
    std::string name(raw, len);
    if (name.size() > 3 && name.compare(0, 3, "pts") == 0) {
        bool all_digits = true;
        for (size_t i = 3; i < name.size(); ++i) {
            if (name[i] < '0' || name[i] > '9') {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            return "pts/" + name.substr(3);
        }
    }
    return sanitize_utf8(name);
}

std::string PostData::format_cmdline_bytes(const char *buf, size_t len)
{
    if (buf == nullptr || len == 0) {
        return std::string();
    }
    std::string out;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        while (i < len && buf[i] == '\0') {
            ++i;
        }
        size_t j = i;
        while (j < len && buf[j] != '\0') {
            ++j;
        }
        if (j > i) {
            if (!out.empty()) {
                out.push_back(' ');
            }
            out.append(buf + i, j - i);
        }
        i = j;
    }
    return sanitize_utf8(out);
}

std::string PostData::decode_exec_audit_exe(const struct exec_audit_t &audit)
{
    if (audit.exe_status != EVENT_PATH_OK || audit.exe_len > EVENT_PATH_CAP) {
        return std::string();
    }
    std::string decoded;
    if (!decode_reverse_components(audit.exe, audit.exe_len, decoded)) {
        return std::string();
    }
    return sanitize_utf8(decoded);
}

void PostData::merge_truncated_cmdline(const std::string &bpf_raw,
                                       const std::string &proc_raw,
                                       bool proc_truncated,
                                       std::string &out_cmdline,
                                       bool &out_truncated)
{
    if (!bpf_raw.empty()) {
        if (proc_raw.size() > bpf_raw.size() &&
            std::memcmp(proc_raw.data(), bpf_raw.data(), bpf_raw.size()) == 0) {
            std::string formatted = format_cmdline_bytes(proc_raw.data(), proc_raw.size());
            if (!formatted.empty()) {
                out_cmdline = std::move(formatted);
                out_truncated = proc_truncated;
                return;
            }
        }
        if (out_cmdline.empty()) {
            out_cmdline = format_cmdline_bytes(bpf_raw.data(), bpf_raw.size());
        }
        out_truncated = true;
        return;
    }

    std::string formatted = format_cmdline_bytes(proc_raw.data(), proc_raw.size());
    if (!formatted.empty()) {
        out_cmdline = std::move(formatted);
        out_truncated = proc_truncated;
    }
}

AuditContext PostData::resolve_audit_context(const struct event &e)
{
    AuditContext ctx;
    if (e.loginuid != AUDIT_UID_UNSET) {
        ctx.loginuid = static_cast<long long>(e.loginuid);
        unsigned int luid = e.loginuid;
        ctx.loginuser = sanitize_utf8(get_username_by_uid(luid));
    }
    if (e.sessionid != AUDIT_SID_UNSET) {
        ctx.sessionid = static_cast<long long>(e.sessionid);
    }
    ctx.tty = normalize_tty_name(e.tty, sizeof(e.tty));

    std::string raw_bpf_cmd;
    if (exec_audit_map_fd_ >= 0 && e.pid > 0) {
        struct exec_key key{};
        key.pid = e.pid;
        key.exec_id = e.exec_id;
        struct exec_audit_t audit{};
        if (bpf_map_lookup_elem(exec_audit_map_fd_, &key, &audit) == 0) {
            bool valid = false;
            if (!audit.is_fork) {
                valid = (e.start_time != 0 && audit.start_time != 0 &&
                         audit.start_time == e.start_time);
            } else {
                valid = (e.parent_start_time != 0 &&
                         audit.inherited_ppid == e.ppid &&
                         audit.inherited_pstart == e.parent_start_time);
            }
            if (valid) {
                ctx.exe = decode_exec_audit_exe(audit);
                if (audit.cmdline_len > 0) {
                    const size_t clen = std::min<size_t>(audit.cmdline_len, PINFO_CMDLINE_CAP);
                    raw_bpf_cmd.assign(audit.cmdline, clen);
                    ctx.cmdline = format_cmdline_bytes(raw_bpf_cmd.data(), raw_bpf_cmd.size());
                    ctx.cmdline_truncated = (audit.cmdline_truncated != 0);
                }
            }
        }
    }

    bool reexec_detected = false;
    if ((ctx.exe.empty() || ctx.cmdline.empty() || ctx.cmdline_truncated) &&
        exec_map_fd >= 0 && e.pid > 0 && e.start_time != 0 && e.exec_id != 0) {
        struct pinfo_t pinfo{};
        unsigned int pid = e.pid;
        if (get_procinfo_by_pid_from_map(&pinfo, pid) == 0) {
            if (pinfo.start_time == e.start_time &&
                pinfo.exec_id != 0 && pinfo.exec_id != e.exec_id) {
                reexec_detected = true;
            }
        }
    }

    if (!reexec_detected &&
        (ctx.exe.empty() || ctx.cmdline.empty() || ctx.cmdline_truncated) &&
        e.pid > 0 && e.pid <= PID_MAX_LIMIT) {
        char proc_dir[64];
        snprintf(proc_dir, sizeof(proc_dir), "/proc/%u", e.pid);
        const int dirfd = open(proc_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd >= 0) {
            struct ScopedDirFd {
                int fd;
                ~ScopedDirFd() {
                    if (fd >= 0) {
                        close(fd);
                    }
                }
            } dir_guard{dirfd};

            bool proc_gen_ok = true;
            if (e.start_time != 0) {
                proc_gen_ok = false;
                std::string stat_line = read_proc_stat_at(dirfd);
                if (!stat_line.empty()) {
                    auto fields = split_stat_line(stat_line);
                    if (fields.size() > 21) {
                        try {
                            unsigned long long proc_start = std::stoull(fields[21]);
                            proc_gen_ok = (proc_start == nsec_to_ticks(e.start_time));
                        } catch (const std::exception &) {
                            proc_gen_ok = false;
                        }
                    }
                }
            }

            if (proc_gen_ok) {
                if (ctx.exe.empty()) {
                    std::string proc_exe = read_proc_exe_at(dirfd);
                    if (!proc_exe.empty()) {
                        ctx.exe = sanitize_utf8(proc_exe);
                    }
                }
                if (ctx.cmdline.empty() || ctx.cmdline_truncated) {
                    bool proc_truncated = false;
                    std::string proc_raw = read_proc_cmdline_raw_at(dirfd, &proc_truncated);
                    merge_truncated_cmdline(raw_bpf_cmd, proc_raw, proc_truncated,
                                            ctx.cmdline, ctx.cmdline_truncated);
                }
            }
        }
    }

    return ctx;
}

PostData::PostData(int exec_map_fd_arg, const std::string& configFile, bool verbose,
                   const std::string& monitor_file_path, KernelPrefilter *prefilter,
                   std::shared_ptr<prometheus::Collectable> prefilter_collector,
                   int exec_audit_map_fd_arg)
    :  config_json(configFile),
        verbose(verbose),
        monitor_file_path(monitor_file_path),
        max_dir_level(4),
        exporter_ptr(nullptr),
        publish(false),
        kernel_prefilter(false),
        expose_cmdline_in_http(false),
        exec_map_fd(exec_map_fd_arg),
        exec_audit_map_fd_(exec_audit_map_fd_arg),
        max_publish_queue_size(10000),
        prefilter_ptr(prefilter),
        prefilter_collector_(std::move(prefilter_collector))
{
    std::cout << "Initializing PostData!" << std::endl;
    if(configFile.empty()) {
        throw std::runtime_error("Configuration file path is empty!");
    }
    if(std::ifstream(configFile).good() == false) {
        throw std::runtime_error("Configuration file does not exist or is not accessible: " + configFile);
    }
    int ret = load_config(config_json);
    if (ret != 0) {
        throw std::runtime_error("Configuration load failed");
    }
    // initialize logger from config (optional keys: log_level, log_file, log_size)
    try 
    {
        Logger::init(log_file, log_level, log_size);
        LOG_INFO("Logger initialized, level=" + log_level + ", file=" + log_file);
    } catch (const std::exception &e) {
        std::cerr << "Failed to initialize logger: " << e.what() << std::endl;
    }
    if (exec_map_fd < 0) {
        throw std::runtime_error("Failed to get exec_map fd!");
    }
    // libcurl must be initialized before any thread is created, and
    // exporter_start() already spawns the gauge timeout thread.
    if (publish) {
        CURLcode init_res = curl_global_init(CURL_GLOBAL_DEFAULT);
        if (init_res != CURLE_OK) {
            LOG_ERROR("curl_global_init() failed: " +
                      std::string(curl_easy_strerror(init_res)) +
                      ", event publishing is disabled");
            publish_worker_ok = false;
        } else {
            curl_global_inited = true;
        }
    }

    // A partially constructed object never runs ~PostData(), so resources
    // acquired here must be released explicitly if a later step throws: a
    // joinable thread member would call std::terminate() while unwinding, and
    // the exporter owns its own worker thread.
    try {
        if (prefilter_ptr != nullptr) {
            const auto prep = prefilter_ptr->prepare_update(
                build_prefilter_paths(conf_list), kernel_prefilter);
            if (!prep) {
                LOG_ERROR("Kernel prefilter failed to prepare initial key set "
                          "and could not be confirmed disabled.");
                prefilter_ptr->abort_update(prep);
                throw std::runtime_error(
                    "Kernel prefilter failed to prepare the initial key set "
                    "and could not be confirmed disabled");
            }
            prefilter_ptr->commit_cleanup(prep);
        }
        exporter_start();
        if(publish) {
            // Keep the thread joinable: the destructor stops the server and
            // joins it, so the worker can never outlive `this`.
            http_server_thread_ = std::thread(&PostData::start_http_server, this);

            if (publish_worker_ok.load()) {
                publish_thread = std::thread(&PostData::publish_worker_loop, this);
            }
        }
        LOG_INFO("PostData initialized successfully!");
    } catch (...) {
        shutdown_threads();
        if (curl_global_inited) {
            curl_global_cleanup();
            curl_global_inited = false;
        }
        if (exporter_ptr != nullptr && prefilter_collector_ != nullptr) {
            exporter_ptr->unregister_collectable(prefilter_collector_);
        }
        delete exporter_ptr;
        exporter_ptr = nullptr;
        prefilter_collector_.reset();
        prefilter_ptr = nullptr;
        throw;
    }
}

// Default constructor for unit testing (does not touch eBPF or config files)
PostData::PostData()
    : config_json(std::string()),
      verbose(false),
      monitor_file_path(std::string()),
      max_dir_level(4),
      exporter_ptr(nullptr),
      publish(false),
      exec_map_fd(-1),
      log_size(0),
      max_publish_queue_size(10000)
{
    // Intentionally empty: test code can set fields directly.
}

void PostData::shutdown_threads()
{
    // Stop the HTTP server first: its worker captured `this` and would
    // otherwise keep handling requests against a half-destroyed object.
    stop_http_server();
    if (http_server_thread_.joinable()) {
        http_server_thread_.join();
    }
    // Stop the publisher thread next so it cannot touch a half-destroyed
    // object; pending events are dropped on shutdown.
    if (publish_thread.joinable()) {
        // Change the state the worker waits on while holding the same mutex it
        // uses to evaluate the predicate: setting it outside the lock can lose
        // the wakeup (and then join() would block forever).
        {
            std::lock_guard<std::mutex> lk(publish_queue_mutex);
            stop_publish_thread = true;
        }
        publish_cv.notify_all();
        publish_thread.join();
        if (!publish_queue.empty()) {
            LOG_WARN("Dropping " + std::to_string(publish_queue.size()) +
                     " unpublished events on shutdown (" +
                     std::to_string(publish_dropped_count) +
                     " dropped while running)");
        }
    }
}

PostData::~PostData()
{
    LOG_INFO("PostData destroyed");
    shutdown_threads();
    if (curl_global_inited) {
        curl_global_cleanup();
        curl_global_inited = false;
    }
    this->exec_map_fd = -1;
    this->exec_audit_map_fd_ = -1;
    if (this->exporter_ptr != nullptr && prefilter_collector_ != nullptr) {
        this->exporter_ptr->unregister_collectable(prefilter_collector_);
    }
    delete this->exporter_ptr;
    this->exporter_ptr = nullptr;
    prefilter_collector_.reset();
    prefilter_ptr = nullptr;
    return;
}

// Builds the path list whose basenames populate BPF pf_names.
// pf_should_emit() only filters single-path hooks (emit_file_event and
// emit_path_event); handle_rename() and enter_unlinkat() bypass kernel
// prefiltering unconditionally so rename old/new path matching stays exact.
std::vector<std::string> PostData::build_prefilter_paths(
    const std::vector<std::string> &paths) const
{
    std::vector<std::string> effective = paths;
    if (verbose && !monitor_file_path.empty()) {
        effective.push_back(monitor_file_path);
    }
    return effective;
}

int PostData::WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((std::string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb; 
}
bool PostData::is_valid_ip(const std::string& ip) {
    static const std::regex ip_regex(
        R"(^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$)"
    );
    if (!std::regex_match(ip, ip_regex)) return false;
    std::istringstream iss(ip);
    std::string token;
    while (std::getline(iss, token, '.')) {
        int num = std::stoi(token);
        if (num < 0 || num > 255) return false;
    }
    return true;
}
int PostData::load_config(const std::string& configFile)
{
    LOG_INFO("Loading configuration from " + configFile);
    std::ifstream file(configFile);
    if (!file.is_open()) {
        LOG_ERROR("Could not open config file: " + configFile);
        return -1;
    }
    try {
        file >> config_json_obj;
        file.close();
        conf_list = config_json_obj["config_list"].get<std::vector<std::string>>();
        // Normalize paths loaded from disk exactly as update_config() does.
        // Otherwise an existing "/etc/hosts/" entry (accepted by the level
        // check, which strips one trailing slash) could never be removed: the
        // remove API normalizes the request to "/etc/hosts", which would not
        // match the raw stored string. Normalizing on both sides keeps add,
        // remove and de-duplication consistent for pre-existing config files.
        for (std::string &conf : conf_list) {
            conf = normalize_monitor_path(conf);
        }
        if (conf_list.empty()) 
        {
            LOG_ERROR("Configuration list is empty, please check your config file.");
            return -1; 
        }
        //log level
        log_level = config_json_obj.value("log_level", std::string("info"));
        log_file = config_json_obj.value("log_file", std::string("/var/log/filetrace.log"));
        
        // Parse log_size (in MB, default 100 MB). A negative value used to be
        // cast to size_t and become a near-SIZE_MAX byte count, so
        // should_rotate_log() never fired and the log grew without bound.
        // 0 remains the documented way to disable rotation; negative input is
        // a configuration error and must fail startup like an invalid port.
        int log_size_mb = config_json_obj.value("log_size", 100);
        if (log_size_mb < 0) {
            LOG_ERROR("Invalid log_size: " + std::to_string(log_size_mb));
            return -1;
        }
        log_size = static_cast<size_t>(log_size_mb) * 1024 * 1024;  // Convert MB to bytes

        LOG_INFO("Log level set to: " + log_level + ", log file: " + log_file + 
                 ", log size limit: " + std::to_string(log_size_mb) + " MB");
        max_dir_level = config_json_obj.value("max_dir_level", 4);
        if (max_dir_level <= 0) {
                LOG_WARN("max_dir_level must be positive, using default 4");
            max_dir_level = 4;
        }
        //check dir level
        for (const auto& conf : conf_list) {
            int level = get_dir_level(conf);
            if (level < 0) {
                LOG_ERROR("Invalid path in config: " + conf);
                return -1; 
            }
            if (level > max_dir_level) {
                LOG_ERROR("Path exceeds maximum directory level (" + std::to_string(max_dir_level) + "): " + conf);
                return -1; 
            }
        }
        host_id = config_json_obj["host_id"].get<std::string>();
        if (host_id.empty()) {
            LOG_ERROR("Host ID is empty, please check your config file.");
            return -1; 
        }
        domain_name = config_json_obj["domain_name"].get<std::string>();
        if (domain_name.empty()) {
            LOG_ERROR("Domain name is empty, please check your config file.");
            return -1; 
        }
        cluster_id = config_json_obj.value("cluster_id", std::string(""));
        ragdoll_api = config_json_obj["ragdoll_api"].get<std::string>();
        skip_processes = config_json_obj["skip_processes_list"].get<std::vector<std::string>>();

        publish = config_json_obj.value("publish", false); 
        if (config_json_obj.contains("kernel_prefilter") &&
            !config_json_obj["kernel_prefilter"].is_boolean()) {
            LOG_ERROR("Invalid 'kernel_prefilter': must be a boolean.");
            return -1;
        }
        kernel_prefilter = config_json_obj.value("kernel_prefilter", false);
        if (config_json_obj.contains("expose_cmdline_in_http") &&
            !config_json_obj["expose_cmdline_in_http"].is_boolean()) {
            LOG_ERROR("Invalid 'expose_cmdline_in_http': must be a boolean.");
            return -1;
        }
        expose_cmdline_in_http = config_json_obj.value("expose_cmdline_in_http", false);
        cache_data = config_json_obj.value("cache_data", false);
        server = config_json_obj.value("server", "0.0.0.0");
        if (!is_valid_ip(server)) {
            LOG_ERROR("Invalid server IP address: " + server);
            return -1; 
        }
        // A port outside 1..65535 cannot be bound by the HTTP server; failing
        // here makes a bad config explicit instead of starting a daemon whose
        // API is silently unreachable.
        port = config_json_obj.value("port", 8080);
        if (port < 1 || port > 65535) {
            LOG_ERROR("Invalid server port: " + std::to_string(port));
            return -1;
        }
        exporter_address = config_json_obj.value("exporter_address", "0.0.0.0:8080");
        cache_timeout_seconds = config_json_obj.value("cache_timeout_seconds", 30);
        if (cache_timeout_seconds <= 0) {
            LOG_WARN("cache_timeout_seconds must be positive, using default 30");
            cache_timeout_seconds = 30;
        }
        // max events to keep in memory for API access
        max_event_queue_size = config_json_obj.value("max_event_queue_size", 1000);
        if (max_event_queue_size <= 0) {
            LOG_WARN("max_event_queue_size must be positive, using default 1000");
            max_event_queue_size = 1000;
        }
        // bound for the publisher queue (oldest event is dropped on overflow).
        // Read it as a floating point value so a number above INT_MAX is
        // clamped instead of throwing json::out_of_range and failing startup.
        double publish_queue_limit = config_json_obj.value("max_publish_queue_size", 10000.0);
        if (!(publish_queue_limit >= 1.0)) {
            LOG_WARN("max_publish_queue_size must be positive, using default 10000");
            publish_queue_limit = 10000.0;
        }
        const double max_publish_queue_cap = 100000.0;
        if (publish_queue_limit > max_publish_queue_cap) {
            LOG_WARN("max_publish_queue_size exceeds the maximum, clamping to " +
                     std::to_string(static_cast<long long>(max_publish_queue_cap)));
            publish_queue_limit = max_publish_queue_cap;
        }
        max_publish_queue_size = static_cast<size_t>(publish_queue_limit);
        LOG_INFO("Configuration loaded from " + configFile);
        LOG_INFO("ragdoll_api: " + ragdoll_api);
        LOG_INFO("skip_processes: ");
        for (const auto& process : skip_processes) {
            LOG_INFO(process);
        }
        LOG_INFO("conf_list: ");
        for (const auto& conf : conf_list) {
            LOG_INFO(conf);
        }
        LOG_INFO("max_dir_level: " + std::to_string(max_dir_level));
        LOG_INFO("max_event_queue_size: " + std::to_string(max_event_queue_size));
        LOG_INFO("host_id: " + host_id);
        LOG_INFO("domain_name: " + domain_name);
        LOG_INFO("cluster_id: " + cluster_id);
        LOG_INFO("publish: " + std::string(publish ? "true" : "false"));
        LOG_INFO("kernel_prefilter: " + std::string(kernel_prefilter ? "true" : "false"));
        LOG_INFO("expose_cmdline_in_http: " + std::string(expose_cmdline_in_http ? "true" : "false"));
        return 0;
    } catch (json::parse_error& e) {
        LOG_ERROR("JSON parse error: " + std::string(e.what()));
    } catch (json::type_error& e) {
        LOG_ERROR("JSON type error: " + std::string(e.what()));
    } catch (std::exception& e) {
        LOG_ERROR("General error: " + std::string(e.what()));
    }
    return -1; 
}

int PostData::reload_config()
{
    return reload_config(config_json);
}

int PostData::reload_config(const std::string &configFile)
{
    if (configFile.empty()) {
        LOG_ERROR("Configuration file path is empty; cannot reload.");
        return -1;
    }

    std::set<std::string> changed_non_reloadable;
    size_t conf_count = 0;
    size_t skip_count = 0;
    std::string active_log_level;
    bool active_kernel_prefilter = false;
    bool active_expose_cmdline_in_http = false;
    {
        // Serialize disk read + apply with update_config()'s mutate + write-back
        // so a concurrent HTTP update cannot be overwritten by a stale read,
        // without holding config_mutex during blocking file I/O.
        std::lock_guard<std::mutex> io_lk(config_io_mutex);

        std::ifstream file(configFile);
        if (!file.is_open()) {
            LOG_ERROR("Could not open config file for reload: " + configFile);
            return -1;
        }

        json new_cfg;
        try {
            file >> new_cfg;
        } catch (const json::parse_error &e) {
            LOG_ERROR("JSON parse error during reload: " + std::string(e.what()));
            return -1;
        } catch (const std::exception &e) {
            LOG_ERROR("Failed to read config file during reload: " + std::string(e.what()));
            return -1;
        }

        if (!new_cfg.is_object()) {
            LOG_ERROR("Config file root must be a JSON object during reload.");
            return -1;
        }

        ReloadableConfig parsed;

        if (!new_cfg.contains("config_list") || !new_cfg["config_list"].is_array()) {
            LOG_ERROR("Reload rejected: 'config_list' must be an array.");
            return -1;
        }
        std::unordered_set<std::string> seen_paths;
        for (const auto &item : new_cfg["config_list"]) {
            if (!item.is_string()) {
                LOG_ERROR("Reload rejected: 'config_list' elements must be strings.");
                return -1;
            }
            std::string normalized = normalize_monitor_path(item.get<std::string>());
            if (!is_valid_monitor_path(normalized)) {
                LOG_ERROR("Reload rejected: invalid monitor path: " + normalized);
                return -1;
            }
            if (seen_paths.insert(normalized).second) {
                parsed.conf_list.push_back(std::move(normalized));
            }
        }
        if (parsed.conf_list.empty()) {
            LOG_ERROR("Reload rejected: 'config_list' must not be empty.");
            return -1;
        }

        if (!new_cfg.contains("skip_processes_list") || !new_cfg["skip_processes_list"].is_array()) {
            LOG_ERROR("Reload rejected: 'skip_processes_list' must be an array.");
            return -1;
        }
        for (const auto &item : new_cfg["skip_processes_list"]) {
            if (!item.is_string()) {
                LOG_ERROR("Reload rejected: 'skip_processes_list' elements must be strings.");
                return -1;
            }
            parsed.skip_processes.push_back(item.get<std::string>());
        }

        if (new_cfg.contains("log_level") && !new_cfg["log_level"].is_string()) {
            LOG_ERROR("Reload rejected: 'log_level' must be a string.");
            return -1;
        }
        parsed.log_level = new_cfg.value("log_level", std::string("info"));
        if (!Logger::parse_level_strict(parsed.log_level, parsed.parsed_level)) {
            LOG_ERROR("Reload rejected: invalid 'log_level': " + parsed.log_level);
            return -1;
        }

        if (new_cfg.contains("kernel_prefilter") &&
            !new_cfg["kernel_prefilter"].is_boolean()) {
            LOG_ERROR("Reload rejected: 'kernel_prefilter' must be a boolean.");
            return -1;
        }
        parsed.kernel_prefilter = new_cfg.value("kernel_prefilter", false);

        if (new_cfg.contains("expose_cmdline_in_http") &&
            !new_cfg["expose_cmdline_in_http"].is_boolean()) {
            LOG_ERROR("Reload rejected: 'expose_cmdline_in_http' must be a boolean.");
            return -1;
        }
        parsed.expose_cmdline_in_http = new_cfg.value("expose_cmdline_in_http", false);

        if (config_json_obj.is_object()) {
            for (const auto &entry : new_cfg.items()) {
                if (is_reloadable_key(entry.key())) {
                    continue;
                }
                if (!config_json_obj.contains(entry.key()) ||
                    config_json_obj[entry.key()] != entry.value()) {
                    changed_non_reloadable.insert(entry.key());
                }
            }
            for (const auto &entry : config_json_obj.items()) {
                if (is_reloadable_key(entry.key())) {
                    continue;
                }
                if (!new_cfg.contains(entry.key())) {
                    changed_non_reloadable.insert(entry.key());
                }
            }
        }

        new_cfg["config_list"] = parsed.conf_list;
        KernelPrefilter::PreparedUpdate prefilter_prep;
        if (prefilter_ptr != nullptr) {
            prefilter_prep = prefilter_ptr->prepare_update(
                build_prefilter_paths(parsed.conf_list), parsed.kernel_prefilter);
            if (!prefilter_prep) {
                LOG_ERROR("Reload rejected: kernel prefilter failed to prepare new key set "
                          "and could not be confirmed disabled.");
                return -1;
            }
        }
        {
            std::lock_guard<std::mutex> lk(config_mutex);
            conf_list = std::move(parsed.conf_list);
            skip_processes = std::move(parsed.skip_processes);
            log_level = std::move(parsed.log_level);
            kernel_prefilter = parsed.kernel_prefilter;
            expose_cmdline_in_http = parsed.expose_cmdline_in_http;
            config_json_obj = std::move(new_cfg);
            conf_count = conf_list.size();
            skip_count = skip_processes.size();
            active_log_level = log_level;
            active_kernel_prefilter = kernel_prefilter;
            active_expose_cmdline_in_http = expose_cmdline_in_http;
        }
        if (prefilter_ptr != nullptr) {
            prefilter_ptr->commit_cleanup(prefilter_prep);
        }
        Logger::set_level(active_log_level);
    }

    if (!changed_non_reloadable.empty()) {
        std::string keys;
        for (const auto &key : changed_non_reloadable) {
            if (!keys.empty()) {
                keys += ", ";
            }
            keys += key;
        }
        LOG_WARN("Non-reloadable configuration fields changed and require restart to take effect: " + keys);
    }

    LOG_INFO("Configuration reloaded from " + configFile +
             ": config_list=" + std::to_string(conf_count) +
             ", skip_processes=" + std::to_string(skip_count) +
             ", log_level=" + active_log_level +
             ", kernel_prefilter=" + std::string(active_kernel_prefilter ? "true" : "false") +
             ", expose_cmdline_in_http=" + std::string(active_expose_cmdline_in_http ? "true" : "false"));
    return 0;
}

int PostData::process_event(struct event e)
{
    EventMatch match = evaluate_event(e);
    if (!match.valid) {
        return 0;
    }
    #ifdef GALA_DEBUG
    std::cout << "Command: " << std::string(e.cmd, strnlen(e.cmd, sizeof(e.cmd)))
              << ", PID: " << e.pid << ", file: "
              << event_primary_path(&e)
              << ", func: " << nr_map[e.flag] << std::endl;
    #endif
    AuditContext audit = resolve_audit_context(e);
    if (verbose) {
        print_event(&e, &audit);
        return 0;
    }

    int result = send(e, match.reported_path, match.old_path, &audit);
    // Cache accepted events even when publishing fails or is disabled.
    cache_event(&e, &audit);
    return result;
}

int PostData::send(struct event e, const std::string &reported_path,
                   const std::string &old_path,
                   const AuditContext *audit_ctx)
{
    LOG_DEBUG("Send event to Aops.");
    exporter_ptr->set_metrics(e, reported_path);
    std::string data = convert_to_string_with_paths(e, &reported_path, &old_path, audit_ctx);
    if (data.empty()) {
        LOG_ERROR("Failed to convert event to JSON string.");
        return 1;
    }
    if(publish == false) {
        LOG_DEBUG("Publishing is disabled, skip it.");
        LOG_DEBUG("Data: " + data);
        return 0;
    }
    if (!publish_worker_ok.load()) {
        // The publisher could not start (curl init failed); enqueueing would
        // only fill the queue and log a drop warning for every event.
        LOG_DEBUG("Publisher is unavailable, skipping event.");
        return 0;
    }
    // Hand the payload to the publisher thread instead of POSTing here: this
    // function runs in the ring buffer callback, and a slow ragdoll endpoint
    // would stall event consumption until the ring buffer overflows.
    bool dropped = false;
    {
        std::lock_guard<std::mutex> lk(publish_queue_mutex);
        if (!publish_queue.empty() && publish_queue.size() >= max_publish_queue_size) {
            publish_queue.pop();
            dropped = true;
        }
        publish_queue.push(std::move(data));
    }
    if (dropped) {
        // Logging is done outside the queue lock and rate limited: this path
        // is reached once per event while the consumer is ahead of ragdoll.
        ++publish_dropped_count;
        auto now = std::chrono::steady_clock::now();
        if (now - last_publish_drop_log >= std::chrono::seconds(5)) {
            last_publish_drop_log = now;
            LOG_WARN("Publish queue full, dropped oldest event (total dropped: " +
                     std::to_string(publish_dropped_count) + ")");
        }
    }
    publish_cv.notify_one();
    return 0;
}

// Single dedicated curl connection so publishing does not pay the handle
// setup (and TLS handshake, once ragdoll moves to https) per event.
void PostData::publish_worker_loop()
{
    CURL *curl = curl_easy_init();
    if (!curl) {
        LOG_ERROR("Failed to initialize CURL, event publishing is disabled.");
        publish_worker_ok = false;
        return;
    }
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (!headers) {
        LOG_ERROR("Failed to allocate curl headers, event publishing is disabled.");
        curl_easy_cleanup(curl);
        publish_worker_ok = false;
        return;
    }
    curl_easy_setopt(curl, CURLOPT_URL, ragdoll_api.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    // Never block the consumer indefinitely: bound both the connection and
    // the total transfer, and keep libcurl from using signals in a thread.
    // The total timeout is also the upper bound on how long shutdown can wait
    // for a request that was already in flight, so keep it short.
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    auto post = [&](const std::string &data) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, data.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(data.size()));
        CURLcode res = curl_easy_perform(curl);
        if (res != CURLE_OK) {
            LOG_ERROR("curl_easy_perform() failed: " + std::string(curl_easy_strerror(res)));
            return;
        }
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        if (http_code < 200 || http_code >= 300) {
            LOG_ERROR("Publish rejected with HTTP status: " + std::to_string(http_code));
        } else {
            LOG_INFO("Published event, HTTP status: " + std::to_string(http_code));
        }
    };

    LOG_INFO("Publishing events to " + ragdoll_api);
    while (true) {
        std::string data;
        bool stopping = false;
        {
            std::unique_lock<std::mutex> lk(publish_queue_mutex);
            publish_cv.wait(lk, [this] {
                return stop_publish_thread.load() || !publish_queue.empty();
            });
            if (stop_publish_thread.load()) {
                stopping = true;
            } else {
                data = std::move(publish_queue.front());
                publish_queue.pop();
            }
        }

        if (stopping) {
            // Bounded flush: give a reachable endpoint a chance to receive
            // what is still queued, but do not let an unreachable one delay
            // shutdown indefinitely. The shorter timeout bounds each attempt
            // and the deadline bounds the whole drain.
            curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 500L);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            while (std::chrono::steady_clock::now() < deadline) {
                std::string pending;
                {
                    std::lock_guard<std::mutex> flush_lk(publish_queue_mutex);
                    if (publish_queue.empty()) {
                        break;
                    }
                    pending = std::move(publish_queue.front());
                    publish_queue.pop();
                }
                post(pending);
            }
            break;
        }

        post(data);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
}

void PostData::print_event(const struct event *event, const AuditContext *audit_ctx)
{
    AuditContext local_audit;
    const AuditContext &audit = audit_ctx ? *audit_ctx : (local_audit = resolve_audit_context(*event));
    const std::string fullpath = get_full_path(event);
    const std::string oldpath = get_old_full_path(event);
    const char *syscall_name = (event->flag >= 0 && event->flag < SYS_NR_MAX)
                                   ? nr_map[event->flag] : "unknown";
    const std::string cmd(event->cmd, strnlen(event->cmd, sizeof(event->cmd)));
    std::cout << "Event Details:" << std::endl;
    std::cout << "PID: " << event->pid << ", PPID: " << event->ppid << ", ";
    std::cout << "Command: " << cmd << ", ";
    std::cout << "LoginUID: " << audit.loginuid << ", ";
    std::cout << "LoginUser: " << audit.loginuser << ", ";
    std::cout << "SessionID: " << audit.sessionid << ", ";
    std::cout << "TTY: " << audit.tty << ", ";
    std::cout << "Exe: " << audit.exe << ", ";
    std::cout << "Cmdline: " << audit.cmdline << ", ";
    std::cout << "CmdlineTruncated: " << (audit.cmdline_truncated ? "true" : "false") << ", ";
    std::cout << "Syscall: " << syscall_name << ", ";
    std::cout << "File: " << fullpath << ", ";
    std::cout << "Old File: " << oldpath << std::endl;
    LOG_DEBUG("Event Details: PID: " + std::to_string(event->pid) +
                 ", PPID: " + std::to_string(event->ppid) +
                 ", Command: " + cmd +
                 ", LoginUID: " + std::to_string(audit.loginuid) +
                 ", LoginUser: " + audit.loginuser +
                 ", SessionID: " + std::to_string(audit.sessionid) +
                 ", TTY: " + audit.tty +
                 ", Exe: " + audit.exe +
                 ", Cmdline: " + audit.cmdline +
                 ", CmdlineTruncated: " + std::string(audit.cmdline_truncated ? "true" : "false") +
                 ", Syscall: " + std::string(syscall_name) +
                 ", File: " + fullpath +
                 ", Old File: " + oldpath);
}
static bool is_raw_syscall_path(int flag, const struct event_path_meta &meta)
{
    if (meta.status != EVENT_PATH_OK || meta.flags != EVENT_PATH_F_RAW) {
        return false;
    }
    return flag == SYS_unlinkat ||
           flag == SYS_rename ||
           flag == SYS_renameat ||
           flag == SYS_renameat2;
}

static void extract_legacy_dirs(const std::string &fullpath, std::string (&dirs)[4])
{
    size_t end = fullpath.find_last_of('/');
    if (end == std::string::npos) {
        return;
    }
    int idx = 0;
    while (end > 0 && idx < 4) {
        while (end > 0 && fullpath[end] == '/') {
            --end;
        }
        if (end == 0 && fullpath[0] == '/') {
            break;
        }
        size_t start = fullpath.find_last_of('/', end);
        size_t seg_start = (start == std::string::npos) ? 0 : start + 1;
        dirs[idx++] = fullpath.substr(seg_start, end - seg_start + 1);
        if (start == std::string::npos || start == 0) {
            break;
        }
        end = start - 1;
    }
}

void PostData::cache_event(const struct event *event, const AuditContext *audit_ctx)
{
    LOG_DEBUG("Caching event for API access.");
    if(!cache_data) {
        LOG_DEBUG("API server is disabled, not caching event.");
        return;
    }
    try {
        AuditContext local_audit;
        const AuditContext &audit = audit_ctx ? *audit_ctx : (local_audit = resolve_audit_context(*event));
        json j;
        const std::string fullpath = get_full_path(event);
        const std::string oldpath = get_old_full_path(event);
        const char *syscall_name = (event->flag >= 0 && event->flag < SYS_NR_MAX)
                                       ? nr_map[event->flag] : "unknown";
        j["pid"] = event->pid;
        j["ppid"] = event->ppid;
        j["uid"] = event->uid;
        j["gid"] = event->gid;
        j["loginuid"] = audit.loginuid;
        j["loginuser"] = audit.loginuser;
        j["sessionid"] = audit.sessionid;
        j["tty"] = audit.tty;
        j["exe"] = audit.exe;
        bool expose_cmdline = false;
        {
            std::lock_guard<std::mutex> lk(config_mutex);
            expose_cmdline = expose_cmdline_in_http;
        }
        j["cmdline"] = expose_cmdline ? audit.cmdline : std::string();
        j["cmdline_truncated"] = expose_cmdline ? audit.cmdline_truncated : false;
        j["cmd"] = sanitize_utf8(std::string(event->cmd, strnlen(event->cmd, sizeof(event->cmd))));
        j["flag"] = event->flag;
        j["syscall"] = std::string(syscall_name);
        j["file"] = sanitize_utf8(fullpath);
        j["old_file"] = sanitize_utf8(oldpath);

        const bool raw_path = is_raw_syscall_path(event->flag, event->path);
        const bool raw_old = is_raw_syscall_path(event->flag, event->old_path);
        j["filename"] = sanitize_utf8(raw_path ? fullpath : event_path_basename(fullpath));
        j["oldfilename"] = sanitize_utf8(raw_old ? oldpath : event_path_basename(oldpath));

        std::string dirs[4];
        if (!raw_path) {
            extract_legacy_dirs(fullpath, dirs);
        }
        j["dir1"] = sanitize_utf8(dirs[0]);
        j["dir2"] = sanitize_utf8(dirs[1]);
        j["dir3"] = sanitize_utf8(dirs[2]);
        j["dir4"] = sanitize_utf8(dirs[3]);
        {
            std::lock_guard<std::mutex> lk(event_queue_mutex);
            if (event_queue.size() >= static_cast<size_t>(max_event_queue_size)) {
                event_queue.pop();
            }
            event_queue.push(std::move(j));
        }
    } catch (const std::exception &ex) {
        LOG_ERROR(std::string("Failed to build event queue JSON: ") + ex.what());
    }
}
void PostData::add_ptrace(json& j, const std::string cmd, int pid) 
{
    j["ptrace"].push_back({{"cmd", cmd}, {"pid", pid}});
}

void PostData::generate_proc_trace(unsigned int &pid, json &json_data,
                                   unsigned long long start_time)
{
    LOG_DEBUG("Generating process trace for PID: " + std::to_string(pid));
    unsigned int proc_id = pid;
    // Generation expected for the next lookup. start_time == 0 means the
    // event did not carry one (older caller/test or a failed probe read), so
    // skip generation validation for the whole chain instead of risking a
    // half-validated tree.
    unsigned long long expected_start = start_time;
    bool check_generation = start_time != 0;
    if (proc_id  <= 1) {
        LOG_ERROR("Invalid PID: " + std::to_string(pid));
        return; 
    }
    struct pinfo_t *pinfo = (struct pinfo_t *)malloc(sizeof(struct pinfo_t));
    if (!pinfo) {
        LOG_ERROR("Failed to allocate memory for pinfo_t");
        return; 
    }
    // A recycled PID in exec_map can form a cycle (a -> b -> a); cap the walk
    // so a stale entry cannot loop forever or build an unbounded JSON array.
    const unsigned int max_trace_depth = 32;
    for (unsigned int depth = 0; depth < max_trace_depth; depth++)
    {
        if (proc_id == 0) {
            break;
        }
        LOG_DEBUG("Generating proc trace for PID: " + std::to_string(proc_id));
        // A map miss leaves the previous iteration's args in pinfo; clear it
        // so a /proc fallback never mixes two processes.
        memset(pinfo, 0, sizeof(struct pinfo_t));
        if (check_generation && expected_start == 0) {
            check_generation = false;
        }
        int ret = get_procinfo_by_pid_from_map(pinfo, proc_id);
        if (ret == 0 && check_generation) {
            if (pinfo->start_time == 0) {
                // 0 means the generation is unknown (entry written without
                // start_boottime). Accept it and stop validating the rest of
                // the chain instead of dropping the whole tree.
                check_generation = false;
            } else if (nsec_to_ticks(pinfo->start_time) !=
                       nsec_to_ticks(expected_start)) {
                LOG_DEBUG("exec_map entry for PID " + std::to_string(proc_id) +
                          " belongs to a different process (start_time mismatch)");
                ret = -1;
            }
        }
        if (ret) {
            ret = get_procinfo_by_pid_from_system(
                pinfo, proc_id, check_generation ? expected_start : 0);
            if (ret) {
                break;
            }
        }
    // Only comm is populated by the BPF exec hooks (see pinfo_t). The old
    // concatenation appended four empty argv slots, leaving a command with
    // trailing spaces in every ptrace entry.
    std::string pinfo_cmd(pinfo->comm, strnlen(pinfo->comm, sizeof(pinfo->comm)));
    // sanitize invalid UTF-8 bytes 
    pinfo_cmd = sanitize_utf8(pinfo_cmd);
    add_ptrace(json_data, std::move(pinfo_cmd), proc_id);
        proc_id = pinfo->ppid;
        if (check_generation) {
            expected_start = pinfo->parent_start_time;
            if (expected_start == 0) {
                check_generation = false;
            }
        }
    }
    free(pinfo);
    return;
}

std::string PostData::convert_to_string(struct event &e)
{
    return convert_to_string_with_paths(e, nullptr, nullptr, nullptr);
}

std::string PostData::convert_to_string_with_paths(struct event &e,
                                                   const std::string *reported_path,
                                                   const std::string *old_path,
                                                   const AuditContext *audit_ctx)
{
    json json_data;
    std::string username = get_username_by_uid(e.uid);
    std::string groupname = get_groupname_by_gid(e.gid);
    AuditContext local_audit;
    const AuditContext &audit = audit_ctx ? *audit_ctx : (local_audit = resolve_audit_context(e));
    json_data["ptrace"] = json::array();
    generate_proc_trace(e.pid, json_data, e.start_time);

    json_data["host_id"] = host_id;
    json_data["domain_name"] = domain_name;
    json_data["cluster_id"] = cluster_id;
    json_data["flag"] = e.flag;
    // Guard the index: an event whose flag is outside the enum (a malformed
    // event, or a test calling convert_to_string() directly without going
    // through is_valid_event()) must not read past nr_map[]. SYS_NR_MAX is a
    // common sentinel and is always one past the last valid entry.
    json_data["syscall"] = (e.flag >= 0 && e.flag < SYS_NR_MAX)
                               ? nr_map[e.flag] : "unknown";
    // Field names below come from the kernel (BPF bpf_probe_read_str on dentry
    // names and task->comm). Sanitize before json::dump() so arbitrary non-UTF8
    // bytes never throw out of the ring-buffer callback.
    if (e.flag == SYS_rename || e.flag == SYS_renameat || e.flag == SYS_renameat2) {
        if (reported_path != nullptr && old_path != nullptr) {
            json_data["file"] = sanitize_utf8(*reported_path);
            json_data["old_file"] = sanitize_utf8(*old_path);
        } else {
            std::string oldpath;
            json_data["file"] = sanitize_utf8(get_reported_path(&e, &oldpath));
            json_data["old_file"] = sanitize_utf8(oldpath);
        }
    } else if (reported_path != nullptr) {
        json_data["file"] = sanitize_utf8(*reported_path);
    } else {
        json_data["file"] = sanitize_utf8(get_full_path(&e));
    }
    json_data["user"] = sanitize_utf8(username);
    json_data["group"] = sanitize_utf8(groupname);
    json_data["loginuid"] = audit.loginuid;
    json_data["loginuser"] = audit.loginuser;
    json_data["sessionid"] = audit.sessionid;
    json_data["tty"] = audit.tty;
    json_data["exe"] = audit.exe;
    json_data["cmdline"] = audit.cmdline;
    json_data["cmdline_truncated"] = audit.cmdline_truncated;
    json_data["pid"] = e.pid;
    json_data["inode"] = e.i_ino;
    json_data["cmd"] = sanitize_utf8(std::string(e.cmd, strnlen(e.cmd, sizeof(e.cmd))));
    const std::string &ip_user = !audit.loginuser.empty() ? audit.loginuser : username;
    json_data["loginip"] = sanitize_utf8(get_loginip_by_username(ip_user, audit.tty));
    // Final safety net: configuration-derived strings (host_id, domain_name,
    // cluster_id) are outside this function's control. Never let a serialization
    // exception escape into the ring-buffer callback.
    try {
        return json_data.dump();
    } catch (const json::exception &ex) {
        LOG_ERROR(std::string("Failed to serialize event to JSON: ") + ex.what());
        return std::string();
    }
}
bool PostData::compare_config_file_locked(const std::vector<std::string> &v,
                                          const std::string &config) const
{
    if (config.empty()) {
        return false;
    }
    const std::string key = normalize_monitor_path(config);

    if (verbose) {
        LOG_DEBUG("Comparing config file: " + config + " with " + monitor_file_path);
        if (!monitor_file_path.empty() &&
            normalize_monitor_path(monitor_file_path) == key) {
            return true;
        }
    }

    if (v.empty()) {
        return false;
    }

    for (const auto &item : v) {
        if (item == key) {
            return true;
        }
    }
    return false;
}

bool PostData::compare_config_file(const std::vector<std::string> &v, const std::string &config)
{
    if (config.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lk(config_mutex);
    return compare_config_file_locked(v, config);
}

bool PostData::match_process_name(const std::vector<std::string> &skip_processes, const std::string &cmd)
{
    if (skip_processes.empty() || cmd.empty()) {
        return false;
    }
    size_t pos = cmd.find_last_of('/');
    std::string cmd_tmp = cmd.substr(pos + 1);
    
    for (const auto &skip_cmd : skip_processes) {
        // compare skip_cmd and cmd_tmp before 15 characters

        if (skip_cmd.size() > 15 || cmd_tmp.size() > 15) {
            if (skip_cmd.compare(0, 15, cmd_tmp, 0, 15) == 0) {
                return true;
            }
        } else {
            if (skip_cmd == cmd_tmp) {
                return true;
            }
        }
        
    }
    return false;
}

bool PostData::is_valid_filename(const std::string &filename) 
{
    if (filename.empty() || filename[0] == '.') {
        return false;
    }
    return true;
}
PostData::EventMatch PostData::evaluate_event(const struct event &e)
{
    EventMatch match;
    if (e.pid == 0) {
        return match;
    }
    std::string cmd(e.cmd, strnlen(e.cmd, sizeof(e.cmd)));
    std::string fullpath;
    std::string oldpath;
    switch (e.flag) {
        case SYS_unlinkat:
        case SYS_copy_file_range:
        case SYS_write:
            fullpath = get_full_path(&e);
            if (!is_valid_filename(event_path_basename(normalize_monitor_path(fullpath)))) {
                return match;
            }
            break;
        case SYS_rename:
        case SYS_renameat:
        case SYS_renameat2:
            oldpath = get_old_full_path(&e);
            fullpath = get_full_path(&e);
            break;
        case SYS_truncate:
        case SYS_chmod:
        case SYS_chown:
            fullpath = get_full_path(&e);
            if (fullpath.empty()) {
                return match;
            }
            break;
        default:
            return match;
    }

    std::lock_guard<std::mutex> lk(config_mutex);
    if (match_process_name(skip_processes, cmd)) {
        return match;
    }
    if (e.flag == SYS_rename || e.flag == SYS_renameat || e.flag == SYS_renameat2) {
        const bool new_monitored = compare_config_file_locked(conf_list, fullpath);
        const bool old_monitored = new_monitored ? false : compare_config_file_locked(conf_list, oldpath);
        if (!new_monitored && !old_monitored) {
            return match;
        }
        match.valid = true;
        match.reported_path = new_monitored ? fullpath : oldpath;
        match.old_path = oldpath;
        return match;
    }
    if (!compare_config_file_locked(conf_list, fullpath)) {
        return match;
    }
    match.valid = true;
    match.reported_path = fullpath;
    return match;
}

bool PostData::is_valid_event(struct event &e)
{
    return evaluate_event(e).valid;
}

int  PostData::get_procinfo_by_pid_from_map(struct pinfo_t *pinfo , unsigned int &pid)
{
    int ret = bpf_map_lookup_elem(exec_map_fd, &pid, pinfo);
    if (ret != 0) {
        // Not an error: any process that exec'd before filetrace started is
        // absent from the map; fall back to /proc below.
        LOG_DEBUG("No pinfo in map for PID " + std::to_string(pid) + ", ret:" + std::to_string(ret));
        return -1;
    }
    LOG_DEBUG("Found pinfo in map for PID " + std::to_string(pid) +
              ": " + std::string(pinfo->comm));
    return 0;
}

std::vector<std::string> PostData::split_stat_line(const std::string &line)
{
    std::vector<std::string> result;
    // /proc/<pid>/stat is "pid (comm) state ppid ...". comm is wrapped in
    // parentheses and may itself contain spaces and parentheses, so locate the
    // last ')' of the line. An empty or malformed line must yield an empty
    // result: the process can exit between the open() and the read(), and an
    // exception here would escape the ring buffer callback.
    size_t comm_end = line.rfind(')');
    if (comm_end == std::string::npos) {
        return result;
    }
    size_t comm_start = line.find('(');
    if (comm_start == std::string::npos || comm_start > comm_end) {
        return result;
    }

    // first item is pid
    size_t end = line.find(' ');
    if (end == std::string::npos || end >= comm_start) {
        return result;
    }
    result.push_back(line.substr(0, end));

    // second item is comm, "(...)" inclusive
    result.push_back(line.substr(comm_start, comm_end - comm_start + 1));

    // other fields follow the closing parenthesis
    std::istringstream iss(line.substr(comm_end + 1));
    std::string token;
    while (iss >> token) {
        result.push_back(token);
    }

    return result;
}

int PostData::get_procinfo_by_pid_from_system(struct pinfo_t *pinfo ,unsigned int &pid,
                                               unsigned long long expected_start_time)
{
    char proc_path[1024];
    //get ppid and comm from /proc/<pid>/stat
    if(pid == 0 || pid > PID_MAX_LIMIT) {
        LOG_ERROR("Invalid PID: " + std::to_string(pid));
        return -1; 
    }
    snprintf(proc_path, sizeof(proc_path), "/proc/%u/stat", pid);
    std::ifstream stat_file(proc_path);

    if (!stat_file.is_open()) {
        LOG_ERROR("Failed to open stat file: " + std::string(proc_path));
        return -1;
    }
    std::string line;
    // The process can exit between open() and read(): an empty or truncated
    // line must fail this lookup instead of throwing.
    if (!std::getline(stat_file, line)) {
        LOG_DEBUG("Failed to read stat file: " + std::string(proc_path));
        return -1;
    }
    stat_file.close();

    auto fields = split_stat_line(line);
    if (fields.size() < 5) {
        LOG_ERROR(std::string(proc_path) + " content invalid.");
        return -1;
    }
    // Field 22 (index 21, after pid/comm) is starttime in clock ticks since
    // boot. It identifies this process incarnation and must match the
    // generation carried by the event before we trust /proc.
    unsigned long long proc_start = 0;
    if (expected_start_time != 0) {
        if (fields.size() <= 21) {
            LOG_ERROR(std::string(proc_path) + " has no starttime field.");
            return -1;
        }
        try {
            proc_start = std::stoull(fields[21]);
        } catch (const std::exception &ex) {
            LOG_ERROR("Failed to parse starttime from " + std::string(proc_path) +
                      ": " + ex.what());
            return -1;
        }
        // Compare at USER_HZ resolution: the event carries nanoseconds
        // (start_boottime), /proc carries ticks, and the kernel truncates to
        // ticks as well. This also tolerates a /proc-derived parent value.
        if (proc_start != nsec_to_ticks(expected_start_time)) {
            LOG_DEBUG(std::string(proc_path) +
                      " belongs to a different process (starttime mismatch).");
            return -1;
        }
    }
    // pid, comm, ppid
    try {
        pinfo->ppid = std::stoul(fields[3]);
    } catch (const std::exception &ex) {
        LOG_ERROR("Failed to parse ppid from " + std::string(proc_path) + ": " + ex.what());
        return -1;
    }
    // Fill the parent's generation as well, so the next level can still be
    // validated when the parent is absent from exec_map (e.g. it started
    // before the tracer). If /proc/<ppid> is already gone, leave 0 and the
    // next lookup will skip the check.
    pinfo->parent_start_time = 0;
    // Only needed to validate the next level; skip the extra /proc read when
    // generation checking is already disabled (expected_start_time == 0).
    if (expected_start_time != 0 && pinfo->ppid > 1) {
        char parent_path[1024];
        snprintf(parent_path, sizeof(parent_path), "/proc/%u/stat", pinfo->ppid);
        std::ifstream parent_file(parent_path);
        std::string parent_line;
        if (parent_file.is_open() && std::getline(parent_file, parent_line)) {
            auto parent_fields = split_stat_line(parent_line);
            if (parent_fields.size() > 21) {
                try {
                    pinfo->parent_start_time =
                        ticks_to_nsec(std::stoull(parent_fields[21]));
                } catch (const std::exception &) {
                    // keep 0: skip generation validation for this level
                }
            }
        }
    }
    // fields[1] is "(comm)" as printed by /proc. The parentheses are
    // delimiters, not part of the name: exec_map entries carry a bare comm,
    // so leaving them in makes the same process appear with two different
    // commands in the ptrace chain depending on which source answered.
    std::string comm = fields[1];
    if (comm.size() >= 2 && comm.front() == '(' && comm.back() == ')') {
        comm = comm.substr(1, comm.size() - 2);
    }
    strncpy(pinfo->comm, comm.c_str(), sizeof(pinfo->comm) - 1);
    pinfo->comm[sizeof(pinfo->comm) - 1] = '\0';
    return 0;
}

std::string PostData::get_username_by_uid(unsigned int &uid)
{
    struct passwd *pw = getpwuid(uid);
    if (pw) {
        return std::string(pw->pw_name);
    }
    return std::to_string(uid); 
}

std::string PostData::get_groupname_by_gid(unsigned int &gid)
{
    struct group *gr = getgrgid(gid);
    if (gr) {
        return std::string(gr->gr_name);
    }
    return std::to_string(gid);
}

std::string PostData::get_full_path(const struct event *event)
{
    std::string fullpath = event_primary_path(event);
    LOG_DEBUG("Constructed full path: " + fullpath);
    return fullpath;
}

std::string PostData::get_old_full_path(const struct event *event)
{
    std::string fullpath = event_old_path(event);
    LOG_DEBUG("Constructed old full path: " + fullpath);
    return fullpath;
}

// Path reported for an event. For renames this is the monitored side (the
// destination when it is monitored, otherwise the source), matching the JSON
// "file" field; for basename-only events it is the rebuilt path.
std::string PostData::get_reported_path(const struct event *event,
                                        std::string *old_full_path)
{
    switch (event->flag) {
        case SYS_rename:
        case SYS_renameat:
        case SYS_renameat2: {
            std::string newpath = get_full_path(event);
            std::string oldpath = get_old_full_path(event);
            if (old_full_path != nullptr) {
                *old_full_path = oldpath;
            }
            return compare_config_file(conf_list, newpath) ? newpath : oldpath;
        }
        case SYS_write:
        case SYS_unlinkat:
        case SYS_copy_file_range:
        case SYS_truncate:
        case SYS_chmod:
        case SYS_chown:
        default:
            return get_full_path(event);
    }
}

std::string PostData::get_loginip_by_username(const std::string &username,
                                              const std::string &tty)
{
    struct utmpx *up;
    std::string clientip = "127.0.0.1";
    if (username.empty()) {
        return clientip;
    }
    std::string fallback_ip;
    setutxent();
    while ((up = getutxent()) != NULL) {
        if (up->ut_type != USER_PROCESS) {
            continue;
        }
        const std::string ut_user(up->ut_user, strnlen(up->ut_user, sizeof(up->ut_user)));
        if (ut_user != username) {
            continue;
        }
        const std::string ut_host(up->ut_host, strnlen(up->ut_host, sizeof(up->ut_host)));
        if (ut_host.find('.') == std::string::npos &&
            ut_host.find(':') == std::string::npos) {
            continue;
        }
        if (!tty.empty()) {
            const std::string ut_line(up->ut_line, strnlen(up->ut_line, sizeof(up->ut_line)));
            if (ut_line == tty) {
                clientip = ut_host;
                fallback_ip.clear();
                break;
            }
            if (fallback_ip.empty()) {
                fallback_ip = ut_host;
            }
        } else {
            clientip = ut_host;
            break;
        }
    }
    endutxent();
    if (!fallback_ip.empty()) {
        return fallback_ip;
    }
    return clientip;
}
PostData::ConfigUpdateStatus PostData::update_config_impl(const json &j, std::string *err_msg)
{
    LOG_INFO("Updating configuration with JSON: " + j.dump());
    if (!j.is_object() || !j.contains("conf") || !j["conf"].is_string() ||
        !j.contains("action") || !j["action"].is_string()) {
        LOG_ERROR("JSON must contain string fields 'conf' and 'action'.");
        if (err_msg != nullptr) {
            *err_msg = "JSON must contain string fields 'conf' and 'action'";
        }
        return ConfigUpdateStatus::InvalidInput;
    }

    const std::string action = j["action"].get<std::string>();
    if (action != "add" && action != "remove") {
        LOG_ERROR("Unknown action: " + action);
        if (err_msg != nullptr) {
            *err_msg = "'action' must be 'add' or 'remove'";
        }
        return ConfigUpdateStatus::InvalidInput;
    }

    const std::string conf = normalize_monitor_path(j["conf"].get<std::string>());
    // Enforce the same normalized path rules as load_config() so unusable
    // entries never enter conf_list.
    if (!is_valid_monitor_path(conf)) {
        LOG_ERROR("Invalid monitor path in config update: " + conf);
        if (err_msg != nullptr) {
            *err_msg = "Invalid monitor path";
        }
        return ConfigUpdateStatus::InvalidInput;
    }

    // Serialize config mutations and disk persistence with reload_config()
    // while keeping config_mutex free during blocking file I/O (mkstemp,
    // write, fsync, rename) so the ring-buffer consumer is never stalled.
    std::lock_guard<std::mutex> io_lk(config_io_mutex);

    std::vector<std::string> candidate;
    json candidate_json;
    bool want_pf = false;
    {
        std::lock_guard<std::mutex> lk(config_mutex);
        candidate = conf_list;
        candidate_json = config_json_obj;
        want_pf = kernel_prefilter;
    }
    if (action == "add") {
        // Keep conf_list a set, but still persist below so a retried add can
        // repair a config file left stale by an earlier failed write.
        if (std::find(candidate.begin(), candidate.end(), conf) != candidate.end()) {
            LOG_WARN("Monitor path already configured, ignoring: " + conf);
        } else {
            candidate.push_back(conf);
        }
    } else {
        candidate.erase(std::remove(candidate.begin(), candidate.end(), conf), candidate.end());
        if (candidate.empty()) {
            LOG_ERROR("Refusing to remove last monitored path: " + conf);
            if (err_msg != nullptr) {
                *err_msg = "Cannot remove the last monitored path";
            }
            return ConfigUpdateStatus::InvalidInput;
        }
    }

    if (action == "add" && candidate_json.is_object()) {
        int disk_limit = 4;
        if (candidate_json.contains("max_dir_level") &&
            candidate_json["max_dir_level"].is_number()) {
            disk_limit = candidate_json["max_dir_level"].get<int>();
        }
        if (disk_limit <= 0) {
            disk_limit = 4;
        }
        const int level = get_dir_level(conf);
        if (level < 0 || level > disk_limit) {
            LOG_ERROR("Path exceeds persisted max_dir_level (" +
                      std::to_string(disk_limit) + "): " + conf);
            if (err_msg != nullptr) {
                *err_msg = "Monitor path exceeds persisted max_dir_level";
            }
            return ConfigUpdateStatus::InvalidInput;
        }
    }
    candidate_json["config_list"] = candidate;
    const std::string serialized = candidate_json.dump(4) + "\n";

    KernelPrefilter::PreparedUpdate prefilter_prep;
    if (prefilter_ptr != nullptr) {
        prefilter_prep = prefilter_ptr->prepare_update(
            build_prefilter_paths(candidate), want_pf);
        if (!prefilter_prep) {
            LOG_ERROR("Config update rejected: kernel prefilter failed to prepare new key set "
                      "and could not be confirmed disabled.");
            return ConfigUpdateStatus::PersistenceError;
        }
    }
    auto abort_prefilter = [&]() {
        if (prefilter_ptr != nullptr) {
            prefilter_ptr->abort_update(prefilter_prep);
        }
    };

    struct stat orig_st{};
    const bool has_orig_stat = (stat(config_json.c_str(), &orig_st) == 0);

    std::string tmp_tmpl = config_json + ".tmp.XXXXXX";
    std::vector<char> tmpl_buf(tmp_tmpl.begin(), tmp_tmpl.end());
    tmpl_buf.push_back('\0');
    const int fd = mkstemp(tmpl_buf.data());
    if (fd < 0) {
        LOG_ERROR("Could not create temporary config file for: " + config_json);
        abort_prefilter();
        return ConfigUpdateStatus::PersistenceError;
    }
    const std::string tmp_path(tmpl_buf.data());
    if (has_orig_stat) {
        if (fchmod(fd, orig_st.st_mode & 07777) != 0) {
            LOG_ERROR("Failed to preserve config file permissions on: " + tmp_path);
            close(fd);
            unlink(tmp_path.c_str());
            abort_prefilter();
            return ConfigUpdateStatus::PersistenceError;
        }
        if (fchown(fd, orig_st.st_uid, orig_st.st_gid) != 0) {
            LOG_DEBUG("Could not preserve config file ownership on: " + tmp_path);
        }
    }
    size_t total_written = 0;
    bool write_ok = true;
    while (total_written < serialized.size()) {
        ssize_t n = write(fd, serialized.data() + total_written,
                          serialized.size() - total_written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            write_ok = false;
            break;
        }
        total_written += static_cast<size_t>(n);
    }
    bool sync_ok = true;
    if (write_ok) {
        while (fsync(fd) != 0) {
            if (errno == EINTR) {
                continue;
            }
            sync_ok = false;
            break;
        }
    }
    const bool close_ok = (close(fd) == 0);
    if (!write_ok || !sync_ok || !close_ok) {
        LOG_ERROR("Failed to write or sync config file: " + tmp_path);
        unlink(tmp_path.c_str());
        abort_prefilter();
        return ConfigUpdateStatus::PersistenceError;
    }
    if (std::rename(tmp_path.c_str(), config_json.c_str()) != 0) {
        LOG_ERROR("Failed to rename " + tmp_path + " to " + config_json);
        unlink(tmp_path.c_str());
        abort_prefilter();
        return ConfigUpdateStatus::PersistenceError;
    }
    const auto slash_pos = config_json.find_last_of('/');
    const std::string parent_dir = (slash_pos == std::string::npos)
                                       ? std::string(".")
                                       : (slash_pos == 0 ? std::string("/")
                                                         : config_json.substr(0, slash_pos));
    const int dir_fd = open(parent_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        while (fsync(dir_fd) != 0) {
            if (errno == EINTR) {
                continue;
            }
            LOG_WARN("Failed to fsync config directory: " + parent_dir);
            break;
        }
        close(dir_fd);
    }

    {
        std::lock_guard<std::mutex> lk(config_mutex);
        conf_list = std::move(candidate);
        config_json_obj = std::move(candidate_json);
    }
    if (prefilter_ptr != nullptr) {
        prefilter_ptr->commit_cleanup(prefilter_prep);
    }
    LOG_INFO("Configuration updated successfully.");
    return ConfigUpdateStatus::Ok;
}

int PostData::update_config(const json &j)
{
    return update_config_impl(j) == ConfigUpdateStatus::Ok ? 0 : -1;
}

void PostData::handle_update_config_request(const std::string &body, httplib::Response &res)
{
    try {
        const json j = json::parse(body);
        std::string err_msg;
        const ConfigUpdateStatus status = update_config_impl(j, &err_msg);
        if (status == ConfigUpdateStatus::InvalidInput) {
            res.status = 400;
            res.set_content(err_msg.empty() ? "Invalid configuration update" : err_msg,
                            "text/plain");
            return;
        }
        if (status == ConfigUpdateStatus::PersistenceError) {
            res.status = 500;
            res.set_content("Failed to update configuration", "text/plain");
            return;
        }
        res.status = 200;
        res.set_content("Configuration updated successfully", "text/plain");
    } catch (const json::exception &e) {
        LOG_ERROR("Invalid configuration update JSON: " + std::string(e.what()));
        res.status = 400;
        res.set_content("Invalid JSON request", "text/plain");
    }
}

void PostData::stop_http_server()
{
    std::unique_lock<std::mutex> lk(http_server_mutex_);
    switch (http_state_) {
        case HttpServerState::Idle:
            http_state_ = HttpServerState::Stopping;
            http_server_cv_.notify_all();
            return;
        case HttpServerState::Starting:
            http_state_ = HttpServerState::Stopping;
            http_server_cv_.notify_all();
            http_server_cv_.wait(lk, [this] {
                return http_state_ == HttpServerState::Stopped;
            });
            return;
        case HttpServerState::Running:
            // Transition out of Running before calling stop() so concurrent
            // callers observe Stopping and never invoke httplib::Server::stop()
            // a second time (cpp-httplib asserts svr_sock_ != INVALID_SOCKET).
            http_state_ = HttpServerState::Stopping;
            if (http_server_ != nullptr && http_server_->is_running()) {
                http_server_->stop();
            }
            http_server_cv_.notify_all();
            return;
        case HttpServerState::Stopping:
        case HttpServerState::Stopped:
            return;
    }
}

bool PostData::is_http_server_running()
{
    std::lock_guard<std::mutex> lk(http_server_mutex_);
    return http_state_ == HttpServerState::Running &&
           http_server_ != nullptr &&
           http_server_->is_running();
}

void PostData::start_http_server()
{
    LOG_INFO("Starting HTTP Server.");
    httplib::Server svr;
    svr.Post("/filetrace", [this](const httplib::Request& req, httplib::Response& res) {
        //body {"conf": "value", "action": "add|remove"}
        handle_update_config_request(req.body, res);
    });
    svr.Get("/filetrace", [this](const httplib::Request&, httplib::Response& res) {
        json j;
        j["status"] = "ok";
        std::lock_guard<std::mutex> lk(config_mutex);
        j["conf_list"] = conf_list;
        res.set_content(j.dump(2), "application/json");
    });
    // New endpoint: return one events from event queue
    if(cache_data) {
        LOG_INFO("API monitor file status is enabled, caching events for API access.");
        svr.Get("/monitor_file_status", [this](const httplib::Request& req, httplib::Response& res) {
            int count = 10;
            auto it = req.params.find("count");
            if (it != req.params.end() && !it->second.empty()) {
                try {
                    count = std::stoi(it->second);
                } catch (const std::exception& e) {
                    LOG_ERROR("Invalid count parameter for /monitor_file_status: " + it->second + ", error: " + e.what());
                    count = 10;
                }
                if (count <= 0 || count > this->max_event_queue_size) {
                    count = 10;
                }
            }

            json event_j = get_events_from_queue(count);
            if (event_j.empty()) {
                json r;
                r["status"] = "no_event";
                res.status = 204;
                res.set_content(r.dump(2), "application/json");
                return;
            }

            json response;
            response["status"] = "ok";
            response["count"] = event_j.size();
            response["events"] = event_j;
            res.status = 200;
            res.set_content(response.dump(2), "application/json");
        });
    }
    // Acquire Idle -> Starting ownership before arming HttpServerGuard so a
    // rejected/duplicate start_http_server() call never clears an active
    // server's pointer or state.
    {
        std::lock_guard<std::mutex> lk(http_server_mutex_);
        if (http_state_ != HttpServerState::Idle) {
            if (http_state_ == HttpServerState::Stopping && http_server_ == nullptr) {
                http_state_ = HttpServerState::Stopped;
                http_server_cv_.notify_all();
            }
            return;
        }
        http_state_ = HttpServerState::Starting;
        http_server_ = &svr;
    }
    http_server_cv_.notify_all();

    struct HttpServerGuard {
        std::mutex &mtx;
        std::condition_variable &cv;
        httplib::Server *&ptr;
        HttpServerState &state;
        ~HttpServerGuard() {
            {
                std::lock_guard<std::mutex> lk(mtx);
                ptr = nullptr;
                if (state == HttpServerState::Stopping) {
                    state = HttpServerState::Stopped;
                } else {
                    // Exited without an explicit stop request (e.g. bind_to_port
                    // failed): return to Idle so this instance can retry.
                    state = HttpServerState::Idle;
                }
            }
            cv.notify_all();
        }
    } guard{http_server_mutex_, http_server_cv_, http_server_, http_state_};

    // cpp-httplib sets is_running_ = true inside listen_after_bind() right
    // before invoking new_task_queue(), and Server::stop() only closes
    // svr_sock_ when is_running_ is true. Publish Running (or consume a
    // Stopping request that arrived during bind) at this exact ready point so
    // stop() is never lost and bound sockets are never leaked.
    auto orig_task_queue = svr.new_task_queue;
    svr.new_task_queue = [this, &svr, orig_task_queue]() -> httplib::TaskQueue * {
        {
            std::lock_guard<std::mutex> lk(http_server_mutex_);
            if (http_state_ == HttpServerState::Stopping) {
                svr.stop();
            } else if (http_state_ == HttpServerState::Starting) {
                http_state_ = HttpServerState::Running;
            }
        }
        http_server_cv_.notify_all();
        return orig_task_queue();
    };

    LOG_INFO("Starting HTTP server at " + server + ":" + std::to_string(port));
    if (!svr.bind_to_port(this->server.c_str(), this->port)) {
        LOG_ERROR("Failed to bind HTTP server at " + server + ":" + std::to_string(port));
        return;
    }

    svr.listen_after_bind();
}
int PostData::get_dir_level(const std::string &path) 
{
    LOG_DEBUG("Getting dir level number for path: " + path);
    if (path.empty() || path[0] != '/') {
        return -1; 
    }
    std::string tmp_path = path;
    if(tmp_path.back() == '/'){
       tmp_path = tmp_path.substr(0, tmp_path.size() - 1);
    }
    return std::count(tmp_path.begin(), tmp_path.end(), '/'); 
}

bool PostData::is_valid_monitor_path(const std::string &path)
{
    // Normalize once here (not at each caller) so the check and the value
    // ultimately stored stay identical. get_dir_level() is called exactly once.
    const std::string normalized = normalize_monitor_path(path);
    const int level = get_dir_level(normalized);
    return level >= 0 && level <= max_dir_level;
}
json PostData::get_events_from_queue(int count)
{
    std::lock_guard<std::mutex> lk(event_queue_mutex);
    if (event_queue.empty()) {
        return json::array();
    }

    json events = json::array();
    int actual_count = std::min(count, static_cast<int>(event_queue.size()));
    for (int i = 0; i < actual_count; ++i) {
        events.push_back(event_queue.front());
        event_queue.pop();
    }
    return events;
}
bool PostData::exporter_start() 
{
    LOG_INFO("Starting Prometheus Exporter at " + exporter_address);
    if(exporter_address.empty()) {
        throw std::runtime_error("Exporter address is empty!");
    }
    try {
        exporter_ptr = new PrometheusExporter(exporter_address, cache_timeout_seconds);
    } catch (const std::exception& e) {
        LOG_ERROR("Failed to initialize Prometheus Exporter: " + std::string(e.what()));
        throw;
    }
    // store the counter returned by exporter for later use
    exporter_ptr->file_access_counter = &exporter_ptr->add_counter(
        "file_access_total",
        "File access events",
        {}
    );
    if (prefilter_collector_ != nullptr) {
        exporter_ptr->register_collectable(prefilter_collector_);
    }
    return true;
}
