#ifndef POST_HPP
#define POST_HPP

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>
#include <nlohmann/json.hpp>

#include "filetrace.h"

namespace httplib {
struct Response;
class Server;
} // namespace httplib

class KernelPrefilter;
class PrometheusExporter;

namespace prometheus {
class Collectable;
} // namespace prometheus

using json = nlohmann::json;

static constexpr unsigned int PID_MAX_LIMIT = 4194304;

struct AuditContext {
    long long loginuid = -1;
    std::string loginuser;
    long long sessionid = -1;
    std::string tty;
    std::string exe;
    std::string cmdline;
    bool cmdline_truncated = false;
};

class PostData {
    public:
        PostData();
        PostData(int exec_map_fd, const std::string& configFile,
                 bool verbose = false, const std::string& monitorFilePath = "",
                 KernelPrefilter *prefilter = nullptr,
                 std::shared_ptr<prometheus::Collectable> prefilter_collector = nullptr,
                 int exec_audit_map_fd = -1);
        ~PostData();
        void set_prefilter(KernelPrefilter *pf) { prefilter_ptr = pf; }
        static std::string sanitize_utf8(const std::string &s);
        static std::string normalize_tty_name(const char *raw, size_t max_len);
        static std::string format_cmdline_bytes(const char *buf, size_t len);
        static std::string decode_exec_audit_exe(const struct exec_audit_t &audit);
        static void merge_truncated_cmdline(const std::string &bpf_raw,
                                            const std::string &proc_raw,
                                            bool proc_truncated,
                                            std::string &out_cmdline,
                                            bool &out_truncated);
        static int WriteCallback(void* contents, size_t size, size_t nmemb, void* userp);
        //config items
        std::string ragdoll_api;
        std::string config_json;
        std::vector<std::string> conf_list;
        std::vector<std::string> skip_processes;
        std::string host_id;
        std::string domain_name;
        std::string cluster_id;
        std::string server; //provide set and config methods for ragdoll service
        std::string exporter_address;
        int cache_timeout_seconds = 60;
        std::string log_level;
        std::string log_file;
        bool verbose = false;
        bool cache_data = false;
        std::string monitor_file_path;
        int max_event_queue_size = 1000;
        int max_dir_level = 4;
        PrometheusExporter *exporter_ptr = nullptr;
        int port = 0;
        bool publish = false; // default is false
        bool kernel_prefilter = false;
        bool expose_cmdline_in_http = false;
        json config_json_obj;
        int http_connect_init();
        // Single entry point: validate once before dispatching any event effects.
        int process_event(struct event e);
        int load_config(const std::string& configFile);
        int reload_config();
        int reload_config(const std::string& configFile);
        std::string convert_to_string(struct event &e);
        bool is_valid_event(struct event &e);
        std::string get_username_by_uid(unsigned int &uid);
        std::string get_groupname_by_gid(unsigned int &gid);
        int get_procinfo_by_pid_from_map(struct pinfo_t *pinfo, unsigned int &pid);
        int get_procinfo_by_pid_from_system(struct pinfo_t *pinfo, unsigned int &pid,
                                            unsigned long long expected_start_time = 0);
        void generate_proc_trace(unsigned int &pid, json &json_data,
                                 unsigned long long start_time = 0);
        void add_ptrace(json& j, const std::string cmd, int pid);
        std::string get_full_path(const struct event *event);
        std::string get_old_full_path(const struct event *event);
        std::string get_reported_path(const struct event *event,
                                      std::string *old_full_path = nullptr);
        std::string get_loginip_by_username(const std::string &username,
                                            const std::string &tty = "");
        std::vector<std::string> split_stat_line(const std::string &line);
        void start_http_server();
        void stop_http_server();
        bool is_http_server_running();
        void handle_update_config_request(const std::string &body, httplib::Response &res);
        int update_config(const json &j);
        bool is_valid_ip(const std::string& ip);
        bool compare_config_file(const std::vector<std::string> &v, const std::string &config);
        bool match_process_name(const std::vector<std::string> &skip_processes, const std::string &cmd);
        int get_dir_level(const std::string &path);
        // Single source of truth for monitor-path validation, shared by
        // load_config, update_config and handle_update_config_request so the
        // rules cannot drift apart.
        bool is_valid_monitor_path(const std::string &path);
        bool exporter_start();
        json get_events_from_queue(int count = 10);
        bool is_valid_filename(const std::string &filename);
        AuditContext resolve_audit_context(const struct event &e);
        // Exposed for unit tests: the test-only constructor has no exporter or
        // eBPF state, so tests cannot reach this through process_event().
        void cache_event(const struct event *event, const AuditContext *audit_ctx = nullptr);
    private:
        enum class ConfigUpdateStatus {
            Ok = 0,
            InvalidInput = 1,
            PersistenceError = 2,
        };
        struct EventMatch {
            bool valid = false;
            std::string reported_path;
            std::string old_path;
        };
        ConfigUpdateStatus update_config_impl(const json &j, std::string *err_msg = nullptr);
        EventMatch evaluate_event(const struct event &e);
        bool compare_config_file_locked(const std::vector<std::string> &v,
                                        const std::string &config) const;
        std::string convert_to_string_with_paths(struct event &e,
                                                 const std::string *reported_path,
                                                 const std::string *old_path,
                                                 const AuditContext *audit_ctx = nullptr);
        int send(struct event e, const std::string &reported_path,
                 const std::string &old_path,
                 const AuditContext *audit_ctx = nullptr);
        void print_event(const struct event *event,
                         const AuditContext *audit_ctx = nullptr);
        std::vector<std::string> build_prefilter_paths(const std::vector<std::string> &paths) const;
        void publish_worker_loop();
        // Stops and joins the HTTP and publisher workers. Used by the
        // destructor and by the constructor's exception handler: a partially
        // constructed object never runs ~PostData(), and a joinable thread
        // member would call std::terminate() during unwinding.
        void shutdown_threads();

        int exec_map_fd = -1;
        int exec_audit_map_fd_ = -1;
        size_t log_size = 0;

        // Queue for storing events (FIFO) - protected by mutex
        std::queue<json> event_queue;
        std::mutex event_queue_mutex;
        // Lock order: config_io_mutex -> config_mutex.
        // config_io_mutex serializes disk read/write and state transitions in
        // reload_config() and update_config_impl(); config_mutex only guards
        // fast in-memory reads and commits so disk I/O (e.g. fsync) never
        // blocks the ring-buffer event consumer.
        std::mutex config_io_mutex;
        std::mutex config_mutex;

        // Publishing is decoupled from the ring buffer consumer through a bounded
        // FIFO: a slow or unreachable ragdoll endpoint must not stall event
        // consumption (the ring buffer would overflow and drop events silently).
        size_t max_publish_queue_size = 10000;
        std::queue<std::string> publish_queue;
        std::mutex publish_queue_mutex;
        std::condition_variable publish_cv;
        std::thread publish_thread;
        std::atomic<bool> stop_publish_thread{false};
        std::atomic<bool> publish_worker_ok{true};
        bool curl_global_inited = false;
        size_t publish_dropped_count = 0;
        std::chrono::steady_clock::time_point last_publish_drop_log{};

        enum class HttpServerState {
            Idle,
            Starting,
            Running,
            Stopping,
            Stopped
        };
        std::mutex http_server_mutex_;
        std::condition_variable http_server_cv_;
        HttpServerState http_state_ = HttpServerState::Idle;
        httplib::Server *http_server_ = nullptr;
        std::thread http_server_thread_;

        KernelPrefilter *prefilter_ptr = nullptr;
        std::shared_ptr<prometheus::Collectable> prefilter_collector_;
};
#endif
