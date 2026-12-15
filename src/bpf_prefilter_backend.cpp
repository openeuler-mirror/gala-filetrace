#include "bpf_prefilter_backend.hpp"
#include "logger.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include <prometheus/client_metric.h>
#include <prometheus/metric_type.h>

extern "C" {
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
}

BpfPrefilterBackend::BpfPrefilterBackend(int names_map_fd, int enabled_map_fd)
    : names_map_fd_(names_map_fd),
      enabled_map_fd_(enabled_map_fd)
{
}

int BpfPrefilterBackend::insert(const pf_name_key &k)
{
    if (names_map_fd_ < 0) {
        return -EBADF;
    }
    uint8_t val = 1;
    return bpf_map_update_elem(names_map_fd_, &k, &val, BPF_ANY);
}

int BpfPrefilterBackend::erase(const pf_name_key &k)
{
    if (names_map_fd_ < 0) {
        return -EBADF;
    }
    int rc = bpf_map_delete_elem(names_map_fd_, &k);
    if (rc != 0 && errno == ENOENT) {
        return 0;
    }
    return rc;
}

int BpfPrefilterBackend::set_enabled(bool on)
{
    if (enabled_map_fd_ < 0) {
        return -EBADF;
    }
    uint32_t key = 0;
    uint32_t val = on ? 1u : 0u;
    return bpf_map_update_elem(enabled_map_fd_, &key, &val, BPF_ANY);
}

PrefilterMetricsCollector::PrefilterMetricsCollector(
    int stats_map_fd, std::weak_ptr<const KernelPrefilter> prefilter)
    : binding_(Binding{stats_map_fd, std::move(prefilter)}),
      num_cpus_(libbpf_num_possible_cpus())
{
    if (num_cpus_ <= 0) {
        LOG_WARN("libbpf_num_possible_cpus() failed (" +
                 std::to_string(num_cpus_) +
                 "); kernel prefilter stat counters will remain at 0");
    }
}

void PrefilterMetricsCollector::detach() noexcept
{
    std::lock_guard<std::mutex> lk(mu_);
    binding_.reset();
}

std::vector<prometheus::MetricFamily> PrefilterMetricsCollector::Collect() const
{
    std::lock_guard<std::mutex> lk(mu_);
    if (!binding_) {
        return {};
    }

    const auto prefilter = binding_->prefilter.lock();
    if (!prefilter) {
        return {};
    }
    const int stats_map_fd = binding_->stats_map_fd;

    if (stats_map_fd >= 0 && num_cpus_ > 0) {
        std::vector<uint64_t> values(static_cast<size_t>(num_cpus_), 0);
        for (uint32_t idx = 0; idx < PF_STAT_MAX; ++idx) {
            std::fill(values.begin(), values.end(), 0);
            if (bpf_map_lookup_elem(stats_map_fd, &idx, values.data()) == 0) {
                uint64_t total = 0;
                for (uint64_t v : values) {
                    total += v;
                }
                last_stats_[idx] = total;
            } else {
                LOG_WARN("Failed to read pf_stats[" + std::to_string(idx) +
                         "]: " + std::strerror(errno));
            }
        }
    }

    auto make_gauge = [](const char *name, const char *help, double val) {
        prometheus::MetricFamily fam;
        fam.name = name;
        fam.help = help;
        fam.type = prometheus::MetricType::Gauge;
        prometheus::ClientMetric m;
        m.gauge.value = val;
        fam.metric.push_back(std::move(m));
        return fam;
    };

    auto make_counter = [](const char *name, const char *help, double val) {
        prometheus::MetricFamily fam;
        fam.name = name;
        fam.help = help;
        fam.type = prometheus::MetricType::Counter;
        prometheus::ClientMetric m;
        m.counter.value = val;
        fam.metric.push_back(std::move(m));
        return fam;
    };

    std::vector<prometheus::MetricFamily> out;
    out.reserve(9);
    out.push_back(make_gauge(
        "filetrace_prefilter_enabled",
        "Whether kernel-side basename prefiltering is active (1) or inactive (0)",
        prefilter->enabled() ? 1.0 : 0.0));
    out.push_back(make_gauge(
        "filetrace_prefilter_keys",
        "Number of basename keys currently installed in the kernel prefilter map",
        static_cast<double>(prefilter->key_count())));
    out.push_back(make_counter(
        "filetrace_prefilter_sync_errors_total",
        "Total kernel prefilter map or toggle synchronization errors",
        static_cast<double>(prefilter->sync_error_count())));
    out.push_back(make_counter(
        "filetrace_prefilter_lookup_total",
        "Total kernel prefilter basename lookups",
        static_cast<double>(last_stats_[PF_STAT_LOOKUP])));
    out.push_back(make_counter(
        "filetrace_prefilter_hit_total",
        "Total kernel prefilter basename lookup hits",
        static_cast<double>(last_stats_[PF_STAT_HIT])));
    out.push_back(make_counter(
        "filetrace_prefilter_drop_total",
        "Total events dropped in kernel by basename prefilter",
        static_cast<double>(last_stats_[PF_STAT_DROP])));
    out.push_back(make_counter(
        "filetrace_prefilter_bypass_total",
        "Total events that bypassed kernel prefilter",
        static_cast<double>(last_stats_[PF_STAT_BYPASS])));
    out.push_back(make_counter(
        "filetrace_ringbuf_output_total",
        "Total BPF ring buffer output attempts (including failed attempts)",
        static_cast<double>(last_stats_[PF_STAT_RB_OUTPUT])));
    out.push_back(make_counter(
        "filetrace_ringbuf_output_failed_total",
        "Total BPF ring buffer output failures",
        static_cast<double>(last_stats_[PF_STAT_RB_FAIL])));
    return out;
}
