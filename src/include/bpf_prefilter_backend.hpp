#ifndef BPF_PREFILTER_BACKEND_HPP
#define BPF_PREFILTER_BACKEND_HPP

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#include <prometheus/collectable.h>
#include <prometheus/metric_family.h>

#include "prefilter.hpp"

class BpfPrefilterBackend : public PrefilterBackend {
public:
    BpfPrefilterBackend(int names_map_fd, int enabled_map_fd);

    int insert(const pf_name_key &k) override;
    int erase(const pf_name_key &k) override;
    int set_enabled(bool on) override;

private:
    int names_map_fd_;
    int enabled_map_fd_;
};

class PrefilterMetricsCollector : public prometheus::Collectable {
public:
    PrefilterMetricsCollector(int stats_map_fd,
                              std::weak_ptr<const KernelPrefilter> prefilter);

    void detach() noexcept;
    std::vector<prometheus::MetricFamily> Collect() const override;

private:
    struct Binding {
        int stats_map_fd;
        std::weak_ptr<const KernelPrefilter> prefilter;
    };

    std::optional<Binding> binding_;
    int num_cpus_;
    mutable std::mutex mu_;
    mutable std::array<uint64_t, PF_STAT_MAX> last_stats_{};
};

#endif // BPF_PREFILTER_BACKEND_HPP
