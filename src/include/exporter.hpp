#ifndef EXPORTER_HPP
#define EXPORTER_HPP

#include <iostream>
#include <memory>
#include <string>
#include <map>
#include <thread>
#include <chrono>
#include <atomic>
#include <mutex>
#include <functional>
#include <ctime>

#include <prometheus/collectable.h>
#include <prometheus/registry.h>
#include <prometheus/exposer.h>
#include <prometheus/counter.h>
#include <prometheus/gauge.h>
#include <prometheus/family.h>
#include <prometheus/histogram.h>
#include <prometheus/summary.h>
#include "logger.hpp"
#include "filetrace.h"

class PrometheusExporter {
public:
    using ClockFn = std::function<std::time_t()>;
    PrometheusExporter(const std::string& address, int cache_timeout_seconds,
                       ClockFn clock_fn = {});
    ~PrometheusExporter();
    prometheus::Counter& add_counter(const std::string& name,
                                    const std::string& help,
                                    const std::map<std::string, std::string>& labels = {});

    prometheus::Gauge& add_gauge(const std::string& name,
                                const std::string& help,
                                const std::map<std::string, std::string>& labels = {});

    prometheus::Histogram& add_histogram(const std::string& name,
                                        const std::string& help,
                                        const prometheus::Histogram::BucketBoundaries& buckets,
                                        const std::map<std::string, std::string>& labels = {});

    void inc_counter(prometheus::Counter& counter, double v = 1.0);
    void register_collectable(std::weak_ptr<prometheus::Collectable> collectable);
    void unregister_collectable(const std::weak_ptr<prometheus::Collectable>& collectable);
    std::shared_ptr<prometheus::Registry> registry;
    void set_metrics(struct event& e, const std::string& reported_file = std::string());
    prometheus::Counter* file_access_counter = nullptr;
    // Number of info-gauge series ever registered. Exposed so tests can prove
    // that repeated identical events reuse a series (no re-registration churn).
    size_t gauge_series_add_count = 0;
    // Number of last-access series ever registered (separate timestamp metric).
    size_t last_access_series_add_count = 0;
    // Hard cap on live identities, so Prometheus cardinality stays bounded even
    // if a very high number of distinct (process,file) tuples appear inside one
    // cache-timeout window. When exceeded, the least-recently-updated identity
    // is evicted. 0 disables the cap. Exposed so tests can exercise eviction.
    size_t max_series = 4096;
    // Number of series removed by the capacity cap (observable in tests).
    size_t evicted_series_count = 0;
    // Test-only view of the live identity count (cache internals are private).
    size_t gauge_cache_size_for_test() const { return gauge_cache.size(); }
    std::string get_full_path(const struct event *event);
    //loop to check cache timeout every minute
    void task_gauge_cache_timeout();
    int cache_timeout_seconds;
    std::atomic<bool> stop_thread_{false};
    std::thread cache_timeout_thread_;
    void stop_cache_timeout_thread();
private:
    // Build a canonical cache key from the full, ts-free label set. The key is
    // the series identity, so a hit always means the labels are identical and
    // the hot path is a plain Set() -- the series is never Remove+Add churned.
    static std::string make_series_key(const std::map<std::string, std::string>& labels);
    // Remove one identity (info + last-access series + timestamp entry) from
    // the families and the caches. Caller must hold gauge_cache_mutex.
    void evict_series_locked(const std::string& key);

    std::time_t now_seconds() const { return clock_fn_(); }
    ClockFn clock_fn_;
    std::unique_ptr<prometheus::Exposer> exposer;
    prometheus::Family<prometheus::Gauge>* info_gauge_family = nullptr;
    // The last-access time is a metric VALUE in its own right (never a label),
    // so observing "when" does not multiply cardinality. Same stable labels as
    // the info gauge; one series per identity, pruned by the same timeout.
    prometheus::Family<prometheus::Gauge>* last_access_family = nullptr;
    //std::map<std::string, prometheus::Counter*> op_counter_cache;
    std::map<std::string, prometheus::Gauge*> gauge_cache;
    std::map<std::string, prometheus::Gauge*> last_access_cache;
    std::map<std::string, std::string> gauge_cache_timestamps;
    std::mutex gauge_cache_mutex;
};
#endif // EXPORTER_HPP
