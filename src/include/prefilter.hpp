#ifndef PREFILTER_HPP
#define PREFILTER_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "filetrace.h"
#include "event_path.hpp"

struct PrefilterKeyLess {
    bool operator()(const pf_name_key &a, const pf_name_key &b) const
    {
        return std::memcmp(a.name, b.name, PF_NAME_LEN) < 0;
    }
};

bool make_prefilter_key(const std::string &path, pf_name_key &out);

enum class PrefilterState {
    Disabled,
    Active,
    Faulted,
};

struct PrefilterBackend {
    virtual int insert(const pf_name_key &k) = 0;
    virtual int erase(const pf_name_key &k) = 0;
    virtual int set_enabled(bool on) = 0;
    virtual ~PrefilterBackend() = default;
};

class KernelPrefilter {
public:
    struct PreparedUpdate {
        bool ok = false;
        uint64_t generation = 0;

        explicit operator bool() const noexcept { return ok; }
    };

    explicit KernelPrefilter(PrefilterBackend &backend);

    [[nodiscard]] PreparedUpdate prepare_update(
        const std::vector<std::string> &effective_paths,
        bool want_enabled);
    void commit_cleanup(const PreparedUpdate &update);

    void abort_update(const PreparedUpdate &update)
    {
        std::lock_guard<std::mutex> lk(state_mutex_);
        if (update.generation == 0 || update.generation != pending_generation_) {
            return;
        }
        pending_remove_keys_.clear();
        pending_generation_ = 0;
    }

    PrefilterState state() const
    {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_;
    }

    bool enabled() const
    {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return state_ == PrefilterState::Active ||
               (state_ == PrefilterState::Faulted && !kernel_disabled_confirmed_);
    }

    size_t key_count() const
    {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return installed_keys_.size();
    }

    uint64_t sync_error_count() const
    {
        std::lock_guard<std::mutex> lk(state_mutex_);
        return sync_errors_;
    }

private:
    PrefilterBackend &backend_;
    mutable std::mutex state_mutex_;
    PrefilterState state_ = PrefilterState::Disabled;
    bool kernel_disabled_confirmed_ = true;
    std::set<pf_name_key, PrefilterKeyLess> installed_keys_;
    std::vector<pf_name_key> pending_remove_keys_;
    uint64_t generation_counter_ = 0;
    uint64_t pending_generation_ = 0;
    uint64_t sync_errors_ = 0;
};

#endif // PREFILTER_HPP
