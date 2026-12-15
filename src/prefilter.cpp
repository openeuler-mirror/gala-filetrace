#include "prefilter.hpp"

#include <algorithm>

bool make_prefilter_key(const std::string &path, pf_name_key &out)
{
    std::string norm = normalize_monitor_path(path);
    if (norm.empty() || norm == "/") {
        return false;
    }

    std::string base = event_path_basename(norm);
    if (base.empty()) {
        return false;
    }

    std::memset(&out, 0, sizeof(out));
    size_t copy_len = std::min<size_t>(base.size(), PF_NAME_LEN - 1);
    std::memcpy(out.name, base.data(), copy_len);
    return true;
}

KernelPrefilter::KernelPrefilter(PrefilterBackend &backend)
    : backend_(backend)
{
}

KernelPrefilter::PreparedUpdate KernelPrefilter::prepare_update(
    const std::vector<std::string> &effective_paths,
    bool want_enabled)
{
    std::lock_guard<std::mutex> lk(state_mutex_);
    pending_remove_keys_.clear();
    pending_generation_ = 0;

    std::set<pf_name_key, PrefilterKeyLess> desired_keys;
    if (want_enabled) {
        for (const auto &path : effective_paths) {
            pf_name_key key;
            if (make_prefilter_key(path, key)) {
                desired_keys.insert(key);
            }
        }
    }

    if (!want_enabled || desired_keys.empty()) {
        if (state_ == PrefilterState::Active || !kernel_disabled_confirmed_) {
            if (backend_.set_enabled(false) != 0) {
                ++sync_errors_;
                kernel_disabled_confirmed_ = false;
                state_ = PrefilterState::Faulted;
                return {false, 0};
            }
            kernel_disabled_confirmed_ = true;
            state_ = PrefilterState::Disabled;
        } else {
            state_ = PrefilterState::Disabled;
        }
        return {true, 0};
    }

    if (state_ == PrefilterState::Faulted && !kernel_disabled_confirmed_) {
        if (backend_.set_enabled(false) == 0) {
            kernel_disabled_confirmed_ = true;
        } else {
            ++sync_errors_;
        }
    }

    if (state_ != PrefilterState::Active && kernel_disabled_confirmed_) {
        for (auto it = installed_keys_.begin(); it != installed_keys_.end(); ) {
            if (desired_keys.find(*it) == desired_keys.end()) {
                if (backend_.erase(*it) == 0) {
                    it = installed_keys_.erase(it);
                } else {
                    ++sync_errors_;
                    ++it;
                }
            } else {
                ++it;
            }
        }
    }

    for (const auto &k : desired_keys) {
        if (installed_keys_.find(k) != installed_keys_.end()) {
            continue;
        }
        if (backend_.insert(k) != 0) {
            ++sync_errors_;
            if (state_ == PrefilterState::Active || !kernel_disabled_confirmed_) {
                if (backend_.set_enabled(false) == 0) {
                    kernel_disabled_confirmed_ = true;
                } else {
                    ++sync_errors_;
                    kernel_disabled_confirmed_ = false;
                }
            }
            state_ = PrefilterState::Faulted;
            pending_remove_keys_.clear();
            pending_generation_ = 0;
            return {kernel_disabled_confirmed_, 0};
        }
        installed_keys_.insert(k);
    }

    for (const auto &k : installed_keys_) {
        if (desired_keys.find(k) == desired_keys.end()) {
            pending_remove_keys_.push_back(k);
        }
    }
    const uint64_t gen = ++generation_counter_;
    pending_generation_ = gen;
    return {true, gen};
}

void KernelPrefilter::commit_cleanup(const PreparedUpdate &update)
{
    std::lock_guard<std::mutex> lk(state_mutex_);
    if (!update.ok || update.generation == 0 ||
        update.generation != pending_generation_) {
        return;
    }

    for (const auto &k : pending_remove_keys_) {
        if (backend_.erase(k) == 0) {
            installed_keys_.erase(k);
        } else {
            ++sync_errors_;
        }
    }
    pending_remove_keys_.clear();

    if (state_ != PrefilterState::Active) {
        if (backend_.set_enabled(true) == 0) {
            kernel_disabled_confirmed_ = false;
            state_ = PrefilterState::Active;
        } else {
            ++sync_errors_;
            state_ = PrefilterState::Faulted;
        }
    }
    pending_generation_ = 0;
}
