#undef NDEBUG  // keep every assert active even if built with -DNDEBUG
#include <cassert>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "prefilter.hpp"

namespace {

struct RecordedOp {
    enum class Kind { Insert, Erase, SetEnabled };
    Kind kind;
    pf_name_key key{};
    bool enabled_val = false;
    int rc = 0;
};

struct FakePrefilterBackend : public PrefilterBackend {
    size_t max_entries = 4096;
    std::set<pf_name_key, PrefilterKeyLess> entries;
    bool enabled = false;
    std::vector<RecordedOp> ops;

    int fail_insert_remaining = 0;
    int fail_erase_remaining = 0;
    int fail_enable_remaining = 0;
    int fail_disable_remaining = 0;

    std::function<void(const FakePrefilterBackend &)> invariant_hook;

    int insert(const pf_name_key &k) override
    {
        int rc = 0;
        if (fail_insert_remaining > 0) {
            --fail_insert_remaining;
            rc = -1;
        } else if (entries.find(k) == entries.end() && entries.size() >= max_entries) {
            rc = -7;  // -E2BIG
        } else {
            entries.insert(k);
        }
        ops.push_back({RecordedOp::Kind::Insert, k, false, rc});
        if (invariant_hook) {
            invariant_hook(*this);
        }
        return rc;
    }

    int erase(const pf_name_key &k) override
    {
        int rc = 0;
        if (fail_erase_remaining > 0) {
            --fail_erase_remaining;
            rc = -1;
        } else {
            entries.erase(k);
        }
        ops.push_back({RecordedOp::Kind::Erase, k, false, rc});
        if (invariant_hook) {
            invariant_hook(*this);
        }
        return rc;
    }

    int set_enabled(bool on) override
    {
        int rc = 0;
        if (on && fail_enable_remaining > 0) {
            --fail_enable_remaining;
            rc = -1;
        } else if (!on && fail_disable_remaining > 0) {
            --fail_disable_remaining;
            rc = -1;
        } else {
            enabled = on;
        }
        pf_name_key empty{};
        ops.push_back({RecordedOp::Kind::SetEnabled, empty, on, rc});
        if (invariant_hook) {
            invariant_hook(*this);
        }
        return rc;
    }

    bool contains_path(const std::string &path) const
    {
        pf_name_key k;
        assert(make_prefilter_key(path, k));
        return entries.find(k) != entries.end();
    }

    size_t count_ops(RecordedOp::Kind kind) const
    {
        size_t n = 0;
        for (const auto &op : ops) {
            if (op.kind == kind) {
                ++n;
            }
        }
        return n;
    }
};

static void assert_active_invariant(const FakePrefilterBackend &backend,
                                    const std::vector<std::string> &published_paths)
{
    if (!backend.enabled) {
        return;
    }
    for (const auto &path : published_paths) {
        pf_name_key k;
        if (make_prefilter_key(path, k)) {
            assert(backend.entries.find(k) != backend.entries.end());
        }
    }
}

static bool key_equals(const pf_name_key &a, const pf_name_key &b)
{
    return std::memcmp(a.name, b.name, PF_NAME_LEN) == 0;
}

static void assert_key_exact(const pf_name_key &k, const std::string &expected_bytes)
{
    assert(expected_bytes.size() <= PF_NAME_LEN - 1);
    assert(std::memcmp(k.name, expected_bytes.data(), expected_bytes.size()) == 0);
    for (size_t i = expected_bytes.size(); i < PF_NAME_LEN; ++i) {
        assert(k.name[i] == '\0');
    }
}

static void test_key_extraction_and_abi()
{
    static_assert(sizeof(pf_name_key) == 64, "pf_name_key must be 64 bytes");
    static_assert(PF_NAME_LEN == 64, "PF_NAME_LEN must be 64");

    // Lengths 1, 62, 63, 64, 65, 255: truncation + zero padding.
    const size_t lens[] = {1, 62, 63, 64, 65, 255};
    for (size_t len : lens) {
        std::string base(len, 'a');
        base[0] = 'x';
        if (len > 1) {
            base[len - 1] = 'z';
        }
        pf_name_key out;
        std::memset(&out, 0xAA, sizeof(out));
        assert(make_prefilter_key("/dir/" + base, out));
        std::string expected = base.substr(0, std::min<size_t>(len, PF_NAME_LEN - 1));
        assert_key_exact(out, expected);
    }

    // Multi-byte UTF-8 crossing the 63-byte boundary (61 ASCII + 3-byte UTF-8).
    {
        std::string utf8_base(61, 'a');
        utf8_base.append("\xE4\xB8\xAD", 3);  // U+4E2D, total 64 bytes
        pf_name_key out;
        std::memset(&out, 0x55, sizeof(out));
        assert(make_prefilter_key("/tmp/" + utf8_base, out));
        std::string expected(61, 'a');
        expected.append("\xE4\xB8", 2);  // byte-level truncation at 63 bytes
        assert_key_exact(out, expected);
    }

    // Repeated/trailing slashes normalized, and bare relative name works.
    {
        pf_name_key k1, k2, k3;
        assert(make_prefilter_key("///etc///hosts///", k1));
        assert(make_prefilter_key("/etc/hosts", k2));
        assert(make_prefilter_key("hosts", k3));
        assert(key_equals(k1, k2));
        assert(key_equals(k2, k3));
        assert_key_exact(k1, "hosts");
    }

    // Root and empty paths are skipped.
    {
        pf_name_key out;
        assert(!make_prefilter_key("", out));
        assert(!make_prefilter_key("/", out));
        assert(!make_prefilter_key("///", out));
    }

    std::cout << "test_key_extraction_and_abi passed" << std::endl;
}

static void test_shared_key_deduplication()
{
    FakePrefilterBackend backend;
    KernelPrefilter pf(backend);

    // Two paths sharing the same 63-byte basename prefix.
    std::string prefix63(63, 'p');
    std::string p_long1 = "/dir1/" + prefix63 + "_tail1";
    std::string p_long2 = "/dir2/" + prefix63 + "_tail2";

    // Same basename in different dirs + duplicate path variants (-f + conf_list).
    std::vector<std::string> paths = {
        p_long1, p_long2,
        "/etc/hosts", "/var/hosts", "/etc/hosts/"
    };

    {
        const auto prep = pf.prepare_update(paths, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }

    assert(pf.state() == PrefilterState::Active);
    assert(pf.enabled());
    assert(pf.key_count() == 2);
    assert(backend.entries.size() == 2);
    assert(backend.contains_path(p_long1));
    assert(backend.contains_path("/etc/hosts"));

    // Deleting one path from each shared group keeps both keys installed.
    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({p_long2, "/var/hosts"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }

    assert(pf.state() == PrefilterState::Active);
    assert(pf.key_count() == 2);
    assert(backend.entries.size() == 2);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);
    assert(backend.count_ops(RecordedOp::Kind::Insert) == 0);

    // Deleting all paths of one group erases its key; the other stays.
    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({"/var/hosts"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }

    assert(pf.state() == PrefilterState::Active);
    assert(pf.key_count() == 1);
    assert(backend.entries.size() == 1);
    assert(!backend.contains_path(p_long1));
    assert(backend.contains_path("/var/hosts"));
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 1);

    std::cout << "test_shared_key_deduplication passed" << std::endl;
}

static void test_two_phase_ordering_and_abort()
{
    FakePrefilterBackend backend;
    std::vector<std::string> published = {"/dir/a", "/dir/b"};
    backend.invariant_hook = [&published](const FakePrefilterBackend &b) {
        assert_active_invariant(b, published);
    };

    KernelPrefilter pf(backend);
    {
        const auto prep = pf.prepare_update(published, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(backend.entries.size() == 2);

    // Phase 1: {A, B} -> {B, C}: only insert(C) occurs before swap.
    backend.ops.clear();
    std::vector<std::string> next_cfg = {"/dir/b", "/dir/c"};
    const auto prep_next = pf.prepare_update(next_cfg, true);
    assert(prep_next);

    assert(backend.enabled);
    assert(backend.entries.size() == 3);
    assert(backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));
    assert(backend.contains_path("/dir/c"));
    assert(backend.count_ops(RecordedOp::Kind::Insert) == 1);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Caller publishes new config, then commits cleanup.
    published = next_cfg;
    pf.commit_cleanup(prep_next);

    assert(backend.enabled);
    assert(backend.entries.size() == 2);
    assert(!backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));
    assert(backend.contains_path("/dir/c"));
    assert(backend.ops.size() == 2);
    assert(backend.ops[0].kind == RecordedOp::Kind::Insert);
    assert(backend.ops[1].kind == RecordedOp::Kind::Erase);

    // abort_update() keeps newly inserted key and does not erase old keys.
    backend.ops.clear();
    const auto prep_abort = pf.prepare_update({"/dir/c", "/dir/d"}, true);
    assert(prep_abort);
    assert(backend.entries.size() == 3);
    assert(backend.contains_path("/dir/d"));

    pf.abort_update(prep_abort);
    pf.commit_cleanup(prep_abort);  // must be a no-op after abort

    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(backend.entries.size() == 3);
    assert(backend.contains_path("/dir/b"));
    assert(backend.contains_path("/dir/c"));
    assert(backend.contains_path("/dir/d"));
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Next update to published {B, C} cleans up leftover D.
    {
        const auto prep = pf.prepare_update(published, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(backend.entries.size() == 2);
    assert(!backend.contains_path("/dir/d"));

    std::cout << "test_two_phase_ordering_and_abort passed" << std::endl;
}

static void test_disable_safety()
{
    FakePrefilterBackend backend;
    KernelPrefilter pf(backend);

    {
        const auto prep = pf.prepare_update({"/dir/a", "/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(backend.entries.size() == 2);

    // Active -> Disabled calls set_enabled(false) and does NOT erase keys.
    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({}, false);
        assert(prep);
        pf.commit_cleanup(prep);
    }

    assert(pf.state() == PrefilterState::Disabled);
    assert(!pf.enabled());
    assert(!backend.enabled);
    assert(pf.key_count() == 2);
    assert(backend.entries.size() == 2);
    assert(backend.count_ops(RecordedOp::Kind::SetEnabled) == 1);
    assert(backend.ops[0].enabled_val == false);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Re-enable with subset {A}: while Disabled, stale key B is erased before enable.
    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({"/dir/a"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 1);
    assert(backend.entries.size() == 1);
    assert(backend.contains_path("/dir/a"));

    // Active -> Disabled when set_enabled(false) fails -> Faulted, returns false so caller
    // refuses to publish a potentially expanded config while kernel prefilter is still on.
    backend.ops.clear();
    backend.fail_disable_remaining = 1;
    assert(!pf.prepare_update({}, false));
    assert(pf.state() == PrefilterState::Faulted);
    assert(backend.enabled);
    assert(pf.enabled());
    assert(pf.sync_error_count() == 1);
    assert(pf.key_count() == 1);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Faulted (unconfirmed disable) -> Disabled retries set_enabled(false) and succeeds.
    backend.ops.clear();
    assert(pf.prepare_update({}, false));
    assert(pf.state() == PrefilterState::Disabled);
    assert(!backend.enabled);
    assert(backend.count_ops(RecordedOp::Kind::SetEnabled) == 1);
    assert(backend.ops[0].enabled_val == false);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Already Disabled (confirmed) -> want_enabled=false makes no backend calls.
    backend.ops.clear();
    assert(pf.prepare_update({}, false));
    assert(pf.state() == PrefilterState::Disabled);
    assert(!backend.enabled);
    assert(backend.ops.empty());

    std::cout << "test_disable_safety passed" << std::endl;
}

static std::vector<std::string> make_numbered_paths(size_t start, size_t count)
{
    std::vector<std::string> paths;
    paths.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        paths.push_back("/mnt/f_" + std::to_string(start + i));
    }
    return paths;
}

static void test_full_table_and_fault_recovery()
{
    FakePrefilterBackend backend;
    backend.max_entries = 4096;
    std::vector<std::string> published;
    backend.invariant_hook = [&published](const FakePrefilterBackend &b) {
        assert_active_invariant(b, published);
    };

    KernelPrefilter pf(backend);

    // 4095 unique keys -> Active.
    std::vector<std::string> paths_4095 = make_numbered_paths(0, 4095);
    {
        const auto prep = pf.prepare_update(paths_4095, true);
        assert(prep);
        published = paths_4095;
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(pf.key_count() == 4095);
    assert(backend.entries.size() == 4095);
    assert(pf.sync_error_count() == 0);

    // 4096 unique keys -> Active.
    std::vector<std::string> paths_4096 = make_numbered_paths(0, 4096);
    {
        const auto prep = pf.prepare_update(paths_4096, true);
        assert(prep);
        published = paths_4096;
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(pf.key_count() == 4096);
    assert(backend.entries.size() == 4096);
    assert(pf.sync_error_count() == 0);

    // 4097 unique keys while Active -> insert fails -> immediate set_enabled(false) succeeds
    // -> returns true (safe to publish in degraded/pass-through Faulted mode).
    backend.ops.clear();
    std::vector<std::string> paths_4097 = make_numbered_paths(0, 4097);
    const auto prep_4097 = pf.prepare_update(paths_4097, true);
    assert(prep_4097);
    assert(pf.state() == PrefilterState::Faulted);
    assert(!pf.enabled());
    assert(!backend.enabled);
    assert(pf.sync_error_count() == 1);
    assert(pf.key_count() == 4096);
    assert(backend.entries.size() == 4096);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);
    published = paths_4097;
    pf.commit_cleanup(prep_4097);
    assert(pf.state() == PrefilterState::Faulted);
    assert(!backend.enabled);

    // Recovery from Faulted: update back to 4096 keys (shifted range 100..4195).
    // Because state != Active, stale keys are erased first so 4096 new keys fit.
    std::vector<std::string> recovered_4096 = make_numbered_paths(100, 4096);
    {
        const auto prep = pf.prepare_update(recovered_4096, true);
        assert(prep);
        published = recovered_4096;
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 4096);
    assert(backend.entries.size() == 4096);
    assert(pf.sync_error_count() == 1);

    // Full-table equal-size replacement while Active (4096 -> 4096 with 1 swapped key):
    // Requires 4097th slot during prepare -> insert fails -> set_enabled(false) succeeds -> Faulted.
    std::vector<std::string> swapped_4096 = make_numbered_paths(101, 4096);
    backend.ops.clear();
    const auto prep_swapped = pf.prepare_update(swapped_4096, true);
    assert(prep_swapped);
    assert(pf.state() == PrefilterState::Faulted);
    assert(!backend.enabled);
    assert(pf.sync_error_count() == 2);
    assert(backend.entries.size() == 4096);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);
    published = swapped_4096;
    pf.commit_cleanup(prep_swapped);
    assert(pf.state() == PrefilterState::Faulted);

    // Subsequent update to the same swapped_4096 recovers to Active.
    {
        const auto prep = pf.prepare_update(swapped_4096, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 4096);
    assert(backend.entries.size() == 4096);
    assert(!backend.contains_path("/mnt/f_100"));
    assert(backend.contains_path("/mnt/f_4196"));

    std::cout << "test_full_table_and_fault_recovery passed" << std::endl;
}

static void test_erase_and_enable_error_handling()
{
    FakePrefilterBackend backend;
    KernelPrefilter pf(backend);

    // set_enabled(true) failure in commit_cleanup -> Faulted + error counted.
    backend.fail_enable_remaining = 1;
    {
        const auto prep = pf.prepare_update({"/dir/a", "/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Faulted);
    assert(!backend.enabled);
    assert(!pf.enabled());
    assert(pf.sync_error_count() == 1);
    assert(pf.key_count() == 2);

    // Retry succeeds -> Active.
    {
        const auto prep = pf.prepare_update({"/dir/a", "/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.sync_error_count() == 1);

    // erase failure in commit_cleanup: increments sync_error_count, keeps key for retry.
    backend.fail_erase_remaining = 1;
    {
        const auto prep = pf.prepare_update({"/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(pf.sync_error_count() == 2);
    assert(pf.key_count() == 2);
    assert(backend.contains_path("/dir/a"));

    // Subsequent update retries erase and succeeds.
    {
        const auto prep = pf.prepare_update({"/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(pf.sync_error_count() == 2);
    assert(pf.key_count() == 1);
    assert(!backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));

    // insert failure + set_enabled(false) failure while Active counts both errors,
    // leaves backend.enabled true, and returns false so callers reject publishing.
    backend.fail_insert_remaining = 1;
    backend.fail_disable_remaining = 1;
    assert(!pf.prepare_update({"/dir/b", "/dir/c"}, true));
    assert(pf.state() == PrefilterState::Faulted);
    assert(backend.enabled);
    assert(pf.enabled());
    assert(pf.sync_error_count() == 4);

    std::cout << "test_erase_and_enable_error_handling passed" << std::endl;
}

static void test_disable_failure_blocks_stale_key_erasure_until_confirmed()
{
    FakePrefilterBackend backend;
    std::vector<std::string> published = {"/dir/a", "/dir/b"};
    backend.invariant_hook = [&published](const FakePrefilterBackend &b) {
        assert_active_invariant(b, published);
    };

    KernelPrefilter pf(backend);
    {
        const auto prep = pf.prepare_update(published, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(backend.entries.size() == 2);

    // insert() fails AND set_enabled(false) fails: backend remains enabled, keys remain intact,
    // and prepare_update returns false so callers do not publish the incomplete config.
    backend.ops.clear();
    backend.fail_insert_remaining = 1;
    backend.fail_disable_remaining = 1;
    assert(!pf.prepare_update({"/dir/a", "/dir/b", "/dir/c"}, true));
    assert(pf.state() == PrefilterState::Faulted);
    assert(backend.enabled);
    assert(pf.enabled());
    assert(pf.sync_error_count() == 2);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);
    assert(backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));

    // Subsequent prepare_update with a disjoint key set while set_enabled(false) still fails:
    // must NOT erase existing keys before disable is confirmed, and returns true because
    // the new key /dir/d was successfully installed alongside the old keys.
    backend.ops.clear();
    backend.fail_disable_remaining = 1;
    const auto prep_d = pf.prepare_update({"/dir/d"}, true);
    assert(prep_d);
    assert(backend.enabled);
    assert(pf.sync_error_count() == 3);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);
    assert(backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));
    assert(backend.contains_path("/dir/d"));
    pf.abort_update(prep_d);

    // Once set_enabled(false) succeeds, stale keys are erased before inserting the new key.
    backend.ops.clear();
    const auto prep_e = pf.prepare_update({"/dir/e"}, true);
    assert(prep_e);
    assert(!backend.enabled);
    assert(!pf.enabled());
    assert(!backend.contains_path("/dir/a"));
    assert(!backend.contains_path("/dir/b"));
    assert(!backend.contains_path("/dir/d"));
    assert(backend.contains_path("/dir/e"));
    assert(backend.entries.size() == 1);

    published = {"/dir/e"};
    pf.commit_cleanup(prep_e);
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 1);
    assert(backend.contains_path("/dir/e"));

    std::cout << "test_disable_failure_blocks_stale_key_erasure_until_confirmed passed" << std::endl;
}

static void test_empty_desired_keyset_keeps_prefilter_disabled()
{
    FakePrefilterBackend backend;
    KernelPrefilter pf(backend);

    // Empty paths with want_enabled=true must not enable an empty kernel map.
    {
        const auto prep = pf.prepare_update({}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Disabled);
    assert(!pf.enabled());
    assert(!backend.enabled);
    assert(backend.ops.empty());

    // Root-only or blank paths produce an empty desired key set and stay disabled.
    {
        const auto prep = pf.prepare_update({"/", "///", ""}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Disabled);
    assert(!pf.enabled());
    assert(!backend.enabled);
    assert(backend.ops.empty());

    // Active -> empty desired key set disables kernel prefilter without erasing keys.
    {
        const auto prep = pf.prepare_update({"/dir/a"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 1);

    backend.ops.clear();
    backend.fail_disable_remaining = 1;
    assert(!pf.prepare_update({"/"}, true));
    assert(pf.state() == PrefilterState::Faulted);
    assert(backend.enabled);
    assert(pf.enabled());
    assert(pf.sync_error_count() == 1);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({"/"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Disabled);
    assert(!pf.enabled());
    assert(!backend.enabled);
    assert(pf.key_count() == 1);
    assert(backend.count_ops(RecordedOp::Kind::SetEnabled) == 1);
    assert(backend.ops[0].enabled_val == false);
    assert(backend.count_ops(RecordedOp::Kind::Erase) == 0);

    // Subsequent non-empty path set cleans up stale keys and re-enables cleanly.
    backend.ops.clear();
    {
        const auto prep = pf.prepare_update({"/dir/b"}, true);
        assert(prep);
        pf.commit_cleanup(prep);
    }
    assert(pf.state() == PrefilterState::Active);
    assert(backend.enabled);
    assert(pf.key_count() == 1);
    assert(!backend.contains_path("/dir/a"));
    assert(backend.contains_path("/dir/b"));

    std::cout << "test_empty_desired_keyset_keeps_prefilter_disabled passed" << std::endl;
}

static void test_generation_guards_interleaved_two_phase_updates()
{
    FakePrefilterBackend backend;
    KernelPrefilter pf(backend);

    // 1. Stale commit_cleanup from an earlier prepare_update must be a no-op
    // and must not consume or erase the newer caller's pending state.
    {
        const auto prep_init = pf.prepare_update({"/dir/a", "/dir/b"}, true);
        assert(prep_init);
        pf.commit_cleanup(prep_init);
        assert(pf.state() == PrefilterState::Active);
        assert(backend.entries.size() == 2);

        const auto prep_stale = pf.prepare_update({"/dir/b", "/dir/c"}, true);
        assert(prep_stale);
        assert(prep_stale.generation > 0);

        const auto prep_latest = pf.prepare_update({"/dir/c", "/dir/d"}, true);
        assert(prep_latest);
        assert(prep_latest.generation > prep_stale.generation);

        backend.ops.clear();
        pf.commit_cleanup(prep_stale);
        assert(backend.ops.empty());
        assert(backend.contains_path("/dir/a"));
        assert(backend.contains_path("/dir/b"));
        assert(backend.contains_path("/dir/c"));
        assert(backend.contains_path("/dir/d"));

        // Stale abort_update must not cancel the latest caller's pending cleanup.
        pf.abort_update(prep_stale);
        pf.commit_cleanup(prep_latest);
        assert(!backend.contains_path("/dir/a"));
        assert(!backend.contains_path("/dir/b"));
        assert(backend.contains_path("/dir/c"));
        assert(backend.contains_path("/dir/d"));
        assert(backend.entries.size() == 2);

        // Duplicate commit_cleanup with the already-consumed token is a no-op.
        backend.ops.clear();
        pf.commit_cleanup(prep_latest);
        assert(backend.ops.empty());
    }

    // 2. A stale token from Disabled -> Active prepare must not re-enable
    // after a newer caller disables the prefilter.
    {
        const auto prep_off = pf.prepare_update({}, false);
        assert(prep_off);
        assert(prep_off.generation == 0);
        assert(pf.state() == PrefilterState::Disabled);
        assert(!backend.enabled);

        const auto prep_stale_on = pf.prepare_update({"/dir/e"}, true);
        assert(prep_stale_on);
        assert(prep_stale_on.generation > 0);
        assert(!backend.enabled);

        const auto prep_newer_off = pf.prepare_update({}, false);
        assert(prep_newer_off);
        assert(prep_newer_off.generation == 0);
        assert(pf.state() == PrefilterState::Disabled);

        backend.ops.clear();
        pf.commit_cleanup(prep_stale_on);
        assert(backend.ops.empty());
        assert(pf.state() == PrefilterState::Disabled);
        assert(!backend.enabled);

        // Default-constructed token is always a no-op.
        KernelPrefilter::PreparedUpdate empty_token{};
        pf.commit_cleanup(empty_token);
        pf.abort_update(empty_token);
        assert(backend.ops.empty());
    }

    std::cout << "test_generation_guards_interleaved_two_phase_updates passed" << std::endl;
}

}  // namespace

int main()
{
    test_key_extraction_and_abi();
    test_shared_key_deduplication();
    test_two_phase_ordering_and_abort();
    test_disable_safety();
    test_full_table_and_fault_recovery();
    test_erase_and_enable_error_handling();
    test_disable_failure_blocks_stale_key_erasure_until_confirmed();
    test_empty_desired_keyset_keeps_prefilter_disabled();
    test_generation_guards_interleaved_two_phase_updates();
    std::cout << "All KernelPrefilter unit tests passed!" << std::endl;
    return 0;
}
