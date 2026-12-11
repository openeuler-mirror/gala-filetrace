#include <atomic>
#include <cassert>
#include <cctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>
#include <cstdlib>
#include "logger.hpp"

// Unlike assert(), CHECK stays active under -DNDEBUG. Several tests below have
// side effects inside the check expression (e.g. symlink(...)==0); with assert
// those would be compiled out entirely and the safety regression silently
// disappear. Fail loudly instead.
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond << std::endl; \
        std::abort(); \
    } \
} while (0)

static const std::string &test_tmp_root()
{
    struct TempRoot {
        std::string dir;
        TempRoot() {
            char tmpl[] = "/tmp/gala_test_logger_XXXXXX";
            char *p = mkdtemp(tmpl);
            CHECK(p != nullptr);
            dir = p;
        }
        ~TempRoot() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    };
    static TempRoot root;
    return root.dir;
}

static std::string tmp_path(const std::string &rel)
{
    return test_tmp_root() + "/" + rel;
}

static std::string read_file(const std::string &path)
{
    std::ifstream ifs(path);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

static std::vector<std::string> split_lines(const std::string &content)
{
    std::vector<std::string> lines;
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

static size_t count_files_with_prefix(const std::string &dir, const std::string &prefix)
{
    size_t count = 0;
    for (const auto &entry : std::filesystem::directory_iterator(dir)) {
        if (entry.path().filename().string().rfind(prefix, 0) == 0) {
            ++count;
        }
    }
    return count;
}

static void remove_files_with_prefix(const std::string &dir, const std::string &prefix)
{
    for (const auto &entry : std::filesystem::directory_iterator(dir)) {
        if (entry.path().filename().string().rfind(prefix, 0) == 0) {
            std::filesystem::remove(entry.path());
        }
    }
}

static bool is_digits(const std::string &s, size_t pos, size_t len)
{
    if (pos + len > s.size()) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(s[pos + i]))) return false;
    }
    return true;
}

// Validate "YYYY-MM-DDTHH:MM:SS" prefix produced by now_iso8601()
static bool has_valid_iso8601_prefix(const std::string &line)
{
    if (line.size() < 19) return false;
    if (!is_digits(line, 0, 4) || line[4] != '-' ||
        !is_digits(line, 5, 2) || line[7] != '-' ||
        !is_digits(line, 8, 2) || line[10] != 'T' ||
        !is_digits(line, 11, 2) || line[13] != ':' ||
        !is_digits(line, 14, 2) || line[16] != ':' ||
        !is_digits(line, 17, 2)) {
        return false;
    }
    int month = std::stoi(line.substr(5, 2));
    int day   = std::stoi(line.substr(8, 2));
    int hour  = std::stoi(line.substr(11, 2));
    int min   = std::stoi(line.substr(14, 2));
    int sec   = std::stoi(line.substr(17, 2));
    return month >= 1 && month <= 12 &&
           day >= 1 && day <= 31 &&
           hour >= 0 && hour <= 23 &&
           min >= 0 && min <= 59 &&
           sec >= 0 && sec <= 60;
}

static void verify_log_line(const std::string &line,
                            const std::string &expected_level,
                            const std::string &expected_file,
                            int expected_line,
                            const std::string &expected_msg)
{
    CHECK(has_valid_iso8601_prefix(line));
    const std::string expected_suffix =
        " [" + expected_level + "] " + expected_file + ":" + std::to_string(expected_line) + " " + expected_msg;
    CHECK(line.substr(19) == expected_suffix);
}

static void verify_log_line_structure(const std::string &line,
                                      const std::string &expected_level,
                                      const std::string &expected_file,
                                      const std::string &msg_prefix)
{
    CHECK(has_valid_iso8601_prefix(line));
    const std::string tag_prefix = " [" + expected_level + "] " + expected_file + ":";
    CHECK(line.compare(19, tag_prefix.size(), tag_prefix) == 0);
    size_t pos = 19 + tag_prefix.size();
    size_t digit_start = pos;
    while (pos < line.size() && std::isdigit(static_cast<unsigned char>(line[pos]))) {
        ++pos;
    }
    CHECK(pos > digit_start);
    CHECK(pos < line.size() && line[pos] == ' ');
    CHECK(line.compare(pos + 1, msg_prefix.size(), msg_prefix) == 0);
}

struct CerrCapture {
    std::ostringstream oss;
    std::streambuf *old_buf;

    CerrCapture() : old_buf(std::cerr.rdbuf(oss.rdbuf())) {}
    ~CerrCapture() { std::cerr.rdbuf(old_buf); }

    std::string str() const { return oss.str(); }
};

// Must run before any Logger::init call so g_log_ofs is still closed.
static void test_uninitialized_fallback_to_cerr()
{
    std::string captured;
    int info_line = 0, warn_line = 0, error_line = 0;
    {
        CerrCapture cap;
        LOG_INFO("uninit info");   info_line  = __LINE__;
        LOG_WARN("uninit warn");   warn_line  = __LINE__;
        LOG_ERROR("uninit error"); error_line = __LINE__;
        LOG_DEBUG("uninit debug"); // default threshold is INFO, must be filtered
        captured = cap.str();
    }

    auto lines = split_lines(captured);
    CHECK(lines.size() == 3);
    verify_log_line(lines[0], "INFO",  "test_logger.cpp", info_line,  "uninit info");
    verify_log_line(lines[1], "WARN",  "test_logger.cpp", warn_line,  "uninit warn");
    verify_log_line(lines[2], "ERROR", "test_logger.cpp", error_line, "uninit error");
    CHECK(captured.find("uninit debug") == std::string::npos);

    std::cout << "  PASS: uninitialized logger falls back to std::cerr" << std::endl;
}

static void test_basic_init_and_reinit()
{
    // A log path whose parent directories do not exist yet must be created
    // recursively. A single mkdir() only handles one missing level and would
    // leave the log file unopenable.
    {
        const std::string nested = tmp_path("gala_ft_nested/a/b/c/run.log");
        std::filesystem::remove_all(tmp_path("gala_ft_nested"));
        // Run creation under a permissive umask: create_directories() would then
        // make 0777 dirs, but explicit-0755 creation must stay safe.
        mode_t old_umask = umask(0);
        Logger::init(nested, "info", 0);
        umask(old_umask);
        LOG_INFO("nested directory test line");
        CHECK(std::ifstream(nested).good());
        CHECK(read_file(nested).find("nested directory test line") != std::string::npos);
        // Created directories must not be world-writable. create_directories()
        // applies 0777 & ~umask, so under umask 0 the log dir becomes 0777 and a
        // local user could plant a run.log symlink for a root daemon to follow.
        // The explicit-0755 creation keeps the "other write" bit clear.
        {
            const std::string dir = tmp_path("gala_ft_nested/a/b/c");
            struct stat st{};
            CHECK(stat(dir.c_str(), &st) == 0);
            CHECK((st.st_mode & S_IWOTH) == 0);
        }
        // Hardening must cover the log file too, not just its directory.
        // ofstream::open() would create it as 0666 & ~umask == 0666 here;
        // the explicit 0644 creation must keep the "other write" bit clear.
        {
            struct stat st{};
            CHECK(stat(nested.c_str(), &st) == 0);
            CHECK(S_ISREG(st.st_mode));
            CHECK((st.st_mode & S_IWOTH) == 0);
        }
        std::filesystem::remove_all(tmp_path("gala_ft_nested"));
    }

    // A log file that already exists with a loose mode must be tightened on
    // init, not only files created fresh by this process.
    {
        const std::string loose = tmp_path("gala_ft_loose.log");
        std::filesystem::remove_all(loose);
        {
            std::ofstream ofs(loose);
            ofs << "seed";
        }
        chmod(loose.c_str(), 0666);
        struct stat before{};
        CHECK(stat(loose.c_str(), &before) == 0);
        CHECK((before.st_mode & S_IWOTH) != 0);
        Logger::init(loose, "info", 0);
        struct stat after{};
        CHECK(stat(loose.c_str(), &after) == 0);
        CHECK((after.st_mode & S_IWOTH) == 0);
        std::filesystem::remove_all(loose);
    }

    // A symlink directory component that resolves to a real directory is
    // legitimate (e.g. /var/run -> /run) and must keep working. The previous
    // lstat-based check killed all symlinks and silently degraded logging to
    // stderr; resolving with stat() must accept this case and still write.
    {
        const std::string root = tmp_path("gala_ft_symlink_ok");
        const std::string target = root + "_target";
        std::filesystem::remove_all(root);
        std::filesystem::remove_all(target);
        std::filesystem::create_directories(target);
        CHECK(symlink(target.c_str(), root.c_str()) == 0);
        const std::string logpath = root + "/run.log";
        Logger::init(logpath, "info", 0);
        LOG_INFO("symlink component line");
        CHECK(std::ifstream(target + "/run.log").good());
        CHECK(read_file(target + "/run.log").find("symlink component line") != std::string::npos);
        std::filesystem::remove_all(root);
        std::filesystem::remove_all(target);
    }

    // NOTE: a previous test asserted that a symlink-to-regular-file directory
    // component is refused by checking "!ifstream(logpath).good()". That is a
    // tautology: the kernel returns ENOTDIR for "<link-to-file>/run.log" no
    // matter what our code does, so the assertion passes even if every symlink
    // check is deleted. It was removed rather than kept as false coverage. The
    // two cases that genuinely distinguish the implementation are kept below:
    //   (a) symlink_ok  - a link to a REAL directory must be followed and the
    //                     log must appear at the target (a lstat-based blanket
    //                     rejection would fail this), and
    //   (b) filelink    - a symlink AT the log path itself must be refused and
    //                     its target left byte-for-byte unchanged (a follow-
    //                     through open would fail this).
    // Together they pin both directions of the symlink policy.

    // A FIFO at the log path must be rejected WITHOUT BLOCKING. The previous
    // code called open(O_WRONLY) directly; on a FIFO with no reader that blocks
    // forever (the S_ISREG check came too late, after open returned). The
    // lstat pre-check must reject it before open. An alarm() guard turns a
    // blocking-open regression into a hard test failure instead of a hang.
    {
        const std::string fifo = tmp_path("gala_ft_fifo.log");
        unlink(fifo.c_str());
        CHECK(mkfifo(fifo.c_str(), 0644) == 0);
        alarm(3);
        Logger::init(fifo, "info", 0);
        LOG_INFO("fifo line");
        alarm(0);
        // The FIFO must still be a FIFO: it was refused, not replaced by a
        // regular log file (SIGALRM default action kills us if init blocked).
        struct stat st{};
        CHECK(lstat(fifo.c_str(), &st) == 0);
        CHECK(S_ISFIFO(st.st_mode));
        unlink(fifo.c_str());
    }

    // The log FILE path itself being a symlink must be refused even when its
    // parent directory is perfectly safe. ensure_log_file() uses lstat +
    // O_NOFOLLOW so a planted run.log -> /etc/passwd link cannot redirect a
    // root daemon's writes. Assert the link target stays untouched.
    {
        const std::string root = tmp_path("gala_ft_filelink");
        const std::string target = tmp_path("gala_ft_filelink_target");
        std::filesystem::remove_all(root);
        std::filesystem::remove_all(target);
        std::filesystem::create_directories(root);
        {
            std::ofstream ofs(target);
            ofs << "sentinel";
        }
        const std::string logpath = root + "/run.log";
        CHECK(symlink(target.c_str(), logpath.c_str()) == 0);
        Logger::init(logpath, "info", 0);
        LOG_INFO("must not land in symlink target");
        CHECK(read_file(target) == "sentinel");
        std::filesystem::remove_all(root);
        std::filesystem::remove_all(target);
    }

    // Hardening must never WIDEN a stricter mode. A file created under umask
    // 077 is 0600; a blind fchmod(0644) would make it world-readable. The fix
    // strips only group/other write bits, leaving 0600 intact.
    {
        const std::string strict = tmp_path("gala_ft_strict.log");
        std::filesystem::remove_all(strict);
        mode_t old_umask = umask(077);
        Logger::init(strict, "info", 0);
        umask(old_umask);
        LOG_INFO("strict umask line");
        struct stat st{};
        CHECK(stat(strict.c_str(), &st) == 0);
        CHECK((st.st_mode & S_IRGRP) == 0);
        CHECK((st.st_mode & S_IROTH) == 0);
        CHECK((st.st_mode & S_IWGRP) == 0);
        CHECK((st.st_mode & S_IWOTH) == 0);
        CHECK(read_file(strict).find("strict umask line") != std::string::npos);
        std::filesystem::remove_all(strict);
    }

    const std::string path = tmp_path("gala_test_logger.log");
    unlink(path.c_str());

    // init with info level
    Logger::init(path, "info", 1024);
    LOG_INFO("unit test info1");
    LOG_DEBUG("unit test debug1");

    {
        std::string content = read_file(path);
        CHECK(content.find("INFO") != std::string::npos);
        // debug should be filtered at info level
        CHECK(content.find("DEBUG") == std::string::npos);
    }

    // re-init with debug level and ensure DEBUG appears
    Logger::init(path, "debug", 1024);
    LOG_DEBUG("unit test debug2");
    {
        std::string content = read_file(path);
        CHECK(content.find("DEBUG") != std::string::npos);
    }

    unlink(path.c_str());
    std::cout << "  PASS: basic init and re-init level change" << std::endl;
}

static void test_level_parsing_matrix()
{
    const std::string path = tmp_path("gala_test_logger.log");

    // Level filtering matrix: a message is written only when its severity
    // rank meets or exceeds the configured threshold. Empty or invalid level
    // names fall back to info.
    struct LevelCase {
        const char *cfg;
        const char *tag;
        bool exp_info, exp_warn, exp_error, exp_debug;
    };
    const LevelCase cases[] = {
        {"info",  "info_lower",  true,  true,  true,  false},
        {"INFO",  "info_upper",  true,  true,  true,  false},
        {"Info",  "info_title",  true,  true,  true,  false},
        {"warn",  "warn_lower",  false, true,  true,  false},
        {"WARN",  "warn_upper",  false, true,  true,  false},
        {"Warn",  "warn_title",  false, true,  true,  false},
        {"error", "error_lower", false, false, true,  false},
        {"ERROR", "error_upper", false, false, true,  false},
        {"Error", "error_title", false, false, true,  false},
        {"debug", "debug_lower", true,  true,  true,  true},
        {"DEBUG", "debug_upper", true,  true,  true,  true},
        {"Debug", "debug_title", true,  true,  true,  true},
        {"",      "empty",       true,  true,  true,  false},
        {"bogus", "bogus",       true,  true,  true,  false},
    };
    for (const auto &c : cases) {
        unlink(path.c_str());
        Logger::init(path, c.cfg, 0);
        LOG_INFO("m_info_" + std::string(c.tag));
        LOG_WARN("m_warn_" + std::string(c.tag));
        LOG_ERROR("m_error_" + std::string(c.tag));
        LOG_DEBUG("m_debug_" + std::string(c.tag));
        std::string content = read_file(path);
        CHECK((content.find(std::string("m_info_") + c.tag) != std::string::npos) == c.exp_info);
        CHECK((content.find(std::string("m_warn_") + c.tag) != std::string::npos) == c.exp_warn);
        CHECK((content.find(std::string("m_error_") + c.tag) != std::string::npos) == c.exp_error);
        CHECK((content.find(std::string("m_debug_") + c.tag) != std::string::npos) == c.exp_debug);
    }

    unlink(path.c_str());
    std::cout << "  PASS: case-variant and fallback level parsing matrix" << std::endl;
}

static void test_direct_methods_basename_and_format()
{
    const std::string path = tmp_path("gala_test_logger_direct.log");
    unlink(path.c_str());

    Logger::init(path, "debug", 0);
    int l_info  = __LINE__; Logger::info("direct info msg", __FILE__, __LINE__);
    int l_warn  = __LINE__; Logger::warn("direct warn msg", __FILE__, __LINE__);
    int l_error = __LINE__; Logger::error("direct error msg", __FILE__, __LINE__);
    int l_debug = __LINE__; Logger::debug("direct debug msg", __FILE__, __LINE__);

    // basename_of_path branches: nullptr -> "unknown", no '/', and nested '/'
    Logger::info("null path msg", nullptr, 42);
    Logger::warn("plain path msg", "standalone.cpp", 77);
    Logger::error("nested path msg", "/a/b/c/deep_caller.cpp", 99);

    auto lines = split_lines(read_file(path));
    CHECK(lines.size() == 7);
    verify_log_line(lines[0], "INFO",  "test_logger.cpp",  l_info,  "direct info msg");
    verify_log_line(lines[1], "WARN",  "test_logger.cpp",  l_warn,  "direct warn msg");
    verify_log_line(lines[2], "ERROR", "test_logger.cpp",  l_error, "direct error msg");
    verify_log_line(lines[3], "DEBUG", "test_logger.cpp",  l_debug, "direct debug msg");
    verify_log_line(lines[4], "INFO",  "unknown",          42,      "null path msg");
    verify_log_line(lines[5], "WARN",  "standalone.cpp",   77,      "plain path msg");
    verify_log_line(lines[6], "ERROR", "deep_caller.cpp",  99,      "nested path msg");

    // Verify severity filtering also applies to direct helper methods
    unlink(path.c_str());
    Logger::init(path, "warn", 0);
    Logger::debug("filtered debug", __FILE__, __LINE__);
    Logger::info("filtered info", __FILE__, __LINE__);
    int l_kept_warn  = __LINE__; Logger::warn("kept warn", __FILE__, __LINE__);
    int l_kept_error = __LINE__; Logger::error("kept error", __FILE__, __LINE__);

    lines = split_lines(read_file(path));
    CHECK(lines.size() == 2);
    verify_log_line(lines[0], "WARN",  "test_logger.cpp", l_kept_warn,  "kept warn");
    verify_log_line(lines[1], "ERROR", "test_logger.cpp", l_kept_error, "kept error");

    unlink(path.c_str());
    std::cout << "  PASS: direct Logger methods, basename_of_path, and line format" << std::endl;
}

static void test_init_creates_single_level_dir()
{
    const std::string dir = tmp_path("gala_test_logger_dir");
    const std::string path = dir + "/sub.log";
    std::filesystem::remove_all(dir);
    CHECK(!std::filesystem::exists(dir));

    Logger::init(path, "info", 0);
    CHECK(std::filesystem::is_directory(dir));

    LOG_INFO("created dir msg"); int line_no = __LINE__;
    auto lines = split_lines(read_file(path));
    CHECK(lines.size() == 1);
    verify_log_line(lines[0], "INFO", "test_logger.cpp", line_no, "created dir msg");

    std::filesystem::remove_all(dir);
    std::cout << "  PASS: init creates missing single-level parent directory" << std::endl;
}

static void test_init_no_slash_path()
{
    const std::string rel_path = "gala_test_noslash_" + std::to_string(getpid()) + ".log";
    unlink(rel_path.c_str());

    Logger::init(rel_path, "info", 0);
    LOG_INFO("no slash path msg"); int line_no = __LINE__;

    auto lines = split_lines(read_file(rel_path));
    CHECK(lines.size() == 1);
    verify_log_line(lines[0], "INFO", "test_logger.cpp", line_no, "no slash path msg");

    unlink(rel_path.c_str());
    std::cout << "  PASS: init handles filepath without '/'" << std::endl;
}

static void test_open_failure_fallback_to_cerr()
{
    const std::string prev_path = tmp_path("gala_test_logger.log");
    unlink(prev_path.c_str());

    Logger::init(prev_path, "info", 0);
    LOG_INFO("before open failure");
    const std::string before_content = read_file(prev_path);

    // Use an existing regular file (prev_path) as a parent directory component.
    // Logger::init now creates missing parents recursively, so a missing path
    // would succeed; but a regular file cannot be a directory, so both the
    // directory walk and the final open() fail even as root.
    const std::string bad_path = prev_path + "/nested/fail.log";
    std::string init_err;
    {
        CerrCapture cap;
        Logger::init(bad_path, "info", 0);
        init_err = cap.str();
    }
    CHECK(init_err.find("failed to open log file") != std::string::npos);

    // Previous log file must be closed and untouched; logs fall back to std::cerr.
    std::string log_err;
    int fallback_line = 0;
    {
        CerrCapture cap;
        LOG_INFO("open fail fallback info"); fallback_line = __LINE__;
        LOG_DEBUG("open fail fallback debug"); // filtered by info level
        log_err = cap.str();
    }
    auto lines = split_lines(log_err);
    CHECK(lines.size() == 1);
    verify_log_line(lines[0], "INFO", "test_logger.cpp", fallback_line, "open fail fallback info");
    CHECK(read_file(prev_path) == before_content);

    // Opening an existing directory as filepath also fails open() even as root.
    {
        CerrCapture cap;
        Logger::init(test_tmp_root(), "warn", 0);
        CHECK(cap.str().find("failed to open log file") != std::string::npos);
    }
    {
        CerrCapture cap;
        LOG_WARN("dir open fail warn"); int warn_line = __LINE__;
        LOG_INFO("dir open fail info"); // filtered by warn level
        auto dir_lines = split_lines(cap.str());
        CHECK(dir_lines.size() == 1);
        verify_log_line(dir_lines[0], "WARN", "test_logger.cpp", warn_line, "dir open fail warn");
    }

    unlink(prev_path.c_str());
    std::cout << "  PASS: file open failure falls back to std::cerr" << std::endl;
}

static void test_rotation_and_cleanup()
{
    // Rotation: once the file reaches max_size it is renamed to a
    // timestamped backup and a fresh file is created.
    const std::string rpath = tmp_path("gala_test_rotate.log");
    unlink(rpath.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_rotate.log.");

    Logger::init(rpath, "debug", 100);
    for (int i = 0; i < 12; ++i) {
        LOG_INFO("rotation test line " + std::to_string(i) + " padding padding");
    }
    size_t backups = count_files_with_prefix(test_tmp_root(), "gala_test_rotate.log.");
    // Each rotation must produce its own backup. With many small writes
    // several rotations land in the same second; a second-only timestamp
    // would overwrite earlier backups and lose log history.
    CHECK(backups >= 2);
    // a fresh file must have been created and hold the most recent line
    std::string content = read_file(rpath);
    CHECK(content.find("rotation test line 11") != std::string::npos);

    unlink(rpath.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_rotate.log.");
    std::cout << "  PASS: log rotation and cleanup" << std::endl;
}

static void test_max_size_zero_disables_rotation()
{
    const std::string nrpath = tmp_path("gala_test_norotate.log");
    unlink(nrpath.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_norotate.log.");

    Logger::init(nrpath, "debug", 0);
    const std::string padding(80, 'x');
    for (int i = 0; i < 60; ++i) {
        LOG_INFO("no rotate line " + std::to_string(i) + " " + padding);
    }

    CHECK(count_files_with_prefix(test_tmp_root(), "gala_test_norotate.log.") == 0);
    auto lines = split_lines(read_file(nrpath));
    CHECK(lines.size() == 60);
    CHECK(lines.front().find("no rotate line 0 ") != std::string::npos);
    CHECK(lines.back().find("no rotate line 59 ") != std::string::npos);

    unlink(nrpath.c_str());
    std::cout << "  PASS: max_size == 0 disables log rotation" << std::endl;
}

static void test_multithreaded_concurrent_writes_and_rotation()
{
    // Part A: concurrent writes with rotation disabled -> zero lost or torn lines
    const std::string mt_path = tmp_path("gala_test_mt_write.log");
    unlink(mt_path.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_mt_write.log.");

    const int num_threads = 8;
    const int msgs_per_thread = 50;
    Logger::init(mt_path, "debug", 0);

    std::vector<std::thread> writers;
    for (int t = 0; t < num_threads; ++t) {
        writers.emplace_back([t]() {
            for (int i = 0; i < msgs_per_thread; ++i) {
                LOG_INFO("mt_write_t" + std::to_string(t) + "_i" + std::to_string(i));
            }
        });
    }
    for (auto &w : writers) {
        w.join();
    }

    std::string all_content = read_file(mt_path);
    auto lines = split_lines(all_content);
    CHECK(lines.size() == static_cast<size_t>(num_threads * msgs_per_thread));
    for (const auto &line : lines) {
        verify_log_line_structure(line, "INFO", "test_logger.cpp", "mt_write_t");
    }
    for (int t = 0; t < num_threads; ++t) {
        for (int i = 0; i < msgs_per_thread; ++i) {
            const std::string marker = "mt_write_t" + std::to_string(t) + "_i" + std::to_string(i) + "\n";
            CHECK(all_content.find(marker) != std::string::npos);
        }
    }
    unlink(mt_path.c_str());

    // Part B: concurrent writes with aggressive rotation -> no deadlock, crash, or torn lines
    const std::string mt_rot_path = tmp_path("gala_test_mt_rotate.log");
    unlink(mt_rot_path.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_mt_rotate.log.");

    const int rot_threads = 6;
    const int rot_msgs = 50;
    Logger::init(mt_rot_path, "debug", 256);

    std::vector<std::thread> rot_writers;
    for (int t = 0; t < rot_threads; ++t) {
        rot_writers.emplace_back([t]() {
            for (int i = 0; i < rot_msgs; ++i) {
                LOG_DEBUG("mt_rot_t" + std::to_string(t) + "_i" + std::to_string(i) + " padding_padding_padding");
            }
        });
    }
    for (auto &w : rot_writers) {
        w.join();
    }

    CHECK(count_files_with_prefix(test_tmp_root(), "gala_test_mt_rotate.log.") >= 1);
    auto check_file_lines = [](const std::string &fpath) {
        auto flines = split_lines(read_file(fpath));
        CHECK(!flines.empty());
        for (const auto &line : flines) {
            verify_log_line_structure(line, "DEBUG", "test_logger.cpp", "mt_rot_t");
        }
    };
    check_file_lines(mt_rot_path);
    for (const auto &entry : std::filesystem::directory_iterator(test_tmp_root())) {
        if (entry.path().filename().string().rfind("gala_test_mt_rotate.log.", 0) == 0) {
            check_file_lines(entry.path().string());
        }
    }

    unlink(mt_rot_path.c_str());
    remove_files_with_prefix(test_tmp_root(), "gala_test_mt_rotate.log.");
    std::cout << "  PASS: multi-threaded concurrent writes and rotation safety" << std::endl;
}

static void test_dangling_symlink_dir_component_rejected()
{
    const std::string base = tmp_path("gala_ft_dangling_dir");
    const std::string missing_target = base + "/missing_target";
    const std::string dangling_link = base + "/dangling_link";
    std::filesystem::remove_all(base);
    std::filesystem::create_directories(base);
    CHECK(symlink(missing_target.c_str(), dangling_link.c_str()) == 0);

    // Both direct-parent and intermediate dangling symlink directory components
    // must be rejected by create_log_directories() (EEXIST + stat() != 0).
    const std::string paths[] = {
        dangling_link + "/run.log",
        dangling_link + "/sub/run.log",
    };
    for (const auto &logpath : paths) {
        std::string init_err;
        {
            CerrCapture cap;
            Logger::init(logpath, "info", 0);
            init_err = cap.str();
        }
        CHECK(init_err.find("log dir component is not a directory") != std::string::npos);
        CHECK(init_err.find("failed to prepare log directory") != std::string::npos);
        CHECK(init_err.find("failed to open log file") != std::string::npos);
        CHECK(!std::filesystem::exists(missing_target));
        struct stat st{};
        CHECK(lstat(dangling_link.c_str(), &st) == 0);
        CHECK(S_ISLNK(st.st_mode));

        std::string fallback_err;
        int line_no = 0;
        {
            CerrCapture cap;
            LOG_INFO("dangling symlink fallback"); line_no = __LINE__;
            fallback_err = cap.str();
        }
        auto lines = split_lines(fallback_err);
        CHECK(lines.size() == 1);
        verify_log_line(lines[0], "INFO", "test_logger.cpp", line_no, "dangling symlink fallback");
    }

    std::filesystem::remove_all(base);
    std::cout << "  PASS: dangling symlink directory component rejected" << std::endl;
}

static void test_relative_multilevel_dir_creation()
{
    struct ScopedCwd {
        std::filesystem::path old_cwd;
        explicit ScopedCwd(const std::filesystem::path &target)
            : old_cwd(std::filesystem::current_path())
        {
            std::filesystem::current_path(target);
        }
        ~ScopedCwd()
        {
            std::error_code ec;
            std::filesystem::current_path(old_cwd, ec);
        }
    };

    const std::string root = tmp_path("gala_ft_rel_cwd");
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    {
        ScopedCwd guard(root);
        const std::string rel_path = "rel_a/rel_b/rel_c/run.log";

        mode_t old_umask = umask(0);
        Logger::init(rel_path, "info", 0);
        umask(old_umask);

        const std::string dirs[] = {"rel_a", "rel_a/rel_b", "rel_a/rel_b/rel_c"};
        for (const auto &d : dirs) {
            struct stat st{};
            CHECK(stat(d.c_str(), &st) == 0);
            CHECK(S_ISDIR(st.st_mode));
            CHECK((st.st_mode & S_IWOTH) == 0);
        }

        struct stat file_st{};
        CHECK(stat(rel_path.c_str(), &file_st) == 0);
        CHECK(S_ISREG(file_st.st_mode));
        CHECK((file_st.st_mode & S_IWOTH) == 0);

        LOG_INFO("relative multilevel dir line"); int line_no = __LINE__;
        auto lines = split_lines(read_file(rel_path));
        CHECK(lines.size() == 1);
        verify_log_line(lines[0], "INFO", "test_logger.cpp", line_no, "relative multilevel dir line");
    }

    std::filesystem::remove_all(root);
    std::cout << "  PASS: relative multi-level directory creation" << std::endl;
}

static std::string format_rotation_timestamp(time_t t)
{
    struct tm tm_info{};
    localtime_r(&t, &tm_info);
    std::ostringstream oss;
    oss << std::put_time(&tm_info, "%Y%m%d_%H%M%S");
    return oss.str();
}

static void write_sentinel_file(const std::string &path, const std::string &content)
{
    std::ofstream ofs(path);
    CHECK(ofs.good());
    ofs << content;
    ofs.close();
    CHECK(ofs.good());
}

static void test_rotation_backup_name_collision()
{
    const std::string dir = tmp_path("gala_ft_rot_collision");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);

    // Probe the current static rotation_seq inside rotate_log_file() by
    // triggering one deterministic rotation in an isolated directory.
    const std::string probe_path = dir + "/probe.log";
    Logger::init(probe_path, "info", 10);
    LOG_INFO("probe_first_line_padding");
    LOG_INFO("probe_second_line_triggers_rotation");

    std::string probe_backup;
    for (const auto &entry : std::filesystem::directory_iterator(dir)) {
        const std::string fname = entry.path().filename().string();
        if (fname.rfind("probe.log.", 0) == 0) {
            CHECK(probe_backup.empty());
            probe_backup = fname;
        }
    }
    CHECK(!probe_backup.empty());
    size_t last_underscore = probe_backup.rfind('_');
    CHECK(last_underscore != std::string::npos);
    const unsigned long current_seq = std::stoul(probe_backup.substr(last_underscore + 1));

    // Case 1: colliding candidate "<path>.<ts>_<seq>" already exists ->
    // rotate_log_file() must append "_1" and leave the existing backup intact.
    const std::string log_path = dir + "/collide.log";
    Logger::init(log_path, "info", 10);
    LOG_INFO("before_collision_1_payload");

    const unsigned long seq1 = current_seq + 1;
    const time_t t0 = std::time(nullptr);
    std::vector<std::string> candidates1;
    for (int dt = 0; dt <= 2; ++dt) {
        std::string cand = log_path + "." + format_rotation_timestamp(t0 + dt) + "_" + std::to_string(seq1);
        write_sentinel_file(cand, "sentinel_backup_base");
        candidates1.push_back(cand);
    }

    LOG_INFO("after_collision_1_active");

    size_t suffixed1_hits = 0;
    for (const auto &cand : candidates1) {
        CHECK(read_file(cand) == "sentinel_backup_base");
        const std::string suffixed = cand + "_1";
        if (std::filesystem::exists(suffixed)) {
            ++suffixed1_hits;
            CHECK(read_file(suffixed).find("before_collision_1_payload") != std::string::npos);
        }
    }
    CHECK(suffixed1_hits == 1);
    {
        const std::string active = read_file(log_path);
        CHECK(active.find("after_collision_1_active") != std::string::npos);
        CHECK(active.find("before_collision_1_payload") == std::string::npos);
    }

    // Case 2: both candidate and candidate + "_1" exist -> must advance to "_2".
    const unsigned long seq2 = seq1 + 1;
    const time_t t1 = std::time(nullptr);
    std::vector<std::string> candidates2;
    for (int dt = 0; dt <= 2; ++dt) {
        std::string cand = log_path + "." + format_rotation_timestamp(t1 + dt) + "_" + std::to_string(seq2);
        write_sentinel_file(cand, "sentinel_backup_base_2");
        write_sentinel_file(cand + "_1", "sentinel_backup_extra_1");
        candidates2.push_back(cand);
    }

    LOG_INFO("after_collision_2_active");

    size_t suffixed2_hits = 0;
    for (const auto &cand : candidates2) {
        CHECK(read_file(cand) == "sentinel_backup_base_2");
        CHECK(read_file(cand + "_1") == "sentinel_backup_extra_1");
        const std::string suffixed = cand + "_2";
        if (std::filesystem::exists(suffixed)) {
            ++suffixed2_hits;
            CHECK(read_file(suffixed).find("after_collision_1_active") != std::string::npos);
        }
    }
    CHECK(suffixed2_hits == 1);
    {
        const std::string active = read_file(log_path);
        CHECK(active.find("after_collision_2_active") != std::string::npos);
        CHECK(active.find("after_collision_1_active") == std::string::npos);
    }

    std::filesystem::remove_all(dir);
    std::cout << "  PASS: log rotation backup name collision appends _1/_2 suffix" << std::endl;
}

static void test_parse_level_strict()
{
    struct ValidCase {
        const char *input;
        Logger::Level expected;
    };
    const ValidCase valid_cases[] = {
        {"debug", Logger::DEBUG},
        {"DEBUG", Logger::DEBUG},
        {"Debug", Logger::DEBUG},
        {"dEbUg", Logger::DEBUG},
        {"info",  Logger::INFO},
        {"INFO",  Logger::INFO},
        {"Info",  Logger::INFO},
        {"warn",  Logger::WARN},
        {"WARN",  Logger::WARN},
        {"Warn",  Logger::WARN},
        {"error", Logger::ERROR},
        {"ERROR", Logger::ERROR},
        {"Error", Logger::ERROR},
    };
    for (const auto &c : valid_cases) {
        Logger::Level out = Logger::INFO;
        CHECK(Logger::parse_level_strict(c.input, out) == true);
        CHECK(out == c.expected);
    }

    const char *invalid_cases[] = {
        "", "verbose", "warning", "err", "trace", " info", "info ", "debug1", "0"
    };
    for (const char *bad : invalid_cases) {
        Logger::Level out = Logger::WARN;
        CHECK(Logger::parse_level_strict(bad, out) == false);
        CHECK(out == Logger::WARN);
    }

    std::cout << "  PASS: parse_level_strict accepts valid case-insensitive levels and rejects invalid ones" << std::endl;
}

static void test_set_and_get_level()
{
    const std::string path = tmp_path("gala_test_set_level.log");
    unlink(path.c_str());

    Logger::init(path, "info", 0);
    CHECK(Logger::get_level() == Logger::INFO);

    LOG_DEBUG("set_level_debug_1");
    LOG_INFO("set_level_info_1");
    {
        std::string content = read_file(path);
        CHECK(content.find("set_level_debug_1") == std::string::npos);
        CHECK(content.find("set_level_info_1") != std::string::npos);
    }

    CHECK(Logger::set_level("DEBUG") == true);
    CHECK(Logger::get_level() == Logger::DEBUG);
    LOG_DEBUG("set_level_debug_2");
    CHECK(read_file(path).find("set_level_debug_2") != std::string::npos);

    CHECK(Logger::set_level("error") == true);
    CHECK(Logger::get_level() == Logger::ERROR);
    LOG_INFO("set_level_info_3");
    LOG_WARN("set_level_warn_3");
    LOG_ERROR("set_level_error_3");
    {
        std::string content = read_file(path);
        CHECK(content.find("set_level_info_3") == std::string::npos);
        CHECK(content.find("set_level_warn_3") == std::string::npos);
        CHECK(content.find("set_level_error_3") != std::string::npos);
    }

    CHECK(Logger::set_level("verbose") == false);
    CHECK(Logger::set_level("") == false);
    CHECK(Logger::get_level() == Logger::ERROR);
    LOG_WARN("set_level_warn_4");
    LOG_ERROR("set_level_error_4");
    {
        std::string content = read_file(path);
        CHECK(content.find("set_level_warn_4") == std::string::npos);
        CHECK(content.find("set_level_error_4") != std::string::npos);
    }

    unlink(path.c_str());
    std::cout << "  PASS: set_level and get_level dynamically update filtering and reject invalid levels" << std::endl;
}

static void test_concurrent_logging_and_set_level()
{
    const std::string path = tmp_path("gala_test_mt_set_level.log");
    unlink(path.c_str());
    Logger::init(path, "info", 0);

    std::atomic<bool> stop{false};
    std::thread switcher([&stop]() {
        const char *levels[] = {"debug", "info", "warn", "error", "bogus"};
        size_t idx = 0;
        while (!stop.load(std::memory_order_relaxed)) {
            Logger::set_level(levels[idx % 5]);
            ++idx;
        }
    });

    std::vector<std::thread> writers;
    for (int t = 0; t < 4; ++t) {
        writers.emplace_back([t]() {
            for (int i = 0; i < 100; ++i) {
                LOG_DEBUG("mt_lvl_d_" + std::to_string(t) + "_" + std::to_string(i));
                LOG_INFO("mt_lvl_i_" + std::to_string(t) + "_" + std::to_string(i));
                LOG_WARN("mt_lvl_w_" + std::to_string(t) + "_" + std::to_string(i));
                LOG_ERROR("mt_lvl_e_" + std::to_string(t) + "_" + std::to_string(i));
            }
        });
    }
    for (auto &w : writers) {
        w.join();
    }
    stop.store(true, std::memory_order_relaxed);
    switcher.join();

    auto lines = split_lines(read_file(path));
    CHECK(lines.size() >= 400);
    for (const auto &line : lines) {
        CHECK(has_valid_iso8601_prefix(line));
        CHECK(line.find("mt_lvl_") != std::string::npos);
    }

    unlink(path.c_str());
    std::cout << "  PASS: concurrent logging and set_level" << std::endl;
}

int main()
{
    std::cout << "Running Logger unit tests..." << std::endl;

    test_uninitialized_fallback_to_cerr();
    test_basic_init_and_reinit();
    test_level_parsing_matrix();
    test_direct_methods_basename_and_format();
    test_init_creates_single_level_dir();
    test_init_no_slash_path();
    test_dangling_symlink_dir_component_rejected();
    test_relative_multilevel_dir_creation();
    test_open_failure_fallback_to_cerr();
    test_rotation_and_cleanup();
    test_rotation_backup_name_collision();
    test_max_size_zero_disables_rotation();
    test_multithreaded_concurrent_writes_and_rotation();
    test_parse_level_strict();
    test_set_and_get_level();
    test_concurrent_logging_and_set_level();

    std::cout << "Logger unit tests passed." << std::endl;
    return 0;
}
