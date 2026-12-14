#ifndef CLI_CONFIG_HPP
#define CLI_CONFIG_HPP

#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

inline std::vector<std::string> load_monitor_config_list(const std::string &config_file,
                                                         std::string *error_out = nullptr)
{
    std::vector<std::string> paths;
    std::ifstream f(config_file);
    if (!f.good()) {
        return paths;
    }
    try {
        nlohmann::json cfg = nlohmann::json::parse(f);
        if (cfg.contains("config_list") && cfg["config_list"].is_array()) {
            paths = cfg["config_list"].get<std::vector<std::string>>();
        }
    } catch (const std::exception &e) {
        if (error_out != nullptr) {
            *error_out = e.what();
        }
    }
    return paths;
}

inline int parse_refresh_interval_ms(const char *arg, int min_ms, int max_ms,
                                     std::string *warning_out = nullptr)
{
    char *end = nullptr;
    errno = 0;
    long val = std::strtol(arg, &end, 10);
    if (errno == ERANGE || end == arg || *end != '\0' || val <= 0) {
        if (warning_out != nullptr) {
            *warning_out = std::string("Warning: invalid refresh interval '") +
                           (arg ? arg : "") + "', using 1000ms";
        }
        return 1000;
    }
    if (val < min_ms || val > max_ms) {
        long clamped = val < min_ms ? min_ms : max_ms;
        if (warning_out != nullptr) {
            *warning_out = "Warning: refresh interval " + std::to_string(val) +
                           "ms out of range [" + std::to_string(min_ms) + ", " +
                           std::to_string(max_ms) + "], using " +
                           std::to_string(clamped) + "ms";
        }
        return static_cast<int>(clamped);
    }
    return static_cast<int>(val);
}

#endif // CLI_CONFIG_HPP
