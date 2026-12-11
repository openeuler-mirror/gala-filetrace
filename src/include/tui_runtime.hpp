#ifndef TUI_RUNTIME_HPP
#define TUI_RUNTIME_HPP

#include <atomic>
#include <string>
#include <vector>

class TraceStats;

void tui_demo_feed(TraceStats &stats,
                   const std::vector<std::string> &paths,
                   std::atomic<bool> &running);

#endif // TUI_RUNTIME_HPP
