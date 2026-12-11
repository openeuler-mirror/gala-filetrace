#include "tui_runtime.hpp"

#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "filetrace.h"
#include "stats.hpp"

void tui_demo_feed(TraceStats &stats,
                   const std::vector<std::string> &paths,
                   std::atomic<bool> &running)
{
    const char *cmds[] = {"bash", "vim", "nginx", "python3", "rsync"};
    int kinds[] = {SYS_write, SYS_copy_file_range, SYS_unlinkat, SYS_renameat2};
    unsigned tick = 0;
    while (running) {
        for (size_t i = 0; i < paths.size(); i++) {
            for (int k = 0; k < 3; k++) {
                struct event e;
                std::memset(&e, 0, sizeof(e));
                e.pid = 1000 + (tick + k) % 7;
                e.ppid = 1;
                e.uid = 1000 + static_cast<unsigned int>(i);
                std::snprintf(e.cmd, sizeof(e.cmd), "%s", cmds[(tick + k) % 5]);
                e.flag = kinds[(tick + k + static_cast<int>(i)) % 4];
                stats.on_event(e, paths[i]);
            }
        }
        tick++;
        usleep(200 * 1000);
    }
}
