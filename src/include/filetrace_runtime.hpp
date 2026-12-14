#ifndef FILETRACE_RUNTIME_HPP
#define FILETRACE_RUNTIME_HPP

#include <cstddef>
#include <cstdint>
#include <variant>

class PostData;
class TraceStats;
class TuiApp;

using EventConsumer = std::variant<PostData *, TraceStats *>;

enum class PathAttrProbe {
    None,
    Fentry,
    Kprobe,
};

bool running_kernel_at_least(int want_major, int want_minor);
PathAttrProbe choose_path_attr_probe(bool has_security_path_hooks,
                                     bool kernel_at_least_6_6);

void filetrace_sig_handler(int sig);
void filetrace_sighup_handler(int sig);
bool filetrace_process_pending_reload(PostData *postdata);
int filetrace_handle_event(void *ctx, void *data, size_t data_sz);

bool filetrace_is_running();
void filetrace_set_running(bool running);
TuiApp *filetrace_get_active_tui();
void filetrace_set_active_tui(TuiApp *tui);
bool filetrace_is_reload_requested();
void filetrace_set_reload_requested(bool requested);
uint64_t filetrace_invalid_event_count();

#endif // FILETRACE_RUNTIME_HPP
