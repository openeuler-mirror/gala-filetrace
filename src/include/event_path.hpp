#ifndef EVENT_PATH_HPP
#define EVENT_PATH_HPP

#include <cstddef>
#include <cstring>
#include <string>
#include "filetrace.h"

inline bool validate_event_path_meta(const struct event_path_meta &m, unsigned int payload_len)
{
    if (m.status == EVENT_PATH_UNSET) {
        return true;
    }
    if (m.base_len > m.len) {
        return false;
    }
    if (static_cast<unsigned int>(m.offset) + static_cast<unsigned int>(m.len) > payload_len) {
        return false;
    }
    return true;
}

inline bool validate_event_record(const void *data, size_t data_sz, struct event *out)
{
    if (data == nullptr || data_sz < EVENT_HDR_SIZE) {
        return false;
    }
    struct event hdr_copy;
    std::memset(&hdr_copy, 0, EVENT_HDR_SIZE);
    std::memcpy(&hdr_copy, data, EVENT_HDR_SIZE);

    if (hdr_copy.payload_len > EVENT_MAX_PAYLOAD) {
        return false;
    }
    if (data_sz < EVENT_HDR_SIZE + hdr_copy.payload_len) {
        return false;
    }
    if (!validate_event_path_meta(hdr_copy.path, hdr_copy.payload_len) ||
        !validate_event_path_meta(hdr_copy.old_path, hdr_copy.payload_len)) {
        return false;
    }
    if (out != nullptr) {
        std::memset(out, 0, sizeof(*out));
        std::memcpy(out, data, EVENT_HDR_SIZE + hdr_copy.payload_len);
    }
    return true;
}

inline bool decode_reverse_components(const char *buf, size_t len, std::string &out)
{
    const char *comps[EVENT_MAX_WALK_STEPS];
    unsigned char lens[EVENT_MAX_WALK_STEPS];
    int n = 0;
    size_t off = 0;

    while (off < len) {
        if (n >= EVENT_MAX_WALK_STEPS) {
            return false;
        }
        unsigned char clen = static_cast<unsigned char>(buf[off++]);
        if (clen == 0 || off + clen > len) {
            return false;
        }
        comps[n] = buf + off;
        lens[n] = clen;
        off += clen;
        n++;
    }

    out.clear();
    if (n == 0) {
        out = "/";
        return true;
    }
    out.reserve(len + 1);
    for (int i = n - 1; i >= 0; --i) {
        out.push_back('/');
        out.append(comps[i], lens[i]);
    }
    return true;
}

inline std::string decode_event_path(const struct event *e, const struct event_path_meta *meta)
{
    if (e == nullptr || meta == nullptr) {
        return std::string();
    }
    if (meta->status != EVENT_PATH_OK) {
        return std::string();
    }
    if (e->payload_len > EVENT_MAX_PAYLOAD ||
        !validate_event_path_meta(*meta, e->payload_len)) {
        return std::string();
    }

    const char *slice = e->payload + meta->offset;
    if (meta->flags == EVENT_PATH_F_RAW) {
        if (meta->len == 0) {
            return std::string();
        }
        return std::string(slice, meta->len);
    }
    if (meta->flags == EVENT_PATH_F_REV_COMPS) {
        std::string res;
        if (!decode_reverse_components(slice, meta->len, res)) {
            return std::string();
        }
        return res;
    }
    if (meta->flags == EVENT_PATH_F_BASE_REL) {
        std::string base;
        if (!decode_reverse_components(slice, meta->base_len, base)) {
            return std::string();
        }
        size_t rel_len = static_cast<size_t>(meta->len - meta->base_len);
        if (rel_len == 0) {
            return base;
        }
        const char *rel = slice + meta->base_len;
        if (base == "/") {
            std::string res;
            res.reserve(1 + rel_len);
            res.push_back('/');
            res.append(rel, rel_len);
            return res;
        }
        base.reserve(base.size() + 1 + rel_len);
        base.push_back('/');
        base.append(rel, rel_len);
        return base;
    }
    return std::string();
}

inline std::string event_primary_path(const struct event *e)
{
    return e ? decode_event_path(e, &e->path) : std::string();
}

inline std::string event_old_path(const struct event *e)
{
    return e ? decode_event_path(e, &e->old_path) : std::string();
}

inline std::string normalize_monitor_path(const std::string &path)
{
    std::string result;
    result.reserve(path.size());
    for (char c : path) {
        if (c == '/' && !result.empty() && result.back() == '/') {
            continue;
        }
        result.push_back(c);
    }
    while (result.size() > 1 && result.back() == '/') {
        result.pop_back();
    }
    return result;
}

inline std::string event_path_basename(const std::string &path)
{
    if (path.empty()) {
        return std::string();
    }
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

inline void event_set_raw_path(struct event *e, bool is_old, const std::string &path,
                               enum event_path_status status = EVENT_PATH_OK)
{
    if (e == nullptr) {
        return;
    }
    struct event_path_meta *meta = is_old ? &e->old_path : &e->path;
    meta->base_len = 0;
    meta->flags = EVENT_PATH_F_RAW;
    meta->status = static_cast<unsigned char>(status);
    if (status != EVENT_PATH_OK || path.empty()) {
        meta->offset = 0;
        meta->len = 0;
        return;
    }
    if (e->payload_len > EVENT_MAX_PAYLOAD) {
        meta->offset = 0;
        meta->len = 0;
        meta->status = EVENT_PATH_ERROR;
        return;
    }
    size_t avail = EVENT_MAX_PAYLOAD - e->payload_len;
    size_t copy_len = path.size();
    if (copy_len > EVENT_PATH_CAP || copy_len > avail) {
        meta->offset = 0;
        meta->len = 0;
        meta->status = EVENT_PATH_TRUNCATED;
        return;
    }
    meta->offset = static_cast<unsigned short>(e->payload_len);
    meta->len = static_cast<unsigned short>(copy_len);
    std::memcpy(e->payload + e->payload_len, path.data(), copy_len);
    e->payload_len += static_cast<unsigned int>(copy_len);
}

#endif // EVENT_PATH_HPP
