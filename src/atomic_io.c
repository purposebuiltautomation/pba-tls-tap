/*
 * atomic_io.c - Bounded string builder, RFC 8259 JSON / HTML escaping, and dirfd-pinned atomic 0600 IO
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pba_tls_tap.h"

#include <errno.h>
#include <fcntl.h>
#include <stdckdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void pba_strbuf_init(pba_strbuf_t *sb, size_t max_cap) {
    if (sb == nullptr) {
        return;
    }
    sb->data = nullptr;
    sb->len = 0U;
    sb->cap = 0U;
    sb->max_cap = (max_cap > 0U) ? max_cap : (16U * 1024U * 1024U);
    sb->oom = false;
}

void pba_strbuf_free(pba_strbuf_t *sb) {
    if (sb == nullptr) {
        return;
    }
    free(sb->data);
    sb->data = nullptr;
    sb->len = 0U;
    sb->cap = 0U;
}

static bool strbuf_reserve(pba_strbuf_t *sb, size_t extra) {
    if (sb == nullptr || sb->oom) {
        return false;
    }
    size_t needed = 0U;
    if (ckd_add(&needed, sb->len, extra) || ckd_add(&needed, needed, 1U) || needed > sb->max_cap) {
        sb->oom = true;
        return false;
    }
    if (needed <= sb->cap) {
        return true;
    }

    size_t new_cap = (sb->cap == 0U) ? 4096U : sb->cap;
    /* W9: Clamp initial capacity strictly to sb->max_cap */
    if (new_cap > sb->max_cap) {
        new_cap = sb->max_cap;
    }
    while (new_cap < needed) {
        size_t doubled = 0U;
        if (ckd_mul(&doubled, new_cap, 2U) || doubled > sb->max_cap) {
            new_cap = sb->max_cap;
            break;
        }
        new_cap = doubled;
    }
    if (new_cap < needed) {
        sb->oom = true;
        return false;
    }

    char *next = realloc(sb->data, new_cap);
    if (next == nullptr) {
        sb->oom = true;
        return false;
    }
    sb->data = next;
    sb->cap = new_cap;
    return true;
}

void pba_strbuf_append_bytes(pba_strbuf_t *sb, const char *s, size_t n) {
    if (sb == nullptr || sb->oom || n == 0U || s == nullptr) {
        return;
    }
    if (!strbuf_reserve(sb, n)) {
        return;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void pba_strbuf_append_str(pba_strbuf_t *sb, const char *s) {
    if (s == nullptr) {
        return;
    }
    pba_strbuf_append_bytes(sb, s, strlen(s));
}

void pba_strbuf_append_u64(pba_strbuf_t *sb, uint64_t v) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        pba_strbuf_append_bytes(sb, buf, (size_t)n);
    }
}

void pba_strbuf_append_hex16(pba_strbuf_t *sb, uint16_t v) {
    char buf[8];
    int n = snprintf(buf, sizeof(buf), "0x%04x", (unsigned int)v);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        pba_strbuf_append_bytes(sb, buf, (size_t)n);
    }
}

void pba_strbuf_append_json_str(pba_strbuf_t *sb, const char *s) {
    static constexpr char HEX[] = "0123456789abcdef";
    pba_strbuf_append_bytes(sb, "\"", 1U);
    if (s != nullptr) {
        for (size_t i = 0U; s[i] != '\0'; i += 1U) {
            unsigned char c = (unsigned char)s[i];
            switch (c) {
                case '"':  pba_strbuf_append_bytes(sb, "\\\"", 2U); break;
                case '\\': pba_strbuf_append_bytes(sb, "\\\\", 2U); break;
                case '\b': pba_strbuf_append_bytes(sb, "\\b", 2U); break;
                case '\f': pba_strbuf_append_bytes(sb, "\\f", 2U); break;
                case '\n': pba_strbuf_append_bytes(sb, "\\n", 2U); break;
                case '\r': pba_strbuf_append_bytes(sb, "\\r", 2U); break;
                case '\t': pba_strbuf_append_bytes(sb, "\\t", 2U); break;
                default:
                    if (c < 0x20U || c >= 0x7FU) {
                        char esc[6] = {
                            '\\', 'u', '0', '0',
                            HEX[(c >> 4U) & 0x0FU],
                            HEX[c & 0x0FU]
                        };
                        pba_strbuf_append_bytes(sb, esc, 6U);
                    } else {
                        char ch = (char)c;
                        pba_strbuf_append_bytes(sb, &ch, 1U);
                    }
                    break;
            }
        }
    }
    pba_strbuf_append_bytes(sb, "\"", 1U);
}

void pba_strbuf_append_html_str(pba_strbuf_t *sb, const char *s) {
    if (s == nullptr) {
        return;
    }
    for (size_t i = 0U; s[i] != '\0'; i += 1U) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '&':  pba_strbuf_append_bytes(sb, "&amp;", 5U); break;
            case '<':  pba_strbuf_append_bytes(sb, "&lt;", 4U); break;
            case '>':  pba_strbuf_append_bytes(sb, "&gt;", 4U); break;
            case '"':  pba_strbuf_append_bytes(sb, "&quot;", 6U); break;
            case '\'': pba_strbuf_append_bytes(sb, "&#39;", 5U); break;
            default:
                if (c >= 0x20U && c < 0x7FU) {
                    char ch = (char)c;
                    pba_strbuf_append_bytes(sb, &ch, 1U);
                } else {
                    pba_strbuf_append_bytes(sb, "?", 1U);
                }
                break;
        }
    }
}

void pba_format_utc_iso8601(char out[21]) {
    time_t now = time(nullptr);
    struct tm utc = {0};
    if (gmtime_r(&now, &utc) == nullptr) {
        memcpy(out, "1970-01-01T00:00:00Z", 21U);
        return;
    }
    int n = snprintf(
        out,
        21U,
        "%04d-%02d-%02dT%02d:%02d:%02dZ",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec
    );
    if (n != 20) {
        memcpy(out, "1970-01-01T00:00:00Z", 21U);
    }
}

static bool write_all_fd(int fd, const char *data, size_t len) {
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        /* B3: Treat 0-byte write as hard failure to prevent infinite loops */
        if (n == 0) {
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

static bool fill_random_hex(char out_hex[17]) {
    static constexpr char HEX[] = "0123456789abcdef";
    uint8_t rnd[8] = {0};
    size_t got = 0U;

    while (got < sizeof(rnd)) {
        ssize_t r = getrandom(rnd + got, sizeof(rnd) - got, 0U);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    if (got < sizeof(rnd)) {
        int ufd = open("/dev/urandom", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (ufd < 0) {
            return false;
        }
        while (got < sizeof(rnd)) {
            ssize_t r = read(ufd, rnd + got, sizeof(rnd) - got);
            if (r > 0) {
                got += (size_t)r;
                continue;
            }
            if (r < 0 && errno == EINTR) {
                continue;
            }
            close(ufd);
            return false;
        }
        close(ufd);
    }

    for (size_t i = 0U; i < sizeof(rnd); i += 1U) {
        out_hex[i * 2U] = HEX[(rnd[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = HEX[rnd[i] & 0x0FU];
    }
    out_hex[16] = '\0';
    return true;
}

enum pba_status pba_write_output_atomic(
    const char *path,
    const char *data,
    size_t len
) {
    if (path == nullptr || path[0] == '\0' || (len > 0U && data == nullptr)) {
        return PBA_ERR_INVALID_ARG;
    }

    if (strcmp(path, "-") == 0) {
        if (len > 0U && fwrite(data, 1U, len, stdout) != len) {
            return PBA_ERR_IO;
        }
        if (fflush(stdout) != 0) {
            return PBA_ERR_IO;
        }
        return PBA_OK;
    }

    /* B3: Split path into parent directory and basename; reject empty, '.', '..', trailing '/' */
    char dir_buf[4096] = {0};
    const char *base = path;
    const char *slash = strrchr(path, '/');
    if (slash != nullptr) {
        base = slash + 1;
        size_t dlen = (size_t)(slash - path);
        if (dlen == 0U) {
            dir_buf[0] = '/';
            dir_buf[1] = '\0';
        } else {
            if (dlen >= sizeof(dir_buf)) {
                return PBA_ERR_LIMIT;
            }
            memcpy(dir_buf, path, dlen);
            dir_buf[dlen] = '\0';
        }
    } else {
        dir_buf[0] = '.';
        dir_buf[1] = '\0';
    }

    if (base[0] == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        return PBA_ERR_INVALID_ARG;
    }

    /* B3: Pin parent directory FD without following symlinks */
    int dirfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return PBA_ERR_IO;
    }

    /* B3: Fail closed if destination exists and is NOT a regular file (rejects symlinks/FIFOs/devs/dirs) */
    struct stat st = {0};
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) {
            close(dirfd);
            return PBA_ERR_IO;
        }
    } else if (errno != ENOENT) {
        close(dirfd);
        return PBA_ERR_IO;
    }

    char tmp_name[64] = {0};
    int fd = -1;
    for (unsigned int attempt = 0U; attempt < 32U; attempt += 1U) {
        char rnd_hex[17] = {0};
        if (!fill_random_hex(rnd_hex)) {
            close(dirfd);
            return PBA_ERR_IO;
        }
        int n = snprintf(tmp_name, sizeof(tmp_name), ".pba-tls-tap.tmp.%s", rnd_hex);
        if (n < 0 || (size_t)n >= sizeof(tmp_name)) {
            close(dirfd);
            return PBA_ERR_LIMIT;
        }
        fd = openat(dirfd, tmp_name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            close(dirfd);
            return PBA_ERR_IO;
        }
    }

    if (fd < 0) {
        close(dirfd);
        return PBA_ERR_IO;
    }

    if (fchmod(fd, 0600) != 0 ||
        !write_all_fd(fd, data, len) ||
        fsync(fd) != 0) {
        close(fd);
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return PBA_ERR_IO;
    }

    if (close(fd) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return PBA_ERR_IO;
    }

    /* Re-verify destination is still absent or regular file immediately before renameat() */
    if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return PBA_ERR_IO;
    }

    if (renameat(dirfd, tmp_name, dirfd, base) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        close(dirfd);
        return PBA_ERR_IO;
    }

    if (fsync(dirfd) != 0 && errno != EINVAL && errno != EROFS && errno != EBADF) {
        close(dirfd);
        return PBA_ERR_IO;
    }

    close(dirfd);
    return PBA_OK;
}
