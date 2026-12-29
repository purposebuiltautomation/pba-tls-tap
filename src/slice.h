/*
 * slice.h - Zero-heap ISO C23 checked slice cursor using <stdckdint.h>
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PBA_SLICE_H
#define PBA_SLICE_H

#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} pba_slice_t;

[[nodiscard]] static inline pba_slice_t pba_slice_init(const uint8_t *data, size_t len) {
    if (data == nullptr && len > 0U) {
        return (pba_slice_t){.data = nullptr, .len = 0U, .pos = 0U};
    }
    return (pba_slice_t){.data = data, .len = len, .pos = 0U};
}

[[nodiscard]] static inline size_t pba_slice_remaining(const pba_slice_t *s) {
    if (s == nullptr || s->pos > s->len) {
        return 0U;
    }
    return s->len - s->pos;
}

[[nodiscard]] static inline bool pba_slice_skip(pba_slice_t *s, size_t n) {
    if (s == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, n) || next > s->len) {
        return false;
    }
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_peek_u8(const pba_slice_t *s, size_t offset, uint8_t *out) {
    if (s == nullptr || out == nullptr || s->data == nullptr) {
        return false;
    }
    size_t idx = 0U;
    if (ckd_add(&idx, s->pos, offset) || idx >= s->len) {
        return false;
    }
    *out = s->data[idx];
    return true;
}

[[nodiscard]] static inline bool pba_slice_read_u8(pba_slice_t *s, uint8_t *out) {
    if (s == nullptr || out == nullptr || s->data == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, 1U) || next > s->len) {
        return false;
    }
    *out = s->data[s->pos];
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_read_be16(pba_slice_t *s, uint16_t *out) {
    if (s == nullptr || out == nullptr || s->data == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, 2U) || next > s->len) {
        return false;
    }
    const uint8_t *p = s->data + s->pos;
    *out = (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_read_be24(pba_slice_t *s, uint32_t *out) {
    if (s == nullptr || out == nullptr || s->data == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, 3U) || next > s->len) {
        return false;
    }
    const uint8_t *p = s->data + s->pos;
    *out = ((uint32_t)p[0] << 16U) | ((uint32_t)p[1] << 8U) | (uint32_t)p[2];
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_read_be32(pba_slice_t *s, uint32_t *out) {
    if (s == nullptr || out == nullptr || s->data == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, 4U) || next > s->len) {
        return false;
    }
    const uint8_t *p = s->data + s->pos;
    *out = ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_read_bytes(pba_slice_t *s, uint8_t *dst, size_t n) {
    if (s == nullptr || (n > 0U && (dst == nullptr || s->data == nullptr))) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, n) || next > s->len) {
        return false;
    }
    if (n > 0U) {
        memcpy(dst, s->data + s->pos, n);
    }
    s->pos = next;
    return true;
}

[[nodiscard]] static inline bool pba_slice_subslice(pba_slice_t *s, size_t n, pba_slice_t *sub) {
    if (s == nullptr || sub == nullptr) {
        return false;
    }
    size_t next = 0U;
    if (ckd_add(&next, s->pos, n) || next > s->len) {
        return false;
    }
    const uint8_t *base = (n > 0U && s->data != nullptr) ? (s->data + s->pos) : nullptr;
    *sub = (pba_slice_t){.data = base, .len = n, .pos = 0U};
    s->pos = next;
    return true;
}

#endif /* PBA_SLICE_H */
