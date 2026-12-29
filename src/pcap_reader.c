/*
 * pcap_reader.c - Native zero-dependency ISO C23 .pcap (LE/BE, us/ns) & .pcapng stream reader
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"

#include <stdckdint.h>
#include <string.h>

static constexpr uint32_t PCAPNG_BLOCK_SHB = 0x0A0D0D0AU;
static constexpr uint32_t PCAPNG_BLOCK_IDB = 0x00000001U;
static constexpr uint32_t PCAPNG_BLOCK_SPB = 0x00000003U;
static constexpr uint32_t PCAPNG_BLOCK_EPB = 0x00000006U;

typedef struct {
    FILE *fp;
    const uint8_t *buf;
    size_t buf_len;
    size_t buf_pos;
    uint64_t bytes_read;
    uint64_t max_bytes;
    bool limit_exceeded;
    bool io_error;
} pba_byte_source_t;

static bool charge_stream_bytes(pba_byte_source_t *src, size_t n) {
    uint64_t next = 0U;
    if (ckd_add(&next, src->bytes_read, (uint64_t)n) || next > src->max_bytes) {
        src->limit_exceeded = true;
        return false;
    }
    src->bytes_read = next;
    return true;
}

static size_t source_read_exact(pba_byte_source_t *src, uint8_t *dst, size_t n) {
    if (n == 0U) {
        return 0U;
    }
    if (src->limit_exceeded || src->io_error) {
        return 0U;
    }
    if (src->fp != nullptr) {
        size_t got = 0U;
        while (got < n) {
            size_t r = fread(dst + got, 1U, n - got, src->fp);
            if (r == 0U) {
                if (ferror(src->fp) != 0) {
                    src->io_error = true;
                }
                break;
            }
            if (!charge_stream_bytes(src, r)) {
                return 0U;
            }
            got += r;
        }
        return got;
    }
    if (src->buf == nullptr || src->buf_pos >= src->buf_len) {
        return 0U;
    }
    size_t avail = src->buf_len - src->buf_pos;
    size_t take = n < avail ? n : avail;
    if (!charge_stream_bytes(src, take)) {
        return 0U;
    }
    memcpy(dst, src->buf + src->buf_pos, take);
    src->buf_pos += take;
    return take;
}

static bool source_skip_exact(pba_byte_source_t *src, size_t n) {
    if (n == 0U) {
        return true;
    }
    if (src->limit_exceeded || src->io_error) {
        return false;
    }
    if (src->fp == nullptr) {
        size_t next = 0U;
        if (ckd_add(&next, src->buf_pos, n) || next > src->buf_len) {
            return false;
        }
        if (!charge_stream_bytes(src, n)) {
            return false;
        }
        src->buf_pos = next;
        return true;
    }
    uint8_t sink[1024];
    size_t rem = n;
    while (rem > 0U) {
        size_t chunk = rem < sizeof(sink) ? rem : sizeof(sink);
        if (source_read_exact(src, sink, chunk) != chunk) {
            return false;
        }
        rem -= chunk;
    }
    return true;
}

static inline enum pba_status source_error_or(const pba_byte_source_t *src, enum pba_status fallback) {
    if (src->limit_exceeded) {
        return PBA_ERR_LIMIT;
    }
    if (src->io_error) {
        return PBA_ERR_IO;
    }
    return fallback;
}

static inline uint16_t decode_u16(const uint8_t p[2], bool big_endian) {
    if (big_endian) {
        return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
    }
    return (uint16_t)(((uint16_t)p[1] << 8U) | (uint16_t)p[0]);
}

static inline uint32_t decode_u32(const uint8_t p[4], bool big_endian) {
    if (big_endian) {
        return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
               ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
    }
    return ((uint32_t)p[3] << 24U) | ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[1] << 8U) | (uint32_t)p[0];
}

static enum pba_status parse_classic_pcap(
    pba_session_table_t *table,
    pba_byte_source_t *src,
    bool big_endian,
    bool nanosecond,
    uint64_t max_packets
) {
    uint8_t ghdr[20] = {0};
    if (source_read_exact(src, ghdr, sizeof(ghdr)) != sizeof(ghdr)) {
        return source_error_or(src, PBA_ERR_TRUNCATED);
    }

    uint16_t ver_major = decode_u16(ghdr + 0U, big_endian);
    uint16_t ver_minor = decode_u16(ghdr + 2U, big_endian);
    uint32_t snaplen = decode_u32(ghdr + 12U, big_endian);
    uint32_t network = decode_u32(ghdr + 16U, big_endian) & 0x0FFFFFFFU;
    (void)ver_minor;
    (void)snaplen;

    if (ver_major != 2U) {
        return PBA_ERR_FORMAT;
    }

    uint64_t seen = 0U;
    for (;;) {
        if (max_packets > 0U && seen >= max_packets) {
            break;
        }
        uint8_t rhdr[16] = {0};
        size_t got = source_read_exact(src, rhdr, sizeof(rhdr));
        if (got == 0U) {
            if (src->limit_exceeded) {
                return PBA_ERR_LIMIT;
            }
            if (src->io_error || (src->fp != nullptr && ferror(src->fp) != 0)) {
                return PBA_ERR_IO;
            }
            break; /* Clean EOF */
        }
        if (got != sizeof(rhdr)) {
            table->stats.packets_malformed += 1U;
            return source_error_or(src, PBA_ERR_TRUNCATED);
        }

        uint32_t ts_sec = decode_u32(rhdr + 0U, big_endian);
        uint32_t ts_sub = decode_u32(rhdr + 4U, big_endian);
        uint32_t incl_len = decode_u32(rhdr + 8U, big_endian);
        uint32_t orig_len = decode_u32(rhdr + 12U, big_endian);
        (void)orig_len;

        if (incl_len > PBA_MAX_PACKET_BYTES) {
            table->stats.packets_malformed += 1U;
            return PBA_ERR_FORMAT;
        }
        if (incl_len == 0U) {
            seen += 1U;
            continue;
        }
        if (source_read_exact(src, table->scratch_frame, (size_t)incl_len) != (size_t)incl_len) {
            table->stats.packets_malformed += 1U;
            return source_error_or(src, PBA_ERR_TRUNCATED);
        }

        uint64_t ts_ns = 0U;
        uint64_t sub_ns = nanosecond ? (uint64_t)ts_sub : ((uint64_t)ts_sub * 1000ULL);
        if (!ckd_mul(&ts_ns, (uint64_t)ts_sec, 1000000000ULL)) {
            uint64_t total_ns = 0U;
            if (!ckd_add(&total_ns, ts_ns, sub_ns)) {
                ts_ns = total_ns;
            }
        }

        (void)pba_parse_packet(table, table->scratch_frame, (size_t)incl_len, network, ts_ns);
        seen += 1U;
    }

    return PBA_OK;
}

static enum pba_status read_verify_tail_len(
    pba_byte_source_t *src,
    bool big_endian,
    uint32_t expected_len
) {
    uint8_t raw_tail[4] = {0};
    if (source_read_exact(src, raw_tail, 4U) != 4U) {
        return source_error_or(src, PBA_ERR_TRUNCATED);
    }
    uint32_t tail_len = decode_u32(raw_tail, big_endian);
    if (tail_len != expected_len) {
        return PBA_ERR_FORMAT;
    }
    return PBA_OK;
}

static enum pba_status parse_pcapng(
    pba_session_table_t *table,
    pba_byte_source_t *src,
    uint64_t max_packets
) {
    bool big_endian = false;
    uint32_t iface_linktypes[PBA_MAX_PCAPNG_IFACES] = {0};
    size_t iface_count = 0U;
    uint64_t seen = 0U;
    uint64_t blocks_seen = 0U;
    uint32_t non_pkt_run = 0U;
    bool first_block = true;

    uint64_t block_limit = PBA_MAX_PCAPNG_BLOCKS;
    if (max_packets > 0U) {
        uint64_t scaled = 0U;
        if (!ckd_mul(&scaled, max_packets, 4ULL) && !ckd_add(&scaled, scaled, 4096ULL) &&
            scaled < block_limit) {
            block_limit = scaled;
        }
    }

    for (;;) {
        if (max_packets > 0U && seen >= max_packets) {
            break;
        }

        uint8_t raw_type[4] = {0};
        uint8_t raw_len[4] = {0};
        uint32_t block_type = 0U;

        if (first_block) {
            /* Caller already consumed SHB type magic 0x0A0D0D0A */
            block_type = PCAPNG_BLOCK_SHB;
            first_block = false;
            if (source_read_exact(src, raw_len, 4U) != 4U) {
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
        } else {
            size_t got = source_read_exact(src, raw_type, 4U);
            if (got == 0U) {
                if (src->limit_exceeded) {
                    return PBA_ERR_LIMIT;
                }
                if (src->io_error || (src->fp != nullptr && ferror(src->fp) != 0)) {
                    return PBA_ERR_IO;
                }
                break; /* Clean EOF */
            }
            if (got != 4U || source_read_exact(src, raw_len, 4U) != 4U) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            /* SHB magic 0x0A0D0D0A is palindromic in both endiannesses */
            uint32_t le_type = decode_u32(raw_type, false);
            if (le_type == PCAPNG_BLOCK_SHB) {
                block_type = PCAPNG_BLOCK_SHB;
            } else {
                block_type = decode_u32(raw_type, big_endian);
            }
        }

        blocks_seen += 1U;
        if (blocks_seen > block_limit) {
            return PBA_ERR_LIMIT;
        }

        if (block_type == PCAPNG_BLOCK_SHB) {
            non_pkt_run += 1U;
            if (non_pkt_run > PBA_MAX_PCAPNG_NON_PKT_RUN) {
                return PBA_ERR_LIMIT;
            }

            uint8_t bom[4] = {0};
            if (source_read_exact(src, bom, 4U) != 4U) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            if (bom[0] == 0x4DU && bom[1] == 0x3CU && bom[2] == 0x2BU && bom[3] == 0x1AU) {
                big_endian = false;
            } else if (bom[0] == 0x1AU && bom[1] == 0x2BU && bom[2] == 0x3CU && bom[3] == 0x4DU) {
                big_endian = true;
            } else {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }

            uint32_t total_len = decode_u32(raw_len, big_endian);
            if (total_len < 28U || (total_len % 4U) != 0U || total_len > PBA_MAX_PCAPNG_BLOCK_BYTES) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }

            /* Already consumed 12 bytes (type + len + bom); skip middle body up to trailing len */
            size_t skip_len = (size_t)total_len - 16U;
            if (!source_skip_exact(src, skip_len)) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }

            enum pba_status tst = read_verify_tail_len(src, big_endian, total_len);
            if (tst != PBA_OK) {
                table->stats.packets_malformed += 1U;
                return tst;
            }

            /* New section resets interface descriptors */
            iface_count = 0U;
            continue;
        }

        uint32_t total_len = decode_u32(raw_len, big_endian);
        if (total_len < 12U || (total_len % 4U) != 0U || total_len > PBA_MAX_PCAPNG_BLOCK_BYTES) {
            table->stats.packets_malformed += 1U;
            return PBA_ERR_FORMAT;
        }
        size_t body_len = (size_t)total_len - 12U;

        if (block_type == PCAPNG_BLOCK_IDB) {
            non_pkt_run += 1U;
            if (non_pkt_run > PBA_MAX_PCAPNG_NON_PKT_RUN) {
                return PBA_ERR_LIMIT;
            }
            if (body_len < 8U) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }
            uint8_t idb_hdr[8] = {0};
            if (source_read_exact(src, idb_hdr, 8U) != 8U) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            uint16_t link_type = decode_u16(idb_hdr + 0U, big_endian);
            if (body_len > 8U && !source_skip_exact(src, body_len - 8U)) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            enum pba_status tst = read_verify_tail_len(src, big_endian, total_len);
            if (tst != PBA_OK) {
                table->stats.packets_malformed += 1U;
                return tst;
            }
            if (iface_count < PBA_MAX_PCAPNG_IFACES) {
                iface_linktypes[iface_count] = (uint32_t)link_type;
                iface_count += 1U;
            }
        } else if (block_type == PCAPNG_BLOCK_EPB) {
            non_pkt_run = 0U;
            if (body_len < 20U) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }
            uint8_t epb_hdr[20] = {0};
            if (source_read_exact(src, epb_hdr, 20U) != 20U) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            uint32_t iface_id = decode_u32(epb_hdr + 0U, big_endian);
            uint32_t ts_hi = decode_u32(epb_hdr + 4U, big_endian);
            uint32_t ts_lo = decode_u32(epb_hdr + 8U, big_endian);
            uint32_t cap_len = decode_u32(epb_hdr + 12U, big_endian);

            if (cap_len > PBA_MAX_PACKET_BYTES) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }

            size_t cap_padded = 0U;
            size_t pad_rem = (size_t)(cap_len % 4U);
            size_t pad = (pad_rem == 0U) ? 0U : (4U - pad_rem);
            size_t needed = 0U;
            if (ckd_add(&cap_padded, (size_t)cap_len, pad) ||
                ckd_add(&needed, 20U, cap_padded) ||
                needed > body_len) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }

            if (cap_len > 0U &&
                source_read_exact(src, table->scratch_frame, (size_t)cap_len) != (size_t)cap_len) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            size_t trailing_body = body_len - 20U - (size_t)cap_len;
            if (trailing_body > 0U && !source_skip_exact(src, trailing_body)) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }

            /* W5: Verify trailing block length BEFORE dispatching packet */
            enum pba_status tst = read_verify_tail_len(src, big_endian, total_len);
            if (tst != PBA_OK) {
                table->stats.packets_malformed += 1U;
                return tst;
            }

            uint64_t ts_raw = (((uint64_t)ts_hi) << 32U) | (uint64_t)ts_lo;
            uint64_t ts_ns = 0U;
            if (ckd_mul(&ts_ns, ts_raw, 1000ULL)) {
                ts_ns = ts_raw;
            }

            if ((size_t)iface_id < iface_count && cap_len > 0U) {
                (void)pba_parse_packet(
                    table, table->scratch_frame, (size_t)cap_len, iface_linktypes[iface_id], ts_ns
                );
            } else {
                table->stats.packets_malformed += 1U;
            }
            seen += 1U;
        } else if (block_type == PCAPNG_BLOCK_SPB) {
            non_pkt_run = 0U;
            if (body_len < 4U) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }
            uint8_t spb_hdr[4] = {0};
            if (source_read_exact(src, spb_hdr, 4U) != 4U) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            uint32_t orig_len = decode_u32(spb_hdr, big_endian);
            size_t avail = body_len - 4U;
            size_t cap_len = (size_t)orig_len < avail ? (size_t)orig_len : avail;
            if (cap_len > PBA_MAX_PACKET_BYTES) {
                table->stats.packets_malformed += 1U;
                return PBA_ERR_FORMAT;
            }
            if (cap_len > 0U &&
                source_read_exact(src, table->scratch_frame, cap_len) != cap_len) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            if (avail > cap_len && !source_skip_exact(src, avail - cap_len)) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }

            /* W5: Verify trailing block length BEFORE dispatching packet */
            enum pba_status tst = read_verify_tail_len(src, big_endian, total_len);
            if (tst != PBA_OK) {
                table->stats.packets_malformed += 1U;
                return tst;
            }

            if (iface_count > 0U && cap_len > 0U) {
                (void)pba_parse_packet(table, table->scratch_frame, cap_len, iface_linktypes[0], 0U);
            }
            seen += 1U;
        } else {
            non_pkt_run += 1U;
            if (non_pkt_run > PBA_MAX_PCAPNG_NON_PKT_RUN) {
                return PBA_ERR_LIMIT;
            }
            if (body_len > 0U && !source_skip_exact(src, body_len)) {
                table->stats.packets_malformed += 1U;
                return source_error_or(src, PBA_ERR_TRUNCATED);
            }
            enum pba_status tst = read_verify_tail_len(src, big_endian, total_len);
            if (tst != PBA_OK) {
                table->stats.packets_malformed += 1U;
                return tst;
            }
        }
    }

    return PBA_OK;
}

static enum pba_status parse_source(
    pba_session_table_t *table,
    pba_byte_source_t *src,
    uint64_t max_packets
) {
    if (table == nullptr || src == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }

    uint8_t magic[4] = {0};
    if (source_read_exact(src, magic, 4U) != 4U) {
        return source_error_or(src, PBA_ERR_TRUNCATED);
    }

    /* Classic PCAP little-endian microsecond */
    if (magic[0] == 0xD4U && magic[1] == 0xC3U && magic[2] == 0xB2U && magic[3] == 0xA1U) {
        return parse_classic_pcap(table, src, false, false, max_packets);
    }
    /* Classic PCAP big-endian microsecond */
    if (magic[0] == 0xA1U && magic[1] == 0xB2U && magic[2] == 0xC3U && magic[3] == 0xD4U) {
        return parse_classic_pcap(table, src, true, false, max_packets);
    }
    /* Classic PCAP little-endian nanosecond */
    if (magic[0] == 0x4DU && magic[1] == 0x3CU && magic[2] == 0xB2U && magic[3] == 0xA1U) {
        return parse_classic_pcap(table, src, false, true, max_packets);
    }
    /* Classic PCAP big-endian nanosecond */
    if (magic[0] == 0xA1U && magic[1] == 0xB2U && magic[2] == 0x3CU && magic[3] == 0x4DU) {
        return parse_classic_pcap(table, src, true, true, max_packets);
    }
    /* PCAPNG Section Header Block */
    if (magic[0] == 0x0AU && magic[1] == 0x0DU && magic[2] == 0x0DU && magic[3] == 0x0AU) {
        return parse_pcapng(table, src, max_packets);
    }

    return PBA_ERR_FORMAT;
}

enum pba_status pba_parse_pcap_stream(
    pba_session_table_t *table,
    FILE *fp,
    uint64_t max_packets
) {
    if (table == nullptr || fp == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }
    pba_byte_source_t src = {
        .fp = fp,
        .buf = nullptr,
        .buf_len = 0U,
        .buf_pos = 0U,
        .bytes_read = 0U,
        .max_bytes = PBA_MAX_STREAM_BYTES,
        .limit_exceeded = false,
        .io_error = false
    };
    return parse_source(table, &src, max_packets);
}

enum pba_status pba_parse_pcap_buffer(
    pba_session_table_t *table,
    const uint8_t *data,
    size_t len,
    uint64_t max_packets
) {
    if (table == nullptr || (len > 0U && data == nullptr)) {
        return PBA_ERR_INVALID_ARG;
    }
    pba_byte_source_t src = {
        .fp = nullptr,
        .buf = data,
        .buf_len = len,
        .buf_pos = 0U,
        .bytes_read = 0U,
        .max_bytes = PBA_MAX_STREAM_BYTES,
        .limit_exceeded = false,
        .io_error = false
    };
    return parse_source(table, &src, max_packets);
}
