/*
 * wire_parser.c - Zero-heap ISO C23 bounded L2 -> L3 -> L4 packet parser
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"
#include "slice.h"

#include <stdckdint.h>
#include <string.h>

static constexpr uint16_t ETHERTYPE_IPV4 = 0x0800U;
static constexpr uint16_t ETHERTYPE_IPV6 = 0x86DDU;
static constexpr uint16_t ETHERTYPE_VLAN_8021Q = 0x8100U;
static constexpr uint16_t ETHERTYPE_VLAN_8021AD = 0x88A8U;
static constexpr uint16_t ETHERTYPE_VLAN_QINQ = 0x9100U;

static constexpr uint8_t IP_PROTO_HOPOPT = 0U;
static constexpr uint8_t IP_PROTO_TCP = 6U;
static constexpr uint8_t IP_PROTO_ROUTING = 43U;
static constexpr uint8_t IP_PROTO_FRAGMENT = 44U;
static constexpr uint8_t IP_PROTO_DSTOPTS = 60U;

static inline bool is_vlan_ethertype(uint16_t et) {
    return et == ETHERTYPE_VLAN_8021Q ||
           et == ETHERTYPE_VLAN_8021AD ||
           et == ETHERTYPE_VLAN_QINQ;
}

static inline bool is_ipv6_ext_header(uint8_t nh) {
    return nh == IP_PROTO_HOPOPT ||
           nh == IP_PROTO_ROUTING ||
           nh == IP_PROTO_FRAGMENT ||
           nh == IP_PROTO_DSTOPTS;
}

static enum pba_status strip_vlan_tags(
    pba_slice_t *s,
    uint16_t *ethertype,
    uint8_t *vlan_count
) {
    uint8_t count = 0U;
    while (is_vlan_ethertype(*ethertype)) {
        if (count >= PBA_MAX_VLAN_TAGS) {
            return PBA_ERR_FORMAT;
        }
        uint16_t tci = 0U;
        uint16_t next_et = 0U;
        if (!pba_slice_read_be16(s, &tci) || !pba_slice_read_be16(s, &next_et)) {
            return PBA_ERR_TRUNCATED;
        }
        (void)tci;
        *ethertype = next_et;
        count += 1U;
    }
    *vlan_count = count;
    return PBA_OK;
}

static enum pba_status parse_ipv4(
    pba_slice_t *l3,
    pba_tcp_frame_t *out,
    pba_slice_t *out_l4,
    bool *out_fragmented
) {
    size_t cap_len = pba_slice_remaining(l3);
    if (cap_len < 20U) {
        return PBA_ERR_TRUNCATED;
    }

    uint8_t ver_ihl = 0U;
    uint8_t dscp_ecn = 0U;
    uint16_t total_len = 0U;
    uint16_t ident = 0U;
    uint16_t flags_frag = 0U;
    uint8_t ttl = 0U;
    uint8_t proto = 0U;
    uint16_t checksum = 0U;

    if (!pba_slice_read_u8(l3, &ver_ihl) ||
        !pba_slice_read_u8(l3, &dscp_ecn) ||
        !pba_slice_read_be16(l3, &total_len) ||
        !pba_slice_read_be16(l3, &ident) ||
        !pba_slice_read_be16(l3, &flags_frag) ||
        !pba_slice_read_u8(l3, &ttl) ||
        !pba_slice_read_u8(l3, &proto) ||
        !pba_slice_read_be16(l3, &checksum)) {
        return PBA_ERR_TRUNCATED;
    }
    (void)dscp_ecn;
    (void)ident;
    (void)ttl;
    (void)checksum;

    uint8_t version = (uint8_t)(ver_ihl >> 4U);
    uint8_t ihl = (uint8_t)(ver_ihl & 0x0FU);
    if (version != 4U || ihl < 5U) {
        return PBA_ERR_FORMAT;
    }

    size_t hdr_len = (size_t)ihl * 4U;
    if ((size_t)total_len < hdr_len || (size_t)total_len > cap_len) {
        return PBA_ERR_FORMAT;
    }

    if (!pba_slice_read_bytes(l3, out->src_ip, 4U) ||
        !pba_slice_read_bytes(l3, out->dst_ip, 4U)) {
        return PBA_ERR_TRUNCATED;
    }

    /* Reject IPv4 fragments cleanly (MF flag or non-zero fragment offset) */
    bool more_frags = (flags_frag & 0x2000U) != 0U;
    uint16_t frag_off = (uint16_t)(flags_frag & 0x1FFFU);
    if (more_frags || frag_off != 0U) {
        if (out_fragmented != nullptr) {
            *out_fragmented = true;
        }
        return PBA_ERR_NO_TLS;
    }

    if (proto != IP_PROTO_TCP) {
        return PBA_ERR_NO_TLS;
    }

    size_t opt_len = hdr_len - 20U;
    if (!pba_slice_skip(l3, opt_len)) {
        return PBA_ERR_TRUNCATED;
    }

    size_t tcp_len = (size_t)total_len - hdr_len;
    if (!pba_slice_subslice(l3, tcp_len, out_l4)) {
        return PBA_ERR_TRUNCATED;
    }

    out->ip_version = 4U;
    return PBA_OK;
}

static enum pba_status parse_ipv6(
    pba_slice_t *l3,
    pba_tcp_frame_t *out,
    pba_slice_t *out_l4,
    bool *out_fragmented
) {
    if (pba_slice_remaining(l3) < 40U) {
        return PBA_ERR_TRUNCATED;
    }

    uint32_t ver_tc_fl = 0U;
    uint16_t payload_len = 0U;
    uint8_t next_hdr = 0U;
    uint8_t hop_limit = 0U;

    if (!pba_slice_read_be32(l3, &ver_tc_fl) ||
        !pba_slice_read_be16(l3, &payload_len) ||
        !pba_slice_read_u8(l3, &next_hdr) ||
        !pba_slice_read_u8(l3, &hop_limit) ||
        !pba_slice_read_bytes(l3, out->src_ip, 16U) ||
        !pba_slice_read_bytes(l3, out->dst_ip, 16U)) {
        return PBA_ERR_TRUNCATED;
    }
    (void)hop_limit;

    if ((ver_tc_fl >> 28U) != 6U) {
        return PBA_ERR_FORMAT;
    }

    pba_slice_t body = {0};
    if (!pba_slice_subslice(l3, (size_t)payload_len, &body)) {
        return PBA_ERR_TRUNCATED;
    }

    uint8_t ext_count = 0U;
    while (is_ipv6_ext_header(next_hdr)) {
        if (ext_count >= PBA_MAX_IPV6_EXT_HEADERS) {
            return PBA_ERR_FORMAT;
        }
        ext_count += 1U;

        if (next_hdr == IP_PROTO_FRAGMENT) {
            uint8_t nh = 0U;
            uint8_t reserved = 0U;
            uint16_t off_flags = 0U;
            uint32_t frag_id = 0U;
            if (!pba_slice_read_u8(&body, &nh) ||
                !pba_slice_read_u8(&body, &reserved) ||
                !pba_slice_read_be16(&body, &off_flags) ||
                !pba_slice_read_be32(&body, &frag_id)) {
                return PBA_ERR_TRUNCATED;
            }
            (void)reserved;
            (void)frag_id;
            if ((off_flags & 0xFFF9U) != 0U) {
                if (out_fragmented != nullptr) {
                    *out_fragmented = true;
                }
                return PBA_ERR_NO_TLS;
            }
            next_hdr = nh;
        } else {
            uint8_t nh = 0U;
            uint8_t hdr_ext_len = 0U;
            if (!pba_slice_read_u8(&body, &nh) ||
                !pba_slice_read_u8(&body, &hdr_ext_len)) {
                return PBA_ERR_TRUNCATED;
            }
            size_t units = 0U;
            size_t total_ext_bytes = 0U;
            if (ckd_add(&units, (size_t)hdr_ext_len, 1U) ||
                ckd_mul(&total_ext_bytes, units, 8U) ||
                total_ext_bytes < 8U) {
                return PBA_ERR_FORMAT;
            }
            if (!pba_slice_skip(&body, total_ext_bytes - 2U)) {
                return PBA_ERR_TRUNCATED;
            }
            next_hdr = nh;
        }
    }

    if (next_hdr != IP_PROTO_TCP) {
        return PBA_ERR_NO_TLS;
    }

    out->ip_version = 6U;
    out->ipv6_ext_count = ext_count;
    *out_l4 = body;
    return PBA_OK;
}

static enum pba_status parse_tcp(pba_slice_t *l4, pba_tcp_frame_t *out) {
    if (pba_slice_remaining(l4) < 20U) {
        return PBA_ERR_TRUNCATED;
    }

    uint16_t src_port = 0U;
    uint16_t dst_port = 0U;
    uint32_t seq_num = 0U;
    uint8_t data_off_byte = 0U;
    uint8_t tcp_flags = 0U;

    if (!pba_slice_read_be16(l4, &src_port) ||
        !pba_slice_read_be16(l4, &dst_port) ||
        !pba_slice_read_be32(l4, &seq_num) ||
        !pba_slice_skip(l4, 4U) ||
        !pba_slice_read_u8(l4, &data_off_byte) ||
        !pba_slice_read_u8(l4, &tcp_flags) ||
        !pba_slice_skip(l4, 6U)) {
        return PBA_ERR_TRUNCATED;
    }

    uint8_t data_off = (uint8_t)(data_off_byte >> 4U);
    if (data_off < 5U) {
        return PBA_ERR_FORMAT;
    }

    size_t hdr_len = (size_t)data_off * 4U;
    size_t opt_len = hdr_len - 20U;
    if (!pba_slice_skip(l4, opt_len)) {
        return PBA_ERR_TRUNCATED;
    }

    size_t rem = pba_slice_remaining(l4);
    out->src_port = src_port;
    out->dst_port = dst_port;
    out->seq = seq_num;
    out->tcp_flags = tcp_flags;
    out->payload_len = rem;
    out->payload = (rem > 0U && l4->data != nullptr) ? (l4->data + l4->pos) : nullptr;
    return PBA_OK;
}

enum pba_status pba_parse_l2_l4(
    const uint8_t *frame,
    size_t frame_len,
    uint32_t linktype,
    pba_tcp_frame_t *out_tcp,
    bool *out_fragmented
) {
    if (frame == nullptr || frame_len == 0U || out_tcp == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }
    memset(out_tcp, 0, sizeof(*out_tcp));
    if (out_fragmented != nullptr) {
        *out_fragmented = false;
    }

    pba_slice_t s = pba_slice_init(frame, frame_len);
    uint16_t ethertype = 0U;

    if (linktype == PBA_LINKTYPE_ETHERNET) {
        if (!pba_slice_skip(&s, 12U) || !pba_slice_read_be16(&s, &ethertype)) {
            return PBA_ERR_TRUNCATED;
        }
        enum pba_status st = strip_vlan_tags(&s, &ethertype, &out_tcp->vlan_count);
        if (st != PBA_OK) {
            return st;
        }
    } else if (linktype == PBA_LINKTYPE_RAW) {
        uint8_t first = 0U;
        if (!pba_slice_peek_u8(&s, 0U, &first)) {
            return PBA_ERR_TRUNCATED;
        }
        uint8_t ver = (uint8_t)(first >> 4U);
        if (ver == 4U) {
            ethertype = ETHERTYPE_IPV4;
        } else if (ver == 6U) {
            ethertype = ETHERTYPE_IPV6;
        } else {
            return PBA_ERR_NO_TLS;
        }
    } else if (linktype == PBA_LINKTYPE_LINUX_SLL) {
        /* Linux cooked capture v1: 16 bytes, protocol at bytes 14..15 */
        if (!pba_slice_skip(&s, 14U) || !pba_slice_read_be16(&s, &ethertype)) {
            return PBA_ERR_TRUNCATED;
        }
        enum pba_status st = strip_vlan_tags(&s, &ethertype, &out_tcp->vlan_count);
        if (st != PBA_OK) {
            return st;
        }
    } else if (linktype == PBA_LINKTYPE_LINUX_SLL2) {
        /* Linux cooked capture v2: 20 bytes, protocol at bytes 0..1 */
        if (!pba_slice_read_be16(&s, &ethertype) || !pba_slice_skip(&s, 18U)) {
            return PBA_ERR_TRUNCATED;
        }
        enum pba_status st = strip_vlan_tags(&s, &ethertype, &out_tcp->vlan_count);
        if (st != PBA_OK) {
            return st;
        }
    } else {
        return PBA_ERR_UNSUPPORTED;
    }

    pba_slice_t l4 = {0};
    enum pba_status l3_st = PBA_ERR_NO_TLS;
    if (ethertype == ETHERTYPE_IPV4) {
        l3_st = parse_ipv4(&s, out_tcp, &l4, out_fragmented);
    } else if (ethertype == ETHERTYPE_IPV6) {
        l3_st = parse_ipv6(&s, out_tcp, &l4, out_fragmented);
    } else {
        return PBA_ERR_NO_TLS;
    }

    if (l3_st != PBA_OK) {
        return l3_st;
    }

    return parse_tcp(&l4, out_tcp);
}
