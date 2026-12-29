/*
 * tls_parser.c - Zero-heap ISO C23 bounded L5 TLS ClientHello / ServerHello parser
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"
#include "slice.h"

#include <string.h>

static constexpr uint8_t TLS_CONTENT_CHANGE_CIPHER_SPEC = 0x14U;
static constexpr uint8_t TLS_CONTENT_HANDSHAKE = 0x16U;
static constexpr uint8_t TLS_HS_CLIENT_HELLO = 0x01U;
static constexpr uint8_t TLS_HS_SERVER_HELLO = 0x02U;

static constexpr uint16_t TLS_EXT_SERVER_NAME = 0x0000U;
static constexpr uint16_t TLS_EXT_SUPPORTED_GROUPS = 0x000AU;
static constexpr uint16_t TLS_EXT_ALPN = 0x0010U;
static constexpr uint16_t TLS_EXT_SUPPORTED_VERSIONS = 0x002BU;
static constexpr uint16_t TLS_EXT_KEY_SHARE = 0x0033U;

static constexpr size_t TLS_MAX_RECORD_LEN = 16640U; /* RFC 8446 16384 + 256 */

/* RFC 8446 Section 4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest") magic */
static constexpr uint8_t TLS13_HRR_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

static inline bool is_valid_tls_version(uint16_t v) {
    return v >= PBA_TLS_VER_SSL30 && v <= PBA_TLS_VER_13;
}

static bool record_unique_extension(
    uint16_t seen[PBA_MAX_TLS_EXTENSIONS],
    size_t *seen_count,
    uint16_t ext_type
) {
    for (size_t i = 0U; i < *seen_count; i += 1U) {
        if (seen[i] == ext_type) {
            return false; /* RFC 8446 Section 4.2 forbids duplicate extensions */
        }
    }
    if (*seen_count >= PBA_MAX_TLS_EXTENSIONS) {
        return false;
    }
    seen[*seen_count] = ext_type;
    *seen_count += 1U;
    return true;
}

static bool sanitize_rfc1035_sni(
    const uint8_t *raw,
    size_t len,
    char out[PBA_MAX_SNI_LEN + 1U]
) {
    if (raw == nullptr || len == 0U || len > PBA_MAX_SNI_LEN) {
        return false;
    }
    if (raw[0] == '.' || raw[0] == '-' || raw[len - 1U] == '.' || raw[len - 1U] == '-') {
        return false;
    }

    size_t label_len = 0U;
    for (size_t i = 0U; i < len; i += 1U) {
        uint8_t c = raw[i];
        if (c == '.') {
            if (label_len == 0U || raw[i - 1U] == '-') {
                return false;
            }
            label_len = 0U;
            out[i] = '.';
        } else if (c >= 'A' && c <= 'Z') {
            label_len += 1U;
            if (label_len > 63U) {
                return false;
            }
            out[i] = (char)(c + ('a' - 'A'));
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            label_len += 1U;
            if (label_len > 63U) {
                return false;
            }
            out[i] = (char)c;
        } else if (c == '-') {
            if (label_len == 0U) {
                return false;
            }
            label_len += 1U;
            if (label_len > 63U) {
                return false;
            }
            out[i] = '-';
        } else {
            return false;
        }
    }
    if (label_len == 0U || label_len > 63U) {
        return false;
    }
    out[len] = '\0';
    return true;
}

static bool sanitize_alpn_token(
    const uint8_t *raw,
    size_t len,
    char out[PBA_MAX_ALPN_LEN + 1U]
) {
    if (raw == nullptr || len == 0U || len > PBA_MAX_ALPN_LEN) {
        return false;
    }
    for (size_t i = 0U; i < len; i += 1U) {
        uint8_t c = raw[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_' ||
                  c == '/' || c == '+' || c == ':';
        if (!ok) {
            return false;
        }
        out[i] = (char)c;
    }
    out[len] = '\0';
    return true;
}

static enum pba_status parse_ext_sni(pba_slice_t *ext, pba_tls_hello_t *out) {
    uint16_t list_len = 0U;
    if (!pba_slice_read_be16(ext, &list_len)) {
        return PBA_ERR_TRUNCATED;
    }
    pba_slice_t list = {0};
    if (!pba_slice_subslice(ext, (size_t)list_len, &list)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(ext) != 0U) {
        return PBA_ERR_FORMAT;
    }

    size_t entries = 0U;
    while (pba_slice_remaining(&list) > 0U && entries < 8U) {
        entries += 1U;
        uint8_t name_type = 0U;
        uint16_t name_len = 0U;
        if (!pba_slice_read_u8(&list, &name_type) ||
            !pba_slice_read_be16(&list, &name_len)) {
            return PBA_ERR_TRUNCATED;
        }
        pba_slice_t name = {0};
        if (!pba_slice_subslice(&list, (size_t)name_len, &name)) {
            return PBA_ERR_TRUNCATED;
        }
        if (name_type == 0x00U && !out->has_sni && !out->sni_rejected) {
            char sanitized[PBA_MAX_SNI_LEN + 1U] = {0};
            if (sanitize_rfc1035_sni(name.data, name.len, sanitized)) {
                memcpy(out->sni, sanitized, sizeof(out->sni));
                out->has_sni = true;
            } else {
                out->sni[0] = '\0';
                out->sni_rejected = true;
            }
        }
    }
    if (pba_slice_remaining(&list) != 0U) {
        return PBA_ERR_FORMAT;
    }
    return PBA_OK;
}

static enum pba_status parse_ext_alpn(pba_slice_t *ext, pba_tls_hello_t *out) {
    uint16_t list_len = 0U;
    if (!pba_slice_read_be16(ext, &list_len)) {
        return PBA_ERR_TRUNCATED;
    }
    pba_slice_t list = {0};
    if (!pba_slice_subslice(ext, (size_t)list_len, &list)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(ext) != 0U) {
        return PBA_ERR_FORMAT;
    }

    size_t entries = 0U;
    while (pba_slice_remaining(&list) > 0U && entries < 16U) {
        entries += 1U;
        uint8_t proto_len = 0U;
        if (!pba_slice_read_u8(&list, &proto_len)) {
            return PBA_ERR_TRUNCATED;
        }
        pba_slice_t proto = {0};
        if (!pba_slice_subslice(&list, (size_t)proto_len, &proto)) {
            return PBA_ERR_TRUNCATED;
        }
        if (!out->has_alpn && !out->alpn_rejected) {
            char sanitized[PBA_MAX_ALPN_LEN + 1U] = {0};
            if (sanitize_alpn_token(proto.data, proto.len, sanitized)) {
                memcpy(out->alpn, sanitized, sizeof(out->alpn));
                out->has_alpn = true;
            } else {
                out->alpn[0] = '\0';
                out->alpn_rejected = true;
            }
        }
    }
    if (pba_slice_remaining(&list) != 0U) {
        return PBA_ERR_FORMAT;
    }
    return PBA_OK;
}

static enum pba_status parse_ext_supported_groups(pba_slice_t *ext, pba_tls_hello_t *out) {
    uint16_t list_len = 0U;
    if (!pba_slice_read_be16(ext, &list_len)) {
        return PBA_ERR_TRUNCATED;
    }
    if ((list_len % 2U) != 0U) {
        return PBA_ERR_FORMAT;
    }
    pba_slice_t list = {0};
    if (!pba_slice_subslice(ext, (size_t)list_len, &list)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(ext) != 0U) {
        return PBA_ERR_FORMAT;
    }

    size_t seen = 0U;
    while (pba_slice_remaining(&list) >= 2U && seen < 128U) {
        seen += 1U;
        uint16_t gid = 0U;
        if (!pba_slice_read_be16(&list, &gid)) {
            return PBA_ERR_TRUNCATED;
        }
        if (pba_is_grease(gid)) {
            continue;
        }
        if (out->supported_group_count < PBA_MAX_GROUPS) {
            out->supported_groups[out->supported_group_count] = gid;
            out->supported_group_count += 1U;
        }
    }
    if (pba_slice_remaining(&list) != 0U) {
        return PBA_ERR_FORMAT;
    }
    return PBA_OK;
}

static enum pba_status parse_ext_ch_supported_versions(pba_slice_t *ext, pba_tls_hello_t *out) {
    uint8_t list_len = 0U;
    if (!pba_slice_read_u8(ext, &list_len)) {
        return PBA_ERR_TRUNCATED;
    }
    if (list_len < 2U || (list_len % 2U) != 0U) {
        return PBA_ERR_FORMAT;
    }
    pba_slice_t list = {0};
    if (!pba_slice_subslice(ext, (size_t)list_len, &list)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(ext) != 0U) {
        return PBA_ERR_FORMAT;
    }

    uint16_t min_v = 0xFFFFU;
    uint16_t max_v = 0U;
    while (pba_slice_remaining(&list) >= 2U) {
        uint16_t ver = 0U;
        if (!pba_slice_read_be16(&list, &ver)) {
            return PBA_ERR_TRUNCATED;
        }
        if (pba_is_grease(ver) || !is_valid_tls_version(ver)) {
            continue;
        }
        if (ver < min_v) {
            min_v = ver;
        }
        if (ver > max_v) {
            max_v = ver;
        }
    }
    if (pba_slice_remaining(&list) != 0U) {
        return PBA_ERR_FORMAT;
    }
    if (max_v != 0U) {
        out->min_version = min_v;
        out->max_version = max_v;
    }
    return PBA_OK;
}

static enum pba_status parse_ext_ch_key_share(pba_slice_t *ext, pba_tls_hello_t *out) {
    uint16_t shares_len = 0U;
    if (!pba_slice_read_be16(ext, &shares_len)) {
        return PBA_ERR_TRUNCATED;
    }
    pba_slice_t shares = {0};
    if (!pba_slice_subslice(ext, (size_t)shares_len, &shares)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(ext) != 0U) {
        return PBA_ERR_FORMAT;
    }

    size_t entries = 0U;
    while (pba_slice_remaining(&shares) > 0U && entries < 32U) {
        entries += 1U;
        uint16_t group = 0U;
        uint16_t key_len = 0U;
        if (!pba_slice_read_be16(&shares, &group) ||
            !pba_slice_read_be16(&shares, &key_len)) {
            return PBA_ERR_TRUNCATED;
        }
        /* Strictly skip key exchange bytes: never copy or log wire key material */
        if (!pba_slice_skip(&shares, (size_t)key_len)) {
            return PBA_ERR_TRUNCATED;
        }
        if (pba_is_grease(group)) {
            continue;
        }
        if (out->key_share_count < PBA_MAX_KEY_SHARES) {
            out->key_share_groups[out->key_share_count] = group;
            out->key_share_count += 1U;
        }
    }
    if (pba_slice_remaining(&shares) != 0U) {
        return PBA_ERR_FORMAT;
    }
    return PBA_OK;
}

static enum pba_status parse_client_hello(pba_slice_t *hs, pba_tls_hello_t *out) {
    uint16_t legacy_ver = 0U;
    if (!pba_slice_read_be16(hs, &legacy_ver)) {
        return PBA_ERR_TRUNCATED;
    }
    if (!is_valid_tls_version(legacy_ver)) {
        return PBA_ERR_FORMAT;
    }

    /* Skip 32-byte ClientHello random (never retain) */
    if (!pba_slice_skip(hs, 32U)) {
        return PBA_ERR_TRUNCATED;
    }

    /* Skip legacy session ID (max 32 bytes per RFC 8446) */
    uint8_t sid_len = 0U;
    if (!pba_slice_read_u8(hs, &sid_len) || sid_len > 32U || !pba_slice_skip(hs, (size_t)sid_len)) {
        return PBA_ERR_FORMAT;
    }

    /* Cipher suites */
    uint16_t cs_len = 0U;
    if (!pba_slice_read_be16(hs, &cs_len)) {
        return PBA_ERR_TRUNCATED;
    }
    if (cs_len < 2U || (cs_len % 2U) != 0U) {
        return PBA_ERR_FORMAT;
    }
    pba_slice_t cs = {0};
    if (!pba_slice_subslice(hs, (size_t)cs_len, &cs)) {
        return PBA_ERR_TRUNCATED;
    }

    size_t inspected = 0U;
    while (pba_slice_remaining(&cs) >= 2U && inspected < PBA_MAX_CIPHERS_INSPECTED) {
        inspected += 1U;
        uint16_t cid = 0U;
        if (!pba_slice_read_be16(&cs, &cid)) {
            return PBA_ERR_TRUNCATED;
        }
        /* Skip GREASE and signaling cipher suite values (0x00FF / 0x5600) (B4) */
        if (pba_is_grease(cid) || pba_is_scsv(cid)) {
            continue;
        }
        out->cipher_count += 1U;
        if (!out->has_primary_cipher) {
            out->primary_cipher = cid;
            out->has_primary_cipher = true;
        }
        pba_cipher_info_t cinfo = pba_classify_cipher(cid);
        if (cinfo.weak_reason != PBA_WEAK_NONE) {
            out->has_weak_cipher = true;
            if (out->weak_cipher_reason == PBA_WEAK_NONE ||
                cinfo.weak_reason < out->weak_cipher_reason) {
                out->weak_cipher_reason = cinfo.weak_reason;
                out->weak_cipher_id = cid;
            }
        } else if (cinfo.is_modern_aead) {
            out->has_modern_aead_cipher = true;
        }
    }

    /* Compression methods */
    uint8_t comp_len = 0U;
    if (!pba_slice_read_u8(hs, &comp_len) || comp_len == 0U || !pba_slice_skip(hs, (size_t)comp_len)) {
        return PBA_ERR_FORMAT;
    }

    out->msg_type = PBA_TLS_MSG_CLIENT_HELLO;
    out->legacy_version = legacy_ver;
    out->min_version = legacy_ver;
    out->max_version = legacy_ver;

    /* Extensions are optional in older SSL/TLS ClientHello */
    if (pba_slice_remaining(hs) == 0U) {
        return PBA_OK;
    }

    uint16_t exts_len = 0U;
    if (!pba_slice_read_be16(hs, &exts_len)) {
        return PBA_ERR_TRUNCATED;
    }
    pba_slice_t exts = {0};
    if (!pba_slice_subslice(hs, (size_t)exts_len, &exts)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(hs) != 0U) {
        return PBA_ERR_FORMAT;
    }

    uint16_t seen_exts[PBA_MAX_TLS_EXTENSIONS] = {0};
    size_t seen_ext_count = 0U;
    while (pba_slice_remaining(&exts) > 0U) {
        uint16_t ext_type = 0U;
        uint16_t ext_len = 0U;
        if (!pba_slice_read_be16(&exts, &ext_type) ||
            !pba_slice_read_be16(&exts, &ext_len)) {
            return PBA_ERR_TRUNCATED;
        }
        if (!record_unique_extension(seen_exts, &seen_ext_count, ext_type)) {
            return PBA_ERR_FORMAT;
        }
        pba_slice_t ext_body = {0};
        if (!pba_slice_subslice(&exts, (size_t)ext_len, &ext_body)) {
            return PBA_ERR_TRUNCATED;
        }

        enum pba_status est = PBA_OK;
        switch (ext_type) {
            case TLS_EXT_SERVER_NAME:
                est = parse_ext_sni(&ext_body, out);
                break;
            case TLS_EXT_SUPPORTED_GROUPS:
                est = parse_ext_supported_groups(&ext_body, out);
                break;
            case TLS_EXT_ALPN:
                est = parse_ext_alpn(&ext_body, out);
                break;
            case TLS_EXT_SUPPORTED_VERSIONS:
                est = parse_ext_ch_supported_versions(&ext_body, out);
                break;
            case TLS_EXT_KEY_SHARE:
                est = parse_ext_ch_key_share(&ext_body, out);
                break;
            default:
                break;
        }
        if (est != PBA_OK) {
            return est;
        }
    }

    return PBA_OK;
}

static enum pba_status parse_server_hello(pba_slice_t *hs, pba_tls_hello_t *out) {
    uint16_t legacy_ver = 0U;
    if (!pba_slice_read_be16(hs, &legacy_ver)) {
        return PBA_ERR_TRUNCATED;
    }
    if (!is_valid_tls_version(legacy_ver)) {
        return PBA_ERR_FORMAT;
    }

    /* Check ServerHello random strictly for HRR sentinel without retaining it */
    uint8_t srv_random[32] = {0};
    if (!pba_slice_read_bytes(hs, srv_random, 32U)) {
        return PBA_ERR_TRUNCATED;
    }
    bool is_hrr = (memcmp(srv_random, TLS13_HRR_RANDOM, 32U) == 0);
    memset(srv_random, 0, sizeof(srv_random));

    uint8_t sid_len = 0U;
    if (!pba_slice_read_u8(hs, &sid_len) || sid_len > 32U || !pba_slice_skip(hs, (size_t)sid_len)) {
        return PBA_ERR_FORMAT;
    }

    uint16_t selected_cipher = 0U;
    uint8_t comp_method = 0U;
    if (!pba_slice_read_be16(hs, &selected_cipher) ||
        !pba_slice_read_u8(hs, &comp_method)) {
        return PBA_ERR_TRUNCATED;
    }

    out->msg_type = PBA_TLS_MSG_SERVER_HELLO;
    out->is_hello_retry_request = is_hrr;
    out->legacy_version = legacy_ver;
    out->selected_version = legacy_ver;
    out->selected_cipher = selected_cipher;
    out->has_selected_cipher = true;
    out->non_null_compression = (comp_method != 0U);

    pba_cipher_info_t cinfo = pba_classify_cipher(selected_cipher);
    if (cinfo.weak_reason != PBA_WEAK_NONE) {
        out->has_weak_cipher = true;
        out->weak_cipher_id = selected_cipher;
        out->weak_cipher_reason = cinfo.weak_reason;
    } else if (cinfo.is_modern_aead) {
        out->has_modern_aead_cipher = true;
    }

    if (pba_slice_remaining(hs) == 0U) {
        return PBA_OK;
    }

    uint16_t exts_len = 0U;
    if (!pba_slice_read_be16(hs, &exts_len)) {
        return PBA_ERR_TRUNCATED;
    }
    pba_slice_t exts = {0};
    if (!pba_slice_subslice(hs, (size_t)exts_len, &exts)) {
        return PBA_ERR_TRUNCATED;
    }
    if (pba_slice_remaining(hs) != 0U) {
        return PBA_ERR_FORMAT;
    }

    uint16_t seen_exts[PBA_MAX_TLS_EXTENSIONS] = {0};
    size_t seen_ext_count = 0U;
    while (pba_slice_remaining(&exts) > 0U) {
        uint16_t ext_type = 0U;
        uint16_t ext_len = 0U;
        if (!pba_slice_read_be16(&exts, &ext_type) ||
            !pba_slice_read_be16(&exts, &ext_len)) {
            return PBA_ERR_TRUNCATED;
        }
        if (!record_unique_extension(seen_exts, &seen_ext_count, ext_type)) {
            return PBA_ERR_FORMAT;
        }
        pba_slice_t ext_body = {0};
        if (!pba_slice_subslice(&exts, (size_t)ext_len, &ext_body)) {
            return PBA_ERR_TRUNCATED;
        }

        if (ext_type == TLS_EXT_SUPPORTED_VERSIONS) {
            uint16_t sel_v = 0U;
            if (ext_len != 2U || !pba_slice_read_be16(&ext_body, &sel_v) ||
                pba_slice_remaining(&ext_body) != 0U) {
                return PBA_ERR_FORMAT;
            }
            if (!is_valid_tls_version(sel_v)) {
                return PBA_ERR_FORMAT;
            }
            out->selected_version = sel_v;
        } else if (ext_type == TLS_EXT_KEY_SHARE) {
            uint16_t sel_g = 0U;
            if (!pba_slice_read_be16(&ext_body, &sel_g)) {
                return PBA_ERR_TRUNCATED;
            }
            if (is_hrr) {
                if (ext_len != 2U || pba_slice_remaining(&ext_body) != 0U) {
                    return PBA_ERR_FORMAT;
                }
            } else {
                uint16_t klen = 0U;
                if (!pba_slice_read_be16(&ext_body, &klen) ||
                    !pba_slice_skip(&ext_body, (size_t)klen) ||
                    pba_slice_remaining(&ext_body) != 0U) {
                    return PBA_ERR_FORMAT;
                }
            }
            if (!pba_is_grease(sel_g)) {
                out->selected_key_share_group = sel_g;
            }
        } else if (ext_type == TLS_EXT_ALPN) {
            enum pba_status est = parse_ext_alpn(&ext_body, out);
            if (est != PBA_OK) {
                return est;
            }
        }
    }

    return PBA_OK;
}

enum pba_status pba_parse_tls_payload(
    const uint8_t *payload,
    size_t payload_len,
    pba_tls_hello_t *out_hello
) {
    if (out_hello == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }
    memset(out_hello, 0, sizeof(*out_hello));
    if (payload == nullptr || payload_len < 5U) {
        return PBA_ERR_NO_TLS;
    }

    pba_slice_t s = pba_slice_init(payload, payload_len);
    size_t rec_count = 0U;

    while (pba_slice_remaining(&s) >= 5U && rec_count < PBA_MAX_TLS_RECORDS_PER_PKT) {
        rec_count += 1U;
        uint8_t content_type = 0U;
        uint16_t rec_ver = 0U;
        uint16_t rec_len = 0U;

        if (!pba_slice_read_u8(&s, &content_type) ||
            !pba_slice_read_be16(&s, &rec_ver) ||
            !pba_slice_read_be16(&s, &rec_len)) {
            return PBA_ERR_TRUNCATED;
        }

        if (!is_valid_tls_version(rec_ver)) {
            return (rec_count == 1U) ? PBA_ERR_NO_TLS : PBA_ERR_FORMAT;
        }
        if (rec_len == 0U || (size_t)rec_len > TLS_MAX_RECORD_LEN) {
            return (content_type == TLS_CONTENT_HANDSHAKE) ? PBA_ERR_FORMAT : PBA_ERR_NO_TLS;
        }

        pba_slice_t rec_body = {0};
        if (!pba_slice_subslice(&s, (size_t)rec_len, &rec_body)) {
            return (content_type == TLS_CONTENT_HANDSHAKE) ? PBA_ERR_TRUNCATED : PBA_ERR_NO_TLS;
        }

        if (content_type == TLS_CONTENT_CHANGE_CIPHER_SPEC) {
            continue;
        }
        if (content_type != TLS_CONTENT_HANDSHAKE) {
            return PBA_ERR_NO_TLS;
        }

        /* Inspect handshake messages inside this TLS Handshake record */
        size_t hs_msgs = 0U;
        while (pba_slice_remaining(&rec_body) >= 4U && hs_msgs < 8U) {
            hs_msgs += 1U;
            uint8_t msg_type = 0U;
            uint32_t msg_len = 0U;
            if (!pba_slice_read_u8(&rec_body, &msg_type) ||
                !pba_slice_read_be24(&rec_body, &msg_len)) {
                return PBA_ERR_TRUNCATED;
            }
            pba_slice_t hs_body = {0};
            if (!pba_slice_subslice(&rec_body, (size_t)msg_len, &hs_body)) {
                return PBA_ERR_TRUNCATED;
            }
            if (msg_type == TLS_HS_CLIENT_HELLO) {
                out_hello->record_version = rec_ver;
                return parse_client_hello(&hs_body, out_hello);
            }
            if (msg_type == TLS_HS_SERVER_HELLO) {
                out_hello->record_version = rec_ver;
                return parse_server_hello(&hs_body, out_hello);
            }
        }
    }

    return PBA_ERR_NO_TLS;
}
