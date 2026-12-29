/*
 * session_table.c - Fixed-capacity (4096) salted flow table & zero-heap TCP handshake reassembler
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pba_tls_tap.h"

#include <stdckdint.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

static constexpr uint8_t TCP_FLAG_FIN = 0x01U;
static constexpr uint8_t TCP_FLAG_RST = 0x04U;

static uint64_t generate_process_hash_salt(void) {
    uint64_t salt = 0U;
    ssize_t n = getrandom(&salt, sizeof(salt), 0U);
    if (n == (ssize_t)sizeof(salt) && salt != 0U) {
        return salt;
    }
    struct timespec ts = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    salt = ((uint64_t)ts.tv_sec * 0x9E3779B97F4A7C15ULL) ^
           ((uint64_t)ts.tv_nsec * 0xBF58476D1CE4E5B9ULL) ^
           0x94D049BB133111EBULL;
    return (salt == 0U) ? 1U : salt;
}

static inline uint64_t mix_bucket_key(uint64_t key, uint64_t salt) {
    uint64_t x = key ^ salt;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

static uint64_t compute_directional_key(const pba_tcp_frame_t *tcp, uint64_t salt) {
    uint8_t tuple[45] = {0};
    tuple[0] = tcp->ip_version;
    size_t ip_len = (tcp->ip_version == 6U) ? 16U : 4U;
    memcpy(tuple + 1U, tcp->src_ip, ip_len);
    tuple[17] = (uint8_t)(tcp->src_port >> 8U);
    tuple[18] = (uint8_t)(tcp->src_port & 0xFFU);
    memcpy(tuple + 19U, tcp->dst_ip, ip_len);
    tuple[35] = (uint8_t)(tcp->dst_port >> 8U);
    tuple[36] = (uint8_t)(tcp->dst_port & 0xFFU);
    for (size_t i = 0U; i < 8U; i += 1U) {
        tuple[37U + i] = (uint8_t)((salt >> (i * 8U)) & 0xFFU);
    }

    uint8_t digest[PBA_SHA256_DIGEST_LEN] = {0};
    pba_sha256_ctx_t ctx;
    pba_sha256_init(&ctx);
    pba_sha256_update(&ctx, tuple, sizeof(tuple));
    pba_sha256_final(&ctx, digest);

    uint64_t key = 0U;
    for (size_t i = 0U; i < 8U; i += 1U) {
        key = (key << 8U) | (uint64_t)digest[i];
    }
    return (key == 0U) ? 1U : key;
}

static void compute_flow_identity(
    const pba_tcp_frame_t *tcp,
    enum pba_tls_msg_type msg_type,
    uint64_t *out_key,
    char out_tag[17],
    uint16_t *out_server_port
) {
    static constexpr char HEX[] = "0123456789abcdef";
    uint8_t tuple[37] = {0};
    tuple[0] = tcp->ip_version;

    const uint8_t *client_ip = tcp->src_ip;
    const uint8_t *server_ip = tcp->dst_ip;
    uint16_t client_port = tcp->src_port;
    uint16_t server_port = tcp->dst_port;

    if (msg_type == PBA_TLS_MSG_SERVER_HELLO) {
        client_ip = tcp->dst_ip;
        server_ip = tcp->src_ip;
        client_port = tcp->dst_port;
        server_port = tcp->src_port;
    }

    size_t ip_len = (tcp->ip_version == 6U) ? 16U : 4U;
    memcpy(tuple + 1U, client_ip, ip_len);
    tuple[17] = (uint8_t)(client_port >> 8U);
    tuple[18] = (uint8_t)(client_port & 0xFFU);
    memcpy(tuple + 19U, server_ip, ip_len);
    tuple[35] = (uint8_t)(server_port >> 8U);
    tuple[36] = (uint8_t)(server_port & 0xFFU);

    uint8_t digest[PBA_SHA256_DIGEST_LEN] = {0};
    pba_sha256_ctx_t ctx;
    pba_sha256_init(&ctx);
    pba_sha256_update(&ctx, tuple, sizeof(tuple));
    pba_sha256_final(&ctx, digest);

    uint64_t key = 0U;
    for (size_t i = 0U; i < 8U; i += 1U) {
        key = (key << 8U) | (uint64_t)digest[i];
        out_tag[i * 2U] = HEX[(digest[i] >> 4U) & 0x0FU];
        out_tag[i * 2U + 1U] = HEX[digest[i] & 0x0FU];
    }
    out_tag[16] = '\0';
    if (key == 0U) {
        key = 1U;
    }
    *out_key = key;
    *out_server_port = server_port;
}

static pba_observation_t *find_or_insert_flow(
    pba_session_table_t *table,
    uint64_t flow_key,
    const char flow_tag[17],
    uint8_t ip_version,
    uint16_t server_port,
    uint64_t timestamp_ns
) {
    constexpr size_t mask = PBA_HASH_SLOTS - 1U;
    size_t slot = (size_t)(mix_bucket_key(flow_key, table->hash_salt) & (uint64_t)mask);

    for (size_t probe = 0U; probe < PBA_HASH_SLOTS; probe += 1U) {
        uint32_t idx_plus_1 = table->hash_index[slot];
        if (idx_plus_1 == 0U) {
            if (table->count >= PBA_MAX_OBSERVATIONS) {
                table->stats.table_overflow_dropped += 1U;
                return nullptr;
            }
            size_t new_idx = table->count;
            table->count += 1U;
            table->hash_index[slot] = (uint32_t)(new_idx + 1U);

            pba_observation_t *obs = &table->entries[new_idx];
            memset(obs, 0, sizeof(*obs));
            obs->flow_key = flow_key;
            memcpy(obs->flow_tag, flow_tag, 17U);
            obs->ip_version = ip_version;
            obs->server_port = server_port;
            obs->first_seen_ns = timestamp_ns;
            obs->last_seen_ns = timestamp_ns;
            return obs;
        }

        size_t idx = (size_t)(idx_plus_1 - 1U);
        if (idx < table->count && table->entries[idx].flow_key == flow_key) {
            pba_observation_t *obs = &table->entries[idx];
            if (obs->first_seen_ns == 0U || (timestamp_ns > 0U && timestamp_ns < obs->first_seen_ns)) {
                obs->first_seen_ns = timestamp_ns;
            }
            if (timestamp_ns > obs->last_seen_ns) {
                obs->last_seen_ns = timestamp_ns;
            }
            return obs;
        }

        slot = (slot + 1U) & mask;
    }

    table->stats.table_overflow_dropped += 1U;
    return nullptr;
}

static pba_reasm_slot_t *find_reasm_slot(pba_session_table_t *table, uint64_t dir_key) {
    for (size_t i = 0U; i < PBA_MAX_REASM_SLOTS; i += 1U) {
        if (table->reasm[i].active && table->reasm[i].dir_key == dir_key) {
            return &table->reasm[i];
        }
    }
    return nullptr;
}

static pba_reasm_slot_t *alloc_reasm_slot(pba_session_table_t *table) {
    size_t victim = 0U;
    uint64_t oldest_tick = UINT64_MAX;
    for (size_t i = 0U; i < PBA_MAX_REASM_SLOTS; i += 1U) {
        if (!table->reasm[i].active) {
            return &table->reasm[i];
        }
        if (table->reasm[i].order_tick < oldest_tick) {
            oldest_tick = table->reasm[i].order_tick;
            victim = i;
        }
    }
    /* Evict oldest unfinished slot deterministically (bounded memory) */
    memset(table->reasm[victim].buf, 0, table->reasm[victim].filled);
    table->reasm[victim].active = false;
    table->reasm[victim].filled = 0U;
    return &table->reasm[victim];
}

static void clear_reasm_slot(pba_reasm_slot_t *slot) {
    if (slot == nullptr) {
        return;
    }
    if (slot->filled > 0U && slot->filled <= PBA_MAX_REASM_BYTES) {
        memset(slot->buf, 0, slot->filled);
    }
    slot->active = false;
    slot->dir_key = 0U;
    slot->next_seq = 0U;
    slot->target_len = 0U;
    slot->filled = 0U;
    slot->order_tick = 0U;
}

static uint16_t select_best_group_from_list(const uint16_t *groups, size_t count) {
    uint16_t best_fips203 = 0U;
    uint16_t best_draft = 0U;
    uint16_t best_classical = 0U;
    uint16_t fallback = 0U;

    for (size_t i = 0U; i < count; i += 1U) {
        uint16_t gid = groups[i];
        if (gid == 0U) {
            continue;
        }
        if (fallback == 0U) {
            fallback = gid;
        }
        pba_group_info_t info = pba_classify_group(gid);
        if (info.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID && best_fips203 == 0U) {
            best_fips203 = gid;
        } else if (info.kex_class == PBA_KEX_PQC_DRAFT_HYBRID && best_draft == 0U) {
            best_draft = gid;
        } else if (info.kex_class == PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL && best_classical == 0U) {
            best_classical = gid;
        }
    }

    if (best_fips203 != 0U) {
        return best_fips203;
    }
    if (best_draft != 0U) {
        return best_draft;
    }
    if (best_classical != 0U) {
        return best_classical;
    }
    return fallback;
}

void pba_session_table_init(pba_session_table_t *table, const char *source_label) {
    if (table == nullptr) {
        return;
    }
    memset(table, 0, sizeof(*table));
    table->hash_salt = generate_process_hash_salt();

    const char *lbl = (source_label != nullptr && source_label[0] != '\0')
        ? source_label
        : "pba-tls-tap-capture";
    size_t n = strlen(lbl);
    if (n >= sizeof(table->source_label)) {
        n = sizeof(table->source_label) - 1U;
    }
    /* Sanitize control and non-ASCII bytes in source_label (W6) */
    for (size_t i = 0U; i < n; i += 1U) {
        unsigned char c = (unsigned char)lbl[i];
        table->source_label[i] = (c >= 0x20U && c < 0x7FU) ? (char)c : '_';
    }
    table->source_label[n] = '\0';
}

enum pba_status pba_parse_packet(
    pba_session_table_t *table,
    const uint8_t *frame,
    size_t frame_len,
    uint32_t linktype,
    uint64_t timestamp_ns
) {
    if (table == nullptr || frame == nullptr || frame_len == 0U) {
        return PBA_ERR_INVALID_ARG;
    }
    if (frame_len > PBA_MAX_PACKET_BYTES) {
        table->stats.packets_total += 1U;
        table->stats.packets_malformed += 1U;
        return PBA_ERR_LIMIT;
    }

    table->stats.packets_total += 1U;

    pba_tcp_frame_t tcp = {0};
    bool fragmented = false;
    enum pba_status l2_st = pba_parse_l2_l4(frame, frame_len, linktype, &tcp, &fragmented);
    if (tcp.vlan_count > 0U) {
        table->stats.packets_vlan_tagged += 1U;
    }
    if (fragmented) {
        table->stats.packets_fragmented += 1U;
        return PBA_OK;
    }
    if (l2_st == PBA_ERR_NO_TLS) {
        table->stats.packets_non_tls += 1U;
        return PBA_OK;
    }
    if (l2_st != PBA_OK) {
        table->stats.packets_malformed += 1U;
        return l2_st;
    }

    table->stats.packets_tcp += 1U;
    uint64_t dir_key = compute_directional_key(&tcp, table->hash_salt);
    pba_reasm_slot_t *active_slot = find_reasm_slot(table, dir_key);

    if ((tcp.tcp_flags & (TCP_FLAG_RST | TCP_FLAG_FIN)) != 0U && active_slot != nullptr) {
        clear_reasm_slot(active_slot);
        active_slot = nullptr;
    }

    if (tcp.payload == nullptr || tcp.payload_len == 0U) {
        table->stats.packets_non_tls += 1U;
        return PBA_OK;
    }

    pba_tls_hello_t hello = {0};
    enum pba_status tls_st = PBA_ERR_NO_TLS;

    /* W3: Zero-heap bounded TCP handshake reassembly (supports 2+ segment ML-KEM ClientHello) */
    if (active_slot != nullptr) {
        if (tcp.seq == active_slot->next_seq) {
            size_t need = (size_t)active_slot->target_len - (size_t)active_slot->filled;
            size_t take = tcp.payload_len < need ? tcp.payload_len : need;
            size_t new_filled = 0U;
            if (take > 0U && !ckd_add(&new_filled, (size_t)active_slot->filled, take) &&
                new_filled <= PBA_MAX_REASM_BYTES) {
                memcpy(active_slot->buf + active_slot->filled, tcp.payload, take);
                active_slot->filled = (uint16_t)new_filled;
                active_slot->next_seq += (uint32_t)tcp.payload_len;
                table->reasm_tick += 1U;
                active_slot->order_tick = table->reasm_tick;
            }
            if (active_slot->filled < active_slot->target_len) {
                return PBA_OK; /* Waiting for final handshake segment */
            }
            tls_st = pba_parse_tls_payload(active_slot->buf, active_slot->target_len, &hello);
            clear_reasm_slot(active_slot);
            if (tls_st == PBA_OK) {
                table->stats.packets_reassembled += 1U;
            }
        } else if ((uint32_t)(tcp.seq + (uint32_t)active_slot->filled) == active_slot->next_seq) {
            /* Exact retransmission of already-buffered leading segment */
            return PBA_OK;
        } else {
            clear_reasm_slot(active_slot);
            tls_st = pba_parse_tls_payload(tcp.payload, tcp.payload_len, &hello);
        }
    } else {
        tls_st = pba_parse_tls_payload(tcp.payload, tcp.payload_len, &hello);
        if (tls_st == PBA_ERR_TRUNCATED && tcp.payload_len >= 5U && tcp.payload[0] == 0x16U) {
            uint16_t rec_ver = (uint16_t)(((uint16_t)tcp.payload[1] << 8U) | tcp.payload[2]);
            uint16_t rec_len = (uint16_t)(((uint16_t)tcp.payload[3] << 8U) | tcp.payload[4]);
            size_t target_len = 0U;
            if (rec_ver >= PBA_TLS_VER_SSL30 && rec_ver <= PBA_TLS_VER_13 &&
                rec_len > 0U &&
                !ckd_add(&target_len, 5U, (size_t)rec_len) &&
                target_len <= PBA_MAX_REASM_BYTES &&
                tcp.payload_len < target_len) {
                pba_reasm_slot_t *slot = alloc_reasm_slot(table);
                memcpy(slot->buf, tcp.payload, tcp.payload_len);
                slot->active = true;
                slot->dir_key = dir_key;
                slot->target_len = (uint16_t)target_len;
                slot->filled = (uint16_t)tcp.payload_len;
                slot->next_seq = tcp.seq + (uint32_t)tcp.payload_len;
                table->reasm_tick += 1U;
                slot->order_tick = table->reasm_tick;
                return PBA_OK;
            }
        }
    }

    if (tls_st == PBA_ERR_NO_TLS) {
        table->stats.packets_non_tls += 1U;
        return PBA_OK;
    }
    if (tls_st != PBA_OK) {
        table->stats.packets_malformed += 1U;
        return tls_st;
    }

    if (hello.sni_rejected) {
        table->stats.sni_rejected_count += 1U;
    }
    if (hello.alpn_rejected) {
        table->stats.alpn_rejected_count += 1U;
    }

    uint64_t flow_key = 0U;
    char flow_tag[17] = {0};
    uint16_t server_port = 0U;
    compute_flow_identity(&tcp, hello.msg_type, &flow_key, flow_tag, &server_port);

    pba_observation_t *obs = find_or_insert_flow(
        table, flow_key, flow_tag, tcp.ip_version, server_port, timestamp_ns
    );
    if (obs == nullptr) {
        return PBA_ERR_LIMIT;
    }
    obs->packet_count += 1U;

    if (hello.msg_type == PBA_TLS_MSG_CLIENT_HELLO) {
        table->stats.packets_tls_client_hello += 1U;
        obs->seen_client_hello = true;
        if (hello.max_version > obs->client_max_version) {
            obs->client_max_version = hello.max_version;
        }
        if (obs->client_min_version == 0U ||
            (hello.min_version != 0U && hello.min_version < obs->client_min_version)) {
            obs->client_min_version = hello.min_version;
        }
        if (hello.has_primary_cipher && !obs->has_client_primary_cipher) {
            obs->client_primary_cipher = hello.primary_cipher;
            obs->has_client_primary_cipher = true;
        }
        if (hello.has_weak_cipher) {
            obs->client_offered_weak_cipher = true;
            if (!obs->negotiated_cipher_weak && obs->weak_cipher_reason == PBA_WEAK_NONE) {
                obs->weak_cipher_reason = hello.weak_cipher_reason;
                obs->weak_cipher_id = hello.weak_cipher_id;
            }
        }
        if (hello.has_modern_aead_cipher) {
            obs->client_has_modern_aead = true;
        }
        if (hello.has_sni && !obs->has_sni) {
            memcpy(obs->sni, hello.sni, sizeof(obs->sni));
            obs->has_sni = true;
        }
        if (hello.sni_rejected) {
            obs->sni_rejected = true;
        }
        if (hello.has_alpn && !obs->has_alpn) {
            memcpy(obs->alpn, hello.alpn, sizeof(obs->alpn));
            obs->has_alpn = true;
        }
        if (hello.alpn_rejected) {
            obs->alpn_rejected = true;
        }

        for (size_t i = 0U; i < hello.supported_group_count; i += 1U) {
            pba_group_info_t g = pba_classify_group(hello.supported_groups[i]);
            if (g.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID) {
                obs->client_offered_fips203_pqc = true;
            } else if (g.kex_class == PBA_KEX_PQC_DRAFT_HYBRID) {
                obs->client_offered_draft_pqc = true;
            } else if (g.kex_class == PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL) {
                obs->client_offered_classical = true;
            }
        }
        for (size_t i = 0U; i < hello.key_share_count; i += 1U) {
            pba_group_info_t g = pba_classify_group(hello.key_share_groups[i]);
            if (g.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID) {
                obs->client_offered_fips203_pqc = true;
            } else if (g.kex_class == PBA_KEX_PQC_DRAFT_HYBRID) {
                obs->client_offered_draft_pqc = true;
            } else if (g.kex_class == PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL) {
                obs->client_offered_classical = true;
            }
        }

        uint16_t best_sg = select_best_group_from_list(
            hello.supported_groups, hello.supported_group_count
        );
        if (best_sg != 0U) {
            obs->client_best_group = best_sg;
        }
        uint16_t best_ks = select_best_group_from_list(
            hello.key_share_groups, hello.key_share_count
        );
        if (best_ks != 0U) {
            obs->client_key_share_group = best_ks;
        }
    } else if (hello.msg_type == PBA_TLS_MSG_SERVER_HELLO) {
        table->stats.packets_tls_server_hello += 1U;
        if (hello.is_hello_retry_request) {
            /*
             * B4: Record HelloRetryRequest separately without marking a completed
             * ServerHello or overwriting a finalized ServerHello.
             */
            obs->saw_hrr = true;
            if (hello.selected_key_share_group != 0U) {
                obs->hrr_requested_group = hello.selected_key_share_group;
            }
        } else {
            obs->seen_server_hello = true;
            obs->negotiated_version = hello.selected_version;
            obs->negotiated_cipher = hello.selected_cipher;
            obs->has_negotiated_cipher = hello.has_selected_cipher;
            if (hello.has_weak_cipher) {
                obs->negotiated_cipher_weak = true;
                obs->weak_cipher_id = hello.weak_cipher_id;
                obs->weak_cipher_reason = hello.weak_cipher_reason;
            } else {
                obs->negotiated_cipher_weak = false;
            }
            if (hello.selected_key_share_group != 0U) {
                obs->server_key_share_group = hello.selected_key_share_group;
            }
            if (hello.has_alpn && !obs->has_alpn) {
                memcpy(obs->alpn, hello.alpn, sizeof(obs->alpn));
                obs->has_alpn = true;
            }
        }
    }

    pba_observation_recompute(obs);
    return PBA_OK;
}

void pba_session_table_finalize(pba_session_table_t *table) {
    if (table == nullptr) {
        return;
    }

    /* Wipe any unfinished TCP reassembly buffers (zero retained wire payload) */
    for (size_t i = 0U; i < PBA_MAX_REASM_SLOTS; i += 1U) {
        if (table->reasm[i].active) {
            table->stats.packets_malformed += 1U;
            clear_reasm_slot(&table->reasm[i]);
        }
    }

    table->stats.unique_observations = (uint32_t)table->count;
    table->stats.count_pqc_hybrid_ready = 0U;
    table->stats.count_classical_tls13_only = 0U;
    table->stats.count_legacy_tls12_fallback = 0U;
    table->stats.count_weak_or_deprecated = 0U;
    table->stats.count_downgrades = 0U;

    for (size_t i = 0U; i < table->count; i += 1U) {
        pba_observation_t *obs = &table->entries[i];
        pba_observation_recompute(obs);
        switch (obs->posture) {
            case PBA_POSTURE_PQC_HYBRID_READY:
                table->stats.count_pqc_hybrid_ready += 1U;
                break;
            case PBA_POSTURE_CLASSICAL_TLS13_ONLY:
                table->stats.count_classical_tls13_only += 1U;
                break;
            case PBA_POSTURE_LEGACY_TLS12_FALLBACK:
                table->stats.count_legacy_tls12_fallback += 1U;
                break;
            case PBA_POSTURE_WEAK_OR_DEPRECATED_TLS:
                table->stats.count_weak_or_deprecated += 1U;
                break;
        }
        if (obs->downgrade == PBA_DOWNGRADE_SERVER_DROPPED_PQC ||
            obs->downgrade == PBA_DOWNGRADE_TLS_VERSION_DROP) {
            table->stats.count_downgrades += 1U;
        }
    }
}
