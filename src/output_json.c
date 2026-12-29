/*
 * output_json.c - Canonical structured JSON report serializer with FIPS 180-4 SHA-256 digest
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"
#include "sort_obs.h"

#include <stdlib.h>

static void render_observations_array(
    const pba_session_table_t *table,
    const uint16_t *order,
    pba_strbuf_t *out
) {
    pba_strbuf_append_str(out, "[");
    for (size_t i = 0U; i < table->count; i += 1U) {
        const pba_observation_t *obs = &table->entries[order[i]];
        pba_group_info_t ginfo = pba_classify_group(obs->effective_group);
        pba_cipher_info_t cinfo = pba_classify_cipher(obs->effective_cipher);
        char endpoint[300] = {0};
        pba_format_endpoint(obs, endpoint);

        if (i > 0U) {
            pba_strbuf_append_str(out, ",");
        }
        pba_strbuf_append_str(out, "\n    {\n");
        pba_strbuf_append_str(out, "      \"flow_tag\": ");
        pba_strbuf_append_json_str(out, obs->flow_tag);
        pba_strbuf_append_str(out, ",\n      \"endpoint\": ");
        pba_strbuf_append_json_str(out, endpoint);
        pba_strbuf_append_str(out, ",\n      \"sni\": ");
        if (obs->has_sni) {
            pba_strbuf_append_json_str(out, obs->sni);
        } else {
            pba_strbuf_append_str(out, "null");
        }
        pba_strbuf_append_str(out, ",\n      \"sni_rejected\": ");
        pba_strbuf_append_str(out, obs->sni_rejected ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"alpn\": ");
        if (obs->has_alpn) {
            pba_strbuf_append_json_str(out, obs->alpn);
        } else {
            pba_strbuf_append_str(out, "null");
        }
        pba_strbuf_append_str(out, ",\n      \"alpn_rejected\": ");
        pba_strbuf_append_str(out, obs->alpn_rejected ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"ip_version\": ");
        pba_strbuf_append_u64(out, (uint64_t)obs->ip_version);
        pba_strbuf_append_str(out, ",\n      \"server_port\": ");
        pba_strbuf_append_u64(out, (uint64_t)obs->server_port);
        pba_strbuf_append_str(out, ",\n      \"seen_client_hello\": ");
        pba_strbuf_append_str(out, obs->seen_client_hello ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"seen_server_hello\": ");
        pba_strbuf_append_str(out, obs->seen_server_hello ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"saw_hello_retry_request\": ");
        pba_strbuf_append_str(out, obs->saw_hrr ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"tls_version\": ");
        pba_strbuf_append_json_str(out, pba_tls_version_name(obs->effective_version));
        pba_strbuf_append_str(out, ",\n      \"client_max_version\": ");
        pba_strbuf_append_json_str(out, pba_tls_version_name(obs->client_max_version));
        pba_strbuf_append_str(out, ",\n      \"negotiated_version\": ");
        pba_strbuf_append_json_str(out, pba_tls_version_name(obs->negotiated_version));
        pba_strbuf_append_str(out, ",\n      \"cipher_suite\": ");
        pba_strbuf_append_json_str(out, obs->has_effective_cipher ? cinfo.name : "NONE");
        pba_strbuf_append_str(out, ",\n      \"cipher_suite_id\": \"");
        pba_strbuf_append_hex16(out, obs->effective_cipher);
        pba_strbuf_append_str(out, "\",\n      \"weak_cipher_reason\": ");
        pba_strbuf_append_json_str(out, pba_weak_reason_name(obs->weak_cipher_reason));
        pba_strbuf_append_str(out, ",\n      \"key_exchange_group\": ");
        pba_strbuf_append_json_str(out, ginfo.name);
        pba_strbuf_append_str(out, ",\n      \"key_exchange_group_id\": \"");
        pba_strbuf_append_hex16(out, obs->effective_group);
        pba_strbuf_append_str(out, "\",\n      \"client_offered_fips203_pqc\": ");
        pba_strbuf_append_str(out, obs->client_offered_fips203_pqc ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"client_offered_draft_pqc\": ");
        pba_strbuf_append_str(out, obs->client_offered_draft_pqc ? "true" : "false");
        pba_strbuf_append_str(out, ",\n      \"kex_class\": ");
        pba_strbuf_append_json_str(out, pba_kex_class_name(obs->kex_class));
        pba_strbuf_append_str(out, ",\n      \"nist_quantum_security_level\": ");
        pba_strbuf_append_u64(out, (uint64_t)ginfo.nist_qsl);
        pba_strbuf_append_str(out, ",\n      \"downgrade_status\": ");
        pba_strbuf_append_json_str(out, pba_downgrade_name(obs->downgrade));
        pba_strbuf_append_str(out, ",\n      \"posture\": ");
        pba_strbuf_append_json_str(out, pba_posture_name(obs->posture));
        pba_strbuf_append_str(out, ",\n      \"packet_count\": ");
        pba_strbuf_append_u64(out, obs->packet_count);
        pba_strbuf_append_str(out, "\n    }");
    }
    if (table->count > 0U) {
        pba_strbuf_append_str(out, "\n  ");
    }
    pba_strbuf_append_str(out, "]");
}

enum pba_status pba_render_json_report(
    const pba_session_table_t *table,
    const char *timestamp_iso,
    pba_strbuf_t *out,
    char out_canonical_sha256[PBA_SHA256_HEX_LEN + 1U]
) {
    if (table == nullptr || timestamp_iso == nullptr || out == nullptr || out_canonical_sha256 == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }
    if (table->count > PBA_MAX_OBSERVATIONS) {
        return PBA_ERR_LIMIT;
    }

    uint16_t *order = nullptr;
    if (table->count > 0U) {
        order = calloc(table->count, sizeof(*order));
        if (order == nullptr) {
            return PBA_ERR_LIMIT;
        }
        pba_sort_obs_indices(order, table->count, table, false);
    }

    /* Compute deterministic canonical SHA-256 over the sorted observations payload */
    pba_strbuf_t canonical_obs;
    pba_strbuf_init(&canonical_obs, 16U * 1024U * 1024U);
    render_observations_array(table, order, &canonical_obs);
    free(order);

    if (canonical_obs.oom) {
        pba_strbuf_free(&canonical_obs);
        return PBA_ERR_LIMIT;
    }
    pba_sha256_hex(
        (const uint8_t *)(canonical_obs.data != nullptr ? canonical_obs.data : ""),
        canonical_obs.len,
        out_canonical_sha256
    );

    const pba_stats_t *st = &table->stats;
    pba_strbuf_append_str(out, "{\n");
    pba_strbuf_append_str(out, "  \"schema_version\": \"pba.tls_tap.report.v1\",\n");
    pba_strbuf_append_str(out, "  \"tool\": ");
    pba_strbuf_append_json_str(out, PBA_TLS_TAP_NAME);
    pba_strbuf_append_str(out, ",\n  \"tool_version\": ");
    pba_strbuf_append_json_str(out, PBA_TLS_TAP_VERSION);
    pba_strbuf_append_str(out, ",\n  \"source\": ");
    pba_strbuf_append_json_str(out, table->source_label);
    pba_strbuf_append_str(out, ",\n  \"generated_at\": ");
    pba_strbuf_append_json_str(out, timestamp_iso);
    pba_strbuf_append_str(out, ",\n  \"canonical_sha256\": ");
    pba_strbuf_append_json_str(out, out_canonical_sha256);
    pba_strbuf_append_str(out, ",\n  \"summary\": {\n");
    pba_strbuf_append_str(out, "    \"packets_total\": ");
    pba_strbuf_append_u64(out, st->packets_total);
    pba_strbuf_append_str(out, ",\n    \"packets_tcp\": ");
    pba_strbuf_append_u64(out, st->packets_tcp);
    pba_strbuf_append_str(out, ",\n    \"packets_tls_client_hello\": ");
    pba_strbuf_append_u64(out, st->packets_tls_client_hello);
    pba_strbuf_append_str(out, ",\n    \"packets_tls_server_hello\": ");
    pba_strbuf_append_u64(out, st->packets_tls_server_hello);
    pba_strbuf_append_str(out, ",\n    \"packets_reassembled\": ");
    pba_strbuf_append_u64(out, st->packets_reassembled);
    pba_strbuf_append_str(out, ",\n    \"packets_non_tls\": ");
    pba_strbuf_append_u64(out, st->packets_non_tls);
    pba_strbuf_append_str(out, ",\n    \"packets_malformed\": ");
    pba_strbuf_append_u64(out, st->packets_malformed);
    pba_strbuf_append_str(out, ",\n    \"packets_fragmented\": ");
    pba_strbuf_append_u64(out, st->packets_fragmented);
    pba_strbuf_append_str(out, ",\n    \"packets_vlan_tagged\": ");
    pba_strbuf_append_u64(out, st->packets_vlan_tagged);
    pba_strbuf_append_str(out, ",\n    \"table_overflow_dropped\": ");
    pba_strbuf_append_u64(out, st->table_overflow_dropped);
    pba_strbuf_append_str(out, ",\n    \"sni_rejected_count\": ");
    pba_strbuf_append_u64(out, st->sni_rejected_count);
    pba_strbuf_append_str(out, ",\n    \"alpn_rejected_count\": ");
    pba_strbuf_append_u64(out, st->alpn_rejected_count);
    pba_strbuf_append_str(out, ",\n    \"unique_observations\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->unique_observations);
    pba_strbuf_append_str(out, ",\n    \"pqc_hybrid_ready\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->count_pqc_hybrid_ready);
    pba_strbuf_append_str(out, ",\n    \"classical_tls13_only\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->count_classical_tls13_only);
    pba_strbuf_append_str(out, ",\n    \"legacy_tls12_fallback\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->count_legacy_tls12_fallback);
    pba_strbuf_append_str(out, ",\n    \"weak_or_deprecated_tls\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->count_weak_or_deprecated);
    pba_strbuf_append_str(out, ",\n    \"downgrades_detected\": ");
    pba_strbuf_append_u64(out, (uint64_t)st->count_downgrades);
    pba_strbuf_append_str(out, "\n  },\n  \"observations\": ");
    if (canonical_obs.data != nullptr) {
        pba_strbuf_append_bytes(out, canonical_obs.data, canonical_obs.len);
    }
    pba_strbuf_append_str(out, "\n}\n");

    pba_strbuf_free(&canonical_obs);
    return out->oom ? PBA_ERR_LIMIT : PBA_OK;
}
