/*
 * output_summary.c - Human-readable terminal summary table for pba-tls-tap
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"

#include <stdio.h>
#include <string.h>

enum pba_status pba_render_summary_text(
    const pba_session_table_t *table,
    const char *canonical_sha256,
    pba_strbuf_t *out
) {
    if (table == nullptr || canonical_sha256 == nullptr || out == nullptr) {
        return PBA_ERR_INVALID_ARG;
    }
    if (table->count > PBA_MAX_OBSERVATIONS) {
        return PBA_ERR_LIMIT;
    }

    const pba_stats_t *st = &table->stats;
    char line[512];

    (void)snprintf(
        line,
        sizeof(line),
        "pba-tls-tap v%s | source=%s\n"
        "packets=%llu tcp=%llu ch=%llu sh=%llu reasm=%llu non_tls=%llu malformed=%llu frag=%llu vlan=%llu\n"
        "flows=%u pqc_hybrid=%u classical_tls13=%u legacy_tls12=%u weak_or_deprecated=%u downgrades=%u\n"
        "canonical_sha256=%s\n\n",
        PBA_TLS_TAP_VERSION,
        table->source_label,
        (unsigned long long)st->packets_total,
        (unsigned long long)st->packets_tcp,
        (unsigned long long)st->packets_tls_client_hello,
        (unsigned long long)st->packets_tls_server_hello,
        (unsigned long long)st->packets_reassembled,
        (unsigned long long)st->packets_non_tls,
        (unsigned long long)st->packets_malformed,
        (unsigned long long)st->packets_fragmented,
        (unsigned long long)st->packets_vlan_tagged,
        st->unique_observations,
        st->count_pqc_hybrid_ready,
        st->count_classical_tls13_only,
        st->count_legacy_tls12_fallback,
        st->count_weak_or_deprecated,
        st->count_downgrades,
        canonical_sha256
    );
    pba_strbuf_append_str(out, line);

    pba_strbuf_append_str(
        out,
        "ENDPOINT                             TLS      KEX GROUP               POSTURE                  DOWNGRADE\n"
        "------------------------------------ -------- ----------------------- ------------------------ -------------------------------\n"
    );

    if (table->count == 0U) {
        pba_strbuf_append_str(out, "(no TLS ClientHello or ServerHello records observed)\n");
        return out->oom ? PBA_ERR_LIMIT : PBA_OK;
    }

    for (size_t i = 0U; i < table->count; i += 1U) {
        const pba_observation_t *obs = &table->entries[i];
        pba_group_info_t ginfo = pba_classify_group(obs->effective_group);
        char endpoint[300] = {0};
        if (obs->has_sni) {
            (void)snprintf(endpoint, sizeof(endpoint), "%s:%u", obs->sni, (unsigned int)obs->server_port);
        } else {
            (void)snprintf(endpoint, sizeof(endpoint), "flow-%s:%u", obs->flow_tag, (unsigned int)obs->server_port);
        }

        char ep_col[37] = {0};
        size_t eplen = strlen(endpoint);
        if (eplen > 36U) {
            memcpy(ep_col, endpoint, 33U);
            memcpy(ep_col + 33U, "...", 4U);
        } else {
            memcpy(ep_col, endpoint, eplen + 1U);
        }

        (void)snprintf(
            line,
            sizeof(line),
            "%-36s %-8s %-23s %-24s %s\n",
            ep_col,
            pba_tls_version_name(obs->effective_version),
            ginfo.name,
            pba_posture_name(obs->posture),
            pba_downgrade_name(obs->downgrade)
        );
        pba_strbuf_append_str(out, line);
    }

    return out->oom ? PBA_ERR_LIMIT : PBA_OK;
}
