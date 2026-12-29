/*
 * output_cbom.c - CycloneDX 1.6 CBOM JSON exporter engineered for Day 5 pba-cbom-diff
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"
#include "sort_obs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_ref_slug(const char *endpoint, const char flow_tag[17], char out[64]) {
    size_t pos = 0U;
    for (size_t i = 0U; endpoint[i] != '\0' && pos < 32U; i += 1U) {
        unsigned char c = (unsigned char)endpoint[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            out[pos++] = (char)c;
        } else if (c >= 'A' && c <= 'Z') {
            out[pos++] = (char)(c + ('a' - 'A'));
        } else if (pos > 0U && out[pos - 1U] != '-') {
            out[pos++] = '-';
        }
    }
    while (pos > 0U && out[pos - 1U] == '-') {
        pos -= 1U;
    }
    if (pos == 0U) {
        memcpy(out, "flow", 4U);
        pos = 4U;
    }
    out[pos++] = '-';
    size_t tag_copy = 12U;
    if (pos + tag_copy >= 64U) {
        tag_copy = 63U - pos;
    }
    memcpy(out + pos, flow_tag, tag_copy);
    out[pos + tag_copy] = '\0';
}

static void append_prop(pba_strbuf_t *sb, const char *name, const char *value, bool comma) {
    if (comma) {
        pba_strbuf_append_str(sb, ",\n");
    }
    pba_strbuf_append_str(sb, "        { \"name\": ");
    pba_strbuf_append_json_str(sb, name);
    pba_strbuf_append_str(sb, ", \"value\": ");
    pba_strbuf_append_json_str(sb, value);
    pba_strbuf_append_str(sb, " }");
}

static void append_meta_prop(pba_strbuf_t *sb, const char *name, const char *value, bool comma) {
    if (comma) {
        pba_strbuf_append_str(sb, ",\n");
    }
    pba_strbuf_append_str(sb, "      { \"name\": ");
    pba_strbuf_append_json_str(sb, name);
    pba_strbuf_append_str(sb, ", \"value\": ");
    pba_strbuf_append_json_str(sb, value);
    pba_strbuf_append_str(sb, " }");
}

enum pba_status pba_render_cbom_report(
    const pba_session_table_t *table,
    const char *timestamp_iso,
    const char *canonical_sha256,
    pba_strbuf_t *out
) {
    if (table == nullptr || timestamp_iso == nullptr || canonical_sha256 == nullptr || out == nullptr) {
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

    char serial_uuid[37] = {0};
    pba_deterministic_uuidv8(canonical_sha256, strlen(canonical_sha256), serial_uuid);

    const pba_stats_t *st = &table->stats;
    const char *policy_status = "pass";
    if (st->count_weak_or_deprecated > 0U || st->count_downgrades > 0U) {
        policy_status = "fail";
    } else if (st->count_classical_tls13_only > 0U || st->count_legacy_tls12_fallback > 0U) {
        policy_status = "warn";
    }

    char obs_count_str[24];
    char pqc_count_str[24];
    char dg_count_str[24];
    (void)snprintf(obs_count_str, sizeof(obs_count_str), "%u", st->unique_observations);
    (void)snprintf(pqc_count_str, sizeof(pqc_count_str), "%u", st->count_pqc_hybrid_ready);
    (void)snprintf(dg_count_str, sizeof(dg_count_str), "%u", st->count_downgrades);

    pba_strbuf_append_str(out, "{\n");
    pba_strbuf_append_str(out, "  \"bomFormat\": \"CycloneDX\",\n");
    pba_strbuf_append_str(out, "  \"specVersion\": \"1.6\",\n");
    pba_strbuf_append_str(out, "  \"serialNumber\": \"urn:uuid:");
    pba_strbuf_append_str(out, serial_uuid);
    pba_strbuf_append_str(out, "\",\n");
    pba_strbuf_append_str(out, "  \"version\": 1,\n");
    pba_strbuf_append_str(out, "  \"metadata\": {\n");
    pba_strbuf_append_str(out, "    \"timestamp\": ");
    pba_strbuf_append_json_str(out, timestamp_iso);
    pba_strbuf_append_str(out, ",\n    \"tools\": {\n");
    pba_strbuf_append_str(out, "      \"components\": [\n");
    pba_strbuf_append_str(out, "        {\n");
    pba_strbuf_append_str(out, "          \"type\": \"application\",\n");
    pba_strbuf_append_str(out, "          \"name\": ");
    pba_strbuf_append_json_str(out, PBA_TLS_TAP_NAME);
    pba_strbuf_append_str(out, ",\n          \"version\": ");
    pba_strbuf_append_json_str(out, PBA_TLS_TAP_VERSION);
    pba_strbuf_append_str(out, ",\n          \"publisher\": ");
    pba_strbuf_append_json_str(out, PBA_TLS_TAP_PUBLISHER);
    pba_strbuf_append_str(out, "\n        }\n");
    pba_strbuf_append_str(out, "      ]\n");
    pba_strbuf_append_str(out, "    },\n");
    pba_strbuf_append_str(out, "    \"component\": {\n");
    pba_strbuf_append_str(out, "      \"type\": \"application\",\n");
    pba_strbuf_append_str(out, "      \"name\": ");
    pba_strbuf_append_json_str(out, table->source_label);
    pba_strbuf_append_str(out, "\n    },\n");
    pba_strbuf_append_str(out, "    \"properties\": [\n");
    append_meta_prop(out, "pba:risk_profile", "cnsa20", false);
    append_meta_prop(out, "pba:policy_status", policy_status, true);
    append_meta_prop(out, "pba:observation_count", obs_count_str, true);
    append_meta_prop(out, "pba:pqc_hybrid_count", pqc_count_str, true);
    append_meta_prop(out, "pba:downgrade_count", dg_count_str, true);
    append_meta_prop(out, "pba:canonical_sha256", canonical_sha256, true);
    pba_strbuf_append_str(out, "\n    ]\n");
    pba_strbuf_append_str(out, "  },\n");
    pba_strbuf_append_str(out, "  \"components\": [");

    size_t comp_emitted = 0U;
    for (size_t i = 0U; i < table->count && comp_emitted < PBA_MAX_CBOM_COMPONENTS; i += 1U) {
        const pba_observation_t *obs = &table->entries[order[i]];
        char endpoint[300] = {0};
        char slug[64] = {0};
        pba_format_endpoint(obs, endpoint);
        make_ref_slug(endpoint, obs->flow_tag, slug);

        pba_cipher_info_t cinfo = pba_classify_cipher(obs->effective_cipher);
        pba_group_info_t ginfo = pba_classify_group(obs->effective_group);
        bool is_downgrade = (obs->downgrade == PBA_DOWNGRADE_SERVER_DROPPED_PQC ||
                             obs->downgrade == PBA_DOWNGRADE_TLS_VERSION_DROP);

        /* 1. Protocol component */
        if (obs->effective_version != PBA_TLS_VER_NONE && comp_emitted < PBA_MAX_CBOM_COMPONENTS) {
            const char *ver_name = pba_tls_version_name(obs->effective_version);
            const char *ver_short = pba_tls_version_short(obs->effective_version);
            const char *proto_sev = "fail";
            if (obs->effective_version == PBA_TLS_VER_13 && !is_downgrade) {
                proto_sev = "pass";
            } else if (obs->effective_version == PBA_TLS_VER_12 && !is_downgrade) {
                proto_sev = "warn";
            }

            char ref_buf[96];
            char path_buf[332];
            char desc_buf[420];
            (void)snprintf(ref_buf, sizeof(ref_buf), "tls-proto-%s", slug);
            (void)snprintf(path_buf, sizeof(path_buf), "%s#tls-protocol", endpoint);
            (void)snprintf(
                desc_buf,
                sizeof(desc_buf),
                "Observed %s (%s) on %s",
                ver_name,
                obs->has_effective_cipher ? cinfo.name : "NONE",
                endpoint
            );

            if (comp_emitted > 0U) {
                pba_strbuf_append_str(out, ",");
            }
            pba_strbuf_append_str(out, "\n    {\n");
            pba_strbuf_append_str(out, "      \"type\": \"cryptographic-asset\",\n");
            pba_strbuf_append_str(out, "      \"bom-ref\": ");
            pba_strbuf_append_json_str(out, ref_buf);
            pba_strbuf_append_str(out, ",\n      \"name\": ");
            pba_strbuf_append_json_str(out, ver_name);
            pba_strbuf_append_str(out, ",\n      \"description\": ");
            pba_strbuf_append_json_str(out, desc_buf);
            pba_strbuf_append_str(out, ",\n      \"cryptoProperties\": {\n");
            pba_strbuf_append_str(out, "        \"assetType\": \"protocol\",\n");
            pba_strbuf_append_str(out, "        \"protocolProperties\": {\n");
            pba_strbuf_append_str(out, "          \"type\": \"tls\",\n");
            pba_strbuf_append_str(out, "          \"version\": ");
            pba_strbuf_append_json_str(out, ver_short);
            pba_strbuf_append_str(out, "\n        }\n");
            pba_strbuf_append_str(out, "      },\n");
            pba_strbuf_append_str(out, "      \"properties\": [\n");
            append_prop(out, "pba:policy_severity", proto_sev, false);
            append_prop(out, "pba:finding_path", path_buf, true);
            append_prop(out, "pba:rule_id", "TLS-WIRE-PROTOCOL", true);
            append_prop(out, "pba:posture", pba_posture_name(obs->posture), true);
            append_prop(out, "pba:cipher_suite", obs->has_effective_cipher ? cinfo.name : "NONE", true);
            if (obs->has_alpn) {
                append_prop(out, "pba:alpn", obs->alpn, true);
            }
            append_prop(
                out,
                "pba:nist_guidance",
                "NIST SP 800-52 Rev 2 and CNSA 2.0 require TLS 1.3 with hybrid PQC key exchange.",
                true
            );
            append_prop(
                out,
                "pba:remediation",
                "Enforce TLS 1.3 and disable legacy TLS 1.0/1.1 protocols.",
                true
            );
            pba_strbuf_append_str(out, "\n      ]\n");
            pba_strbuf_append_str(out, "    }");
            comp_emitted += 1U;
        }

        /*
         * 2. Key Exchange Group algorithm component (B4):
         * Emit whenever effective_group != 0 OR a PQC downgrade occurred (even if TLS <= 1.2
         * omitted server key_share). NEVER emit pass/STANDARD when TLS < 1.3 or downgraded.
         */
        if ((obs->effective_group != 0U || is_downgrade) && comp_emitted < PBA_MAX_CBOM_COMPONENTS) {
            bool is_fips_pqc = (ginfo.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID) &&
                               (obs->effective_version == PBA_TLS_VER_13) &&
                               !is_downgrade;
            bool is_draft_pqc = (ginfo.kex_class == PBA_KEX_PQC_DRAFT_HYBRID) &&
                                (obs->effective_version == PBA_TLS_VER_13) &&
                                !is_downgrade;

            const char *kex_cbom_name = (obs->effective_group == 0U && is_downgrade)
                ? "ECDH-downgraded"
                : ginfo.cbom_name;
            const char *primitive = (is_fips_pqc || is_draft_pqc) ? "kem" : "key-agree";
            uint16_t kex_csl = (is_fips_pqc || is_draft_pqc || obs->effective_group != 0U)
                ? ginfo.classical_bits
                : 0U;
            uint8_t kex_qsl = is_fips_pqc ? ginfo.nist_qsl : (is_draft_pqc ? 1U : 0U);
            const char *kex_sev = is_fips_pqc ? "pass" : (is_downgrade ? "fail" : "warn");
            const char *hndl_class = is_fips_pqc ? "STANDARD" : "HNDL-HIGH";
            const char *guidance = is_fips_pqc
                ? "NIST FIPS 203 hybrid ML-KEM key exchange protects against Harvest-Now-Decrypt-Later."
                : (is_draft_pqc
                    ? "Draft Kyber768 key exchange should be upgraded to finalized NIST FIPS 203 X25519MLKEM768."
                    : "Classical or downgraded key exchange is vulnerable to Shor's algorithm (Harvest-Now-Decrypt-Later).");
            const char *remediation = is_fips_pqc
                ? "Maintain FIPS 203 hybrid ML-KEM key exchange policy at the TLS edge."
                : "Enable X25519MLKEM768 (0x11ec) TLS 1.3 hybrid key exchange on clients and servers.";

            char ref_buf[96];
            char path_buf[332];
            char desc_buf[420];
            char group_hex[10];
            (void)snprintf(ref_buf, sizeof(ref_buf), "tls-kex-%s", slug);
            (void)snprintf(path_buf, sizeof(path_buf), "%s#tls-kex", endpoint);
            (void)snprintf(group_hex, sizeof(group_hex), "0x%04x", (unsigned int)obs->effective_group);
            (void)snprintf(
                desc_buf,
                sizeof(desc_buf),
                "Wire TLS key exchange group %s (%s) on %s",
                (obs->effective_group == 0U && is_downgrade) ? "downgraded" : ginfo.name,
                group_hex,
                endpoint
            );

            if (comp_emitted > 0U) {
                pba_strbuf_append_str(out, ",");
            }
            pba_strbuf_append_str(out, "\n    {\n");
            pba_strbuf_append_str(out, "      \"type\": \"cryptographic-asset\",\n");
            pba_strbuf_append_str(out, "      \"bom-ref\": ");
            pba_strbuf_append_json_str(out, ref_buf);
            pba_strbuf_append_str(out, ",\n      \"name\": ");
            pba_strbuf_append_json_str(out, kex_cbom_name);
            pba_strbuf_append_str(out, ",\n      \"description\": ");
            pba_strbuf_append_json_str(out, desc_buf);
            pba_strbuf_append_str(out, ",\n      \"cryptoProperties\": {\n");
            pba_strbuf_append_str(out, "        \"assetType\": \"algorithm\",\n");
            pba_strbuf_append_str(out, "        \"algorithmProperties\": {\n");
            pba_strbuf_append_str(out, "          \"primitive\": ");
            pba_strbuf_append_json_str(out, primitive);
            pba_strbuf_append_str(out, ",\n          \"parameterSetIdentifier\": ");
            pba_strbuf_append_json_str(out, group_hex);
            pba_strbuf_append_str(out, ",\n          \"executionEnvironment\": \"network-tls-wire\",\n");
            pba_strbuf_append_str(out, "          \"cryptoFunctions\": [\"encapsulate\", \"keyderive\"],\n");
            pba_strbuf_append_str(out, "          \"classicalSecurityLevel\": ");
            pba_strbuf_append_u64(out, (uint64_t)kex_csl);
            pba_strbuf_append_str(out, ",\n          \"nistQuantumSecurityLevel\": ");
            pba_strbuf_append_u64(out, (uint64_t)kex_qsl);
            pba_strbuf_append_str(out, "\n        }\n");
            pba_strbuf_append_str(out, "      },\n");
            pba_strbuf_append_str(out, "      \"properties\": [\n");
            append_prop(out, "pba:policy_severity", kex_sev, false);
            append_prop(out, "pba:hndl_class", hndl_class, true);
            append_prop(out, "pba:finding_path", path_buf, true);
            append_prop(out, "pba:rule_id", "TLS-WIRE-KEX-GROUP", true);
            append_prop(out, "pba:kex_class", pba_kex_class_name(ginfo.kex_class), true);
            append_prop(out, "pba:downgrade_status", pba_downgrade_name(obs->downgrade), true);
            append_prop(out, "pba:nist_guidance", guidance, true);
            append_prop(out, "pba:remediation", remediation, true);
            pba_strbuf_append_str(out, "\n      ]\n");
            pba_strbuf_append_str(out, "    }");
            comp_emitted += 1U;
        }

        /*
         * 3. Cipher suite component (B4):
         * Explicit has_report_cipher boolean so NULL cipher 0x0000 is NEVER dropped!
         */
        bool emit_weak = (obs->weak_cipher_reason != PBA_WEAK_NONE) &&
                         (obs->negotiated_cipher_weak ||
                          (!obs->seen_server_hello && !obs->client_has_modern_aead));
        uint16_t report_cipher = emit_weak ? obs->weak_cipher_id : obs->effective_cipher;
        bool has_report_cipher = emit_weak || obs->has_effective_cipher;
        pba_cipher_info_t rcinfo = pba_classify_cipher(report_cipher);

        if (has_report_cipher &&
            (emit_weak || rcinfo.is_tls13_aead) &&
            comp_emitted < PBA_MAX_CBOM_COMPONENTS) {
            bool is_weak = (rcinfo.weak_reason != PBA_WEAK_NONE);
            const char *prim = (rcinfo.weak_reason == PBA_WEAK_CBC_SHA1) ? "hash" : "ae";
            const char *fn_list = (rcinfo.weak_reason == PBA_WEAK_CBC_SHA1)
                ? "[\"digest\"]"
                : "[\"encrypt\", \"decrypt\"]";
            const char *c_sev = is_weak ? "fail" : (rcinfo.nist_qsl >= 3U ? "pass" : "warn");
            const char *c_guidance = is_weak
                ? "Weak or deprecated TLS cipher suite is prohibited by NIST SP 800-52 Rev 2."
                : (rcinfo.nist_qsl >= 3U
                    ? "CNSA 2.0 compliant 256-bit AEAD symmetric cipher suite."
                    : "Upgrade 128-bit symmetric cipher preference to AES-256-GCM for CNSA 2.0 alignment.");
            const char *c_remediation = is_weak
                ? "Remove RC4, 3DES, NULL, EXPORT, and CBC-SHA1 cipher suites and enforce TLS 1.3 AEAD."
                : (rcinfo.nist_qsl >= 3U
                    ? "No remediation required."
                    : "Prefer TLS_AES_256_GCM_SHA384 (0x1302) for CNSA 2.0 posture.");

            char ref_buf[96];
            char path_buf[332];
            char desc_buf[420];
            char bits_buf[16];
            (void)snprintf(ref_buf, sizeof(ref_buf), "tls-cipher-%s", slug);
            (void)snprintf(path_buf, sizeof(path_buf), "%s#tls-cipher", endpoint);
            (void)snprintf(bits_buf, sizeof(bits_buf), "%u", (unsigned int)rcinfo.classical_bits);
            (void)snprintf(
                desc_buf,
                sizeof(desc_buf),
                "Wire TLS cipher suite %s (0x%04x) on %s",
                rcinfo.name,
                (unsigned int)report_cipher,
                endpoint
            );

            if (comp_emitted > 0U) {
                pba_strbuf_append_str(out, ",");
            }
            pba_strbuf_append_str(out, "\n    {\n");
            pba_strbuf_append_str(out, "      \"type\": \"cryptographic-asset\",\n");
            pba_strbuf_append_str(out, "      \"bom-ref\": ");
            pba_strbuf_append_json_str(out, ref_buf);
            pba_strbuf_append_str(out, ",\n      \"name\": ");
            pba_strbuf_append_json_str(out, rcinfo.cbom_name);
            pba_strbuf_append_str(out, ",\n      \"description\": ");
            pba_strbuf_append_json_str(out, desc_buf);
            pba_strbuf_append_str(out, ",\n      \"cryptoProperties\": {\n");
            pba_strbuf_append_str(out, "        \"assetType\": \"algorithm\",\n");
            pba_strbuf_append_str(out, "        \"algorithmProperties\": {\n");
            pba_strbuf_append_str(out, "          \"primitive\": ");
            pba_strbuf_append_json_str(out, prim);
            pba_strbuf_append_str(out, ",\n          \"parameterSetIdentifier\": ");
            pba_strbuf_append_json_str(out, bits_buf);
            pba_strbuf_append_str(out, ",\n          \"executionEnvironment\": \"network-tls-wire\",\n");
            pba_strbuf_append_str(out, "          \"cryptoFunctions\": ");
            pba_strbuf_append_str(out, fn_list);
            pba_strbuf_append_str(out, ",\n          \"classicalSecurityLevel\": ");
            pba_strbuf_append_u64(out, (uint64_t)rcinfo.classical_bits);
            pba_strbuf_append_str(out, ",\n          \"nistQuantumSecurityLevel\": ");
            pba_strbuf_append_u64(out, (uint64_t)rcinfo.nist_qsl);
            pba_strbuf_append_str(out, "\n        }\n");
            pba_strbuf_append_str(out, "      },\n");
            pba_strbuf_append_str(out, "      \"properties\": [\n");
            append_prop(out, "pba:policy_severity", c_sev, false);
            append_prop(out, "pba:hndl_class", is_weak ? "CLASSICAL-BROKEN" : "STANDARD", true);
            append_prop(out, "pba:finding_path", path_buf, true);
            append_prop(out, "pba:rule_id", is_weak ? "TLS-WIRE-WEAK-CIPHER" : "TLS-WIRE-CIPHER", true);
            append_prop(out, "pba:iana_cipher_suite", rcinfo.name, true);
            append_prop(out, "pba:nist_guidance", c_guidance, true);
            append_prop(out, "pba:remediation", c_remediation, true);
            pba_strbuf_append_str(out, "\n      ]\n");
            pba_strbuf_append_str(out, "    }");
            comp_emitted += 1U;
        }
    }

    free(order);

    if (comp_emitted > 0U) {
        pba_strbuf_append_str(out, "\n  ");
    }
    pba_strbuf_append_str(out, "]\n}\n");

    return out->oom ? PBA_ERR_LIMIT : PBA_OK;
}
