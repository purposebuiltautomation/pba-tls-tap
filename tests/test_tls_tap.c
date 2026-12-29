/*
 * test_tls_tap.c - Comprehensive ISO C23 unit, integration & security regression test suite
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pba_tls_tap.h"
#include "slice.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg) do { \
    g_tests_run += 1; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_tests_failed += 1; \
    } \
} while (0)

static const pba_observation_t *find_obs_by_sni(const pba_session_table_t *t, const char *sni) {
    for (size_t i = 0U; i < t->count; i += 1U) {
        if (t->entries[i].has_sni && strcmp(t->entries[i].sni, sni) == 0) {
            return &t->entries[i];
        }
    }
    return nullptr;
}

static enum pba_status load_fixture(pba_session_table_t *t, const char *dir, const char *name) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return PBA_ERR_LIMIT;
    }
    pba_session_table_init(t, name);
    FILE *fp = fopen(path, "rb");
    if (fp == nullptr) {
        return PBA_ERR_IO;
    }
    enum pba_status st = pba_parse_pcap_stream(t, fp, 0U);
    fclose(fp);
    pba_session_table_finalize(t);
    return st;
}

static void test_sha256_and_uuidv8(void) {
    char hex[PBA_SHA256_HEX_LEN + 1U] = {0};

    pba_sha256_hex((const uint8_t *)"", 0U, hex);
    CHECK(
        strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
        "SHA-256 empty string NIST vector"
    );

    pba_sha256_hex((const uint8_t *)"abc", 3U, hex);
    CHECK(
        strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
        "SHA-256 'abc' NIST vector"
    );

    const char *v3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    pba_sha256_hex((const uint8_t *)v3, strlen(v3), hex);
    CHECK(
        strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
        "SHA-256 448-bit NIST vector"
    );

    /* W9: RFC 9562 UUIDv8 (version nibble '8', variant nibble 8/9/a/b) */
    char u1[37] = {0};
    char u2[37] = {0};
    pba_deterministic_uuidv8(hex, strlen(hex), u1);
    pba_deterministic_uuidv8(hex, strlen(hex), u2);
    bool valid_var = (u1[19] == '8' || u1[19] == '9' || u1[19] == 'a' || u1[19] == 'b');
    CHECK(strcmp(u1, u2) == 0 && strlen(u1) == 36U && u1[14] == '8' && valid_var,
          "Deterministic RFC 9562 UUIDv8 format");
}

static void test_slice_and_strbuf_bounds(void) {
    uint8_t buf[4] = {0x12, 0x34, 0x56, 0x78};
    pba_slice_t s = pba_slice_init(buf, sizeof(buf));
    uint16_t v16 = 0U;
    CHECK(pba_slice_read_be16(&s, &v16) && v16 == 0x1234U, "Slice read BE16");
    CHECK(!pba_slice_skip(&s, SIZE_MAX), "Slice skip SIZE_MAX must reject via ckd_add");
    CHECK(!pba_slice_skip(&s, 3U), "Slice skip beyond end fails");
    pba_slice_t sub = {0};
    CHECK(!pba_slice_subslice(&s, SIZE_MAX, &sub), "Slice subslice SIZE_MAX fails");
    CHECK(pba_slice_subslice(&s, 2U, &sub) && sub.len == 2U, "Slice exact subslice succeeds");
    CHECK(pba_slice_remaining(&s) == 0U, "Slice remaining is 0 after consumption");

    /* W9: strbuf_reserve clamps initial allocation to max_cap (< 4096) */
    pba_strbuf_t sb;
    pba_strbuf_init(&sb, 16U);
    pba_strbuf_append_str(&sb, "hello");
    CHECK(!sb.oom && sb.cap <= 16U && strcmp(sb.data, "hello") == 0,
          "strbuf clamps initial cap to max_cap");
    pba_strbuf_append_str(&sb, "0123456789abcdef");
    CHECK(sb.oom, "strbuf sets oom flag when exceeding max_cap");
    pba_strbuf_free(&sb);
}

static void test_pqc_classifier_groups(void) {
    pba_group_info_t g1 = pba_classify_group(PBA_GROUP_X25519_MLKEM768);
    CHECK(strcmp(g1.name, "X25519MLKEM768") == 0 && g1.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID && g1.nist_qsl == 3U,
          "0x11ec classified as X25519MLKEM768 quantum_safe_hybrid QSL 3");

    pba_group_info_t g2 = pba_classify_group(PBA_GROUP_SECP256R1_MLKEM768);
    CHECK(strcmp(g2.name, "SecP256r1MLKEM768") == 0 && g2.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID && g2.nist_qsl == 3U,
          "0x11eb classified as SecP256r1MLKEM768 quantum_safe_hybrid");

    pba_group_info_t g3 = pba_classify_group(PBA_GROUP_SECP384R1_MLKEM1024);
    CHECK(strcmp(g3.name, "SecP384r1MLKEM1024") == 0 && g3.kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID && g3.nist_qsl == 5U,
          "0x11ed classified as SecP384r1MLKEM1024 QSL 5");

    pba_group_info_t g4 = pba_classify_group(PBA_GROUP_X25519_KYBER768_DRAFT00);
    CHECK(strcmp(g4.name, "X25519Kyber768Draft00") == 0 && g4.kex_class == PBA_KEX_PQC_DRAFT_HYBRID,
          "0x6399 classified as pqc_draft_hybrid");

    pba_group_info_t g5 = pba_classify_group(PBA_GROUP_X25519);
    CHECK(strcmp(g5.name, "x25519") == 0 && g5.kex_class == PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL && g5.nist_qsl == 0U,
          "0x001d classified as quantum_vulnerable_classical");

    pba_cipher_info_t unk = pba_classify_cipher(0xBEEFU);
    CHECK(unk.classical_bits == 0U && !unk.is_modern_aead, "Unknown cipher returns 0 classical bits and is_modern_aead=false");
    CHECK(pba_is_scsv(0x00FFU) && pba_is_scsv(0x5600U) && !pba_is_scsv(0x1302U), "SCSV detection");
    CHECK(pba_is_grease(0x0A0AU) && pba_is_grease(0xFAFAU) && !pba_is_grease(0x11ECU), "GREASE detection");
}

static void test_hybrid_pcap_fixture(const char *dir) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate session table");
    if (t == nullptr) {
        return;
    }

    CHECK(load_fixture(t, dir, "hybrid_pqc.pcap") == PBA_OK, "Parse hybrid_pqc.pcap");
    CHECK(t->stats.unique_observations == 3U, "hybrid_pqc has 3 unique flows");
    CHECK(t->stats.count_pqc_hybrid_ready == 3U, "All 3 hybrid flows are PQC_HYBRID_READY");
    CHECK(t->stats.count_classical_tls13_only == 0U, "Zero classical flows in hybrid_pqc");
    CHECK(t->stats.count_downgrades == 0U, "Zero downgrades in hybrid_pqc");

    const pba_observation_t *o1 = find_obs_by_sni(t, "pqc-edge.purposebuiltautomation.com");
    CHECK(o1 != nullptr, "Found pqc-edge.purposebuiltautomation.com");
    if (o1 != nullptr) {
        CHECK(o1->effective_group == PBA_GROUP_X25519_MLKEM768, "Effective group is 0x11ec");
        CHECK(o1->effective_version == PBA_TLS_VER_13, "Effective version is TLS 1.3");
        CHECK(o1->has_alpn && strcmp(o1->alpn, "h2") == 0, "ALPN h2 extracted");
        CHECK(o1->seen_client_hello && o1->seen_server_hello, "Both CH and SH correlated");
    }

    const pba_observation_t *o2 = find_obs_by_sni(t, "gov-api.purposebuiltautomation.com");
    CHECK(o2 != nullptr && o2->effective_group == PBA_GROUP_SECP384R1_MLKEM1024, "SecP384r1MLKEM1024 matched");

    const pba_observation_t *o3 = find_obs_by_sni(t, "fips-p256.purposebuiltautomation.com");
    CHECK(o3 != nullptr && o3->effective_group == PBA_GROUP_SECP256R1_MLKEM768 && o3->server_port == 8443U,
          "SecP256r1MLKEM768 on port 8443 matched");

    free(t);
}

static void test_mixed_pcapng_fixture(const char *dir) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate session table for pcapng");
    if (t == nullptr) {
        return;
    }

    CHECK(load_fixture(t, dir, "mixed_audit.pcapng") == PBA_OK, "Parse mixed_audit.pcapng");
    CHECK(t->stats.unique_observations == 8U, "mixed_audit.pcapng has 8 correlated flows");
    CHECK(t->stats.count_pqc_hybrid_ready == 2U, "2 PQC_HYBRID_READY flows (direct + HRR)");
    CHECK(t->stats.count_classical_tls13_only == 3U, "3 CLASSICAL_TLS13_ONLY flows (downgrade + classical + draft)");
    CHECK(t->stats.count_legacy_tls12_fallback == 1U, "1 LEGACY_TLS12_FALLBACK flow");
    CHECK(t->stats.count_weak_or_deprecated == 2U, "2 WEAK_OR_DEPRECATED_TLS flows (CBC-SHA1 + TLS1.0 RC4)");
    CHECK(t->stats.count_downgrades == 1U, "1 server PQC downgrade detected");
    CHECK(t->stats.packets_vlan_tagged == 4U, "4 VLAN-tagged packets counted (IPv6 802.1Q + QinQ)");

    const pba_observation_t *dg = find_obs_by_sni(t, "downgrade-edge.example.com");
    CHECK(dg != nullptr && dg->downgrade == PBA_DOWNGRADE_SERVER_DROPPED_PQC,
          "downgrade-edge.example.com flagged server_dropped_pqc_to_classical");

    const pba_observation_t *cl = find_obs_by_sni(t, "classical-tls13.example.com");
    CHECK(cl != nullptr && cl->posture == PBA_POSTURE_CLASSICAL_TLS13_ONLY &&
          cl->has_alpn && strcmp(cl->alpn, "http/1.1") == 0,
          "SLL2 classical TLS 1.3 flow extracted cleanly");

    const pba_observation_t *dr = find_obs_by_sni(t, "draft-kyber.example.com");
    CHECK(dr != nullptr && dr->kex_class == PBA_KEX_PQC_DRAFT_HYBRID &&
          dr->effective_group == PBA_GROUP_X25519_KYBER768_DRAFT00,
          "SLL v1 draft Kyber768 flow extracted cleanly");

    const pba_observation_t *l12 = find_obs_by_sni(t, "legacy-tls12.example.com");
    CHECK(l12 != nullptr && l12->posture == PBA_POSTURE_LEGACY_TLS12_FALLBACK &&
          l12->effective_group == 0U,
          "Raw IP TLS 1.2 fallback classified with effective_group=0 (never inherits client group)");

    const pba_observation_t *wk6 = find_obs_by_sni(t, "weak-cbc-v6.example.com");
    CHECK(wk6 != nullptr && wk6->ip_version == 6U &&
          wk6->posture == PBA_POSTURE_WEAK_OR_DEPRECATED_TLS &&
          wk6->weak_cipher_reason == PBA_WEAK_CBC_SHA1,
          "IPv6 + VLAN + ext headers + CBC-SHA1 classified WEAK_OR_DEPRECATED_TLS");

    const pba_observation_t *t10 = find_obs_by_sni(t, "tls10-rc4.example.com");
    CHECK(t10 != nullptr && t10->effective_version == PBA_TLS_VER_10 &&
          t10->weak_cipher_reason == PBA_WEAK_RC4,
          "Nested QinQ VLAN + TLS 1.0 RC4 classified");

    const pba_observation_t *hrr = find_obs_by_sni(t, "hrr-pqc.example.com");
    CHECK(hrr != nullptr && hrr->saw_hrr && hrr->seen_server_hello &&
          hrr->posture == PBA_POSTURE_PQC_HYBRID_READY &&
          hrr->effective_group == PBA_GROUP_X25519_MLKEM768,
          "HelloRetryRequest PQC upgrade correlated");

    /* Verify JSON, CBOM, HTML, Summary rendering & zero U+2014 em-dash invariant */
    char sha[PBA_SHA256_HEX_LEN + 1U] = {0};
    pba_strbuf_t jbuf;
    pba_strbuf_init(&jbuf, 4U * 1024U * 1024U);
    CHECK(pba_render_json_report(t, "2026-12-28T19:30:00Z", &jbuf, sha) == PBA_OK, "Render JSON report");
    CHECK(strlen(sha) == 64U && strstr(jbuf.data, "X25519MLKEM768") != nullptr, "JSON contains digest and X25519MLKEM768");
    CHECK(strstr(jbuf.data, "\xE2\x80\x94") == nullptr, "JSON has zero Unicode em-dashes");

    pba_strbuf_t cbuf;
    pba_strbuf_init(&cbuf, 4U * 1024U * 1024U);
    CHECK(pba_render_cbom_report(t, "2026-12-28T19:30:00Z", sha, &cbuf) == PBA_OK, "Render CycloneDX 1.6 CBOM");
    CHECK(strstr(cbuf.data, "\"bomFormat\": \"CycloneDX\"") != nullptr &&
          strstr(cbuf.data, "\"specVersion\": \"1.6\"") != nullptr,
          "CBOM has CycloneDX 1.6 header");
    CHECK(strstr(cbuf.data, "\xE2\x80\x94") == nullptr, "CBOM has zero Unicode em-dashes");

    pba_strbuf_t hbuf;
    pba_strbuf_init(&hbuf, 4U * 1024U * 1024U);
    CHECK(pba_render_html_report(t, "2026-12-28T19:30:00Z", sha, &hbuf) == PBA_OK, "Render HTML report");
    CHECK(strstr(hbuf.data, "Content-Security-Policy") != nullptr &&
          strstr(hbuf.data, "responsive-table") != nullptr &&
          strstr(hbuf.data, "data-label=") != nullptr,
          "HTML has strict CSP and responsive stacked table");
    CHECK(strstr(hbuf.data, "\xE2\x80\x94") == nullptr, "HTML has zero Unicode em-dashes");

    pba_strbuf_t sbuf;
    pba_strbuf_init(&sbuf, 1U * 1024U * 1024U);
    CHECK(pba_render_summary_text(t, sha, &sbuf) == PBA_OK, "Render summary text");
    CHECK(strstr(sbuf.data, "\xE2\x80\x94") == nullptr, "Summary has zero Unicode em-dashes");

    /* W10: Out-of-bounds table->count rejected fail-closed in all 4 renderers */
    size_t saved_count = t->count;
    t->count = PBA_MAX_OBSERVATIONS + 1U;
    CHECK(pba_render_json_report(t, "2026-12-28T19:30:00Z", &jbuf, sha) == PBA_ERR_LIMIT, "JSON rejects count > max");
    CHECK(pba_render_cbom_report(t, "2026-12-28T19:30:00Z", sha, &cbuf) == PBA_ERR_LIMIT, "CBOM rejects count > max");
    CHECK(pba_render_html_report(t, "2026-12-28T19:30:00Z", sha, &hbuf) == PBA_ERR_LIMIT, "HTML rejects count > max");
    CHECK(pba_render_summary_text(t, sha, &sbuf) == PBA_ERR_LIMIT, "Summary rejects count > max");
    t->count = saved_count;

    pba_strbuf_free(&jbuf);
    pba_strbuf_free(&cbuf);
    pba_strbuf_free(&hbuf);
    pba_strbuf_free(&sbuf);
    free(t);
}

static void test_stage2_security_regressions(const char *dir) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate table for Stage-2 security regression tests");
    if (t == nullptr) {
        return;
    }

    /* W3: Realistic 2-segment 1216-byte X25519MLKEM768 ClientHello TCP reassembly */
    CHECK(load_fixture(t, dir, "split_mlkem_mtu1500.pcap") == PBA_OK, "W3: Parse 2-segment ML-KEM768 PCAP");
    CHECK(t->stats.packets_reassembled == 1U, "W3: Exactly 1 split ML-KEM ClientHello reassembled");
    CHECK(t->stats.unique_observations == 1U && t->stats.count_pqc_hybrid_ready == 1U,
          "W3: Reassembled 2-segment ML-KEM flow classified PQC_HYBRID_READY");
    const pba_observation_t *reasm = find_obs_by_sni(t, "reasm-pqc.purposebuiltautomation.com");
    CHECK(reasm != nullptr && reasm->effective_group == PBA_GROUP_X25519_MLKEM768 &&
          reasm->has_alpn && strcmp(reasm->alpn, "h2") == 0,
          "W3: Reassembled ML-KEM flow extracted SNI, ALPN, and 0x11EC");

    /* B4a: TLS 1.3+ML-KEM ClientHello downgraded to TLS 1.2 ServerHello must NEVER inherit 0x11EC */
    CHECK(load_fixture(t, dir, "tls12_downgrade.pcap") == PBA_OK, "B4a: Parse TLS 1.2 downgrade PCAP");
    const pba_observation_t *dg12 = find_obs_by_sni(t, "downgrade-tls12.example.com");
    CHECK(dg12 != nullptr, "B4a: Found downgrade-tls12.example.com");
    if (dg12 != nullptr) {
        CHECK(dg12->effective_version == PBA_TLS_VER_12, "B4a: Effective version is TLS 1.2");
        CHECK(dg12->effective_group == 0U && dg12->kex_class == PBA_KEX_UNKNOWN,
              "B4a: TLS 1.2 ServerHello never inherits ClientHello ML-KEM group");
        CHECK(dg12->downgrade == PBA_DOWNGRADE_SERVER_DROPPED_PQC,
              "B4a: Flagged server_dropped_pqc_to_classical");
        CHECK(dg12->posture == PBA_POSTURE_LEGACY_TLS12_FALLBACK, "B4a: Posture is LEGACY_TLS12_FALLBACK");
    }
    char sha[PBA_SHA256_HEX_LEN + 1U] = {0};
    pba_strbuf_t jbuf, cbuf;
    pba_strbuf_init(&jbuf, 1024U * 1024U);
    pba_strbuf_init(&cbuf, 1024U * 1024U);
    CHECK(pba_render_json_report(t, "2026-12-28T20:00:00Z", &jbuf, sha) == PBA_OK, "B4a: Render JSON");
    CHECK(pba_render_cbom_report(t, "2026-12-28T20:00:00Z", sha, &cbuf) == PBA_OK, "B4a: Render CBOM");
    CHECK(strstr(cbuf.data, "\"name\": \"X25519MLKEM768\"") == nullptr &&
          strstr(cbuf.data, "\"name\": \"ECDH-downgraded\"") != nullptr &&
          strstr(cbuf.data, "\"pba:policy_severity\", \"value\": \"fail\"") != nullptr &&
          strstr(cbuf.data, "\"pba:policy_severity\", \"value\": \"pass\"") == nullptr,
          "B4a: CBOM emits failed ECDH-downgraded and never false-pass X25519MLKEM768");
    pba_strbuf_free(&jbuf);
    pba_strbuf_free(&cbuf);

    /* B4b: Aborted HRR must NOT mark seen_server_hello=true */
    CHECK(load_fixture(t, dir, "hrr_aborted.pcap") == PBA_OK, "B4b: Parse aborted HRR PCAP");
    const pba_observation_t *hrr_a = find_obs_by_sni(t, "hrr-pqc.example.com");
    CHECK(hrr_a != nullptr && hrr_a->saw_hrr && !hrr_a->seen_server_hello &&
          hrr_a->hrr_requested_group == PBA_GROUP_X25519_MLKEM768,
          "B4b: Aborted HRR records saw_hrr without conflating completed ServerHello");

    /* B4c: Weak-only ClientHello + SCSV (0x00FF/0x5600) must classify WEAK_OR_DEPRECATED_TLS */
    CHECK(load_fixture(t, dir, "weak_scsv.pcap") == PBA_OK, "B4c: Parse weak+SCSV PCAP");
    const pba_observation_t *scsv = find_obs_by_sni(t, "weak-scsv.example.com");
    CHECK(scsv != nullptr && !scsv->client_has_modern_aead &&
          scsv->posture == PBA_POSTURE_WEAK_OR_DEPRECATED_TLS,
          "B4c: SCSV 0x00FF/0x5600 does not mask weak-only ClientHello");

    /* B4d: NULL cipher 0x0000 must be preserved and emitted in CBOM as TLS-WIRE-WEAK-CIPHER */
    CHECK(load_fixture(t, dir, "null_cipher_0000.pcap") == PBA_OK, "B4d: Parse NULL 0x0000 PCAP");
    const pba_observation_t *null_o = find_obs_by_sni(t, "null-cipher.example.com");
    CHECK(null_o != nullptr && null_o->has_effective_cipher && null_o->effective_cipher == 0x0000U &&
          null_o->weak_cipher_reason == PBA_WEAK_NULL &&
          null_o->posture == PBA_POSTURE_WEAK_OR_DEPRECATED_TLS,
          "B4d: NULL cipher 0x0000 preserved and classified WEAK_OR_DEPRECATED_TLS");
    pba_strbuf_init(&jbuf, 1024U * 1024U);
    pba_strbuf_init(&cbuf, 1024U * 1024U);
    CHECK(pba_render_json_report(t, "2026-12-28T20:00:00Z", &jbuf, sha) == PBA_OK, "B4d: Render JSON");
    CHECK(pba_render_cbom_report(t, "2026-12-28T20:00:00Z", sha, &cbuf) == PBA_OK, "B4d: Render CBOM");
    CHECK(strstr(cbuf.data, "TLS-WIRE-WEAK-CIPHER") != nullptr &&
          strstr(cbuf.data, "TLS_NULL_WITH_NULL_NULL") != nullptr,
          "B4d: CBOM emits TLS-WIRE-WEAK-CIPHER for 0x0000 NULL cipher");
    pba_strbuf_free(&jbuf);
    pba_strbuf_free(&cbuf);

    /* B5: Duplicate TLS extensions & trailing extension bytes must be rejected fail-closed */
    CHECK(load_fixture(t, dir, "dup_ext_attack.pcap") == PBA_OK, "B5: Parse duplicate extension PCAP container");
    CHECK(t->stats.unique_observations == 0U && t->stats.packets_malformed == 4U,
          "B5: All 4 duplicate-ext / trailing-ext-bytes packets rejected as malformed");

    /* B1: Consecutive PCAPNG non-packet block flood (>1024) must fail closed with PBA_ERR_LIMIT */
    CHECK(load_fixture(t, dir, "adversarial_pcapng_nonpkt_flood.pcapng") == PBA_ERR_LIMIT,
          "B1: >1024 consecutive non-packet PCAPNG blocks rejected with PBA_ERR_LIMIT");

    /* W5: Corrupted PCAPNG trailing block_total_len rejected BEFORE packet dispatch */
    CHECK(load_fixture(t, dir, "adversarial_pcapng_bad_tail.pcapng") == PBA_ERR_FORMAT,
          "W5: Corrupted EPB trailing block length returns PBA_ERR_FORMAT");
    CHECK(t->stats.unique_observations == 0U,
          "W5: Corrupted EPB packet was NOT dispatched before tail verification");

    /* W6: Control chars in source_label sanitized cleanly */
    pba_session_table_init(t, "bad\x1b[31m\n\rsource.pcap");
    CHECK(strchr(t->source_label, '\x1b') == nullptr &&
          strchr(t->source_label, '\n') == nullptr &&
          strchr(t->source_label, '\r') == nullptr,
          "W6: Control characters sanitized in source_label");

    /* R1: HRR-only observation renders "HelloRetryRequest only" and "NONE" cipher in HTML */
    pba_session_table_init(t, "hrr-only-html");
    t->count = 1U;
    pba_observation_t *honly = &t->entries[0];
    memcpy(honly->flow_tag, "0123456789abcdef", 17U);
    honly->ip_version = 4U;
    honly->server_port = 443U;
    honly->saw_hrr = true;
    honly->seen_client_hello = false;
    honly->seen_server_hello = false;
    honly->has_effective_cipher = false;
    pba_session_table_finalize(t);
    pba_strbuf_t hbuf_r1;
    pba_strbuf_init(&hbuf_r1, 1024U * 1024U);
    CHECK(pba_render_html_report(t, "2026-12-28T20:06:00Z", sha, &hbuf_r1) == PBA_OK, "R1: Render HRR-only HTML");
    CHECK(strstr(hbuf_r1.data, "HelloRetryRequest only") != nullptr &&
          strstr(hbuf_r1.data, ">NONE</code>") != nullptr,
          "R1: HTML renders 'HelloRetryRequest only' and 'NONE' cipher without TLS_NULL mislabel");
    pba_strbuf_free(&hbuf_r1);

    free(t);
}

static void test_endian_and_nano_fixtures(const char *dir) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate table for BE/ns tests");
    if (t == nullptr) {
        return;
    }

    CHECK(load_fixture(t, dir, "be_sll2.pcap") == PBA_OK, "Parse big-endian SLL2 PCAP");
    CHECK(t->stats.unique_observations == 1U && t->stats.count_pqc_hybrid_ready == 1U,
          "BE SLL2 PCAP parsed 1 PQC_HYBRID_READY flow");

    CHECK(load_fixture(t, dir, "le_nano_raw_v6.pcap") == PBA_OK, "Parse LE nanosecond Raw IPv6 PCAP");
    CHECK(t->stats.unique_observations == 1U && t->stats.count_pqc_hybrid_ready == 1U &&
          t->entries[0].ip_version == 6U &&
          t->entries[0].effective_group == PBA_GROUP_SECP384R1_MLKEM1024,
          "LE nanosecond Raw IPv6 PCAP parsed SecP384r1MLKEM1024");

    free(t);
}

static void test_adversarial_fixtures(const char *dir) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate table for adversarial tests");
    if (t == nullptr) {
        return;
    }

    CHECK(load_fixture(t, dir, "adversarial_frames.pcap") == PBA_OK, "Parse adversarial_frames.pcap cleanly");
    CHECK(t->stats.packets_total == 9U, "All 9 adversarial packets inspected");
    CHECK(t->stats.packets_fragmented == 1U, "IPv4 fragment rejected cleanly");
    CHECK(t->stats.packets_malformed >= 5U, "Truncated/3-VLAN/bad-IHL/IPv6-ext5/trunc-TLS counted malformed");
    CHECK(t->stats.packets_non_tls == 1U, "Plaintext HTTP counted as non_tls");
    CHECK(t->stats.sni_rejected_count == 1U, "Malicious CRLF/UTF-8 SNI rejected");
    CHECK(t->stats.alpn_rejected_count == 1U, "Malicious script/quote ALPN rejected");
    CHECK(t->stats.unique_observations == 1U, "Only the valid TLS frame with rejected SNI/ALPN stored");
    if (t->count == 1U) {
        CHECK(!t->entries[0].has_sni && t->entries[0].sni_rejected, "Injected SNI never stored");
        CHECK(!t->entries[0].has_alpn && t->entries[0].alpn_rejected, "Injected ALPN never stored");
    }

    char sha[PBA_SHA256_HEX_LEN + 1U] = {0};
    pba_strbuf_t jbuf;
    pba_strbuf_init(&jbuf, 1024U * 1024U);
    CHECK(pba_render_json_report(t, "2026-12-28T19:30:00Z", &jbuf, sha) == PBA_OK, "Render adversarial JSON");
    CHECK(strstr(jbuf.data, "pwned") == nullptr && strstr(jbuf.data, "<script>") == nullptr,
          "Zero payload echo of malicious SNI/ALPN in JSON");
    pba_strbuf_free(&jbuf);

    CHECK(load_fixture(t, dir, "adversarial_pcap_overflow.pcap") == PBA_ERR_FORMAT,
          "0xFFFFFFFF PCAP incl_len rejected fail-closed");
    CHECK(load_fixture(t, dir, "adversarial_pcapng_zero.pcapng") == PBA_ERR_FORMAT,
          "0-length PCAPNG block rejected fail-closed");
    CHECK(load_fixture(t, dir, "adversarial_pcapng_huge.pcapng") == PBA_ERR_FORMAT,
          "0xFFFFFFFF PCAPNG block rejected fail-closed");

    free(t);
}

static void test_bounded_session_table_flood(void) {
    pba_session_table_t *t = calloc(1U, sizeof(*t));
    CHECK(t != nullptr, "Allocate table for flood test");
    if (t == nullptr) {
        return;
    }
    pba_session_table_init(t, "flood-test");

    uint8_t pkt[14 + 20 + 20 + 5 + 4 + 2 + 32 + 1 + 4 + 2] = {0};
    pkt[12] = 0x08; pkt[13] = 0x00;
    uint8_t *ip = pkt + 14;
    ip[0] = 0x45;
    uint16_t ip_total = (uint16_t)(sizeof(pkt) - 14U);
    ip[2] = (uint8_t)(ip_total >> 8U);
    ip[3] = (uint8_t)(ip_total & 0xFFU);
    ip[9] = 6;
    ip[12] = 192; ip[13] = 0; ip[14] = 2; ip[15] = 1;
    ip[16] = 198; ip[17] = 51; ip[18] = 100; ip[19] = 1;

    uint8_t *tcp = ip + 20;
    tcp[2] = 0x01; tcp[3] = 0xBB;
    tcp[12] = 0x50;

    uint8_t *tls = tcp + 20;
    tls[0] = 0x16; tls[1] = 0x03; tls[2] = 0x01;
    tls[3] = 0x00; tls[4] = 45;
    tls[5] = 0x01; tls[6] = 0x00; tls[7] = 0x00; tls[8] = 41;
    tls[9] = 0x03; tls[10] = 0x03;
    tls[44] = 0x00; tls[45] = 0x02;
    tls[46] = 0x13; tls[47] = 0x02;
    tls[48] = 0x01; tls[49] = 0x00;

    for (uint32_t i = 0U; i < 4200U; i += 1U) {
        uint16_t sport = (uint16_t)(10000U + i);
        tcp[0] = (uint8_t)(sport >> 8U);
        tcp[1] = (uint8_t)(sport & 0xFFU);
        (void)pba_parse_packet(t, pkt, sizeof(pkt), PBA_LINKTYPE_ETHERNET, (uint64_t)i);
    }

    pba_session_table_finalize(t);
    CHECK(t->count == PBA_MAX_OBSERVATIONS, "Session table strictly capped at 4096");
    CHECK(t->stats.table_overflow_dropped == 104U, "Excess 104 flood flows dropped cleanly");
    CHECK(t->hash_salt != 0U, "W4: Per-process random hash_salt initialized");
    free(t);
}

static void test_atomic_io_security_hardening(void) {
    char dir_tmpl[] = "/tmp/pba_tls_tap_io_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != nullptr, "Create temp dir for atomic IO test");
    if (dir == nullptr) {
        return;
    }

    char target[512];
    char link_path[512];
    char fifo_path[512];
    char subdir_path[512];
    char dirlink_path[512];
    char through_dirlink[560];

    (void)snprintf(target, sizeof(target), "%s/report.json", dir);
    (void)snprintf(link_path, sizeof(link_path), "%s/symlink.json", dir);
    (void)snprintf(fifo_path, sizeof(fifo_path), "%s/pipe.json", dir);
    (void)snprintf(subdir_path, sizeof(subdir_path), "%s/subdir", dir);
    (void)snprintf(dirlink_path, sizeof(dirlink_path), "%s/dirlink", dir);
    (void)snprintf(through_dirlink, sizeof(through_dirlink), "%s/out.json", dirlink_path);

    const char *payload = "{\"ok\":true}\n";
    CHECK(pba_write_output_atomic(target, payload, strlen(payload)) == PBA_OK, "Atomic write succeeds");

    struct stat st = {0};
    CHECK(lstat(target, &st) == 0 && (st.st_mode & 0777) == 0600, "Atomic write enforces 0600 mode");

    /* B3: Symlink target rejected */
    CHECK(symlink(target, link_path) == 0, "Create test symlink");
    CHECK(pba_write_output_atomic(link_path, payload, strlen(payload)) == PBA_ERR_IO,
          "B3: Atomic write refuses symlink destination");

    /* B3: FIFO special file target rejected */
    CHECK(mkfifo(fifo_path, 0600) == 0, "Create test FIFO");
    CHECK(pba_write_output_atomic(fifo_path, payload, strlen(payload)) == PBA_ERR_IO,
          "B3: Atomic write refuses FIFO special file");

    /* B3: Directory target rejected */
    CHECK(mkdir(subdir_path, 0700) == 0, "Create test subdir");
    CHECK(pba_write_output_atomic(subdir_path, payload, strlen(payload)) == PBA_ERR_IO,
          "B3: Atomic write refuses directory target");

    /* B3: Parent directory symlink rejected via O_DIRECTORY|O_NOFOLLOW */
    CHECK(symlink(subdir_path, dirlink_path) == 0, "Create test dir symlink");
    CHECK(pba_write_output_atomic(through_dirlink, payload, strlen(payload)) == PBA_ERR_IO,
          "B3: Atomic write refuses parent-directory symlink");

    /* B3: Trailing slash / '.' / '..' rejected */
    CHECK(pba_write_output_atomic("/tmp/", payload, strlen(payload)) == PBA_ERR_INVALID_ARG,
          "B3: Atomic write rejects trailing slash path");

    (void)unlink(dirlink_path);
    (void)rmdir(subdir_path);
    (void)unlink(fifo_path);
    (void)unlink(link_path);
    (void)unlink(target);
    (void)rmdir(dir);
}

int main(int argc, char **argv) {
    const char *fixture_dir = (argc > 1) ? argv[1] : "build/fixtures";

    test_sha256_and_uuidv8();
    test_slice_and_strbuf_bounds();
    test_pqc_classifier_groups();
    test_hybrid_pcap_fixture(fixture_dir);
    test_mixed_pcapng_fixture(fixture_dir);
    test_stage2_security_regressions(fixture_dir);
    test_endian_and_nano_fixtures(fixture_dir);
    test_adversarial_fixtures(fixture_dir);
    test_bounded_session_table_flood();
    test_atomic_io_security_hardening();

    printf("pba-tls-tap C23 test suite: %d/%d assertions passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
