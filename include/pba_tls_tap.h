/*
 * pba_tls_tap.h - Pure ISO C23 zero-dependency passive wire/PCAP TLS PQC sensor
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PBA_TLS_TAP_H
#define PBA_TLS_TAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

constexpr char PBA_TLS_TAP_NAME[] = "pba-tls-tap";
constexpr char PBA_TLS_TAP_VERSION[] = "0.1.0";
constexpr char PBA_TLS_TAP_PUBLISHER[] = "PurposeBuiltAutomation";

/* Strictly bounded compile-time resource ceilings */
constexpr size_t PBA_MAX_OBSERVATIONS = 4096U;
constexpr size_t PBA_HASH_SLOTS = 8192U;
constexpr size_t PBA_MAX_PACKET_BYTES = 65536U;
constexpr size_t PBA_MAX_PCAPNG_BLOCK_BYTES = 262144U;
constexpr size_t PBA_MAX_PCAPNG_IFACES = 64U;
constexpr uint64_t PBA_MAX_STREAM_BYTES = 256ULL * 1024ULL * 1024ULL;
constexpr uint64_t PBA_MAX_PCAPNG_BLOCKS = 2000000ULL;
constexpr uint32_t PBA_MAX_PCAPNG_NON_PKT_RUN = 1024U;
constexpr uint64_t PBA_DEFAULT_STDIN_MAX_PACKETS = 100000ULL;
constexpr size_t PBA_MAX_REASM_SLOTS = 128U;
constexpr size_t PBA_MAX_REASM_BYTES = 4096U;
constexpr size_t PBA_MAX_VLAN_TAGS = 2U;
constexpr size_t PBA_MAX_IPV6_EXT_HEADERS = 4U;
constexpr size_t PBA_MAX_TLS_RECORDS_PER_PKT = 8U;
constexpr size_t PBA_MAX_TLS_EXTENSIONS = 64U;
constexpr size_t PBA_MAX_GROUPS = 32U;
constexpr size_t PBA_MAX_KEY_SHARES = 16U;
constexpr size_t PBA_MAX_CIPHERS_INSPECTED = 256U;
constexpr size_t PBA_MAX_SNI_LEN = 253U;
constexpr size_t PBA_MAX_ALPN_LEN = 32U;
constexpr size_t PBA_MAX_CBOM_COMPONENTS = 10000U;
constexpr size_t PBA_SHA256_DIGEST_LEN = 32U;
constexpr size_t PBA_SHA256_HEX_LEN = 64U;

/* Link-layer header types (pcap-linktype) */
constexpr uint32_t PBA_LINKTYPE_ETHERNET = 1U;
constexpr uint32_t PBA_LINKTYPE_RAW = 101U;
constexpr uint32_t PBA_LINKTYPE_LINUX_SLL = 113U;
constexpr uint32_t PBA_LINKTYPE_LINUX_SLL2 = 276U;

/* TLS versions */
constexpr uint16_t PBA_TLS_VER_NONE = 0x0000U;
constexpr uint16_t PBA_TLS_VER_SSL30 = 0x0300U;
constexpr uint16_t PBA_TLS_VER_10 = 0x0301U;
constexpr uint16_t PBA_TLS_VER_11 = 0x0302U;
constexpr uint16_t PBA_TLS_VER_12 = 0x0303U;
constexpr uint16_t PBA_TLS_VER_13 = 0x0304U;

/* NIST FIPS 203 Hybrid PQC & Draft Named Groups */
constexpr uint16_t PBA_GROUP_SECP256R1 = 0x0017U;
constexpr uint16_t PBA_GROUP_SECP384R1 = 0x0018U;
constexpr uint16_t PBA_GROUP_SECP521R1 = 0x0019U;
constexpr uint16_t PBA_GROUP_X25519 = 0x001DU;
constexpr uint16_t PBA_GROUP_X448 = 0x001EU;
constexpr uint16_t PBA_GROUP_FFDHE2048 = 0x0100U;
constexpr uint16_t PBA_GROUP_FFDHE3072 = 0x0101U;
constexpr uint16_t PBA_GROUP_FFDHE4096 = 0x0102U;
constexpr uint16_t PBA_GROUP_FFDHE6144 = 0x0103U;
constexpr uint16_t PBA_GROUP_FFDHE8192 = 0x0104U;
constexpr uint16_t PBA_GROUP_SECP256R1_MLKEM768 = 0x11EBU;
constexpr uint16_t PBA_GROUP_X25519_MLKEM768 = 0x11ECU;
constexpr uint16_t PBA_GROUP_SECP384R1_MLKEM1024 = 0x11EDU;
constexpr uint16_t PBA_GROUP_X25519_KYBER768_DRAFT00 = 0x6399U;

static_assert(PBA_HASH_SLOTS == PBA_MAX_OBSERVATIONS * 2U, "Hash table must maintain <= 0.5 load factor");
static_assert((PBA_HASH_SLOTS & (PBA_HASH_SLOTS - 1U)) == 0U, "Hash slot count must be a power of two");
static_assert(PBA_MAX_SNI_LEN == 253U, "RFC 1035 maximum hostname length is 253");
static_assert(PBA_MAX_OBSERVATIONS <= UINT16_MAX, "Observation indices must fit in uint16_t");

enum pba_status : uint8_t {
    PBA_OK = 0,
    PBA_ERR_INVALID_ARG = 1,
    PBA_ERR_FORMAT = 2,
    PBA_ERR_TRUNCATED = 3,
    PBA_ERR_LIMIT = 4,
    PBA_ERR_IO = 5,
    PBA_ERR_PERM = 6,
    PBA_ERR_UNSUPPORTED = 7,
    PBA_ERR_NO_TLS = 8
};

enum pba_kex_class : uint8_t {
    PBA_KEX_UNKNOWN = 0,
    PBA_KEX_QUANTUM_SAFE_HYBRID = 1,
    PBA_KEX_PQC_DRAFT_HYBRID = 2,
    PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL = 3
};

enum pba_posture : uint8_t {
    PBA_POSTURE_PQC_HYBRID_READY = 0,
    PBA_POSTURE_CLASSICAL_TLS13_ONLY = 1,
    PBA_POSTURE_LEGACY_TLS12_FALLBACK = 2,
    PBA_POSTURE_WEAK_OR_DEPRECATED_TLS = 3
};

enum pba_weak_cipher_reason : uint8_t {
    PBA_WEAK_NONE = 0,
    PBA_WEAK_NULL = 1,
    PBA_WEAK_EXPORT = 2,
    PBA_WEAK_RC4 = 3,
    PBA_WEAK_DES_3DES = 4,
    PBA_WEAK_CBC_SHA1 = 5
};

enum pba_downgrade_kind : uint8_t {
    PBA_DOWNGRADE_NONE = 0,
    PBA_DOWNGRADE_SERVER_DROPPED_PQC = 1,
    PBA_DOWNGRADE_TLS_VERSION_DROP = 2,
    PBA_DOWNGRADE_CLIENT_NO_PQC = 3
};

enum pba_tls_msg_type : uint8_t {
    PBA_TLS_MSG_NONE = 0,
    PBA_TLS_MSG_CLIENT_HELLO = 1,
    PBA_TLS_MSG_SERVER_HELLO = 2
};

typedef struct {
    uint16_t id;
    const char *name;
    const char *cbom_name;
    enum pba_kex_class kex_class;
    uint16_t classical_bits;
    uint8_t nist_qsl;
} pba_group_info_t;

typedef struct {
    uint16_t id;
    const char *name;
    const char *cbom_name;
    enum pba_weak_cipher_reason weak_reason;
    uint16_t classical_bits;
    uint8_t nist_qsl;
    bool is_tls13_aead;
    bool is_modern_aead;
} pba_cipher_info_t;

typedef struct {
    uint8_t ip_version; /* 4 or 6 */
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint8_t tcp_flags;
    uint8_t vlan_count;
    uint8_t ipv6_ext_count;
    const uint8_t *payload;
    size_t payload_len;
} pba_tcp_frame_t;

typedef struct {
    enum pba_tls_msg_type msg_type;
    bool is_hello_retry_request;
    uint16_t record_version;
    uint16_t legacy_version;
    uint16_t min_version;
    uint16_t max_version;
    uint16_t selected_version;

    uint16_t cipher_count;
    uint16_t selected_cipher;
    bool has_selected_cipher;
    uint16_t primary_cipher;
    bool has_primary_cipher;
    uint16_t weak_cipher_id;
    enum pba_weak_cipher_reason weak_cipher_reason;
    bool has_weak_cipher;
    bool has_modern_aead_cipher;
    bool non_null_compression;

    uint16_t supported_groups[PBA_MAX_GROUPS];
    size_t supported_group_count;
    uint16_t key_share_groups[PBA_MAX_KEY_SHARES];
    size_t key_share_count;
    uint16_t selected_key_share_group;

    char sni[PBA_MAX_SNI_LEN + 1U];
    bool has_sni;
    bool sni_rejected;

    char alpn[PBA_MAX_ALPN_LEN + 1U];
    bool has_alpn;
    bool alpn_rejected;
} pba_tls_hello_t;

typedef struct {
    uint64_t flow_key;
    char flow_tag[17]; /* 16 hex chars + NUL, derived from SHA-256 of 4-tuple (non-PII) */
    uint8_t ip_version;
    uint16_t server_port;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    uint64_t packet_count;

    bool seen_client_hello;
    bool seen_server_hello;
    bool saw_hrr;
    uint16_t hrr_requested_group;

    char sni[PBA_MAX_SNI_LEN + 1U];
    bool has_sni;
    bool sni_rejected;

    char alpn[PBA_MAX_ALPN_LEN + 1U];
    bool has_alpn;
    bool alpn_rejected;

    uint16_t client_max_version;
    uint16_t client_min_version;
    uint16_t negotiated_version;
    uint16_t negotiated_cipher;
    bool has_negotiated_cipher;
    uint16_t client_primary_cipher;
    bool has_client_primary_cipher;
    uint16_t weak_cipher_id;
    enum pba_weak_cipher_reason weak_cipher_reason;
    bool negotiated_cipher_weak;
    bool client_offered_weak_cipher;
    bool client_has_modern_aead;

    uint16_t client_best_group;
    uint16_t client_key_share_group;
    uint16_t server_key_share_group;
    bool client_offered_fips203_pqc;
    bool client_offered_draft_pqc;
    bool client_offered_classical;

    uint16_t effective_version;
    uint16_t effective_group;
    uint16_t effective_cipher;
    bool has_effective_cipher;
    enum pba_kex_class kex_class;
    enum pba_posture posture;
    enum pba_downgrade_kind downgrade;
} pba_observation_t;

typedef struct {
    bool active;
    uint64_t dir_key;
    uint32_t next_seq;
    uint16_t target_len;
    uint16_t filled;
    uint64_t order_tick;
    uint8_t buf[PBA_MAX_REASM_BYTES];
} pba_reasm_slot_t;

typedef struct {
    uint64_t packets_total;
    uint64_t packets_tcp;
    uint64_t packets_tls_client_hello;
    uint64_t packets_tls_server_hello;
    uint64_t packets_reassembled;
    uint64_t packets_non_tls;
    uint64_t packets_malformed;
    uint64_t packets_fragmented;
    uint64_t packets_vlan_tagged;
    uint64_t table_overflow_dropped;
    uint64_t sni_rejected_count;
    uint64_t alpn_rejected_count;

    uint32_t unique_observations;
    uint32_t count_pqc_hybrid_ready;
    uint32_t count_classical_tls13_only;
    uint32_t count_legacy_tls12_fallback;
    uint32_t count_weak_or_deprecated;
    uint32_t count_downgrades;
} pba_stats_t;

typedef struct {
    pba_observation_t entries[PBA_MAX_OBSERVATIONS];
    uint32_t hash_index[PBA_HASH_SLOTS]; /* 0 = empty, otherwise entry_idx + 1 */
    uint64_t hash_salt;
    size_t count;
    pba_reasm_slot_t reasm[PBA_MAX_REASM_SLOTS];
    uint64_t reasm_tick;
    uint8_t scratch_frame[PBA_MAX_PACKET_BYTES]; /* Shared capture/PCAP buffer (zero large stack frames) */
    pba_stats_t stats;
    char source_label[128];
} pba_session_table_t;

/* SHA-256 context */
typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
    size_t buf_len;
} pba_sha256_ctx_t;

/* Dynamic bounded string builder for output serialization */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_cap;
    bool oom;
} pba_strbuf_t;

/* SHA-256 & UUIDv8 API */
void pba_sha256_init(pba_sha256_ctx_t *ctx);
void pba_sha256_update(pba_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void pba_sha256_final(pba_sha256_ctx_t *ctx, uint8_t digest[PBA_SHA256_DIGEST_LEN]);
void pba_sha256_hex(const uint8_t *data, size_t len, char out_hex[PBA_SHA256_HEX_LEN + 1U]);
void pba_deterministic_uuidv8(const char *seed, size_t seed_len, char out_uuid[37]);

/* Classifier API */
[[nodiscard]] bool pba_is_grease(uint16_t val);
[[nodiscard]] bool pba_is_scsv(uint16_t val);
[[nodiscard]] pba_group_info_t pba_classify_group(uint16_t group_id);
[[nodiscard]] pba_cipher_info_t pba_classify_cipher(uint16_t cipher_id);
[[nodiscard]] const char *pba_tls_version_name(uint16_t version);
[[nodiscard]] const char *pba_tls_version_short(uint16_t version);
[[nodiscard]] const char *pba_kex_class_name(enum pba_kex_class cls);
[[nodiscard]] const char *pba_posture_name(enum pba_posture posture);
[[nodiscard]] const char *pba_downgrade_name(enum pba_downgrade_kind kind);
[[nodiscard]] const char *pba_weak_reason_name(enum pba_weak_cipher_reason reason);
void pba_observation_recompute(pba_observation_t *obs);

/* Wire & TLS Parser API (zero heap per packet) */
[[nodiscard]] enum pba_status pba_parse_l2_l4(
    const uint8_t *frame,
    size_t frame_len,
    uint32_t linktype,
    pba_tcp_frame_t *out_tcp,
    bool *out_fragmented
);

[[nodiscard]] enum pba_status pba_parse_tls_payload(
    const uint8_t *payload,
    size_t payload_len,
    pba_tls_hello_t *out_hello
);

/* Session Table & Packet Entry Point */
void pba_session_table_init(pba_session_table_t *table, const char *source_label);
void pba_session_table_finalize(pba_session_table_t *table);

[[nodiscard]] enum pba_status pba_parse_packet(
    pba_session_table_t *table,
    const uint8_t *frame,
    size_t frame_len,
    uint32_t linktype,
    uint64_t timestamp_ns
);

/* PCAP & PCAPNG Stream Reader API */
[[nodiscard]] enum pba_status pba_parse_pcap_stream(
    pba_session_table_t *table,
    FILE *fp,
    uint64_t max_packets
);

[[nodiscard]] enum pba_status pba_parse_pcap_buffer(
    pba_session_table_t *table,
    const uint8_t *data,
    size_t len,
    uint64_t max_packets
);

/* Optional Live Passive Linux AF_PACKET Capture */
[[nodiscard]] enum pba_status pba_capture_live_iface(
    pba_session_table_t *table,
    const char *ifname,
    uint64_t max_packets,
    uint32_t duration_sec
);

/* String Buffer, Escaping & Atomic File Output */
void pba_strbuf_init(pba_strbuf_t *sb, size_t max_cap);
void pba_strbuf_free(pba_strbuf_t *sb);
void pba_strbuf_append_bytes(pba_strbuf_t *sb, const char *s, size_t n);
void pba_strbuf_append_str(pba_strbuf_t *sb, const char *s);
void pba_strbuf_append_u64(pba_strbuf_t *sb, uint64_t v);
void pba_strbuf_append_hex16(pba_strbuf_t *sb, uint16_t v);
void pba_strbuf_append_json_str(pba_strbuf_t *sb, const char *s);
void pba_strbuf_append_html_str(pba_strbuf_t *sb, const char *s);
void pba_format_utc_iso8601(char out[21]);

[[nodiscard]] enum pba_status pba_write_output_atomic(
    const char *path,
    const char *data,
    size_t len
);

/* Report Serializers */
[[nodiscard]] enum pba_status pba_render_json_report(
    const pba_session_table_t *table,
    const char *timestamp_iso,
    pba_strbuf_t *out,
    char out_canonical_sha256[PBA_SHA256_HEX_LEN + 1U]
);

[[nodiscard]] enum pba_status pba_render_cbom_report(
    const pba_session_table_t *table,
    const char *timestamp_iso,
    const char *canonical_sha256,
    pba_strbuf_t *out
);

[[nodiscard]] enum pba_status pba_render_html_report(
    const pba_session_table_t *table,
    const char *timestamp_iso,
    const char *canonical_sha256,
    pba_strbuf_t *out
);

[[nodiscard]] enum pba_status pba_render_summary_text(
    const pba_session_table_t *table,
    const char *canonical_sha256,
    pba_strbuf_t *out
);

#endif /* PBA_TLS_TAP_H */
