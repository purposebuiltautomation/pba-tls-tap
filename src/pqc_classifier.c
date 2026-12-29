/*
 * pqc_classifier.c - NIST FIPS 203 ML-KEM, classical group, cipher & TLS posture classifier
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"

static const pba_group_info_t KNOWN_GROUPS[] = {
    {PBA_GROUP_X25519_MLKEM768, "X25519MLKEM768", "X25519MLKEM768", PBA_KEX_QUANTUM_SAFE_HYBRID, 192U, 3U},
    {PBA_GROUP_SECP256R1_MLKEM768, "SecP256r1MLKEM768", "SecP256r1MLKEM768", PBA_KEX_QUANTUM_SAFE_HYBRID, 192U, 3U},
    {PBA_GROUP_SECP384R1_MLKEM1024, "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", PBA_KEX_QUANTUM_SAFE_HYBRID, 256U, 5U},
    {PBA_GROUP_X25519_KYBER768_DRAFT00, "X25519Kyber768Draft00", "X25519Kyber768Draft00", PBA_KEX_PQC_DRAFT_HYBRID, 128U, 1U},
    {PBA_GROUP_X25519, "x25519", "ECDH-X25519", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 128U, 0U},
    {PBA_GROUP_X448, "x448", "ECDH-X448", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 224U, 0U},
    {PBA_GROUP_SECP256R1, "secp256r1", "ECDH-secp256r1", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 128U, 0U},
    {PBA_GROUP_SECP384R1, "secp384r1", "ECDH-secp384r1", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 192U, 0U},
    {PBA_GROUP_SECP521R1, "secp521r1", "ECDH-secp521r1", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 256U, 0U},
    {PBA_GROUP_FFDHE2048, "ffdhe2048", "DH-ffdhe2048", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 112U, 0U},
    {PBA_GROUP_FFDHE3072, "ffdhe3072", "DH-ffdhe3072", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 128U, 0U},
    {PBA_GROUP_FFDHE4096, "ffdhe4096", "DH-ffdhe4096", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 152U, 0U},
    {PBA_GROUP_FFDHE6144, "ffdhe6144", "DH-ffdhe6144", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 176U, 0U},
    {PBA_GROUP_FFDHE8192, "ffdhe8192", "DH-ffdhe8192", PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL, 192U, 0U}
};

static const pba_cipher_info_t KNOWN_CIPHERS[] = {
    /* TLS 1.3 AEAD suites */
    {0x1301U, "TLS_AES_128_GCM_SHA256", "AES-128-GCM", PBA_WEAK_NONE, 128U, 1U, true, true},
    {0x1302U, "TLS_AES_256_GCM_SHA384", "AES-256-GCM", PBA_WEAK_NONE, 256U, 5U, true, true},
    {0x1303U, "TLS_CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305", PBA_WEAK_NONE, 256U, 3U, true, true},
    {0x1304U, "TLS_AES_128_CCM_SHA256", "AES-128-CCM", PBA_WEAK_NONE, 128U, 1U, true, true},
    {0x1305U, "TLS_AES_128_CCM_8_SHA256", "AES-128-CCM-8", PBA_WEAK_NONE, 128U, 1U, true, true},

    /* Modern TLS 1.2 AEAD suites */
    {0xC02FU, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", PBA_WEAK_NONE, 128U, 1U, false, true},
    {0xC030U, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", PBA_WEAK_NONE, 256U, 5U, false, true},
    {0xC02BU, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", PBA_WEAK_NONE, 128U, 1U, false, true},
    {0xC02CU, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", PBA_WEAK_NONE, 256U, 5U, false, true},
    {0xCCA8U, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305", PBA_WEAK_NONE, 256U, 3U, false, true},
    {0xCCA9U, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305", PBA_WEAK_NONE, 256U, 3U, false, true},
    {0x009CU, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", PBA_WEAK_NONE, 128U, 1U, false, true},
    {0x009DU, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", PBA_WEAK_NONE, 256U, 5U, false, true},
    {0x009EU, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", PBA_WEAK_NONE, 128U, 1U, false, true},
    {0x009FU, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", PBA_WEAK_NONE, 256U, 5U, false, true},

    /* Weak: NULL ciphers */
    {0x0000U, "TLS_NULL_WITH_NULL_NULL", "DES", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0x0001U, "TLS_RSA_WITH_NULL_MD5", "MD5", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0x0002U, "TLS_RSA_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0x003BU, "TLS_RSA_WITH_NULL_SHA256", "DES", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0xC001U, "TLS_ECDH_ECDSA_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0xC006U, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0xC00BU, "TLS_ECDH_RSA_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0xC010U, "TLS_ECDHE_RSA_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},
    {0xC015U, "TLS_ECDH_anon_WITH_NULL_SHA", "SHA-1", PBA_WEAK_NULL, 0U, 0U, false, false},

    /* Weak: EXPORT ciphers */
    {0x0003U, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "RC4", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0006U, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0008U, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x000BU, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x000EU, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0011U, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0014U, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0017U, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "RC4", PBA_WEAK_EXPORT, 40U, 0U, false, false},
    {0x0019U, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", "DES", PBA_WEAK_EXPORT, 40U, 0U, false, false},

    /* Weak: RC4 ciphers */
    {0x0004U, "TLS_RSA_WITH_RC4_128_MD5", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0x0005U, "TLS_RSA_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0x0018U, "TLS_DH_anon_WITH_RC4_128_MD5", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0xC002U, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0xC007U, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0xC00CU, "TLS_ECDH_RSA_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0xC011U, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},
    {0xC016U, "TLS_ECDH_anon_WITH_RC4_128_SHA", "RC4", PBA_WEAK_RC4, 0U, 0U, false, false},

    /* Weak: DES and 3DES ciphers */
    {0x0009U, "TLS_RSA_WITH_DES_CBC_SHA", "DES", PBA_WEAK_DES_3DES, 56U, 0U, false, false},
    {0x000AU, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", PBA_WEAK_DES_3DES, 80U, 0U, false, false},
    {0x0015U, "TLS_DHE_RSA_WITH_DES_CBC_SHA", "DES", PBA_WEAK_DES_3DES, 56U, 0U, false, false},
    {0x0016U, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", PBA_WEAK_DES_3DES, 80U, 0U, false, false},
    {0xC008U, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "3DES", PBA_WEAK_DES_3DES, 80U, 0U, false, false},
    {0xC012U, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES", PBA_WEAK_DES_3DES, 80U, 0U, false, false},

    /* Weak: CBC-SHA1 ciphers */
    {0x002FU, "TLS_RSA_WITH_AES_128_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0x0033U, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0x0035U, "TLS_RSA_WITH_AES_256_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0x0039U, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0xC009U, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0xC00AU, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0xC013U, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false},
    {0xC014U, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "SHA-1", PBA_WEAK_CBC_SHA1, 80U, 0U, false, false}
};

bool pba_is_grease(uint16_t val) {
    uint8_t hi = (uint8_t)(val >> 8U);
    uint8_t lo = (uint8_t)(val & 0xFFU);
    return (hi == lo) && ((lo & 0x0FU) == 0x0AU);
}

bool pba_is_scsv(uint16_t val) {
    /* RFC 5746 TLS_EMPTY_RENEGOTIATION_INFO_SCSV & RFC 7507 TLS_FALLBACK_SCSV */
    return val == 0x00FFU || val == 0x5600U;
}

pba_group_info_t pba_classify_group(uint16_t group_id) {
    for (size_t i = 0U; i < (sizeof(KNOWN_GROUPS) / sizeof(KNOWN_GROUPS[0])); i += 1U) {
        if (KNOWN_GROUPS[i].id == group_id) {
            return KNOWN_GROUPS[i];
        }
    }
    return (pba_group_info_t){
        .id = group_id,
        .name = "unknown",
        .cbom_name = "ECDH-unknown",
        .kex_class = PBA_KEX_UNKNOWN,
        .classical_bits = 0U,
        .nist_qsl = 0U
    };
}

pba_cipher_info_t pba_classify_cipher(uint16_t cipher_id) {
    for (size_t i = 0U; i < (sizeof(KNOWN_CIPHERS) / sizeof(KNOWN_CIPHERS[0])); i += 1U) {
        if (KNOWN_CIPHERS[i].id == cipher_id) {
            return KNOWN_CIPHERS[i];
        }
    }
    return (pba_cipher_info_t){
        .id = cipher_id,
        .name = "UNKNOWN_CIPHER",
        .cbom_name = "UNKNOWN-CIPHER",
        .weak_reason = PBA_WEAK_NONE,
        .classical_bits = 0U,
        .nist_qsl = 0U,
        .is_tls13_aead = false,
        .is_modern_aead = false
    };
}

const char *pba_tls_version_name(uint16_t version) {
    switch (version) {
        case PBA_TLS_VER_SSL30: return "SSL-3.0";
        case PBA_TLS_VER_10:    return "TLS-1.0";
        case PBA_TLS_VER_11:    return "TLS-1.1";
        case PBA_TLS_VER_12:    return "TLS-1.2";
        case PBA_TLS_VER_13:    return "TLS-1.3";
        default:                return "UNKNOWN";
    }
}

const char *pba_tls_version_short(uint16_t version) {
    switch (version) {
        case PBA_TLS_VER_SSL30: return "3.0";
        case PBA_TLS_VER_10:    return "1.0";
        case PBA_TLS_VER_11:    return "1.1";
        case PBA_TLS_VER_12:    return "1.2";
        case PBA_TLS_VER_13:    return "1.3";
        default:                return "unknown";
    }
}

const char *pba_kex_class_name(enum pba_kex_class cls) {
    switch (cls) {
        case PBA_KEX_QUANTUM_SAFE_HYBRID:          return "quantum_safe_hybrid";
        case PBA_KEX_PQC_DRAFT_HYBRID:             return "pqc_draft_hybrid";
        case PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL: return "quantum_vulnerable_classical";
        default:                                   return "unknown";
    }
}

const char *pba_posture_name(enum pba_posture posture) {
    switch (posture) {
        case PBA_POSTURE_PQC_HYBRID_READY:       return "PQC_HYBRID_READY";
        case PBA_POSTURE_CLASSICAL_TLS13_ONLY:   return "CLASSICAL_TLS13_ONLY";
        case PBA_POSTURE_LEGACY_TLS12_FALLBACK:  return "LEGACY_TLS12_FALLBACK";
        case PBA_POSTURE_WEAK_OR_DEPRECATED_TLS: return "WEAK_OR_DEPRECATED_TLS";
        default:                                 return "WEAK_OR_DEPRECATED_TLS";
    }
}

const char *pba_downgrade_name(enum pba_downgrade_kind kind) {
    switch (kind) {
        case PBA_DOWNGRADE_NONE:               return "none";
        case PBA_DOWNGRADE_SERVER_DROPPED_PQC: return "server_dropped_pqc_to_classical";
        case PBA_DOWNGRADE_TLS_VERSION_DROP:   return "server_downgraded_tls_version";
        case PBA_DOWNGRADE_CLIENT_NO_PQC:      return "client_did_not_offer_pqc";
        default:                               return "none";
    }
}

const char *pba_weak_reason_name(enum pba_weak_cipher_reason reason) {
    switch (reason) {
        case PBA_WEAK_NONE:     return "none";
        case PBA_WEAK_NULL:     return "null_cipher";
        case PBA_WEAK_EXPORT:   return "export_cipher";
        case PBA_WEAK_RC4:      return "rc4_stream_cipher";
        case PBA_WEAK_DES_3DES: return "des_or_3des_cipher";
        case PBA_WEAK_CBC_SHA1: return "cbc_sha1_cipher";
        default:                return "none";
    }
}

void pba_observation_recompute(pba_observation_t *obs) {
    if (obs == nullptr) {
        return;
    }

    /* Effective TLS version */
    if (obs->seen_server_hello && obs->negotiated_version != PBA_TLS_VER_NONE) {
        obs->effective_version = obs->negotiated_version;
    } else {
        obs->effective_version = obs->client_max_version;
    }

    /* Effective cipher (explicit presence flag so 0x0000 NULL cipher is preserved) */
    if (obs->seen_server_hello && obs->has_negotiated_cipher) {
        obs->effective_cipher = obs->negotiated_cipher;
        obs->has_effective_cipher = true;
    } else if (obs->has_client_primary_cipher) {
        obs->effective_cipher = obs->client_primary_cipher;
        obs->has_effective_cipher = true;
    } else {
        obs->effective_cipher = 0U;
        obs->has_effective_cipher = false;
    }

    /*
     * Effective key exchange group:
     * When ServerHello was observed, NEVER inherit ClientHello PQC groups if
     * the server negotiated TLS <= 1.2 or omitted server key_share (B4).
     */
    if (obs->seen_server_hello) {
        if (obs->negotiated_version == PBA_TLS_VER_13 && obs->server_key_share_group != 0U) {
            obs->effective_group = obs->server_key_share_group;
        } else {
            obs->effective_group = 0U;
        }
    } else if (obs->client_key_share_group != 0U) {
        obs->effective_group = obs->client_key_share_group;
    } else {
        obs->effective_group = obs->client_best_group;
    }

    pba_group_info_t ginfo = pba_classify_group(obs->effective_group);
    obs->kex_class = ginfo.kex_class;

    /* Downgrade / mismatch tracking between ClientHello and ServerHello */
    obs->downgrade = PBA_DOWNGRADE_NONE;
    if (obs->seen_client_hello && obs->seen_server_hello) {
        bool client_had_pqc = obs->client_offered_fips203_pqc || obs->client_offered_draft_pqc;
        if (obs->client_max_version == PBA_TLS_VER_13 && obs->negotiated_version < PBA_TLS_VER_13) {
            obs->downgrade = client_had_pqc
                ? PBA_DOWNGRADE_SERVER_DROPPED_PQC
                : PBA_DOWNGRADE_TLS_VERSION_DROP;
        } else if (client_had_pqc &&
                   ginfo.kex_class != PBA_KEX_QUANTUM_SAFE_HYBRID &&
                   ginfo.kex_class != PBA_KEX_PQC_DRAFT_HYBRID) {
            obs->downgrade = PBA_DOWNGRADE_SERVER_DROPPED_PQC;
        } else if (!client_had_pqc &&
                   obs->negotiated_version == PBA_TLS_VER_13 &&
                   ginfo.kex_class == PBA_KEX_QUANTUM_VULNERABLE_CLASSICAL) {
            obs->downgrade = PBA_DOWNGRADE_CLIENT_NO_PQC;
        }
    }

    /* Deterministic posture classification */
    bool is_deprecated_ver = (obs->effective_version != PBA_TLS_VER_NONE &&
                              obs->effective_version < PBA_TLS_VER_12);
    bool weak_selected = obs->seen_server_hello && obs->negotiated_cipher_weak;
    bool weak_only_client = (!obs->seen_server_hello) &&
                            obs->client_offered_weak_cipher &&
                            (!obs->client_has_modern_aead);

    if (is_deprecated_ver || weak_selected || weak_only_client) {
        obs->posture = PBA_POSTURE_WEAK_OR_DEPRECATED_TLS;
        return;
    }

    if (obs->effective_version == PBA_TLS_VER_12) {
        obs->posture = PBA_POSTURE_LEGACY_TLS12_FALLBACK;
        return;
    }

    if (obs->effective_version == PBA_TLS_VER_13) {
        if (obs->kex_class == PBA_KEX_QUANTUM_SAFE_HYBRID) {
            obs->posture = PBA_POSTURE_PQC_HYBRID_READY;
            return;
        }
        obs->posture = PBA_POSTURE_CLASSICAL_TLS13_ONLY;
        return;
    }

    obs->posture = PBA_POSTURE_WEAK_OR_DEPRECATED_TLS;
}
