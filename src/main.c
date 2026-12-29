/*
 * main.c - CLI entrypoint for pba-tls-tap v0.1.0
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(FILE *fp) {
    fprintf(
        fp,
        "pba-tls-tap v%s - Pure ISO C23 Passive Wire/PCAP TLS Post-Quantum Cryptography Sensor\n"
        "\n"
        "Usage:\n"
        "  pba-tls-tap --pcap <file.pcap|file.pcapng|-> [options]\n"
        "  pba-tls-tap --iface <ifname> [--max-packets N] [--duration S] [options]\n"
        "\n"
        "Input Options:\n"
        "  --pcap <path|->        Read .pcap (LE/BE, us/ns) or .pcapng from file or stdin ('-')\n"
        "  --iface <ifname>       Passive Linux AF_PACKET capture with immediate privilege drop\n"
        "  --max-packets <N>      Stop after N packets (default: 100000 stdin, 10000 live, bounded 256MiB file)\n"
        "  --duration <S>         Max live capture duration in seconds (default: 30, max: 86400)\n"
        "\n"
        "Output Options:\n"
        "  --json <path|->        Write canonical SHA-256 digested JSON report (atomic 0600)\n"
        "  --cbom <path|->        Write CycloneDX 1.6 CBOM JSON (pba-cbom-diff compatible)\n"
        "  --html <path>          Write strict-CSP zero-overflow mobile-first HTML report\n"
        "  --summary              Print human-readable summary table to stdout (default if stdout free)\n"
        "  --fail-on-classical    Exit with code 2 if any classical, legacy, weak, or downgraded TLS is seen\n"
        "  --version              Print version and exit\n"
        "  --help                 Print this help text and exit\n",
        PBA_TLS_TAP_VERSION
    );
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    /* W6: Require strictly ASCII decimal digits (no whitespace, signs, or hex) */
    for (size_t i = 0U; s[i] != '\0'; i += 1U) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    errno = 0;
    char *end = nullptr;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static void extract_clean_basename(const char *path, char out[128]) {
    if (path == nullptr || path[0] == '\0') {
        memcpy(out, "pba-tls-tap-capture", 20U);
        return;
    }
    size_t len = strlen(path);
    /* W6: Strip trailing '/' before locating basename */
    while (len > 0U && path[len - 1U] == '/') {
        len -= 1U;
    }
    if (len == 0U) {
        memcpy(out, "pba-tls-tap-capture", 20U);
        return;
    }
    size_t start = len;
    while (start > 0U && path[start - 1U] != '/') {
        start -= 1U;
    }
    size_t blen = len - start;
    if (blen >= 128U) {
        blen = 127U;
    }
    memcpy(out, path + start, blen);
    out[blen] = '\0';
}

static const char *status_message(enum pba_status st) {
    switch (st) {
        case PBA_OK:              return "ok";
        case PBA_ERR_INVALID_ARG: return "invalid argument";
        case PBA_ERR_FORMAT:      return "invalid capture or packet format";
        case PBA_ERR_TRUNCATED:   return "truncated capture stream";
        case PBA_ERR_LIMIT:       return "resource bound exceeded";
        case PBA_ERR_IO:          return "I/O error (or symlink destination rejected)";
        case PBA_ERR_PERM:        return "permission denied (CAP_NET_RAW or privilege drop required for --iface)";
        case PBA_ERR_UNSUPPORTED: return "unsupported linktype or feature";
        case PBA_ERR_NO_TLS:      return "no TLS traffic";
        default:                  return "unknown error";
    }
}

int main(int argc, char **argv) {
    const char *pcap_path = nullptr;
    const char *iface_name = nullptr;
    const char *json_path = nullptr;
    const char *cbom_path = nullptr;
    const char *html_path = nullptr;
    uint64_t max_packets = 0U;
    uint32_t duration_sec = 30U;
    bool explicit_summary = false;
    bool fail_on_classical = false;

    for (int i = 1; i < argc; i += 1) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(stdout);
            return 0;
        }
        if (strcmp(arg, "--version") == 0) {
            printf("%s %s\n", PBA_TLS_TAP_NAME, PBA_TLS_TAP_VERSION);
            return 0;
        }
        if (strcmp(arg, "--summary") == 0) {
            explicit_summary = true;
            continue;
        }
        if (strcmp(arg, "--fail-on-classical") == 0) {
            fail_on_classical = true;
            continue;
        }

        if (i + 1 >= argc) {
            fprintf(stderr, "error: option %s requires a value\n", arg);
            return 1;
        }
        const char *val = argv[++i];

        if (strcmp(arg, "--pcap") == 0) {
            pcap_path = val;
        } else if (strcmp(arg, "--iface") == 0) {
            iface_name = val;
        } else if (strcmp(arg, "--json") == 0) {
            json_path = val;
        } else if (strcmp(arg, "--cbom") == 0) {
            cbom_path = val;
        } else if (strcmp(arg, "--html") == 0) {
            html_path = val;
        } else if (strcmp(arg, "--max-packets") == 0) {
            if (!parse_u64_arg(val, &max_packets) || max_packets == 0U) {
                fprintf(stderr, "error: invalid --max-packets value\n");
                return 1;
            }
        } else if (strcmp(arg, "--duration") == 0) {
            uint64_t tmp = 0U;
            if (!parse_u64_arg(val, &tmp) || tmp == 0U || tmp > 86400U) {
                fprintf(stderr, "error: invalid --duration value (1..86400)\n");
                return 1;
            }
            duration_sec = (uint32_t)tmp;
        } else {
            fprintf(stderr, "error: unknown option %s\n", arg);
            print_usage(stderr);
            return 1;
        }
    }

    if ((pcap_path == nullptr && iface_name == nullptr) ||
        (pcap_path != nullptr && iface_name != nullptr)) {
        fprintf(stderr, "error: specify exactly one of --pcap <path|-> or --iface <ifname>\n");
        print_usage(stderr);
        return 1;
    }

    if (html_path != nullptr && strcmp(html_path, "-") == 0) {
        fprintf(stderr, "error: --html does not support stdout ('-'); specify a regular file path\n");
        return 1;
    }

    bool stdout_claimed = (json_path != nullptr && strcmp(json_path, "-") == 0) ||
                          (cbom_path != nullptr && strcmp(cbom_path, "-") == 0);
    if (json_path != nullptr && strcmp(json_path, "-") == 0 &&
        cbom_path != nullptr && strcmp(cbom_path, "-") == 0) {
        fprintf(stderr, "error: cannot write both --json and --cbom to stdout ('-')\n");
        return 1;
    }

    /* Allocate single fixed-capacity bounded session table once (zero heap per packet) */
    pba_session_table_t *table = calloc(1U, sizeof(*table));
    if (table == nullptr) {
        fprintf(stderr, "error: failed to allocate bounded session table\n");
        return 1;
    }

    char clean_label[128] = {0};
    const char *src_label = nullptr;
    if (pcap_path != nullptr) {
        if (strcmp(pcap_path, "-") == 0) {
            src_label = "pcap-stdin";
        } else {
            extract_clean_basename(pcap_path, clean_label);
            src_label = clean_label;
        }
    } else {
        src_label = iface_name;
    }
    pba_session_table_init(table, src_label);

    enum pba_status st = PBA_OK;
    if (pcap_path != nullptr) {
        if (strcmp(pcap_path, "-") == 0) {
            uint64_t stdin_limit = (max_packets > 0U) ? max_packets : PBA_DEFAULT_STDIN_MAX_PACKETS;
            st = pba_parse_pcap_stream(table, stdin, stdin_limit);
        } else {
            FILE *fp = fopen(pcap_path, "rb");
            if (fp == nullptr) {
                fprintf(stderr, "error: failed to open %s: %s\n", pcap_path, strerror(errno));
                free(table);
                return 1;
            }
            st = pba_parse_pcap_stream(table, fp, max_packets);
            fclose(fp);
        }
    } else {
        st = pba_capture_live_iface(table, iface_name, max_packets, duration_sec);
    }

    if (st != PBA_OK) {
        fprintf(stderr, "error: capture processing failed: %s\n", status_message(st));
        free(table);
        return 1;
    }

    pba_session_table_finalize(table);

    char timestamp_iso[21] = {0};
    pba_format_utc_iso8601(timestamp_iso);

    char canonical_sha256[PBA_SHA256_HEX_LEN + 1U] = {0};
    pba_strbuf_t json_buf;
    pba_strbuf_init(&json_buf, 16U * 1024U * 1024U);
    st = pba_render_json_report(table, timestamp_iso, &json_buf, canonical_sha256);
    if (st != PBA_OK) {
        fprintf(stderr, "error: failed to render JSON report: %s\n", status_message(st));
        pba_strbuf_free(&json_buf);
        free(table);
        return 1;
    }

    if (json_path != nullptr) {
        st = pba_write_output_atomic(json_path, json_buf.data, json_buf.len);
        if (st != PBA_OK) {
            fprintf(stderr, "error: failed to write --json output: %s\n", status_message(st));
            pba_strbuf_free(&json_buf);
            free(table);
            return 1;
        }
    }
    pba_strbuf_free(&json_buf);

    if (cbom_path != nullptr) {
        pba_strbuf_t cbom_buf;
        pba_strbuf_init(&cbom_buf, 5U * 1024U * 1024U);
        st = pba_render_cbom_report(table, timestamp_iso, canonical_sha256, &cbom_buf);
        if (st == PBA_OK) {
            st = pba_write_output_atomic(cbom_path, cbom_buf.data, cbom_buf.len);
        }
        pba_strbuf_free(&cbom_buf);
        if (st != PBA_OK) {
            fprintf(stderr, "error: failed to write --cbom output: %s\n", status_message(st));
            free(table);
            return 1;
        }
    }

    if (html_path != nullptr) {
        pba_strbuf_t html_buf;
        pba_strbuf_init(&html_buf, 16U * 1024U * 1024U);
        st = pba_render_html_report(table, timestamp_iso, canonical_sha256, &html_buf);
        if (st == PBA_OK) {
            st = pba_write_output_atomic(html_path, html_buf.data, html_buf.len);
        }
        pba_strbuf_free(&html_buf);
        if (st != PBA_OK) {
            fprintf(stderr, "error: failed to write --html output: %s\n", status_message(st));
            free(table);
            return 1;
        }
    }

    if (explicit_summary || !stdout_claimed) {
        pba_strbuf_t sum_buf;
        pba_strbuf_init(&sum_buf, 4U * 1024U * 1024U);
        st = pba_render_summary_text(table, canonical_sha256, &sum_buf);
        if (st == PBA_OK && sum_buf.data != nullptr) {
            (void)pba_write_output_atomic("-", sum_buf.data, sum_buf.len);
        }
        pba_strbuf_free(&sum_buf);
    }

    int exit_code = 0;
    if (fail_on_classical) {
        const pba_stats_t *s = &table->stats;
        if (s->count_classical_tls13_only > 0U ||
            s->count_legacy_tls12_fallback > 0U ||
            s->count_weak_or_deprecated > 0U ||
            s->count_downgrades > 0U) {
            exit_code = 2;
        }
    }

    free(table);
    return exit_code;
}
