/*
 * output_html.c - Strict-CSP, mobile-first zero-overflow executive HTML wire-audit report
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pba_tls_tap.h"
#include "sort_obs.h"

#include <stdlib.h>

static const char *posture_badge_class(enum pba_posture p) {
    switch (p) {
        case PBA_POSTURE_PQC_HYBRID_READY:       return "b-pass";
        case PBA_POSTURE_CLASSICAL_TLS13_ONLY:   return "b-warn";
        case PBA_POSTURE_LEGACY_TLS12_FALLBACK:  return "b-warn";
        case PBA_POSTURE_WEAK_OR_DEPRECATED_TLS: return "b-fail";
        default:                                 return "b-fail";
    }
}

static const char *posture_short_label(enum pba_posture p) {
    switch (p) {
        case PBA_POSTURE_PQC_HYBRID_READY:       return "PQC HYBRID";
        case PBA_POSTURE_CLASSICAL_TLS13_ONLY:   return "CLASSICAL 1.3";
        case PBA_POSTURE_LEGACY_TLS12_FALLBACK:  return "LEGACY 1.2";
        case PBA_POSTURE_WEAK_OR_DEPRECATED_TLS: return "WEAK TLS";
        default:                                 return "WEAK TLS";
    }
}

enum pba_status pba_render_html_report(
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
        pba_sort_obs_indices(order, table->count, table, true);
    }

    const pba_stats_t *st = &table->stats;
    const char *overall_badge = "b-pass";
    const char *overall_label = "PQC HYBRID READY";
    if (st->count_weak_or_deprecated > 0U || st->count_downgrades > 0U) {
        overall_badge = "b-fail";
        overall_label = "ACTION REQUIRED";
    } else if (st->count_classical_tls13_only > 0U || st->count_legacy_tls12_fallback > 0U) {
        overall_badge = "b-warn";
        overall_label = "CLASSICAL DETECTED";
    } else if (st->unique_observations == 0U) {
        overall_badge = "b-info";
        overall_label = "NO TLS OBSERVED";
    }

    pba_strbuf_append_str(
        out,
        "<!doctype html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none';\">\n"
        "<title>PBA TLS Tap v0.1.0 | Passive Wire PQC Audit Report</title>\n"
        "<style>\n"
        "  *, *::before, *::after { box-sizing: border-box; }\n"
        "  html, body { max-width: 100%; overflow-x: clip; margin: 0; padding: 0; }\n"
        "  :root {\n"
        "    --bg: #0b101b;\n"
        "    --surface: #121a2b;\n"
        "    --surface-2: #172238;\n"
        "    --border: #253452;\n"
        "    --text: #e2e8f0;\n"
        "    --muted: #94a3b8;\n"
        "    --gold: #f5c451;\n"
        "    --gold-soft: rgba(245, 196, 81, 0.14);\n"
        "    --green: #34d399;\n"
        "    --amber: #fbbf24;\n"
        "    --red: #fb7185;\n"
        "    --blue: #60a5fa;\n"
        "  }\n"
        "  body {\n"
        "    font-family: system-ui, -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif;\n"
        "    background: var(--bg);\n"
        "    color: var(--text);\n"
        "    line-height: 1.55;\n"
        "    overflow-wrap: break-word;\n"
        "  }\n"
        "  .shell {\n"
        "    width: 100%;\n"
        "    max-width: 1120px;\n"
        "    margin: 0 auto;\n"
        "    padding: 1.5rem 1.25rem 3.5rem;\n"
        "    min-width: 0;\n"
        "  }\n"
        "  header, main, section, footer, .card, .hero, .stat-grid, .stat, .kv, .kv-item, .stack-cell, .badge-row, .card-head {\n"
        "    min-width: 0;\n"
        "    max-width: 100%;\n"
        "    overflow-wrap: break-word;\n"
        "  }\n"
        "  .hero {\n"
        "    border: 1px solid var(--border);\n"
        "    background: linear-gradient(160deg, #131c2f 0%, #0d1424 100%);\n"
        "    border-radius: 14px;\n"
        "    padding: 1.4rem;\n"
        "    margin-bottom: 1.25rem;\n"
        "  }\n"
        "  .eyebrow {\n"
        "    display: inline-block;\n"
        "    padding: 0.22rem 0.65rem;\n"
        "    border-radius: 999px;\n"
        "    border: 1px solid rgba(245, 196, 81, 0.55);\n"
        "    background: var(--gold-soft);\n"
        "    color: var(--gold);\n"
        "    font-size: 0.78rem;\n"
        "    font-weight: 600;\n"
        "    margin-bottom: 0.75rem;\n"
        "    max-width: 100%;\n"
        "  }\n"
        "  h1 {\n"
        "    margin: 0 0 0.5rem;\n"
        "    font-size: clamp(1.4rem, 3.8vw, 2.05rem);\n"
        "    color: #f8fafc;\n"
        "    letter-spacing: -0.015em;\n"
        "    overflow-wrap: break-word;\n"
        "  }\n"
        "  h2 {\n"
        "    margin: 0 0 0.6rem;\n"
        "    font-size: 1.1rem;\n"
        "    color: var(--gold);\n"
        "    overflow-wrap: break-word;\n"
        "  }\n"
        "  .lead { margin: 0; color: #cbd5e1; font-size: 0.95rem; }\n"
        "  .stat-grid {\n"
        "    display: grid;\n"
        "    grid-template-columns: repeat(auto-fit, minmax(min(100%, 145px), 1fr));\n"
        "    gap: 0.75rem;\n"
        "    margin-top: 1.1rem;\n"
        "  }\n"
        "  .stat {\n"
        "    background: rgba(11, 16, 27, 0.78);\n"
        "    border: 1px solid var(--border);\n"
        "    border-radius: 10px;\n"
        "    padding: 0.75rem 0.85rem;\n"
        "  }\n"
        "  .stat-label {\n"
        "    font-size: 0.72rem;\n"
        "    text-transform: uppercase;\n"
        "    letter-spacing: 0.05em;\n"
        "    color: var(--muted);\n"
        "  }\n"
        "  .stat-value {\n"
        "    font-size: 1.2rem;\n"
        "    font-weight: 700;\n"
        "    color: #f8fafc;\n"
        "    margin-top: 0.15rem;\n"
        "    font-variant-numeric: tabular-nums;\n"
        "  }\n"
        "  .v-green { color: var(--green); }\n"
        "  .v-amber { color: var(--amber); }\n"
        "  .v-red { color: var(--red); }\n"
    );
    pba_strbuf_append_str(
        out,
        "  .card {\n"
        "    background: var(--surface);\n"
        "    border: 1px solid var(--border);\n"
        "    border-radius: 12px;\n"
        "    padding: 1.25rem;\n"
        "    margin-bottom: 1.15rem;\n"
        "  }\n"
        "  .card-head {\n"
        "    display: flex;\n"
        "    flex-wrap: wrap;\n"
        "    align-items: center;\n"
        "    justify-content: space-between;\n"
        "    gap: 0.6rem;\n"
        "    margin-bottom: 0.8rem;\n"
        "  }\n"
        "  .card-head h2 { margin: 0; }\n"
        "  .subtext { color: var(--muted); font-size: 0.88rem; margin: 0 0 0.85rem; }\n"
        "  .mono, code {\n"
        "    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;\n"
        "    font-size: 0.81rem;\n"
        "    overflow-wrap: anywhere;\n"
        "    word-break: break-word;\n"
        "  }\n"
        "  code {\n"
        "    background: #0b101b;\n"
        "    border: 1px solid #1f2c46;\n"
        "    border-radius: 5px;\n"
        "    padding: 0.1rem 0.35rem;\n"
        "  }\n"
        "  .badge {\n"
        "    display: inline-block;\n"
        "    padding: 0.16rem 0.52rem;\n"
        "    border-radius: 999px;\n"
        "    font-size: 0.72rem;\n"
        "    font-weight: 700;\n"
        "    white-space: nowrap;\n"
        "    border: 1px solid transparent;\n"
        "  }\n"
        "  .b-pass { background: rgba(52, 211, 153, 0.14); color: var(--green); border-color: rgba(52, 211, 153, 0.45); }\n"
        "  .b-warn { background: rgba(251, 191, 36, 0.14); color: var(--amber); border-color: rgba(251, 191, 36, 0.45); }\n"
        "  .b-fail { background: rgba(251, 113, 133, 0.16); color: var(--red); border-color: rgba(251, 113, 133, 0.45); }\n"
        "  .b-info { background: rgba(96, 165, 250, 0.14); color: var(--blue); border-color: rgba(96, 165, 250, 0.45); }\n"
        "  .table-wrap {\n"
        "    width: 100%;\n"
        "    max-width: 100%;\n"
        "    overflow-x: auto;\n"
        "    -webkit-overflow-scrolling: touch;\n"
        "  }\n"
        "  table.responsive-table {\n"
        "    width: 100%;\n"
        "    table-layout: fixed;\n"
        "    border-collapse: collapse;\n"
        "    font-size: 0.84rem;\n"
        "  }\n"
        "  table.responsive-table col.col-ep { width: 24%; }\n"
        "  table.responsive-table col.col-posture { width: 18%; }\n"
        "  table.responsive-table col.col-tls { width: 22%; }\n"
        "  table.responsive-table col.col-kex { width: 19%; }\n"
        "  table.responsive-table col.col-hs { width: 17%; }\n"
        "  table.responsive-table th,\n"
        "  table.responsive-table td {\n"
        "    text-align: left;\n"
        "    padding: 0.65rem 0.55rem;\n"
        "    border-bottom: 1px solid #1e2b45;\n"
        "    vertical-align: top;\n"
        "    min-width: 0;\n"
        "    overflow-wrap: anywhere;\n"
        "  }\n"
        "  table.responsive-table th {\n"
        "    color: var(--muted);\n"
        "    font-size: 0.72rem;\n"
        "    text-transform: uppercase;\n"
        "    letter-spacing: 0.04em;\n"
        "    font-weight: 700;\n"
        "  }\n"
        "  .stack-cell { display: flex; flex-direction: column; gap: 0.25rem; min-width: 0; }\n"
        "  .badge-row { display: flex; flex-wrap: wrap; gap: 0.3rem; align-items: center; }\n"
        "  .muted { color: var(--muted); font-size: 0.8rem; }\n"
        "  .kv {\n"
        "    display: grid;\n"
        "    grid-template-columns: repeat(2, minmax(min(100%, 240px), 1fr));\n"
        "    gap: 0.65rem;\n"
        "    margin-top: 0.5rem;\n"
        "  }\n"
        "  .kv-item {\n"
        "    background: #0d1424;\n"
        "    border: 1px solid #1e2b45;\n"
        "    border-radius: 8px;\n"
        "    padding: 0.65rem 0.75rem;\n"
        "  }\n"
        "  .kv-k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }\n"
        "  .kv-v { font-size: 0.86rem; margin-top: 0.2rem; color: #f8fafc; overflow-wrap: anywhere; }\n"
        "  footer {\n"
        "    margin-top: 1.5rem;\n"
        "    padding-top: 1rem;\n"
        "    border-top: 1px solid #1e2b45;\n"
        "    color: var(--muted);\n"
        "    font-size: 0.8rem;\n"
        "  }\n"
        "  @media (max-width: 760px) {\n"
        "    .shell { padding: 1rem 0.8rem 2.5rem; }\n"
        "    .hero, .card { padding: 1rem 0.9rem; }\n"
        "    .kv { grid-template-columns: 1fr; }\n"
    );
    pba_strbuf_append_str(
        out,
        "    table.responsive-table thead { display: none; }\n"
        "    table.responsive-table,\n"
        "    table.responsive-table tbody,\n"
        "    table.responsive-table tr,\n"
        "    table.responsive-table td { display: block; width: 100%; }\n"
        "    table.responsive-table tr {\n"
        "      background: #0d1424;\n"
        "      border: 1px solid #1f2d47;\n"
        "      border-radius: 10px;\n"
        "      padding: 0.55rem 0.75rem;\n"
        "      margin-bottom: 0.75rem;\n"
        "    }\n"
        "    table.responsive-table td {\n"
        "      border-bottom: 1px solid #19243a;\n"
        "      padding: 0.45rem 0;\n"
        "    }\n"
        "    table.responsive-table td:last-child { border-bottom: none; }\n"
        "    table.responsive-table td::before {\n"
        "      content: attr(data-label);\n"
        "      display: block;\n"
        "      font-size: 0.7rem;\n"
        "      text-transform: uppercase;\n"
        "      letter-spacing: 0.05em;\n"
        "      color: var(--muted);\n"
        "      margin-bottom: 0.2rem;\n"
        "      font-weight: 700;\n"
        "    }\n"
        "  }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "  <div class=\"shell\">\n"
        "    <header class=\"hero\">\n"
        "      <div class=\"eyebrow\">Pure ISO C23 | Zero External C Dependencies | Passive Wire PQC Sensor</div>\n"
        "      <h1>PBA TLS Tap v0.1.0 Executive Wire Audit</h1>\n"
        "      <p class=\"lead\">Zero-heap bounded L2-L5 passive TLS ClientHello and ServerHello post-quantum cryptography (NIST FIPS 203 ML-KEM) telemetry. Zero client IP echo and zero raw packet payload retention.</p>\n"
        "      <div class=\"stat-grid\" aria-label=\"Posture summary\">\n"
        "        <div class=\"stat\"><div class=\"stat-label\">Unique Flows</div><div class=\"stat-value\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->unique_observations);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "        <div class=\"stat\"><div class=\"stat-label\">PQC Hybrid Ready</div><div class=\"stat-value v-green\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->count_pqc_hybrid_ready);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "        <div class=\"stat\"><div class=\"stat-label\">Classical TLS 1.3</div><div class=\"stat-value v-amber\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->count_classical_tls13_only);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "        <div class=\"stat\"><div class=\"stat-label\">Legacy TLS 1.2</div><div class=\"stat-value v-amber\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->count_legacy_tls12_fallback);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "        <div class=\"stat\"><div class=\"stat-label\">Weak / Deprecated</div><div class=\"stat-value v-red\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->count_weak_or_deprecated);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "        <div class=\"stat\"><div class=\"stat-label\">PQC Downgrades</div><div class=\"stat-value v-red\">"
    );
    pba_strbuf_append_u64(out, (uint64_t)st->count_downgrades);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "      </div>\n"
        "    </header>\n"
        "    <main>\n"
        "      <section class=\"card\" aria-labelledby=\"flows-heading\">\n"
        "        <div class=\"card-head\">\n"
        "          <h2 id=\"flows-heading\">Observed TLS Handshakes</h2>\n"
        "          <span class=\"badge "
    );
    pba_strbuf_append_str(out, overall_badge);
    pba_strbuf_append_str(out, "\">");
    pba_strbuf_append_str(out, overall_label);
    pba_strbuf_append_str(
        out,
        "</span>\n"
        "        </div>\n"
        "        <p class=\"subtext\">Correlated ClientHello and ServerHello observations bounded to max 4,096 unique flows. Invalid SNI/ALPN bytes are rejected at wire parse time.</p>\n"
        "        <div class=\"table-wrap\">\n"
        "          <table class=\"responsive-table\">\n"
        "            <colgroup>\n"
        "              <col class=\"col-ep\">\n"
        "              <col class=\"col-posture\">\n"
        "              <col class=\"col-tls\">\n"
        "              <col class=\"col-kex\">\n"
        "              <col class=\"col-hs\">\n"
        "            </colgroup>\n"
        "            <thead>\n"
        "              <tr>\n"
        "                <th>Endpoint / SNI</th>\n"
        "                <th>Posture</th>\n"
        "                <th>TLS &amp; Cipher</th>\n"
        "                <th>Key Exchange</th>\n"
        "                <th>Handshake &amp; Downgrade</th>\n"
        "              </tr>\n"
        "            </thead>\n"
        "            <tbody>\n"
    );

    if (table->count == 0U) {
        pba_strbuf_append_str(
            out,
            "              <tr><td colspan=\"5\" data-label=\"Result\">No TLS ClientHello or ServerHello records observed in capture.</td></tr>\n"
        );
    } else {
        for (size_t i = 0U; i < table->count; i += 1U) {
            const pba_observation_t *obs = &table->entries[order[i]];
            pba_group_info_t ginfo = pba_classify_group(obs->effective_group);
            pba_cipher_info_t cinfo = pba_classify_cipher(obs->effective_cipher);
            char endpoint[300] = {0};
            pba_format_endpoint(obs, endpoint);

            pba_strbuf_append_str(out, "              <tr>\n");
            pba_strbuf_append_str(out, "                <td data-label=\"Endpoint / SNI\"><div class=\"stack-cell\"><code class=\"mono\">");
            pba_strbuf_append_html_str(out, endpoint);
            pba_strbuf_append_str(out, "</code><span class=\"muted\">IPv");
            pba_strbuf_append_u64(out, (uint64_t)obs->ip_version);
            if (obs->has_alpn) {
                pba_strbuf_append_str(out, " | ALPN: ");
                pba_strbuf_append_html_str(out, obs->alpn);
            }
            if (obs->sni_rejected) {
                pba_strbuf_append_str(out, " | invalid SNI rejected");
            }
            pba_strbuf_append_str(out, "</span></div></td>\n");

            pba_strbuf_append_str(out, "                <td data-label=\"Posture\"><div class=\"badge-row\"><span class=\"badge ");
            pba_strbuf_append_str(out, posture_badge_class(obs->posture));
            pba_strbuf_append_str(out, "\">");
            pba_strbuf_append_str(out, posture_short_label(obs->posture));
            pba_strbuf_append_str(out, "</span>");
            if (obs->downgrade == PBA_DOWNGRADE_SERVER_DROPPED_PQC ||
                obs->downgrade == PBA_DOWNGRADE_TLS_VERSION_DROP) {
                pba_strbuf_append_str(out, "<span class=\"badge b-fail\">DOWNGRADE</span>");
            }
            pba_strbuf_append_str(out, "</div></td>\n");

            pba_strbuf_append_str(out, "                <td data-label=\"TLS &amp; Cipher\"><div class=\"stack-cell\"><strong>");
            pba_strbuf_append_html_str(out, pba_tls_version_name(obs->effective_version));
            pba_strbuf_append_str(out, "</strong><code class=\"mono\">");
            pba_strbuf_append_html_str(out, obs->has_effective_cipher ? cinfo.name : "NONE");
            pba_strbuf_append_str(out, "</code>");
            if (obs->weak_cipher_reason != PBA_WEAK_NONE &&
                (obs->negotiated_cipher_weak || !obs->seen_server_hello)) {
                pba_strbuf_append_str(out, "<span class=\"muted\">Weak: ");
                pba_strbuf_append_html_str(out, pba_weak_reason_name(obs->weak_cipher_reason));
                pba_strbuf_append_str(out, "</span>");
            }
            pba_strbuf_append_str(out, "</div></td>\n");

            pba_strbuf_append_str(out, "                <td data-label=\"Key Exchange\"><div class=\"stack-cell\"><code class=\"mono\">");
            pba_strbuf_append_html_str(out, ginfo.name);
            pba_strbuf_append_str(out, " (");
            pba_strbuf_append_hex16(out, obs->effective_group);
            pba_strbuf_append_str(out, ")</code><span class=\"muted\">");
            pba_strbuf_append_html_str(out, pba_kex_class_name(obs->kex_class));
            pba_strbuf_append_str(out, " | QSL ");
            pba_strbuf_append_u64(out, (uint64_t)ginfo.nist_qsl);
            pba_strbuf_append_str(out, "</span></div></td>\n");

            pba_strbuf_append_str(out, "                <td data-label=\"Handshake &amp; Downgrade\"><div class=\"stack-cell\"><span>");
            if (obs->seen_client_hello && obs->seen_server_hello) {
                pba_strbuf_append_str(out, "ClientHello + ServerHello");
                if (obs->saw_hrr) {
                    pba_strbuf_append_str(out, " (HRR)");
                }
            } else if (obs->seen_client_hello) {
                pba_strbuf_append_str(out, "ClientHello only");
                if (obs->saw_hrr) {
                    pba_strbuf_append_str(out, " (HRR)");
                }
            } else if (obs->saw_hrr) {
                pba_strbuf_append_str(out, "HelloRetryRequest only");
            } else {
                pba_strbuf_append_str(out, "ServerHello only");
            }
            pba_strbuf_append_str(out, "</span><span class=\"muted\">");
            pba_strbuf_append_html_str(out, pba_downgrade_name(obs->downgrade));
            pba_strbuf_append_str(out, "</span></div></td>\n");
            pba_strbuf_append_str(out, "              </tr>\n");
        }
    }

    pba_strbuf_append_str(
        out,
        "            </tbody>\n"
        "          </table>\n"
        "        </div>\n"
        "      </section>\n"
        "      <section class=\"card\" aria-labelledby=\"telemetry-heading\">\n"
        "        <h2 id=\"telemetry-heading\">Sensor Telemetry &amp; Verifiable Receipt</h2>\n"
        "        <div class=\"kv\">\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Capture Source</div><div class=\"kv-v\"><code class=\"mono\">"
    );
    pba_strbuf_append_html_str(out, table->source_label);
    pba_strbuf_append_str(
        out,
        "</code></div></div>\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Generated (UTC)</div><div class=\"kv-v\"><code class=\"mono\">"
    );
    pba_strbuf_append_html_str(out, timestamp_iso);
    pba_strbuf_append_str(
        out,
        "</code></div></div>\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Canonical SHA-256 Digest</div><div class=\"kv-v\"><code class=\"mono\">"
    );
    pba_strbuf_append_html_str(out, canonical_sha256);
    pba_strbuf_append_str(
        out,
        "</code></div></div>\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Packet Counters</div><div class=\"kv-v\">Total: "
    );
    pba_strbuf_append_u64(out, st->packets_total);
    pba_strbuf_append_str(out, " | CH: ");
    pba_strbuf_append_u64(out, st->packets_tls_client_hello);
    pba_strbuf_append_str(out, " | SH: ");
    pba_strbuf_append_u64(out, st->packets_tls_server_hello);
    pba_strbuf_append_str(out, " | Malformed: ");
    pba_strbuf_append_u64(out, st->packets_malformed);
    pba_strbuf_append_str(out, " | Frag: ");
    pba_strbuf_append_u64(out, st->packets_fragmented);
    pba_strbuf_append_str(out, " | VLAN: ");
    pba_strbuf_append_u64(out, st->packets_vlan_tagged);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Input Guardrails</div><div class=\"kv-v\">Rejected SNI: "
    );
    pba_strbuf_append_u64(out, st->sni_rejected_count);
    pba_strbuf_append_str(out, " | Rejected ALPN: ");
    pba_strbuf_append_u64(out, st->alpn_rejected_count);
    pba_strbuf_append_str(out, " | Table Drops: ");
    pba_strbuf_append_u64(out, st->table_overflow_dropped);
    pba_strbuf_append_str(
        out,
        "</div></div>\n"
        "          <div class=\"kv-item\"><div class=\"kv-k\">Cross-Tool Diffing</div><div class=\"kv-v\"><code class=\"mono\">pba-cbom-diff diff baseline.cbom.json current.cbom.json</code></div></div>\n"
        "        </div>\n"
        "      </section>\n"
        "    </main>\n"
        "    <footer>\n"
        "      Generated by <code>pba-tls-tap v0.1.0</code> (Purpose Built Automation LLC). Pure ISO C23 passive sensor with CycloneDX 1.6 CBOM compatibility.\n"
        "    </footer>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    );

    free(order);
    return out->oom ? PBA_ERR_LIMIT : PBA_OK;
}
