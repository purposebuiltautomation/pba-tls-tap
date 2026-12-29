/*
 * fuzz_tls_tap.c - Clang libFuzzer target covering both pba_parse_packet() and pba_parse_pcap_stream()
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pba_tls_tap.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static pba_session_table_t g_fuzz_table;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == nullptr || size == 0U) {
        return 0;
    }

    static constexpr uint32_t LINKTYPES[4] = {
        PBA_LINKTYPE_ETHERNET,
        PBA_LINKTYPE_RAW,
        PBA_LINKTYPE_LINUX_SLL,
        PBA_LINKTYPE_LINUX_SLL2
    };

    /* Path 1: Direct packet parsing across all 4 supported linktypes */
    pba_session_table_init(&g_fuzz_table, "fuzz-pkt");
    uint32_t lt = LINKTYPES[data[0] & 3U];
    if (size > 1U) {
        (void)pba_parse_packet(&g_fuzz_table, data + 1U, size - 1U, lt, 0U);
    }
    (void)pba_parse_packet(&g_fuzz_table, data, size, PBA_LINKTYPE_ETHERNET, 0U);

    /* Path 2: Full PCAP / PCAPNG stream parser via fmemopen() + buffer entry */
    pba_session_table_init(&g_fuzz_table, "fuzz-pcap-buf");
    (void)pba_parse_pcap_buffer(&g_fuzz_table, data, size, 64U);

    FILE *fp = fmemopen((void *)(uintptr_t)data, size, "rb");
    if (fp != nullptr) {
        pba_session_table_init(&g_fuzz_table, "fuzz-pcap-stream");
        (void)pba_parse_pcap_stream(&g_fuzz_table, fp, 64U);
        fclose(fp);
    }

    pba_session_table_finalize(&g_fuzz_table);
    return 0;
}
