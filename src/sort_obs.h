/*
 * sort_obs.h - Reentrant zero-global deterministic observation index heapsort (DRY, W7, W9)
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PBA_SORT_OBS_H
#define PBA_SORT_OBS_H

#include "pba_tls_tap.h"

#include <stdio.h>
#include <string.h>

static inline void pba_format_endpoint(const pba_observation_t *obs, char out[300]) {
    if (obs->has_sni) {
        (void)snprintf(out, 300U, "%s:%u", obs->sni, (unsigned int)obs->server_port);
    } else {
        (void)snprintf(out, 300U, "flow-%s:%u", obs->flow_tag, (unsigned int)obs->server_port);
    }
}

static inline int pba_compare_obs(
    const pba_session_table_t *table,
    uint16_t ia,
    uint16_t ib,
    bool by_posture_desc
) {
    const pba_observation_t *oa = &table->entries[ia];
    const pba_observation_t *ob = &table->entries[ib];

    if (by_posture_desc && oa->posture != ob->posture) {
        return (oa->posture > ob->posture) ? -1 : 1;
    }

    char ea[300] = {0};
    char eb[300] = {0};
    pba_format_endpoint(oa, ea);
    pba_format_endpoint(ob, eb);
    int cmp = strcmp(ea, eb);
    if (cmp != 0) {
        return cmp;
    }
    return strcmp(oa->flow_tag, ob->flow_tag);
}

static inline void pba_heapsort_sift_down(
    uint16_t *arr,
    size_t start,
    size_t end,
    const pba_session_table_t *table,
    bool by_posture_desc
) {
    size_t root = start;
    while ((root * 2U + 1U) <= end) {
        size_t child = root * 2U + 1U;
        size_t swap_idx = root;

        if (pba_compare_obs(table, arr[swap_idx], arr[child], by_posture_desc) < 0) {
            swap_idx = child;
        }
        if ((child + 1U) <= end &&
            pba_compare_obs(table, arr[swap_idx], arr[child + 1U], by_posture_desc) < 0) {
            swap_idx = child + 1U;
        }
        if (swap_idx == root) {
            return;
        }
        uint16_t tmp = arr[root];
        arr[root] = arr[swap_idx];
        arr[swap_idx] = tmp;
        root = swap_idx;
    }
}

static inline void pba_sort_obs_indices(
    uint16_t *order,
    size_t count,
    const pba_session_table_t *table,
    bool by_posture_desc
) {
    for (size_t i = 0U; i < count; i += 1U) {
        order[i] = (uint16_t)i;
    }
    if (count < 2U) {
        return;
    }

    size_t start = count / 2U;
    while (start > 0U) {
        start -= 1U;
        pba_heapsort_sift_down(order, start, count - 1U, table, by_posture_desc);
    }

    size_t end = count - 1U;
    while (end > 0U) {
        uint16_t tmp = order[end];
        order[end] = order[0];
        order[0] = tmp;
        end -= 1U;
        pba_heapsort_sift_down(order, 0U, end, table, by_posture_desc);
    }
}

#endif /* PBA_SORT_OBS_H */
