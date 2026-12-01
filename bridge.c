#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "bridge.h"
#include "aho.h"
#include "behavior.h"
#include "heap.h"
#include "report.h"

BRIDGE_API Analyzer *bridge_create(void) {
    return analyzer_create();
}

BRIDGE_API void bridge_free(Analyzer *analyzer) {
    analyzer_free(analyzer);
}

BRIDGE_API int bridge_load_signatures(Analyzer *analyzer, const char *path) {
    if (analyzer == NULL || path == NULL) {
        return -1;
    }
    return load_signatures(analyzer, path);
}

BRIDGE_API int bridge_analyze_log(Analyzer *analyzer, const char *path) {
    if (analyzer == NULL || path == NULL) {
        return -1;
    }
    return analyze_log(analyzer, path);
}

BRIDGE_API void bridge_set_settings(Analyzer *analyzer, int login_limit, int window_seconds, int port_limit, int top_k) {
    if (analyzer == NULL) {
        return;
    }
    if (login_limit > 0) analyzer->login_limit = login_limit;
    if (window_seconds > 0) analyzer->window_seconds = window_seconds;
    if (port_limit > 0) analyzer->port_limit = port_limit;
    if (top_k > 0) analyzer->top_k = top_k;
}

BRIDGE_API int bridge_export_csv(Analyzer *analyzer, const char *path) {
    if (analyzer == NULL || path == NULL) {
        return 0;
    }
    return export_csv(analyzer, path);
}

BRIDGE_API void bridge_get_summary(Analyzer *analyzer, BridgeSummary *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (analyzer == NULL) {
        return;
    }
    out->lines_read = analyzer->lines_read;
    out->lines_with_ip = analyzer->lines_with_ip;
    out->unique_ips = (analyzer->ip_stats != NULL) ? analyzer->ip_stats->count : 0;
    out->pattern_count = analyzer->pattern_count;
    out->node_count = analyzer->node_count;
    out->alert_count = analyzer->alerts.count;
    out->signatures_loaded = analyzer->signatures_loaded;
    out->analyzed = analyzer->analyzed;
    out->login_limit = analyzer->login_limit;
    out->window_seconds = analyzer->window_seconds;
    out->port_limit = analyzer->port_limit;
    out->top_k = analyzer->top_k;
}

BRIDGE_API int bridge_get_alerts(Analyzer *analyzer, BridgeAlert *out, int max_count) {
    Alert *a;
    int idx = 0;
    if (analyzer == NULL || out == NULL || max_count <= 0) {
        return 0;
    }
    for (a = analyzer->alerts.head; a != NULL && idx < max_count; a = a->next) {
        out[idx].severity = a->severity;
        snprintf(out[idx].level, sizeof(out[idx].level), "%s", severity_label(a->severity));
        out[idx].occurrences = a->occurrences;
        out[idx].line_number = a->line_number;
        snprintf(out[idx].ip, sizeof(out[idx].ip), "%s", a->ip);
        snprintf(out[idx].attack_type, sizeof(out[idx].attack_type), "%s", a->attack_type);
        snprintf(out[idx].detail, sizeof(out[idx].detail), "%s", a->detail);
        idx++;
    }
    return idx;
}

BRIDGE_API int bridge_get_attack_counts(Analyzer *analyzer, BridgeAttackCount *out, int max_count) {
    int i, idx = 0;
    if (analyzer == NULL || analyzer->attack_counts == NULL || out == NULL || max_count <= 0) {
        return 0;
    }
    for (i = 0; i < analyzer->attack_counts->size && idx < max_count; i++) {
        Entry *e;
        for (e = analyzer->attack_counts->buckets[i]; e != NULL && idx < max_count; e = e->next) {
            snprintf(out[idx].attack_type, sizeof(out[idx].attack_type), "%s", e->key);
            out[idx].count = *(int *)e->value;
            idx++;
        }
    }
    return idx;
}

static void fill_ip_stat(BridgeIpStat *dst, const IpStats *src) {
    snprintf(dst->ip, sizeof(dst->ip), "%s", src->ip);
    dst->score = src->suspicious_count;
    dst->signature_hits = src->signature_hits;
    dst->failed_login_total = src->failed_login_total;
    dst->distinct_ports = src->ports.count;
    dst->login_flagged = src->login_flagged;
    dst->scan_flagged = src->scan_flagged;
}

BRIDGE_API int bridge_get_top_attackers(Analyzer *analyzer, BridgeIpStat *out, int max_count) {
    MinHeap *heap;
    HeapItem *sorted;
    int i, count, out_count;

    if (analyzer == NULL || analyzer->ip_stats == NULL || out == NULL || max_count <= 0 || analyzer->top_k <= 0) {
        return 0;
    }
    heap = heap_create(analyzer->top_k);
    if (heap == NULL) {
        return 0;
    }
    for (i = 0; i < analyzer->ip_stats->size; i++) {
        Entry *e;
        for (e = analyzer->ip_stats->buckets[i]; e != NULL; e = e->next) {
            IpStats *stats = (IpStats *)e->value;
            if (stats->suspicious_count > 0) {
                heap_offer(heap, stats->ip, stats->suspicious_count);
            }
        }
    }
    sorted = malloc((size_t)analyzer->top_k * sizeof(HeapItem));
    if (sorted == NULL) {
        heap_free(heap);
        return 0;
    }
    count = heap_get_sorted(heap, sorted);
    out_count = (count < max_count) ? count : max_count;
    for (i = 0; i < out_count; i++) {
        IpStats *stats = (IpStats *)ht_find(analyzer->ip_stats, sorted[i].ip);
        if (stats != NULL) {
            fill_ip_stat(&out[i], stats);
        } else {
            memset(&out[i], 0, sizeof(out[i]));
            snprintf(out[i].ip, sizeof(out[i].ip), "%s", sorted[i].ip);
            out[i].score = sorted[i].score;
        }
    }
    free(sorted);
    heap_free(heap);
    return out_count;
}

BRIDGE_API int bridge_get_ip_stats(Analyzer *analyzer, BridgeIpStat *out, int max_count) {
    int i, idx = 0;
    if (analyzer == NULL || analyzer->ip_stats == NULL || out == NULL || max_count <= 0) {
        return 0;
    }
    for (i = 0; i < analyzer->ip_stats->size && idx < max_count; i++) {
        Entry *e;
        for (e = analyzer->ip_stats->buckets[i]; e != NULL && idx < max_count; e = e->next) {
            fill_ip_stat(&out[idx], (const IpStats *)e->value);
            idx++;
        }
    }
    return idx;
}

BRIDGE_API int bridge_get_patterns(Analyzer *analyzer, BridgePattern *out, int max_count) {
    int i, idx = 0;
    if (analyzer == NULL || analyzer->patterns == NULL || out == NULL || max_count <= 0) {
        return 0;
    }
    for (i = 0; i < analyzer->patterns->size && idx < max_count; i++) {
        Entry *e;
        for (e = analyzer->patterns->buckets[i]; e != NULL && idx < max_count; e = e->next) {
            PatternInfo *p = (PatternInfo *)e->value;
            out[idx].id = p->id;
            out[idx].severity = p->severity;
            snprintf(out[idx].name, sizeof(out[idx].name), "%s", p->name);
            snprintf(out[idx].pattern, sizeof(out[idx].pattern), "%s", p->pattern);
            idx++;
        }
    }
    return idx;
}

BRIDGE_API int bridge_match_text(Analyzer *analyzer, const char *text, BridgePattern *out, int max_count) {
    char lower_text[MAX_LINE_LENGTH];
    int found_ids[MAX_MATCHES_PER_LINE];
    int limit, count, i, idx = 0;
    size_t len;

    if (analyzer == NULL || !analyzer->signatures_loaded || text == NULL || out == NULL || max_count <= 0) {
        return 0;
    }
    for (len = 0; text[len] != '\0' && len + 1 < sizeof(lower_text); len++) {
        lower_text[len] = (char)tolower((unsigned char)text[len]);
    }
    lower_text[len] = '\0';

    limit = (max_count < MAX_MATCHES_PER_LINE) ? max_count : MAX_MATCHES_PER_LINE;
    count = aho_search(analyzer->root, lower_text, found_ids, limit);

    for (i = 0; i < count && idx < max_count; i++) {
        char key[MAX_KEY_LENGTH];
        PatternInfo *p;
        snprintf(key, sizeof(key), "%d", found_ids[i]);
        p = (PatternInfo *)ht_find(analyzer->patterns, key);
        if (p != NULL) {
            out[idx].id = p->id;
            out[idx].severity = p->severity;
            snprintf(out[idx].name, sizeof(out[idx].name), "%s", p->name);
            snprintf(out[idx].pattern, sizeof(out[idx].pattern), "%s", p->pattern);
            idx++;
        }
    }
    return idx;
}

typedef struct {
    Node *node;
    int depth;
    int parent_id;
    char edge_char;
} BfsItem;

BRIDGE_API int bridge_get_trie_graph(
    Analyzer *analyzer,
    BridgeTrieNode *nodes_out,
    int max_nodes,
    BridgeTrieEdge *edges_out,
    int max_edges,
    int *out_node_count,
    int *out_edge_count
) {
    BfsItem *queue;
    int head = 0, tail = 0;
    int n_idx = 0, e_idx = 0;
    int cap;

    if (out_node_count) *out_node_count = 0;
    if (out_edge_count) *out_edge_count = 0;

    if (analyzer == NULL || !analyzer->signatures_loaded || analyzer->root == NULL) {
        return 0;
    }

    cap = (analyzer->node_count > 0) ? analyzer->node_count + 8 : 512;
    queue = malloc((size_t)cap * sizeof(BfsItem));
    if (queue == NULL) {
        return 0;
    }

    queue[tail++] = (BfsItem){analyzer->root, 0, -1, '\0'};

    while (head < tail) {
        BfsItem cur = queue[head++];
        Node *u = cur.node;
        Child *c;
        OutNode *o;
        int out_cnt = 0;
        int first_pat = -1;

        for (o = u->out; o != NULL; o = o->next) {
            if (first_pat < 0) first_pat = o->pattern_id;
            out_cnt++;
        }

        if (nodes_out != NULL && n_idx < max_nodes) {
            nodes_out[n_idx].id = u->id;
            nodes_out[n_idx].depth = cur.depth;
            nodes_out[n_idx].fail_id = (u->fail != NULL) ? u->fail->id : -1;
            nodes_out[n_idx].dict_id = (u->dictLink != NULL) ? u->dictLink->id : -1;
            nodes_out[n_idx].output_count = out_cnt;
            nodes_out[n_idx].first_pattern_id = first_pat;
            nodes_out[n_idx].edge_char = cur.edge_char;
            nodes_out[n_idx].parent_id = cur.parent_id;
            n_idx++;
        }

        if (u->fail != NULL && u->fail != analyzer->root && edges_out != NULL && e_idx < max_edges) {
            edges_out[e_idx].src_id = u->id;
            edges_out[e_idx].dst_id = u->fail->id;
            edges_out[e_idx].ch = '\0';
            edges_out[e_idx].is_fail = 1;
            e_idx++;
        }

        for (c = u->children; c != NULL; c = c->next) {
            if (edges_out != NULL && e_idx < max_edges) {
                edges_out[e_idx].src_id = u->id;
                edges_out[e_idx].dst_id = c->node->id;
                edges_out[e_idx].ch = c->ch;
                edges_out[e_idx].is_fail = 0;
                e_idx++;
            }
            if (tail < cap) {
                queue[tail++] = (BfsItem){c->node, cur.depth + 1, u->id, c->ch};
            }
        }
    }

    free(queue);
    if (out_node_count) *out_node_count = n_idx;
    if (out_edge_count) *out_edge_count = e_idx;
    return 1;
}
