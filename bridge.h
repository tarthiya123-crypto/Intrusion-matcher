#ifndef BRIDGE_H
#define BRIDGE_H

#include "common.h"
#include "analyzer.h"

#ifdef _WIN32
#define BRIDGE_API __declspec(dllexport)
#else
#define BRIDGE_API
#endif

typedef struct {
    int lines_read;
    int lines_with_ip;
    int unique_ips;
    int pattern_count;
    int node_count;
    int alert_count;
    int signatures_loaded;
    int analyzed;
    int login_limit;
    int window_seconds;
    int port_limit;
    int top_k;
} BridgeSummary;

typedef struct {
    int severity;
    char level[16];
    int occurrences;
    int line_number;
    char ip[MAX_IP_LENGTH];
    char attack_type[MAX_NAME_LENGTH];
    char detail[96];
} BridgeAlert;

typedef struct {
    char attack_type[MAX_KEY_LENGTH];
    int count;
} BridgeAttackCount;

typedef struct {
    char ip[MAX_IP_LENGTH];
    int score;
    int signature_hits;
    int failed_login_total;
    int distinct_ports;
    int login_flagged;
    int scan_flagged;
} BridgeIpStat;

typedef struct {
    int id;
    char name[MAX_NAME_LENGTH];
    int severity;
    char pattern[MAX_PATTERN_LENGTH];
} BridgePattern;

typedef struct {
    int id;
    int depth;
    int fail_id;
    int dict_id;
    int output_count;
    int first_pattern_id;
    char edge_char;
    int parent_id;
} BridgeTrieNode;

typedef struct {
    int src_id;
    int dst_id;
    char ch;
    int is_fail;
} BridgeTrieEdge;

BRIDGE_API Analyzer *bridge_create(void);
BRIDGE_API void bridge_free(Analyzer *analyzer);

BRIDGE_API int bridge_load_signatures(Analyzer *analyzer, const char *path);
BRIDGE_API int bridge_analyze_log(Analyzer *analyzer, const char *path);
BRIDGE_API void bridge_set_settings(Analyzer *analyzer, int login_limit, int window_seconds, int port_limit, int top_k);
BRIDGE_API int bridge_export_csv(Analyzer *analyzer, const char *path);

BRIDGE_API void bridge_get_summary(Analyzer *analyzer, BridgeSummary *out);
BRIDGE_API int bridge_get_alerts(Analyzer *analyzer, BridgeAlert *out, int max_count);
BRIDGE_API int bridge_get_attack_counts(Analyzer *analyzer, BridgeAttackCount *out, int max_count);
BRIDGE_API int bridge_get_top_attackers(Analyzer *analyzer, BridgeIpStat *out, int max_count);
BRIDGE_API int bridge_get_ip_stats(Analyzer *analyzer, BridgeIpStat *out, int max_count);
BRIDGE_API int bridge_get_patterns(Analyzer *analyzer, BridgePattern *out, int max_count);
BRIDGE_API int bridge_match_text(Analyzer *analyzer, const char *text, BridgePattern *out, int max_count);

BRIDGE_API int bridge_get_trie_graph(
    Analyzer *analyzer,
    BridgeTrieNode *nodes_out,
    int max_nodes,
    BridgeTrieEdge *edges_out,
    int max_edges,
    int *out_node_count,
    int *out_edge_count
);

#endif
