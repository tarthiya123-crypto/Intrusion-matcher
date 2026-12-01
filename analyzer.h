#ifndef ANALYZER_H
#define ANALYZER_H

#include "common.h"
#include "trie.h"
#include "hashtable.h"
#include "alerts.h"

/* Metadata for one attack pattern (stored in the pattern hash table). */
typedef struct {
    int id;
    char name[MAX_NAME_LENGTH];
    int severity;
    char pattern[MAX_PATTERN_LENGTH];
} PatternInfo;

/* Everything the program needs, kept together instead of global variables. */
typedef struct {
    /* signatures */
    Node *root;                 /* Aho-Corasick automaton               */
    HashTable *patterns;        /* pattern ID  -> PatternInfo           */
    int pattern_count;
    int node_count;
    int signatures_loaded;

    /* results of the last analysis */
    HashTable *attack_counts;   /* attack type -> int count             */
    HashTable *ip_stats;        /* IP address  -> IpStats               */
    AlertList alerts;
    int lines_read;
    int lines_with_ip;
    int analyzed;

    /* settings */
    int login_limit;
    int window_seconds;
    int port_limit;
    int top_k;
} Analyzer;

Analyzer *analyzer_create(void);
void analyzer_free(Analyzer *analyzer);

/* Return number of patterns loaded, or -1 on error. */
int load_signatures(Analyzer *analyzer, const char *path);

/* Return number of lines read, or -1 on error. */
int analyze_log(Analyzer *analyzer, const char *path);

/* Test the automaton on one piece of text typed by the user. */
void demo_match_text(Analyzer *analyzer, const char *text);

#endif
