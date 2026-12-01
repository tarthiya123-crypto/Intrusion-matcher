#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include "analyzer.h"
#include "aho.h"
#include "behavior.h"

#define PATTERN_TABLE_SIZE 101
#define COUNT_TABLE_SIZE   53
#define IP_TABLE_SIZE      211

#define NAME_FAILED_LOGIN "Repeated Failed Logins"
#define NAME_PORT_SCAN    "Port Scan"

/* ================= small helpers ================= */

/* Copy 'source' into 'dest' converting every letter to lowercase. */
static void copy_lowercase(char *dest, const char *source, size_t dest_size)
{
    size_t i;
    for (i = 0; source[i] != '\0' && i + 1 < dest_size; i++) {
        dest[i] = (char)tolower((unsigned char)source[i]);
    }
    dest[i] = '\0';
}

/* Remove '\n' and '\r' from the end of a string. */
static void strip_newline(char *text)
{
    size_t length = strlen(text);
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r')) {
        text[length - 1] = '\0';
        length--;
    }
}

/* Is the text "d.d.d.d" with each number 0-255? */
static int is_ipv4(const char *text, int length)
{
    int dots = 0, digits = 0, value = 0, i;

    for (i = 0; i < length; i++) {
        char c = text[i];
        if (isdigit((unsigned char)c)) {
            digits++;
            value = value * 10 + (c - '0');
            if (digits > 3 || value > 255) {
                return 0;
            }
        } else if (c == '.') {
            if (digits == 0) {
                return 0;
            }
            dots++;
            digits = 0;
            value = 0;
        } else {
            return 0;
        }
    }
    return dots == 3 && digits > 0;
}

/* Find the first word in the line that looks like an IPv4 address.
   Returns 1 and fills ip_out if found, otherwise 0. */
static int extract_ip(const char *line, char *ip_out)
{
    const char *p = line;

    while (*p != '\0') {
        const char *start;
        int length;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') {
            p++;
        }
        length = (int)(p - start);
        if (length >= 7 && length < MAX_IP_LENGTH && is_ipv4(start, length)) {
            memcpy(ip_out, start, length);
            ip_out[length] = '\0';
            return 1;
        }
    }
    return 0;
}

/* Read "YYYY-MM-DD HH:MM:SS" at the start of the line.
   Returns seconds, or -1 if the line has no valid timestamp. */
static long parse_timestamp(const char *line)
{
    struct tm t;
    int year, month, day, hour, minute, second;
    time_t seconds;

    if (sscanf(line, "%d-%d-%d %d:%d:%d", &year, &month, &day, &hour, &minute, &second) != 6) {
        return -1;
    }
    memset(&t, 0, sizeof(t));
    t.tm_year = year - 1900;
    t.tm_mon = month - 1;
    t.tm_mday = day;
    t.tm_hour = hour;
    t.tm_min = minute;
    t.tm_sec = second;
    t.tm_isdst = 0;
    seconds = mktime(&t);
    if (seconds == (time_t)-1) {
        return -1;
    }
    return (long)seconds;
}

/* Find "dport=NUMBER" in a (lowercase) line. Returns the port, or 0 if none. */
static int get_destination_port(const char *lower_line)
{
    const char *found = strstr(lower_line, "dport=");
    int port;
    if (found == NULL) {
        return 0;
    }
    port = atoi(found + 6);
    if (port < 1 || port > 65535) {
        return 0;
    }
    return port;
}

static int is_failed_login(const char *lower_line)
{
    return strstr(lower_line, "failed password") != NULL ||
           strstr(lower_line, "failed login") != NULL ||
           strstr(lower_line, "authentication failure") != NULL;
}

/* ================= cleanup ================= */

static void clear_signatures(Analyzer *analyzer)
{
    free_trie(analyzer->root);
    ht_free(analyzer->patterns, 1);
    analyzer->root = NULL;
    analyzer->patterns = NULL;
    analyzer->pattern_count = 0;
    analyzer->node_count = 0;
    analyzer->signatures_loaded = 0;
}

static void clear_results(Analyzer *analyzer)
{
    if (analyzer->ip_stats != NULL) {
        int i;
        for (i = 0; i < analyzer->ip_stats->size; i++) {
            Entry *entry;
            for (entry = analyzer->ip_stats->buckets[i]; entry != NULL; entry = entry->next) {
                ipstats_free((IpStats *)entry->value);   /* has its own lists */
            }
        }
        ht_free(analyzer->ip_stats, 0);
    }
    ht_free(analyzer->attack_counts, 1);
    alertlist_free(&analyzer->alerts);
    analyzer->ip_stats = NULL;
    analyzer->attack_counts = NULL;
    analyzer->lines_read = 0;
    analyzer->lines_with_ip = 0;
    analyzer->analyzed = 0;
}

Analyzer *analyzer_create(void)
{
    Analyzer *analyzer = calloc(1, sizeof(Analyzer));
    if (analyzer == NULL) {
        return NULL;
    }
    alertlist_init(&analyzer->alerts);
    analyzer->login_limit = DEFAULT_FAILED_LOGIN_LIMIT;
    analyzer->window_seconds = DEFAULT_TIME_WINDOW_SECONDS;
    analyzer->port_limit = DEFAULT_PORT_SCAN_LIMIT;
    analyzer->top_k = DEFAULT_TOP_K;
    return analyzer;
}

void analyzer_free(Analyzer *analyzer)
{
    if (analyzer == NULL) {
        return;
    }
    clear_results(analyzer);
    clear_signatures(analyzer);
    free(analyzer);
}

/* ================= loading signatures ================= */

/* One line looks like:  id|attack name|severity|pattern
   Returns 1 = added, 0 = skipped (bad line), -1 = out of memory. */
static int parse_signature_line(Analyzer *analyzer, char *line, int line_number)
{
    char *sep1 = strchr(line, '|');
    char *sep2 = (sep1 != NULL) ? strchr(sep1 + 1, '|') : NULL;
    char *sep3 = (sep2 != NULL) ? strchr(sep2 + 1, '|') : NULL;
    char key[MAX_KEY_LENGTH];
    PatternInfo *info;
    int id, severity;
    char *name, *pattern;

    if (sep3 == NULL) {
        printf("  Warning: signature line %d skipped (need id|name|severity|pattern)\n", line_number);
        return 0;
    }
    *sep1 = '\0';
    *sep2 = '\0';
    *sep3 = '\0';
    id = atoi(line);
    name = sep1 + 1;
    severity = atoi(sep2 + 1);
    pattern = sep3 + 1;

    if (id <= 0 || severity < 1 || severity > 5 || name[0] == '\0' ||
        strlen(name) >= MAX_NAME_LENGTH || pattern[0] == '\0' ||
        strlen(pattern) >= MAX_PATTERN_LENGTH) {
        printf("  Warning: signature line %d skipped (invalid value)\n", line_number);
        return 0;
    }
    snprintf(key, sizeof(key), "%d", id);
    if (ht_find(analyzer->patterns, key) != NULL) {
        printf("  Warning: signature line %d skipped (duplicate id %d)\n", line_number, id);
        return 0;
    }

    info = malloc(sizeof(PatternInfo));
    if (info == NULL) {
        return -1;
    }
    info->id = id;
    info->severity = severity;
    snprintf(info->name, sizeof(info->name), "%s", name);
    copy_lowercase(info->pattern, pattern, sizeof(info->pattern));   /* logs are lowercased too */

    if (!ht_insert(analyzer->patterns, key, info)) {
        free(info);
        return -1;
    }
    if (!insert_pattern(analyzer->root, info->pattern, id, &analyzer->node_count)) {
        return -1;
    }
    analyzer->pattern_count++;
    return 1;
}

int load_signatures(Analyzer *analyzer, const char *path)
{
    FILE *file = fopen(path, "r");
    char line[MAX_LINE_LENGTH];
    int line_number = 0;

    if (file == NULL) {
        printf("Error: cannot open signature file '%s'\n", path);
        return -1;
    }
    clear_results(analyzer);
    clear_signatures(analyzer);

    analyzer->root = create_node(0);
    analyzer->patterns = ht_create(PATTERN_TABLE_SIZE);
    if (analyzer->root == NULL || analyzer->patterns == NULL) {
        printf("Error: out of memory\n");
        fclose(file);
        clear_signatures(analyzer);
        return -1;
    }
    analyzer->node_count = 1;           /* the root is node 0 */

    while (fgets(line, sizeof(line), file) != NULL) {
        int result;
        line_number++;
        strip_newline(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;                   /* blank line or comment */
        }
        result = parse_signature_line(analyzer, line, line_number);
        if (result < 0) {
            printf("Error: out of memory while loading signatures\n");
            fclose(file);
            clear_signatures(analyzer);
            return -1;
        }
    }
    fclose(file);

    if (analyzer->pattern_count == 0) {
        printf("No valid signatures found in '%s'\n", path);
        clear_signatures(analyzer);
        return 0;
    }
    if (!build_links(analyzer->root)) {
        printf("Error: out of memory while building the automaton\n");
        clear_signatures(analyzer);
        return -1;
    }
    analyzer->signatures_loaded = 1;
    return analyzer->pattern_count;
}

/* ================= analyzing a log ================= */

/* Add 1 to the counter of an attack type (creates it the first time). */
static int count_attack(Analyzer *analyzer, const char *attack_name)
{
    int *counter = ht_find(analyzer->attack_counts, attack_name);
    if (counter == NULL) {
        counter = malloc(sizeof(int));
        if (counter == NULL) {
            return 0;
        }
        *counter = 0;
        if (!ht_insert(analyzer->attack_counts, attack_name, counter)) {
            free(counter);
            return 0;
        }
    }
    (*counter)++;
    return 1;
}

static IpStats *get_or_create_stats(Analyzer *analyzer, const char *ip)
{
    IpStats *stats = ht_find(analyzer->ip_stats, ip);
    if (stats == NULL) {
        stats = ipstats_create(ip);
        if (stats == NULL) {
            return NULL;
        }
        if (!ht_insert(analyzer->ip_stats, ip, stats)) {
            ipstats_free(stats);
            return NULL;
        }
    }
    return stats;
}

/* Behavior check 1: many failed logins inside the time window. */
static int check_failed_login(Analyzer *analyzer, IpStats *stats, const char *line,
                              const char *lower_line, int line_number)
{
    long now;
    int in_window;
    char detail[96];

    if (!is_failed_login(lower_line)) {
        return 1;
    }
    now = parse_timestamp(line);
    if (now < 0) {
        return 1;                       /* no usable time, cannot use window */
    }
    stats->failed_login_total++;
    in_window = record_failed_login(&stats->failed_logins, now, analyzer->window_seconds);
    if (in_window < 0) {
        return 0;
    }
    if (in_window >= analyzer->login_limit) {
        if (!stats->login_flagged) {
            stats->login_flagged = 1;
            stats->suspicious_count += in_window;   /* the whole burst counts */
            snprintf(detail, sizeof(detail), "%d failed logins within %d seconds",
                     in_window, analyzer->window_seconds);
            if (!count_attack(analyzer, NAME_FAILED_LOGIN) ||
                !alertlist_add(&analyzer->alerts, SEVERITY_FAILED_LOGIN, line_number,
                               stats->ip, NAME_FAILED_LOGIN, detail)) {
                return 0;
            }
        } else {
            stats->suspicious_count++;              /* every further failure counts */
        }
    }
    return 1;
}

/* Behavior check 2: one IP touching many different destination ports. */
static int check_port_scan(Analyzer *analyzer, IpStats *stats, const char *lower_line,
                           int line_number)
{
    int port = get_destination_port(lower_line);
    int added;
    char detail[96];

    if (port == 0) {
        return 1;
    }
    added = portset_add(&stats->ports, port);
    if (added < 0) {
        return 0;
    }
    if (added == 1 && stats->ports.count > analyzer->port_limit) {
        if (!stats->scan_flagged) {
            stats->scan_flagged = 1;
            stats->suspicious_count += stats->ports.count;
            snprintf(detail, sizeof(detail), "%d different ports contacted", stats->ports.count);
            if (!count_attack(analyzer, NAME_PORT_SCAN) ||
                !alertlist_add(&analyzer->alerts, SEVERITY_PORT_SCAN, line_number,
                               stats->ip, NAME_PORT_SCAN, detail)) {
                return 0;
            }
        } else {
            stats->suspicious_count++;
        }
    }
    return 1;
}

/* Handle one log line. Returns 0 only if memory ran out. */
static int process_line(Analyzer *analyzer, const char *line, int line_number)
{
    char lower_line[MAX_LINE_LENGTH];
    char ip[MAX_IP_LENGTH] = "-";
    int found_ids[MAX_MATCHES_PER_LINE];
    int has_ip = extract_ip(line, ip);
    int match_count, i;
    IpStats *stats = NULL;

    copy_lowercase(lower_line, line, sizeof(lower_line));
    if (has_ip) {
        analyzer->lines_with_ip++;
        stats = get_or_create_stats(analyzer, ip);
        if (stats == NULL) {
            return 0;
        }
    }

    /* Part 1: signature matching with Aho-Corasick */
    match_count = aho_search(analyzer->root, lower_line, found_ids, MAX_MATCHES_PER_LINE);
    for (i = 0; i < match_count; i++) {
        char key[MAX_KEY_LENGTH];
        char detail[96];
        PatternInfo *info;

        snprintf(key, sizeof(key), "%d", found_ids[i]);
        info = ht_find(analyzer->patterns, key);
        if (info == NULL) {
            continue;
        }
        snprintf(detail, sizeof(detail), "matched \"%s\"", info->pattern);
        if (!count_attack(analyzer, info->name) ||
            !alertlist_add(&analyzer->alerts, info->severity, line_number, ip, info->name, detail)) {
            return 0;
        }
        if (stats != NULL) {
            stats->signature_hits++;
            stats->suspicious_count++;
        }
    }

    /* Part 2: behavior over time (needs an IP) */
    if (stats != NULL) {
        if (!check_failed_login(analyzer, stats, line, lower_line, line_number)) {
            return 0;
        }
        if (!check_port_scan(analyzer, stats, lower_line, line_number)) {
            return 0;
        }
    }
    return 1;
}

/* Copy each attack type's total count into its alerts, then sort. */
static void finish_alerts(Analyzer *analyzer)
{
    Alert *alert;
    for (alert = analyzer->alerts.head; alert != NULL; alert = alert->next) {
        int *counter = ht_find(analyzer->attack_counts, alert->attack_type);
        alert->occurrences = (counter != NULL) ? *counter : 0;
    }
    alertlist_sort(&analyzer->alerts);
}

int analyze_log(Analyzer *analyzer, const char *path)
{
    FILE *file;
    char line[MAX_LINE_LENGTH];

    if (!analyzer->signatures_loaded) {
        printf("Load the attack signatures first (menu option 1).\n");
        return -1;
    }
    file = fopen(path, "r");
    if (file == NULL) {
        printf("Error: cannot open log file '%s'\n", path);
        return -1;
    }
    clear_results(analyzer);
    analyzer->attack_counts = ht_create(COUNT_TABLE_SIZE);
    analyzer->ip_stats = ht_create(IP_TABLE_SIZE);
    if (analyzer->attack_counts == NULL || analyzer->ip_stats == NULL) {
        printf("Error: out of memory\n");
        fclose(file);
        clear_results(analyzer);
        return -1;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        size_t length = strlen(line);
        analyzer->lines_read++;

        if (length > 0 && line[length - 1] != '\n' && !feof(file)) {
            int c;                                  /* line too long: skip the rest of it */
            while ((c = fgetc(file)) != '\n' && c != EOF) {
            }
        }
        strip_newline(line);
        if (line[0] == '\0') {
            continue;
        }
        if (!process_line(analyzer, line, analyzer->lines_read)) {
            printf("Error: out of memory at line %d, stopping.\n", analyzer->lines_read);
            break;
        }
    }
    fclose(file);

    finish_alerts(analyzer);
    analyzer->analyzed = 1;
    return analyzer->lines_read;
}

/* ================= quick demo ================= */

void demo_match_text(Analyzer *analyzer, const char *text)
{
    char lower_text[MAX_LINE_LENGTH];
    int found_ids[MAX_MATCHES_PER_LINE];
    int count, i;

    if (!analyzer->signatures_loaded) {
        printf("Load the attack signatures first (menu option 1).\n");
        return;
    }
    copy_lowercase(lower_text, text, sizeof(lower_text));
    count = aho_search(analyzer->root, lower_text, found_ids, MAX_MATCHES_PER_LINE);
    printf("Found %d match(es):\n", count);
    for (i = 0; i < count; i++) {
        char key[MAX_KEY_LENGTH];
        PatternInfo *info;
        snprintf(key, sizeof(key), "%d", found_ids[i]);
        info = ht_find(analyzer->patterns, key);
        if (info != NULL) {
            printf("  pattern %d  \"%s\"  (%s, severity %d)\n",
                   info->id, info->pattern, info->name, info->severity);
        }
    }
}
