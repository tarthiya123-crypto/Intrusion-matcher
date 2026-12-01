#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "report.h"
#include "behavior.h"
#include "heap.h"

#define MAX_ALERTS_SHOWN 25

/* Put every IP's suspicious score through a min-heap of size K. */
static MinHeap *build_top_attackers(Analyzer *analyzer)
{
    MinHeap *heap = heap_create(analyzer->top_k);
    int i;

    if (heap == NULL) {
        return NULL;
    }
    for (i = 0; i < analyzer->ip_stats->size; i++) {
        Entry *entry;
        for (entry = analyzer->ip_stats->buckets[i]; entry != NULL; entry = entry->next) {
            IpStats *stats = (IpStats *)entry->value;
            if (stats->suspicious_count > 0) {
                heap_offer(heap, stats->ip, stats->suspicious_count);
            }
        }
    }
    return heap;
}

static void print_attack_counts(Analyzer *analyzer)
{
    int i;
    printf("\n--- Attack type counts ---\n");
    if (analyzer->attack_counts->count == 0) {
        printf("  (none)\n");
        return;
    }
    for (i = 0; i < analyzer->attack_counts->size; i++) {
        Entry *entry;
        for (entry = analyzer->attack_counts->buckets[i]; entry != NULL; entry = entry->next) {
            printf("  %-26s %d\n", entry->key, *(int *)entry->value);
        }
    }
}

static void print_alerts(Analyzer *analyzer)
{
    Alert *alert;
    int shown = 0;

    printf("\n--- Alerts (sorted by severity, then occurrences) ---\n");
    if (analyzer->alerts.count == 0) {
        printf("  (no alerts)\n");
        return;
    }
    for (alert = analyzer->alerts.head; alert != NULL && shown < MAX_ALERTS_SHOWN; alert = alert->next) {
        printf("  [%-8s] x%-3d line %-4d %-15s %-24s %s\n",
               severity_label(alert->severity), alert->occurrences, alert->line_number,
               alert->ip, alert->attack_type, alert->detail);
        shown++;
    }
    if (analyzer->alerts.count > shown) {
        printf("  ... and %d more (use the CSV export to see all)\n",
               analyzer->alerts.count - shown);
    }
}

static void print_top_attackers(Analyzer *analyzer)
{
    MinHeap *heap = build_top_attackers(analyzer);
    HeapItem *sorted;
    int count, i;

    printf("\n--- Top %d attackers (min-heap) ---\n", analyzer->top_k);
    if (heap == NULL) {
        printf("  Error: out of memory\n");
        return;
    }
    sorted = malloc(analyzer->top_k * sizeof(HeapItem));
    if (sorted == NULL) {
        heap_free(heap);
        printf("  Error: out of memory\n");
        return;
    }
    count = heap_get_sorted(heap, sorted);
    if (count == 0) {
        printf("  (no suspicious IPs)\n");
    }
    for (i = 0; i < count; i++) {
        IpStats *stats = ht_find(analyzer->ip_stats, sorted[i].ip);
        printf("  %d. %-15s score %-4d signatures %-3d%s%s\n", i + 1, sorted[i].ip,
               sorted[i].score, stats->signature_hits,
               stats->login_flagged ? "  [failed-login flood]" : "",
               stats->scan_flagged ? "  [port scan]" : "");
    }
    free(sorted);
    heap_free(heap);
}

void print_report(Analyzer *analyzer)
{
    if (!analyzer->analyzed) {
        printf("No analysis yet. Use menu option 2 first.\n");
        return;
    }
    printf("\n==================== SECURITY REPORT ====================\n");
    printf("Lines read        : %d\n", analyzer->lines_read);
    printf("Lines with an IP  : %d\n", analyzer->lines_with_ip);
    printf("Unique IPs seen   : %d\n", analyzer->ip_stats->count);
    printf("Patterns loaded   : %d\n", analyzer->pattern_count);
    printf("Alerts generated  : %d\n", analyzer->alerts.count);

    print_attack_counts(analyzer);
    print_alerts(analyzer);
    print_top_attackers(analyzer);
    printf("=========================================================\n");
}

/* Write text as a CSV field in quotes (a quote inside becomes two quotes). */
static void write_csv_field(FILE *file, const char *text)
{
    fputc('"', file);
    for (; *text != '\0'; text++) {
        if (*text == '"') {
            fputc('"', file);
        }
        fputc(*text, file);
    }
    fputc('"', file);
}

int export_csv(Analyzer *analyzer, const char *path)
{
    FILE *file;
    Alert *alert;

    if (!analyzer->analyzed) {
        printf("No analysis yet. Use menu option 2 first.\n");
        return 0;
    }
    file = fopen(path, "w");
    if (file == NULL) {
        printf("Error: cannot write '%s'\n", path);
        return 0;
    }
    fprintf(file, "severity,level,line,ip,attack_type,occurrences,detail\n");
    for (alert = analyzer->alerts.head; alert != NULL; alert = alert->next) {
        fprintf(file, "%d,%s,%d,%s,", alert->severity, severity_label(alert->severity),
                alert->line_number, alert->ip);
        write_csv_field(file, alert->attack_type);
        fprintf(file, ",%d,", alert->occurrences);
        write_csv_field(file, alert->detail);
        fputc('\n', file);
    }
    fclose(file);
    printf("Saved %d alerts to %s\n", analyzer->alerts.count, path);
    return 1;
}
