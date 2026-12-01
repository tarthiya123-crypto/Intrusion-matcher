#ifndef ALERTS_H
#define ALERTS_H

#include "common.h"

typedef struct Alert {
    int severity;                       /* 1 (low) ... 5 (critical)          */
    int occurrences;                    /* how often this attack type was seen */
    int line_number;                    /* log line where it was detected    */
    char ip[MAX_IP_LENGTH];             /* "-" if the line had no IP         */
    char attack_type[MAX_NAME_LENGTH];
    char detail[96];                    /* matched pattern or explanation    */
    struct Alert *next;
} Alert;

typedef struct {
    Alert *head;
    Alert *tail;
    int count;
} AlertList;

void alertlist_init(AlertList *list);
int  alertlist_add(AlertList *list, int severity, int line_number,
                   const char *ip, const char *attack_type, const char *detail);
void alertlist_sort(AlertList *list);   /* merge sort: severity, then occurrences */
void alertlist_free(AlertList *list);
const char *severity_label(int severity);

#endif
