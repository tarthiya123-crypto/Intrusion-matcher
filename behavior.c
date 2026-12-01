#include <stdlib.h>
#include <string.h>
#include "behavior.h"

/* ================= Deque ================= */

void deque_init(Deque *deque)
{
    deque->head = NULL;
    deque->tail = NULL;
    deque->size = 0;
}

/* Insert a new (newest) timestamp at the tail. */
int deque_push_tail(Deque *deque, long timestamp)
{
    DequeNode *node = malloc(sizeof(DequeNode));
    if (node == NULL) {
        return 0;
    }
    node->timestamp = timestamp;
    node->prev = deque->tail;
    node->next = NULL;

    if (deque->tail == NULL) {      /* deque was empty */
        deque->head = node;
    } else {
        deque->tail->next = node;
    }
    deque->tail = node;
    deque->size++;
    return 1;
}

/* Remove the oldest timestamp from the head. */
void deque_pop_head(Deque *deque)
{
    DequeNode *old = deque->head;
    if (old == NULL) {
        return;
    }
    deque->head = old->next;
    if (deque->head == NULL) {      /* deque became empty */
        deque->tail = NULL;
    } else {
        deque->head->prev = NULL;
    }
    free(old);
    deque->size--;
}

void deque_free(Deque *deque)
{
    while (deque->head != NULL) {
        deque_pop_head(deque);
    }
}

/* Sliding window: add new time, then remove everything too old. */
int record_failed_login(Deque *deque, long now, int window_seconds)
{
    if (!deque_push_tail(deque, now)) {
        return -1;
    }
    while (deque->head != NULL && now - deque->head->timestamp > window_seconds) {
        deque_pop_head(deque);
    }
    return deque->size;
}

/* ================= Port hash set ================= */

void portset_init(PortSet *set)
{
    int i;
    for (i = 0; i < PORT_SET_BUCKETS; i++) {
        set->buckets[i] = NULL;
    }
    set->count = 0;
}

int portset_add(PortSet *set, int port)
{
    int index = port % PORT_SET_BUCKETS;
    PortNode *node = set->buckets[index];

    while (node != NULL) {
        if (node->port == port) {
            return 0;               /* seen before */
        }
        node = node->next;
    }
    node = malloc(sizeof(PortNode));
    if (node == NULL) {
        return -1;
    }
    node->port = port;
    node->next = set->buckets[index];
    set->buckets[index] = node;
    set->count++;
    return 1;
}

void portset_free(PortSet *set)
{
    int i;
    for (i = 0; i < PORT_SET_BUCKETS; i++) {
        PortNode *node = set->buckets[i];
        while (node != NULL) {
            PortNode *next = node->next;
            free(node);
            node = next;
        }
        set->buckets[i] = NULL;
    }
    set->count = 0;
}

/* ================= IP statistics ================= */

IpStats *ipstats_create(const char *ip)
{
    IpStats *stats = malloc(sizeof(IpStats));
    if (stats == NULL) {
        return NULL;
    }
    strncpy(stats->ip, ip, MAX_IP_LENGTH - 1);
    stats->ip[MAX_IP_LENGTH - 1] = '\0';
    stats->suspicious_count = 0;
    stats->signature_hits = 0;
    stats->failed_login_total = 0;
    stats->login_flagged = 0;
    stats->scan_flagged = 0;
    deque_init(&stats->failed_logins);
    portset_init(&stats->ports);
    return stats;
}

void ipstats_free(IpStats *stats)
{
    if (stats == NULL) {
        return;
    }
    deque_free(&stats->failed_logins);
    portset_free(&stats->ports);
    free(stats);
}
