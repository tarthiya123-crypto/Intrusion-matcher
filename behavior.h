#ifndef BEHAVIOR_H
#define BEHAVIOR_H

#include "common.h"

/* ---------- Deque (doubly linked list) of failed-login times ---------- */
typedef struct DequeNode {
    long timestamp;                 /* time in seconds */
    struct DequeNode *prev;
    struct DequeNode *next;
} DequeNode;

typedef struct {
    DequeNode *head;                /* oldest timestamp */
    DequeNode *tail;                /* newest timestamp */
    int size;
} Deque;

void deque_init(Deque *deque);
int  deque_push_tail(Deque *deque, long timestamp);
void deque_pop_head(Deque *deque);
void deque_free(Deque *deque);

/* Add a failed login at time 'now', drop timestamps older than the window,
   and return how many failed logins are left in the window (-1 = no memory). */
int record_failed_login(Deque *deque, long now, int window_seconds);

/* ---------- Hash set of distinct ports (separate chaining) ---------- */
#define PORT_SET_BUCKETS 31

typedef struct PortNode {
    int port;
    struct PortNode *next;
} PortNode;

typedef struct {
    PortNode *buckets[PORT_SET_BUCKETS];
    int count;                      /* number of distinct ports */
} PortSet;

void portset_init(PortSet *set);
int  portset_add(PortSet *set, int port);   /* 1 = new, 0 = already there, -1 = error */
void portset_free(PortSet *set);

/* ---------- Everything we remember about one IP address ---------- */
typedef struct {
    char ip[MAX_IP_LENGTH];
    int suspicious_count;           /* score used for the top-K ranking */
    int signature_hits;             /* attack patterns found in its lines */
    int failed_login_total;         /* all failed logins ever seen */
    Deque failed_logins;            /* timestamps inside the time window */
    PortSet ports;                  /* distinct destination ports */
    int login_flagged;              /* 1 once flagged for failed logins */
    int scan_flagged;               /* 1 once flagged for port scanning */
} IpStats;

IpStats *ipstats_create(const char *ip);
void ipstats_free(IpStats *stats);

#endif
