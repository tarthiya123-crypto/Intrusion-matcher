#ifndef HASHTABLE_H
#define HASHTABLE_H

#include "common.h"

/* One item in a bucket's linked list. */
typedef struct Entry {
    char key[MAX_KEY_LENGTH];
    void *value;            /* caller decides what this points to */
    struct Entry *next;
} Entry;

typedef struct {
    Entry **buckets;        /* array of list heads */
    int size;               /* number of buckets   */
    int count;              /* number of items     */
} HashTable;

unsigned long hash_djb2(const char *text);
HashTable *ht_create(int size);
void *ht_find(HashTable *table, const char *key);          /* NULL if missing   */
int   ht_insert(HashTable *table, const char *key, void *value); /* 1 = inserted */
void  ht_free(HashTable *table, int free_values);

#endif
