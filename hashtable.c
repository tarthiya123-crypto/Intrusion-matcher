#include <stdlib.h>
#include <string.h>
#include "hashtable.h"

/* djb2: start with 5381, then hash = hash * 33 + character. */
unsigned long hash_djb2(const char *text)
{
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*text) != 0) {
        hash = hash * 33 + c;
        text++;
    }
    return hash;
}

HashTable *ht_create(int size)
{
    HashTable *table = malloc(sizeof(HashTable));
    if (table == NULL) {
        return NULL;
    }
    table->buckets = calloc(size, sizeof(Entry *));   /* all NULL */
    if (table->buckets == NULL) {
        free(table);
        return NULL;
    }
    table->size = size;
    table->count = 0;
    return table;
}

static Entry *find_entry(HashTable *table, const char *key)
{
    Entry *entry = table->buckets[hash_djb2(key) % table->size];
    while (entry != NULL) {
        if (strcmp(entry->key, key) == 0) {
            return entry;
        }
        entry = entry->next;
    }
    return NULL;
}

void *ht_find(HashTable *table, const char *key)
{
    Entry *entry = find_entry(table, key);
    if (entry == NULL) {
        return NULL;
    }
    return entry->value;
}

/* Insert a new key. Returns 0 if the key already exists or memory is out. */
int ht_insert(HashTable *table, const char *key, void *value)
{
    unsigned long index;
    Entry *entry;

    if (find_entry(table, key) != NULL) {
        return 0;
    }
    entry = malloc(sizeof(Entry));
    if (entry == NULL) {
        return 0;
    }
    strncpy(entry->key, key, MAX_KEY_LENGTH - 1);
    entry->key[MAX_KEY_LENGTH - 1] = '\0';
    entry->value = value;

    index = hash_djb2(key) % table->size;
    entry->next = table->buckets[index];     /* put at front of the chain */
    table->buckets[index] = entry;
    table->count++;
    return 1;
}

/* Free the table. If free_values is 1, also free() every stored value. */
void ht_free(HashTable *table, int free_values)
{
    int i;
    if (table == NULL) {
        return;
    }
    for (i = 0; i < table->size; i++) {
        Entry *entry = table->buckets[i];
        while (entry != NULL) {
            Entry *next = entry->next;
            if (free_values) {
                free(entry->value);
            }
            free(entry);
            entry = next;
        }
    }
    free(table->buckets);
    free(table);
}
