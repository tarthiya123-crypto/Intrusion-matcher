#ifndef HEAP_H
#define HEAP_H

#include "common.h"

typedef struct {
    char ip[MAX_IP_LENGTH];
    int score;
} HeapItem;

/* Min-heap stored in an array: the smallest score is always at index 0. */
typedef struct {
    HeapItem *items;
    int size;
    int capacity;           /* this is K */
} MinHeap;

MinHeap *heap_create(int capacity);
void heap_offer(MinHeap *heap, const char *ip, int score);
int  heap_get_sorted(MinHeap *heap, HeapItem *output);   /* highest score first */
void heap_free(MinHeap *heap);

#endif
