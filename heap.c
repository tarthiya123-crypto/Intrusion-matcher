#include <stdlib.h>
#include <string.h>
#include "heap.h"

MinHeap *heap_create(int capacity)
{
    MinHeap *heap = malloc(sizeof(MinHeap));
    if (heap == NULL) {
        return NULL;
    }
    heap->items = malloc(capacity * sizeof(HeapItem));
    if (heap->items == NULL) {
        free(heap);
        return NULL;
    }
    heap->size = 0;
    heap->capacity = capacity;
    return heap;
}

static void swap_items(HeapItem *a, HeapItem *b)
{
    HeapItem temp = *a;
    *a = *b;
    *b = temp;
}

/* Move item at 'index' UP while it is smaller than its parent. */
static void sift_up(MinHeap *heap, int index)
{
    while (index > 0) {
        int parent = (index - 1) / 2;
        if (heap->items[parent].score <= heap->items[index].score) {
            break;
        }
        swap_items(&heap->items[parent], &heap->items[index]);
        index = parent;
    }
}

/* Heapify: move item at 'index' DOWN while a child is smaller. */
static void heapify_down(MinHeap *heap, int index)
{
    for (;;) {
        int left = 2 * index + 1;
        int right = 2 * index + 2;
        int smallest = index;

        if (left < heap->size && heap->items[left].score < heap->items[smallest].score) {
            smallest = left;
        }
        if (right < heap->size && heap->items[right].score < heap->items[smallest].score) {
            smallest = right;
        }
        if (smallest == index) {
            break;
        }
        swap_items(&heap->items[index], &heap->items[smallest]);
        index = smallest;
    }
}

/* Offer a candidate:
   - heap not full      -> insert it
   - heap full, better than the weakest of the top K (root) -> replace the root */
void heap_offer(MinHeap *heap, const char *ip, int score)
{
    if (heap->size < heap->capacity) {
        strncpy(heap->items[heap->size].ip, ip, MAX_IP_LENGTH - 1);
        heap->items[heap->size].ip[MAX_IP_LENGTH - 1] = '\0';
        heap->items[heap->size].score = score;
        heap->size++;
        sift_up(heap, heap->size - 1);
    } else if (score > heap->items[0].score) {
        strncpy(heap->items[0].ip, ip, MAX_IP_LENGTH - 1);
        heap->items[0].ip[MAX_IP_LENGTH - 1] = '\0';
        heap->items[0].score = score;
        heapify_down(heap, 0);
    }
}

/* Copy items to 'output' sorted from highest to lowest score
   (simple selection sort, fine because K is small). */
int heap_get_sorted(MinHeap *heap, HeapItem *output)
{
    int i, j;
    for (i = 0; i < heap->size; i++) {
        output[i] = heap->items[i];
    }
    for (i = 0; i < heap->size - 1; i++) {
        int best = i;
        for (j = i + 1; j < heap->size; j++) {
            if (output[j].score > output[best].score) {
                best = j;
            }
        }
        if (best != i) {
            swap_items(&output[i], &output[best]);
        }
    }
    return heap->size;
}

void heap_free(MinHeap *heap)
{
    if (heap == NULL) {
        return;
    }
    free(heap->items);
    free(heap);
}
