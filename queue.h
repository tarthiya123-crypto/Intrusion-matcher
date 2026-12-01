#ifndef QUEUE_H
#define QUEUE_H

#include "trie.h"

/* One waiting item: a pointer to a trie node. */
typedef struct QueueNode {
    Node *tree_node;
    struct QueueNode *next;
} QueueNode;

/* The queue remembers both ends: take from head, add at tail. */
typedef struct {
    QueueNode *head;
    QueueNode *tail;
} Queue;

void queue_init(Queue *queue);
int  queue_is_empty(Queue *queue);
int  enqueue(Queue *queue, Node *tree_node);
Node *dequeue(Queue *queue);
void queue_free(Queue *queue);

#endif
