#include <stdlib.h>
#include "queue.h"

void queue_init(Queue *queue)
{
    queue->head = NULL;
    queue->tail = NULL;
}

int queue_is_empty(Queue *queue)
{
    return queue->head == NULL;
}

/* Add a node at the TAIL. Returns 1 on success, 0 if out of memory. */
int enqueue(Queue *queue, Node *tree_node)
{
    QueueNode *item = malloc(sizeof(QueueNode));
    if (item == NULL) {
        return 0;
    }
    item->tree_node = tree_node;
    item->next = NULL;

    if (queue->tail == NULL) {      /* queue was empty */
        queue->head = item;
    } else {
        queue->tail->next = item;
    }
    queue->tail = item;
    return 1;
}

/* Remove from the HEAD. Returns the trie node, or NULL if queue is empty. */
Node *dequeue(Queue *queue)
{
    QueueNode *item;
    Node *tree_node;

    if (queue->head == NULL) {
        return NULL;
    }
    item = queue->head;
    tree_node = item->tree_node;
    queue->head = item->next;
    if (queue->head == NULL) {      /* queue became empty */
        queue->tail = NULL;
    }
    free(item);
    return tree_node;
}

void queue_free(Queue *queue)
{
    while (!queue_is_empty(queue)) {
        dequeue(queue);
    }
}
