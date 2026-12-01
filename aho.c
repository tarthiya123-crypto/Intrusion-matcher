#include <stdlib.h>
#include "aho.h"
#include "queue.h"

int build_links(Node *root)
{
    Queue queue;
    Child *child_entry;

    queue_init(&queue);
    root->fail = root;
    root->dictLink = NULL;

    /* Depth-1 nodes: their failure link is always the root. */
    for (child_entry = root->children; child_entry != NULL; child_entry = child_entry->next) {
        child_entry->node->fail = root;
        child_entry->node->dictLink = NULL;
        if (!enqueue(&queue, child_entry->node)) {
            queue_free(&queue);
            return 0;
        }
    }

    /* BFS: handle every node only after all shallower nodes are done. */
    while (!queue_is_empty(&queue)) {
        Node *current = dequeue(&queue);

        for (child_entry = current->children; child_entry != NULL; child_entry = child_entry->next) {
            char ch = child_entry->ch;
            Node *child = child_entry->node;
            Node *candidate = current->fail;
            Node *target;

            /* Follow failure links until some node has a child for 'ch'. */
            while (candidate != root && find_child(candidate, ch) == NULL) {
                candidate = candidate->fail;
            }
            target = find_child(candidate, ch);
            if (target != NULL) {
                child->fail = target;
            } else {
                child->fail = root;
            }

            /* Dictionary link: nearest suffix node that ends a pattern. */
            if (child->fail->out != NULL) {
                child->dictLink = child->fail;
            } else {
                child->dictLink = child->fail->dictLink;
            }

            if (!enqueue(&queue, child)) {
                queue_free(&queue);
                return 0;
            }
        }
    }
    return 1;
}

/* Add every pattern that ends at 'state' (and at its suffix nodes). */
static int collect_outputs(Node *state, int *found_ids, int count, int max_found)
{
    Node *node = state;
    OutNode *out;

    if (node->out == NULL) {
        node = node->dictLink;      /* skip nodes that end nothing */
    }
    while (node != NULL) {
        for (out = node->out; out != NULL; out = out->next) {
            if (count < max_found) {
                found_ids[count] = out->pattern_id;
                count++;
            }
        }
        node = node->dictLink;      /* jump to next shorter match */
    }
    return count;
}

int aho_search(Node *root, const char *text, int *found_ids, int max_found)
{
    Node *state = root;
    int found = 0;
    int i;

    for (i = 0; text[i] != '\0'; i++) {
        char ch = text[i];
        Node *next;

        /* No edge for 'ch'? Fall back along failure links. */
        while (state != root && find_child(state, ch) == NULL) {
            state = state->fail;
        }
        next = find_child(state, ch);
        if (next != NULL) {
            state = next;
        }
        found = collect_outputs(state, found_ids, found, max_found);
    }
    return found;
}
