#include <stdio.h>
#include <stdlib.h>
#include "trie.h"

/* Make a new node with no children, no links and no outputs. */
Node *create_node(int id)
{
    Node *node = malloc(sizeof(Node));
    if (node == NULL) {
        return NULL;
    }
    node->id = id;
    node->children = NULL;
    node->fail = NULL;
    node->dictLink = NULL;
    node->out = NULL;
    return node;
}

/* Walk the child list of 'parent' looking for character 'ch'.
   Returns the child node, or NULL if there is none. */
Node *find_child(Node *parent, char ch)
{
    Child *current = parent->children;
    while (current != NULL) {
        if (current->ch == ch) {
            return current->node;
        }
        current = current->next;
    }
    return NULL;
}

/* Create a new child node under 'parent' for character 'ch'.
   The new list entry is put at the FRONT of the list (fast, no walking). */
Node *add_child(Node *parent, char ch, int new_id)
{
    Node *new_node = create_node(new_id);
    Child *entry;

    if (new_node == NULL) {
        return NULL;
    }
    entry = malloc(sizeof(Child));
    if (entry == NULL) {
        free(new_node);
        return NULL;
    }
    entry->ch = ch;
    entry->node = new_node;
    entry->next = parent->children;
    parent->children = entry;
    return new_node;
}

/* Remember that pattern 'pattern_id' ends at 'node'. Returns 1 on success. */
int add_output(Node *node, int pattern_id)
{
    OutNode *entry = malloc(sizeof(OutNode));
    if (entry == NULL) {
        return 0;
    }
    entry->pattern_id = pattern_id;
    entry->next = node->out;
    node->out = entry;
    return 1;
}

/* Insert one pattern into the trie, character by character.
   Reuses existing nodes and creates new ones when needed.
   Returns 1 on success, 0 on failure (empty pattern or no memory). */
int insert_pattern(Node *root, const char *pattern, int pattern_id, int *next_node_id)
{
    Node *current = root;
    int i;

    if (pattern[0] == '\0') {
        return 0;
    }
    for (i = 0; pattern[i] != '\0'; i++) {
        Node *next = find_child(current, pattern[i]);
        if (next == NULL) {
            next = add_child(current, pattern[i], *next_node_id);
            if (next == NULL) {
                return 0;
            }
            (*next_node_id)++;
        }
        current = next;
    }
    return add_output(current, pattern_id);
}

/* Print one node, then all of its children (indented one level deeper). */
static void print_node(Node *node, char ch, int depth)
{
    int i;
    Child *child;
    OutNode *out;

    for (i = 0; i < depth; i++) {
        printf("   ");
    }
    if (depth == 0) {
        printf("(root) #%d", node->id);
    } else {
        printf("'%c' #%d", ch, node->id);
    }
    if (depth > 0 && node->fail != NULL) {
        printf("  fail->#%d", node->fail->id);
    }
    if (node->out != NULL) {
        printf("  ends pattern:");
        for (out = node->out; out != NULL; out = out->next) {
            printf(" %d", out->pattern_id);
        }
    }
    printf("\n");

    for (child = node->children; child != NULL; child = child->next) {
        print_node(child->node, child->ch, depth + 1);
    }
}

void print_trie(Node *root)
{
    print_node(root, ' ', 0);
}

/* Free a node, its children (recursively), and its lists. */
void free_trie(Node *node)
{
    Child *child;
    OutNode *out;

    if (node == NULL) {
        return;
    }
    child = node->children;
    while (child != NULL) {
        Child *next_child = child->next;
        free_trie(child->node);
        free(child);
        child = next_child;
    }
    out = node->out;
    while (out != NULL) {
        OutNode *next_out = out->next;
        free(out);
        out = next_out;
    }
    free(node);
}
