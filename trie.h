#ifndef TRIE_H
#define TRIE_H

typedef struct OutNode OutNode;
typedef struct Child   Child;
typedef struct Node    Node;

/* One pattern ID in the "patterns that end at this node" list. */
struct OutNode {
    int pattern_id;
    OutNode *next;
};

/* One entry in a node's list of children (linked list of siblings). */
struct Child {
    char ch;        /* the character on the edge        */
    Node *node;     /* the child node it leads to       */
    Child *next;    /* next sibling in the list         */
};

/* One trie node. */
struct Node {
    int id;             /* node number, only used for printing the trie        */
    Child *children;    /* head of the linked list of children                 */
    Node *fail;         /* failure link: longest proper suffix that is in trie */
    Node *dictLink;     /* nearest suffix node (via fail) that ends a pattern  */
    OutNode *out;       /* patterns that end exactly at this node              */
};

Node *create_node(int id);
Node *find_child(Node *parent, char ch);
Node *add_child(Node *parent, char ch, int new_id);
int   add_output(Node *node, int pattern_id);
int   insert_pattern(Node *root, const char *pattern, int pattern_id, int *next_node_id);
void  print_trie(Node *root);
void  free_trie(Node *node);

#endif
