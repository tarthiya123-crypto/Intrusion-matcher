#ifndef AHO_H
#define AHO_H

#include "trie.h"

/* Build failure links and dictionary links (uses BFS + queue).
   Call once after all patterns are inserted. Returns 1 on success. */
int build_links(Node *root);

/* Scan 'text' and store the ID of every pattern occurrence in found_ids.
   Overlapping matches are all reported. Returns how many were stored. */
int aho_search(Node *root, const char *text, int *found_ids, int max_found);

#endif
