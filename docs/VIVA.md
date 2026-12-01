# Viva Questions and Answers

## Aho-Corasick and trie

**1. Why Aho-Corasick instead of checking each pattern separately?**
Checking P patterns one by one costs about P times the line length. Aho-Corasick reads each character once and finds all patterns together.

**2. What is a trie?**
A tree where each edge is a character and each path from the root spells a prefix. Patterns with the same beginning share nodes.

**3. What is a failure link?**
A pointer from a node to the node of the longest proper suffix of its string that is also a prefix of some pattern. It tells the search where to continue after a mismatch without going back in the text.

**4. What is a dictionary (output) link?**
A pointer to the nearest node on the failure chain that ends a pattern. It lets us report every overlapping match and skip nodes that end nothing.

**5. Why is BFS needed to build failure links?**
A node's failure link points to a shallower node. BFS handles nodes level by level, so shallower nodes are always finished first.

**6. Why a queue?**
BFS visits nodes in first-in-first-out order. The queue holds nodes waiting to be processed.

**7. How does enqueue and dequeue work in your queue?**
Enqueue adds a node at the tail and updates `tail`. Dequeue removes the node at `head`, moves `head` forward, and sets `tail` to NULL if the queue became empty. Both are O(1).

**8. How are overlapping patterns found?**
After each character we report the outputs of the current node and then follow `dictLink` through all shorter suffix matches. Example: `../../etc/passwd` gives `../`, `../etc/passwd` and `etc/passwd`.

**9. Why linked lists for children and what is the trade-off?**
Simple and memory-light. Child lookup is O(σ) instead of O(1) with a `next[256]` array, which would use 256 pointers per node.

**10. What is the time complexity of the search?**
O(n·σ + z) for text length n and z matches (O(n + z) with array children). The failure moves are amortized: total fail moves never exceed the characters consumed.

## Hash table

**11. How does your hash table work?**
An array of bucket heads; each bucket is a linked list. The key goes through djb2 and `% size` chooses the bucket. Collisions just add to the list (chaining).

**12. What is djb2?**
Start with 5381; for every character do `hash = hash * 33 + c`. It spreads strings well and is very short.

**13. Where did you use hash tables?**
Three places: pattern ID to pattern info, attack type to count, IP address to IP statistics.

**14. Worst-case lookup time?**
O(n) if all keys land in one bucket, but O(1) on average with a decent hash and size.

## Behavior detection

**15. Why a deque for failed logins?**
We add the newest time at the tail and remove expired times from the head. Both ends are O(1), so the window slides cheaply.

**16. Why doubly linked?**
Each node knows its previous and next node, so removal at the head and insertion at the tail need no walking. (We use `prev` to keep the structure a true deque.)

**17. How does the time window work?**
When a new failure at time t arrives, remove head entries with `t - head_time > window`. What remains is the count inside the window. If it reaches the limit, the IP is flagged.

**18. Why does a slow attacker (one failure every 70 s) not trigger?**
Each new failure removes the previous one, so the window always holds one entry.

**19. Why a hash set for ports?**
We need the number of *different* ports. A set ignores repeats, so port 80 hit 20 times counts as one.

## Sorting and heap

**20. Why merge sort for the alerts?**
Linked lists have no random access, so quicksort and heap sort are awkward. Merge sort needs only sequential access and is O(m log m).

**21. How do slow and fast pointers split the list?**
Fast moves two nodes per step, slow moves one. When fast reaches the end, slow is at the middle. We cut after slow.

**22. Is your merge sort stable?**
Yes. On a tie we take from the left list, so equal alerts keep their original (detection) order.

**23. Why a min-heap for top-K?**
The root is the weakest of the current best K. A new candidate only needs one comparison with the root. This costs O(log K) per IP and O(K) memory, instead of sorting all IPs.

**24. What does heapify do?**
After replacing the root, it pushes the new value down, swapping with the smaller child until the min-heap rule holds again.

## Project and C

**25. How did you avoid memory leaks?**
Every `malloc` has a matching free path: `free_trie`, `ht_free`, `ipstats_free`, `alertlist_free`, `queue_free`. I tested with AddressSanitizer and leak detection.

**26. Why `fgets` instead of `scanf`?**
`fgets` reads the whole line safely with a size limit; wrong input cannot get stuck in the buffer.

**27. What happens with an empty or missing file?**
An empty file gives 0 lines and an empty report; a missing file prints an error and returns to the menu.

**28. What are the limitations?**
IPv4 only, fixed log format, no decoding of URL-encoded attacks, plain-text matching only. Optional features were not built.

**29. How would you extend it?**
Add KMP/naive comparison for timing, a circular list of the latest alerts, or an automaton for newly added patterns.

**30. Why is this a DSA project and not a security product?**
The focus is on correct, hand-written data structures and algorithms and their complexity, not on real-world attack coverage.
