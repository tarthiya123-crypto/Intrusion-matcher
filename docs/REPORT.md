# Project Report: Network Intrusion Pattern Matcher and Security Log Analyzer

## 1. Objective

Build a command-line program in C that analyzes a server log file and detects suspicious activity
using manually implemented data structures and algorithms. It detects attack signatures, repeated
failed logins and port scans, keeps statistics per attacker, and prints a sorted report.

Restrictions followed: pure C, standard library only, no AI/ML, no databases, no external code.

## 2. System architecture

```
                 data/signatures.txt                    data/*.log
                         |                                   |
                         v                                   v
                 +---------------+                  +----------------+
                 | load_         |                  | analyze_log    |
                 | signatures    |                  | (line by line) |
                 +-------+-------+                  +--------+-------+
                         |                                   |
        +----------------+--------------+          for every line:
        |                |              |          extract IP, lowercase,
        v                v              v          read time and port
   Trie (linked-    Pattern hash    build_links          |
   list children)   table (id ->    (BFS + queue)        |
                    metadata)             \              v
                                           \     +-----------------+
                                            +--> | Aho-Corasick    |--> signature alerts
                                                 | search          |
                                                 +-----------------+
                                                 | Failed-login    |--> deque per IP
                                                 | check           |
                                                 +-----------------+
                                                 | Port-scan check |--> hash set per IP
                                                 +-----------------+
                                                        |
                    IP hash table (IP -> IpStats)  <----+----> Attack-count hash table
                                                        |
                                                        v
                                           Alert linked list --(merge sort)--> sorted alerts
                                           IP scores --(min-heap, size K)----> top-K attackers
                                                        |
                                                        v
                                           Console report  /  CSV file
```

## 3. Modules

| Module | Purpose |
|---|---|
| `trie` | Trie nodes, child lookup/insert (linked list), pattern insertion, output lists, printing |
| `queue` | Linked-list queue with head and tail pointers |
| `aho` | Failure links, dictionary links, multi-pattern search |
| `hashtable` | Generic chained hash table (djb2) used three times |
| `behavior` | Deque for failed logins, hash set for ports, per-IP statistics |
| `alerts` | Alert list and merge sort |
| `heap` | Array min-heap for top-K |
| `analyzer` | Loading signatures, scanning logs, detection logic |
| `report` | Report printing and CSV export |
| `main` | Menu |

## 4. Data structures used and why

| Data structure | Where | Why |
|---|---|---|
| Trie | `trie.c` | Shares prefixes of patterns, so all patterns are searched together |
| Linked list (children) | `Child` in `trie.h` | Simple storage for a node's next characters; no 256-slot arrays |
| Linked list (outputs) | `OutNode` | A node can end several patterns (same text, different IDs) |
| Queue | `queue.c` | BFS order for failure links |
| Hash table (chaining) | `hashtable.c` | Fast lookup by key: pattern ID, attack type, IP address |
| Deque (doubly linked list) | `behavior.c` | Sliding time window: add newest at tail, drop oldest at head |
| Hash set (chaining) | `PortSet` | Counts *distinct* ports per IP |
| Linked list (alerts) | `alerts.c` | Alerts are appended one by one; size not known in advance |
| Merge sort | `alerts.c` | Best sort for linked lists (no random access needed) |
| Min-heap | `heap.c` | Top K without sorting all attackers |

## 5. Algorithms explained

### 5.1 Aho-Corasick

1. **Trie building.** Each pattern is inserted character by character. Shared beginnings share nodes.
   The last node of a pattern stores the pattern ID in its output list.
2. **Failure links (BFS).** For a node that spells a string `s`, the failure link points to the node for the
   *longest proper suffix of `s` that is also a prefix of some pattern*. Nodes are processed level by level
   with a queue, because a node's failure link always points to a *shallower* node, which must already be done.
   For child `c` of node `u`: start at `u->fail`, follow fail links until a node with a child on `c` is found;
   that child becomes the failure link (or the root if none).
3. **Dictionary links.** `dictLink` of a node points to the nearest node along its failure chain that ends a pattern.
   This lets the search report every overlapping match without walking through nodes that end nothing.
4. **Search.** Keep a current state. For every text character: while the state has no edge for it, follow `fail`;
   then move along the edge if it exists. Report the outputs of the state and of every node reached by `dictLink`.

Worked example (patterns from the sample signature file): text `../../etc/passwd` produces
`../` (twice), `../etc/passwd` and `etc/passwd`. Four overlapping matches are reported from a single pass.

### 5.2 Failed-login detection (deque)

For each failed login at time `t` for an IP: push `t` at the tail; while `t - head_time > window`, pop the head.
The deque size is the number of failed logins in the last `window` seconds. When it reaches the limit the IP is flagged.
Each timestamp is inserted once and removed at most once, so the work is O(1) amortized per event.

### 5.3 Port-scan detection (hash set)

Each IP owns a hash set of ports (31 buckets, chaining, hash = `port % 31`). `portset_add` tells whether the port is new.
When the number of distinct ports becomes greater than the limit, the IP is flagged once.
The same port repeated many times is *not* a scan.

### 5.4 Merge sort on the alert list

Split with slow/fast pointers (fast moves 2 steps, slow moves 1; when fast reaches the end, slow is in the middle),
cut the list, sort both halves recursively, then merge by repeatedly taking the better front node.
Order: higher severity first, then higher occurrence count. Ties keep detection order (stable).

### 5.5 Top-K attackers (min-heap)

The heap holds at most K IPs and its root is the *weakest* of the current top K.
A new IP is inserted if the heap is not full; otherwise it replaces the root only if its score is higher, then heapify-down restores order.
After one pass over all IPs the heap holds the K highest scores. A min-heap (not max-heap) is used because the item we need to
compare with and remove is the smallest of the best K.

### 5.6 Suspicious score of an IP

+1 for each signature match. For a failed-login flood: the number of attempts in the window when first flagged, then +1 per further failed login.
For a port scan: the number of distinct ports when first flagged, then +1 per further new port.

## 6. Complexity

Let `L` = total characters in all patterns, `n` = length of one log line, `z` = matches found, `σ` = children of a node
(at most the alphabet size), `m` = number of alerts, `u` = number of IPs, `K` = top-K size.

| Operation | Time | Space |
|---|---|---|
| Insert all patterns | O(L · σ) | O(L) |
| Build failure/dictionary links | O(L · σ) | O(L) queue (worst case) |
| Search one line | O(n · σ + z) | O(1) extra |
| Hash table insert/find | O(1) average, O(size) worst | O(items) |
| Deque push / pop | O(1) / O(1) | O(timestamps in window) |
| Port set add | O(1) average | O(distinct ports) |
| Merge sort of alerts | O(m log m) | O(log m) recursion |
| Heap offer | O(log K) | O(K) |
| Top-K over all IPs | O(u log K) | O(K) |

Note: with array children (`next[256]`) child lookup would be O(1) and the search O(n + z), at the cost of 256 pointers per node.
Linked-list children were chosen for simplicity and low memory; with real signature sets σ per node is very small.

## 7. Flowchart

```
          +-----------+
          |   Start   |
          +-----+-----+
                |
         +------v-------+
         | Show menu    |<-----------------------------+
         +------+-------+                              |
                |                                      |
         +------v-------+   0    +------+              |
         | Read choice  |------->| Exit |              |
         +------+-------+        +------+              |
                | 1..7                                 |
                v                                      |
   +------------------------+                          |
   | 1: load signatures     |--> build trie + links ---+
   | 2: analyze log         |--+                       |
   | 3: report  4: CSV      |  |                       |
   | 5: show trie  6: set   |  |                       |
   | 7: test text           |  |                       |
   +------------------------+  |                       |
                               v                       |
                   +-----------------------+           |
                   | open log file         |           |
                   +-----------+-----------+           |
                               v                       |
                   +-----------------------+   no      |
                   | read next line?       |-----------+----> sort alerts,
                   +-----------+-----------+                   fill counts
                               | yes
                               v
                   extract IP, make lowercase
                               |
                   Aho-Corasick search --> alert + update tables
                               |
                   failed login?  --> deque window --> flag?
                               |
                   dport= found?  --> port set     --> flag?
                               |
                               +---- back to "read next line?"
```

## 8. Tests and results

All tests are automated in `run_tests.sh` (25 checks). Result of the final run (Ubuntu, GCC 13), built with
AddressSanitizer and UndefinedBehaviorSanitizer (leak detection on): **25 passed, 0 failed, no memory errors, no leaks reported.**

| Test | Input | Expected | Result |
|---|---|---|---|
| Normal traffic | `data/normal.log` | 0 alerts | Pass |
| Overlapping patterns | `data/test_overlap.log` (`../../etc/passwd`) | 4 matches | Pass |
| Failed-login burst | 5 failures in 4 s | 1 alert for that IP | Pass |
| Slow failures | 5 failures, 70 s apart | not flagged | Pass |
| Below threshold | 4 quick failures | not flagged | Pass |
| Port scan | 11 distinct ports | flagged | Pass |
| Exactly 10 ports | 10 distinct ports | not flagged | Pass |
| Same port repeated | port 80 twenty times | not flagged | Pass |
| Empty log | `data/empty.log` | 0 lines, no crash | Pass |
| Missing log / signature file | wrong path | error message, no crash | Pass |
| Analyze before loading | option 2 first | friendly message | Pass |
| Invalid menu input | `abc`, `99`, empty | "Invalid choice" | Pass |
| Mixed sample | `data/sample.log` | SQLi, traversal, XSS, scanner, flood, port scan | Pass |
| Line without IP | `nmap` line with no IP | still detected | Pass |
| Case-insensitive | `UNION SELECT` | matches `union select` | Pass |
| CSV export | option 4 | file written | Pass |

Real output of the sample log (shortened):

```
Lines read        : 44
Unique IPs seen   : 11
Alerts generated  : 19

--- Alerts (sorted by severity, then occurrences) ---
  [CRITICAL] x3   line 5    203.0.113.7     SQL Injection            matched "union select"
  ...
  [HIGH    ] x1   line 34   172.16.5.9      Port Scan                11 different ports contacted
  [MEDIUM  ] x1   line 22   10.0.0.5        Repeated Failed Logins   5 failed logins within 60 seconds
  [LOW     ] x3   line 13   192.0.2.50      Scanner Tool             matched "sqlmap"

--- Top 5 attackers (min-heap) ---
  1. 172.16.5.9      score 12   signatures 0    [port scan]
  2. 198.51.100.4    score 7    signatures 7
  3. 10.0.0.5        score 6    signatures 0    [failed-login flood]
  4. 203.0.113.7     score 3    signatures 3
  5. 192.0.2.50      score 2    signatures 2
```

## 9. Limitations (what the project does not do)

- Only IPv4 addresses are recognized; the first IPv4 word in a line is taken as the attacker.
- Log format is fixed (timestamp at the line start; `dport=` for ports). Other log formats need small changes in `analyzer.c`.
- Matching is plain text, so an attacker can hide a pattern by encoding it (for example URL encoding). Real systems decode first.
- Lines longer than 1023 characters are cut.
- Only the first 64 matches in one line are recorded.
- The optional features (second automaton, circular alert list, KMP comparison, terminal dashboard) are not implemented.
- This is a learning project; it is not a production security tool.

## 10. Conclusion

The project combines a trie with Aho-Corasick, queues, hash tables, deques, hash sets, linked-list merge sort and a min-heap
into one working analyzer. Every structure is hand-written, memory is freed, and the behaviour is covered by automated tests.
