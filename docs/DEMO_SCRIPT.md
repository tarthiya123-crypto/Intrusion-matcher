# Demonstration Script (about 8 minutes)

**Before you start:** open the VS Code terminal in the project folder, run `make`, then `./ids`.

### 1. Introduce (30 s)
"This program reads a server log and finds attacks using Aho-Corasick, plus two behaviour checks over time.
Everything is written by hand in C: trie, queue, hash tables, deque, hash set, merge sort and min-heap."

### 2. Show the trie (1 min)
Type `1`, Enter, Enter. Say: "16 patterns went into a trie." Then type `5`.
Point out: shared prefixes, the `fail->#` links, and `ends pattern:` on nodes.

### 3. Show overlapping matches (1 min)
Type `7`, then `GET /download?file=../../etc/passwd`.
Expected: 4 matches (`../` twice, `../etc/passwd`, `etc/passwd`).
Say: "One pass found all overlapping patterns, thanks to failure and dictionary links."
Then type `7` and `ID=1 UNION SELECT x` to show case-insensitive matching.

### 4. Analyze the sample log (1 min)
Type `2`, Enter. Expected: `Analyzed 44 lines, 19 alerts`.

### 5. Read the report (2 min)
Type `3`. Walk through:
- Attack type counts: from the attack-type hash table.
- Alerts sorted by severity then occurrences: merge sort.
- `10.0.0.5` flagged for failed logins: 5 failures in 60 s (deque window). Mention `10.0.0.6` has 5 failures but spread over minutes, so it is *not* flagged.
- `172.16.5.9` flagged as port scan: 11 distinct ports (hash set).
- Top 5 attackers: min-heap.

### 6. Change a setting (1 min)
Type `6`: press Enter for the first three values, and set Top K to `3`. Then `2`, Enter, and `3`.
Show that the report now lists three attackers.

### 7. Export CSV (30 s)
Type `4`, Enter. Open `report.csv` in VS Code.

### 8. Robustness (30 s)
Type `abc` (invalid choice handled). Type `2` then `data/empty.log` (0 lines, no crash). Type `2` then `nofile.log` (error message).

### 9. Close
Type `0`. Say: "Tested with AddressSanitizer: no memory errors or leaks. The optional features are not implemented."
