#!/bin/bash
# Automatic tests. Build first with: make     Run with: bash run_tests.sh
PASS=0; FAIL=0

run_menu() { printf "$1" | ./ids; }

check() {      # check "<name>" "<output>" "<text that must appear>"
    if echo "$2" | grep -qF -- "$3"; then echo "PASS: $1"; PASS=$((PASS+1));
    else echo "FAIL: $1   (expected: $3)"; FAIL=$((FAIL+1)); fi
}
check_not() {  # check_not "<name>" "<output>" "<text that must NOT appear>"
    if echo "$2" | grep -qF -- "$3"; then echo "FAIL: $1   (found: $3)"; FAIL=$((FAIL+1));
    else echo "PASS: $1"; PASS=$((PASS+1)); fi
}

LOAD="1\n\n"

out=$(run_menu "${LOAD}2\ndata/normal.log\n3\n0\n")
check "normal log: no alerts" "$out" "Alerts generated  : 0"

out=$(run_menu "${LOAD}2\ndata/test_overlap.log\n3\n0\n")
check "overlap: 4 matches in one line" "$out" "Alerts generated  : 4"
check "overlap: ../etc/passwd found" "$out" 'matched "../etc/passwd"'
check "overlap: etc/passwd found" "$out" 'matched "etc/passwd"'

out=$(run_menu "${LOAD}2\ndata/test_failed_logins.log\n3\n0\n")
check "failed logins: burst flagged" "$out" "Repeated Failed Logins"
check "failed logins: exactly one alert" "$out" "Alerts generated  : 1"
check_not "failed logins: slow IP not flagged" "$out" "10.2.2.2"
check_not "failed logins: 4 attempts not flagged" "$out" "10.3.3.3"

out=$(run_menu "${LOAD}2\ndata/test_portscan.log\n3\n0\n")
check "port scan: 11 ports flagged" "$out" "10.9.9.2"
check "port scan: exactly one alert" "$out" "Alerts generated  : 1"
check_not "port scan: 10 ports not flagged" "$out" "10.9.9.1"
check_not "port scan: same port repeated not flagged" "$out" "10.9.9.3"

out=$(run_menu "${LOAD}2\ndata/empty.log\n3\n0\n")
check "empty file: zero lines" "$out" "Lines read        : 0"

out=$(run_menu "${LOAD}2\ndata/does_not_exist.log\n0\n")
check "missing log: error message" "$out" "cannot open log file"

out=$(run_menu "1\ndata/nope.txt\n0\n")
check "missing signatures: error message" "$out" "cannot open signature file"

out=$(run_menu "2\n\n0\n")
check "analyze before loading: friendly message" "$out" "Load the attack signatures first"

out=$(run_menu "abc\n\n99\n0\n")
check "invalid menu input handled" "$out" "Invalid choice"

out=$(run_menu "${LOAD}2\n\n3\n0\n")
check "sample log: SQL injection found" "$out" "SQL Injection"
check "sample log: failed-login flood found" "$out" "Repeated Failed Logins"
check "sample log: port scan found" "$out" "Port Scan"
check "sample log: top attackers shown" "$out" "Top 5 attackers"
check "sample log: line without IP still scanned" "$out" "Scanner Tool"

out=$(run_menu "${LOAD}7\nid=1 UNION SELECT x\n0\n")
check "typed text, upper case: union select" "$out" "union select"
out=$(run_menu "${LOAD}7\nhello world\n0\n")
check "typed text: no match" "$out" "Found 0 match(es)"

rm -f test_report.csv
run_menu "${LOAD}2\n\n4\ntest_report.csv\n0\n" > /dev/null
if [ -s test_report.csv ]; then echo "PASS: CSV file written"; PASS=$((PASS+1)); else echo "FAIL: CSV file"; FAIL=$((FAIL+1)); fi
rm -f test_report.csv

echo "----"; echo "Passed: $PASS   Failed: $FAIL"
[ $FAIL -eq 0 ]
