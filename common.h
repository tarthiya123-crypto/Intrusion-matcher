#ifndef COMMON_H
#define COMMON_H

/* ---------- Size limits ---------- */
#define MAX_LINE_LENGTH      1024   /* longest log line we read             */
#define MAX_PATTERN_LENGTH   64     /* longest attack pattern (with '\0')   */
#define MAX_NAME_LENGTH      50     /* longest attack name (with '\0')      */
#define MAX_KEY_LENGTH       64     /* longest hash table key (with '\0')   */
#define MAX_IP_LENGTH        16     /* "255.255.255.255" + '\0'             */
#define MAX_MATCHES_PER_LINE 64     /* most matches we record in one line   */

/* ---------- Default settings (can be changed from the menu) ---------- */
#define DEFAULT_FAILED_LOGIN_LIMIT  5    /* failed logins that raise a flag */
#define DEFAULT_TIME_WINDOW_SECONDS 60   /* ... inside this many seconds    */
#define DEFAULT_PORT_SCAN_LIMIT     10   /* more distinct ports than this   */
#define DEFAULT_TOP_K               5    /* attackers shown in the report   */

/* ---------- Severity given to behavior alerts (signatures use 1-5) ---------- */
#define SEVERITY_FAILED_LOGIN 3
#define SEVERITY_PORT_SCAN    4

/* ---------- Default file names ---------- */
#define DEFAULT_SIGNATURE_FILE "data/signatures.txt"
#define DEFAULT_LOG_FILE       "data/sample.log"
#define DEFAULT_CSV_FILE       "report.csv"

#endif
