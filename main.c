#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "analyzer.h"
#include "report.h"
#include "trie.h"

static void print_menu(void)
{
    printf("\n=====================================\n");
    printf("  Network Intrusion Pattern Matcher\n");
    printf("=====================================\n");
    printf("1. Load attack signatures\n");
    printf("2. Analyze a log file\n");
    printf("3. Show security report\n");
    printf("4. Export CSV report\n");
    printf("5. Show the trie (automaton)\n");
    printf("6. Change settings\n");
    printf("7. Test the matcher on typed text\n");
    printf("0. Exit\n");
    printf("Enter your choice: ");
}

/* Read a whole line safely. Returns the number typed, or -1 if not a number. */
static int read_choice(void)
{
    char line[MAX_LINE_LENGTH];
    int choice;

    if (fgets(line, sizeof(line), stdin) == NULL) {
        return 0;                       /* input ended: exit */
    }
    if (sscanf(line, "%d", &choice) != 1) {
        return -1;
    }
    return choice;
}

/* Ask for text; if the user just presses Enter, use default_value. */
static void ask_text(const char *prompt, const char *default_value, char *buffer, int size)
{
    printf("%s [%s]: ", prompt, default_value);
    if (fgets(buffer, size, stdin) == NULL) {
        snprintf(buffer, size, "%s", default_value);
        return;
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
    if (buffer[0] == '\0') {
        snprintf(buffer, size, "%s", default_value);
    }
}

/* Ask for a positive number; Enter keeps the current value. */
static int ask_number(const char *prompt, int current)
{
    char line[64];
    int value;

    printf("%s [%d]: ", prompt, current);
    if (fgets(line, sizeof(line), stdin) == NULL || line[0] == '\n') {
        return current;
    }
    if (sscanf(line, "%d", &value) != 1 || value <= 0) {
        printf("  Invalid number, keeping %d\n", current);
        return current;
    }
    return value;
}

static void menu_load_signatures(Analyzer *analyzer)
{
    char path[256];
    int count;

    ask_text("Signature file", DEFAULT_SIGNATURE_FILE, path, sizeof(path));
    count = load_signatures(analyzer, path);
    if (count > 0) {
        printf("Loaded %d patterns into a trie with %d nodes.\n", count, analyzer->node_count);
    }
}

static void menu_analyze(Analyzer *analyzer)
{
    char path[256];
    int lines;

    if (!analyzer->signatures_loaded) {
        printf("Load the attack signatures first (menu option 1).\n");
        return;
    }
    ask_text("Log file", DEFAULT_LOG_FILE, path, sizeof(path));
    lines = analyze_log(analyzer, path);
    if (lines >= 0) {
        printf("Analyzed %d lines, %d alerts. Choose option 3 to see the report.\n",
               lines, analyzer->alerts.count);
    }
}

static void menu_settings(Analyzer *analyzer)
{
    printf("Press Enter to keep the current value.\n");
    analyzer->login_limit = ask_number("Failed logins that raise a flag", analyzer->login_limit);
    analyzer->window_seconds = ask_number("Time window in seconds", analyzer->window_seconds);
    analyzer->port_limit = ask_number("Distinct ports allowed before port-scan flag", analyzer->port_limit);
    analyzer->top_k = ask_number("Top K attackers to show", analyzer->top_k);
    printf("Settings apply to the next analysis.\n");
}

static void menu_demo(Analyzer *analyzer)
{
    char text[MAX_LINE_LENGTH];
    ask_text("Text to scan", "get /a?file=../../etc/passwd", text, sizeof(text));
    demo_match_text(analyzer, text);
}

int main(void)
{
    Analyzer *analyzer = analyzer_create();
    char path[256];
    int choice;

    if (analyzer == NULL) {
        printf("Error: out of memory\n");
        return 1;
    }

    do {
        print_menu();
        choice = read_choice();

        switch (choice) {
            case 1: menu_load_signatures(analyzer); break;
            case 2: menu_analyze(analyzer); break;
            case 3: print_report(analyzer); break;
            case 4:
                ask_text("CSV file to write", DEFAULT_CSV_FILE, path, sizeof(path));
                export_csv(analyzer, path);
                break;
            case 5:
                if (analyzer->signatures_loaded) {
                    print_trie(analyzer->root);
                } else {
                    printf("Load the attack signatures first (menu option 1).\n");
                }
                break;
            case 6: menu_settings(analyzer); break;
            case 7: menu_demo(analyzer); break;
            case 0: printf("Goodbye!\n"); break;
            default: printf("Invalid choice. Please enter 0 to 7.\n");
        }
    } while (choice != 0);

    analyzer_free(analyzer);
    return 0;
}
