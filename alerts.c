#include <stdio.h>
#include <stdlib.h>
#include "alerts.h"

void alertlist_init(AlertList *list)
{
    list->head = NULL;
    list->tail = NULL;
    list->count = 0;
}

/* Append a new alert at the tail (keeps detection order). */
int alertlist_add(AlertList *list, int severity, int line_number,
                  const char *ip, const char *attack_type, const char *detail)
{
    Alert *alert = malloc(sizeof(Alert));
    if (alert == NULL) {
        return 0;
    }
    alert->severity = severity;
    alert->occurrences = 0;                 /* filled in after the scan */
    alert->line_number = line_number;
    snprintf(alert->ip, sizeof(alert->ip), "%s", ip);
    snprintf(alert->attack_type, sizeof(alert->attack_type), "%s", attack_type);
    snprintf(alert->detail, sizeof(alert->detail), "%s", detail);
    alert->next = NULL;

    if (list->tail == NULL) {
        list->head = alert;
    } else {
        list->tail->next = alert;
    }
    list->tail = alert;
    list->count++;
    return 1;
}

void alertlist_free(AlertList *list)
{
    Alert *alert = list->head;
    while (alert != NULL) {
        Alert *next = alert->next;
        free(alert);
        alert = next;
    }
    alertlist_init(list);
}

const char *severity_label(int severity)
{
    if (severity >= 5) return "CRITICAL";
    if (severity == 4) return "HIGH";
    if (severity == 3) return "MEDIUM";
    return "LOW";
}

/* ---------- Merge sort on a linked list ---------- */

/* Returns 1 if 'a' should come before 'b'.
   Higher severity first; if equal, higher occurrences first.
   Using >= on a tie keeps the sort stable (earlier alerts stay earlier). */
static int comes_first(Alert *a, Alert *b)
{
    if (a->severity != b->severity) {
        return a->severity > b->severity;
    }
    return a->occurrences >= b->occurrences;
}

/* Split the list in two halves with slow and fast pointers.
   fast moves 2 steps while slow moves 1, so when fast reaches the end,
   slow is at the middle. */
static void split_list(Alert *head, Alert **front, Alert **back)
{
    Alert *slow = head;
    Alert *fast = head->next;

    while (fast != NULL) {
        fast = fast->next;
        if (fast != NULL) {
            slow = slow->next;
            fast = fast->next;
        }
    }
    *front = head;
    *back = slow->next;
    slow->next = NULL;              /* cut the list in the middle */
}

/* Merge two sorted lists into one sorted list. */
static Alert *merge_lists(Alert *a, Alert *b)
{
    Alert dummy;                    /* temporary start so we never test for an empty result */
    Alert *tail = &dummy;
    dummy.next = NULL;

    while (a != NULL && b != NULL) {
        if (comes_first(a, b)) {
            tail->next = a;
            a = a->next;
        } else {
            tail->next = b;
            b = b->next;
        }
        tail = tail->next;
    }
    if (a != NULL) {
        tail->next = a;
    } else {
        tail->next = b;
    }
    return dummy.next;
}

static Alert *merge_sort(Alert *head)
{
    Alert *front;
    Alert *back;

    if (head == NULL || head->next == NULL) {
        return head;                /* 0 or 1 item: already sorted */
    }
    split_list(head, &front, &back);
    front = merge_sort(front);
    back = merge_sort(back);
    return merge_lists(front, back);
}

void alertlist_sort(AlertList *list)
{
    Alert *current;
    list->head = merge_sort(list->head);

    /* The old tail pointer may be wrong now, so find the real last node. */
    list->tail = list->head;
    for (current = list->head; current != NULL; current = current->next) {
        list->tail = current;
    }
}
